<#

.SYNOPSIS
    Offline tests for the app replacement review: what an old Intune app's assignments hold that the
    app replacing it would not (exclusions, assignment filters, settings, groups).

.DESCRIPTION
    Same dependency-free harness as Tests\PrinterIntuneBulk.Tests.ps1. Every Graph call goes through
    the helper library's TestTransport seam, so nothing here reaches Microsoft. The bulk printer
    tool's use of the review is covered in Tests\PrinterIntuneBulk.Tests.ps1 (B60 to B69).

    The single-app path (S cases) runs the real Invoke-InTuneAutoUpload and Read-GraphUploadYesNo,
    lifted out of Setup.ps1, with stand-ins for the keyboard, the log and the uploader. Setup itself is
    never started.

        powershell -NoProfile -ExecutionPolicy Bypass -File Tests\AppReplacement.Tests.ps1
        pwsh       -NoProfile -ExecutionPolicy Bypass -File Tests\AppReplacement.Tests.ps1

    Exit code 0 = every case passed.

#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Off

# ---------------------------------------------------------------------------
# Harness
# ---------------------------------------------------------------------------

$script:Cases    = @()
$script:Passed   = 0
$script:Failures = @()

function Add-TestCase {
    param([Parameter(Mandatory = $true)][string]$Id, [Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][scriptblock]$Body)
    $script:Cases += @{ Id = $Id; Name = $Name; Body = $Body }
}

function Assert-True {
    param([object]$Condition, [string]$Message)
    if (-not $Condition) { throw "Expected true: $Message" }
}

function Assert-Equal {
    param([object]$Expected, [object]$Actual, [string]$Message)
    if ($Expected -cne $Actual) { throw "Expected '$Expected' but got '$Actual'. $Message" }
}

function Assert-Like {
    param([string]$Pattern, [object]$Actual, [string]$Message)
    if (([string]$Actual) -notlike $Pattern) { throw "Expected '$Pattern' to match '$Actual'. $Message" }
}

$repoRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $repoRoot 'Other_Tools\InTune-GraphAPI_Helpers.ps1')
. (Join-Path $repoRoot 'Other_Tools\Printer-Intune_Helpers.ps1')
. (Join-Path $repoRoot 'Other_Tools\Printer-IntuneBulk.ps1')

# A read that fails must fail once, not sleep through five retries.
$script:PDGraph.MaxAttempts = 1
$script:FakeAuth = @{ AccessToken = 'fake-token-never-real' }

# ---------------------------------------------------------------------------
# Mock tenant: apps with assignments, and groups with names
# ---------------------------------------------------------------------------

$script:Calls  = @()
$script:Tenant = $null
$script:AllowReplace = $false

function New-MockResponse {
    param([int]$Status = 200, [AllowNull()][object]$Body = $null)
    $text = ''
    if ($null -ne $Body) { if ($Body -is [string]) { $text = $Body } else { $text = ($Body | ConvertTo-Json -Depth 20 -Compress) } }
    return @{ StatusCode = $Status; Body = $text; Headers = @{ 'request-id' = 'mock-req' }; TransportError = $null }
}

function Set-MockTenant {
    # Apps: id -> assignments, or an HTTP status, or a raw body. Groups: id -> name, or an HTTP status.
    # Pages: id -> further pages of assignments.
    param([hashtable]$Apps = @{}, [hashtable]$Groups = @{}, [hashtable]$Pages = @{})
    $script:Tenant = @{ Apps = $Apps; Groups = $Groups; Pages = $Pages }
    $script:Calls = @()
    $script:PDGraph.TestTransport = {
        param($Request)
        $uri = [System.Uri]::UnescapeDataString([string]$Request.Uri)
        $script:Calls += ('{0} {1}' -f $Request.Method, ($uri -replace '^https://graph\.microsoft\.com/[^/]+', ''))
        if ($script:AllowReplace) {
            # Only the S cases, which run the whole replacement: the backup's app read and the delete.
            if ([string]$Request.Method -eq 'Delete') { return (New-MockResponse -Status 204) }
            if ($uri -match '/mobileApps/([^/?]+)$') { return (New-MockResponse -Body @{ id = $Matches[1] }) }
        }
        if ([string]$Request.Method -ne 'Get') { throw "the review must only read; got $($Request.Method) $uri" }

        $group = [regex]::Match($uri, '/groups/([^/?]+)')
        if ($group.Success) {
            $name = $script:Tenant.Groups[$group.Groups[1].Value]
            if ($name -is [int]) { return (New-MockResponse -Status $name -Body @{ error = @{ code = 'x'; message = 'no' } }) }
            return (New-MockResponse -Body @{ id = $group.Groups[1].Value; displayName = $name })
        }

        $app = [regex]::Match($uri, '/mobileApps/([^/?]+)/assignments(?:\?page=(\d+))?$')
        if (-not $app.Success) { throw "mock has no answer for $uri" }
        $id = $app.Groups[1].Value
        $answer = $script:Tenant.Apps[$id]
        $page = 0
        if ($app.Groups[2].Success) { $page = [int]$app.Groups[2].Value; $answer = @($script:Tenant.Pages[$id])[$page - 1] }
        if ($answer -is [int]) { return (New-MockResponse -Status $answer -Body @{ error = @{ code = 'x'; message = 'no' } }) }
        if ($answer -is [string]) { return (New-MockResponse -Body $answer) }
        if ($answer -is [hashtable] -and $answer.ContainsKey('list')) { $answer = $answer['list'] }
        $body = @{ value = @($answer) }
        if (@($script:Tenant.Pages[$id] | Where-Object { $null -ne $_ }).Count -gt $page) { $body['@odata.nextLink'] = "https://graph.microsoft.com/beta/deviceAppManagement/mobileApps/$id/assignments?page=$($page + 1)" }
        return (New-MockResponse -Body $body)
    }
}

function New-Assignment {
    # One mobileApp assignment in the shape Intune returns it, with its own default settings.
    param([string]$GroupId, [string]$Intent = 'required', [string]$Type = 'groupAssignmentTarget', [AllowNull()][object]$FilterId = $null,
          [AllowNull()][object]$FilterType = 'none', [hashtable]$Settings = @{}, [string]$Source = 'direct', [switch]$NullSettings)
    $target = @{ '@odata.type' = ('#microsoft.graph.' + $Type); deviceAndAppManagementAssignmentFilterId = $FilterId; deviceAndAppManagementAssignmentFilterType = $FilterType }
    if ($GroupId) { $target['groupId'] = $GroupId }
    $all = @{ '@odata.type' = '#microsoft.graph.win32LobAppAssignmentSettings'; notifications = 'showAll'; restartSettings = $null; installTimeSettings = $null
              deliveryOptimizationPriority = 'notConfigured'; autoUpdateSettings = $null; inUseSettings = $null }
    foreach ($name in $Settings.Keys) { $all[$name] = $Settings[$name] }
    if ($NullSettings) { $all = $null }
    return @{ id = 'as1'; intent = $Intent; source = $Source; sourceId = 'src'; target = $target; settings = $all }
}

function New-Group { param([string]$Id, [string]$Name, [string]$Intent = 'required') return [pscustomobject]@{ Id = $Id; DisplayName = $Name; Intent = $Intent } }
function New-OldApp { param([string]$Id) return [pscustomobject]@{ AppId = $Id; DisplayName = "APP: $Id" } }

function Get-Review {
    param([object[]]$Apps, [object[]]$NewGroups, [hashtable]$Cache, [switch]$AllGroupNames)
    return (Get-PDIntuneReplacementReview -Apps $Apps -NewGroups $NewGroups -AuthContext $script:FakeAuth -GroupNames $Cache -AllGroupNames:$AllGroupNames)
}

$script:ItPcs   = '11111111-1111-1111-1111-111111111111'
$script:Loaners = '22222222-2222-2222-2222-222222222222'
$script:Staff   = '33333333-3333-3333-3333-333333333333'
$script:Filter  = '55555555-5555-5555-5555-555555555555'
$script:Names   = @{ $script:ItPcs = 'IT PCs'; $script:Loaners = 'Loaner PCs'; $script:Staff = 'All Staff' }

# ---------------------------------------------------------------------------
# Reading one app's assignments
# ---------------------------------------------------------------------------

Add-TestCase 'R01' 'each assignment is returned with group, name, intent, include or exclude, and filter' {
    Set-MockTenant -Groups $script:Names -Apps @{ a1 = @(
        (New-Assignment -GroupId $script:ItPcs -FilterId $script:Filter -FilterType 'include'),
        (New-Assignment -GroupId $script:Loaners -Type 'exclusionGroupAssignmentTarget'),
        (New-Assignment -Type 'allDevicesAssignmentTarget' -Intent 'available'),
        (New-Assignment -Type 'allLicensedUsersAssignmentTarget' -Intent 'uninstall')
    ) }
    $rows = @(Get-PDIntuneAppAssignments -AppId 'a1' -AuthContext $script:FakeAuth)
    Assert-Equal 4 $rows.Count 'one row per assignment'
    Assert-Equal 'Include|Exclude|Include|Include' (@($rows | ForEach-Object Kind) -join '|') 'include or exclude'
    Assert-Equal 'required|required|available|uninstall' (@($rows | ForEach-Object Intent) -join '|') 'intent'
    Assert-Equal "$($script:ItPcs)|$($script:Loaners)|/AllDevices|/AllUsers" (@($rows | ForEach-Object GroupId) -join '|') 'group'
    Assert-Equal 'IT PCs|Loaner PCs|All devices (built-in Intune target)|All users (built-in Intune target)' (@($rows | ForEach-Object GroupName) -join '|') 'names'
    Assert-Equal "$($script:Filter)/include" ('{0}/{1}' -f $rows[0].FilterId, $rows[0].FilterType) 'filter ID and type'
    Assert-Equal "required: IT PCs ($($script:ItPcs)) [assignment filter: include $($script:Filter)]" (Get-PDIntuneAssignmentText -Row $rows[0]) 'as text'
    Assert-Equal "required, EXCLUDED: Loaner PCs ($($script:Loaners))" (Get-PDIntuneAssignmentText -Row $rows[1]) 'an exclusion as text'
}

Add-TestCase 'R02' 'every page of assignments is read' {
    Set-MockTenant -Groups $script:Names -Apps @{ a1 = @(New-Assignment -GroupId $script:ItPcs) } `
        -Pages @{ a1 = @(@{ list = @(New-Assignment -GroupId $script:Staff) }, @{ list = @(New-Assignment -GroupId $script:Loaners -Type 'exclusionGroupAssignmentTarget') }) }
    $review = Get-Review -Apps @(New-OldApp 'a1') -NewGroups @((New-Group $script:ItPcs 'IT PCs'), (New-Group $script:Staff 'All Staff'))
    Assert-Equal 3 @($review.Assignments).Count 'all three pages'
    Assert-Equal 1 $review.LostExclusions.Count 'the exclusion on the last page is found'
}

Add-TestCase 'R03' 'a group name that cannot be read is shown by ID and never decides anything' {
    Set-MockTenant -Groups @{ $script:ItPcs = 403; $script:Loaners = 404 } -Apps @{ a1 = @(
        (New-Assignment -GroupId $script:ItPcs), (New-Assignment -GroupId $script:Loaners -Type 'exclusionGroupAssignmentTarget')) }
    $review = Get-Review -Apps @(New-OldApp 'a1') -NewGroups @(New-Group $script:ItPcs '') -AllGroupNames
    Assert-Equal 0 $review.CannotTell.Count 'an unreadable name is not an unreadable assignment'
    Assert-Equal "required: $($script:ItPcs)" (Get-PDIntuneAssignmentText -Row @($review.Assignments)[0]) 'the ID is shown'
    Assert-Like "*(group not found) ($($script:Loaners)) is excluded*" $review.LostExclusions[0] 'a deleted group is still a lost exclusion'
    Assert-Equal 0 $review.DroppedGroups.Count 'the comparison uses the ID'
}

Add-TestCase 'R04' 'a filter is a real ID with a type other than none; null and all-zero IDs are not filters' {
    $zero = [guid]::Empty.ToString()
    foreach ($none in @(@($null, 'none'), @($zero, 'none'), @($zero, 'include'), @('', $null), @($script:Filter, 'none'))) {
        $row = ConvertTo-PDIntuneAssignmentRow -Assignment (New-Assignment -GroupId $script:ItPcs -FilterId $none[0] -FilterType $none[1])
        Assert-Equal '' $row.FilterId "no filter: '$($none[0])' / '$($none[1])'"
    }
    foreach ($real in @(@('include', 'include'), @('exclude', 'exclude'), @($null, 'type not reported'))) {
        $row = ConvertTo-PDIntuneAssignmentRow -Assignment (New-Assignment -GroupId $script:ItPcs -FilterId $script:Filter -FilterType $real[0])
        Assert-Equal "$($script:Filter)/$($real[1])" ('{0}/{1}' -f $row.FilterId, $row.FilterType) "a filter: type '$($real[0])'"
    }
}

Add-TestCase 'R05' 'the settings Intune adds by itself are not reported; every other setting is' {
    $quiet = @(
        (New-Assignment -GroupId 'g'), (New-Assignment -GroupId 'g' -NullSettings),
        (New-Assignment -GroupId 'g' -Settings @{ installTimeSettings = @{ useLocalTime = $true; startDateTime = $null; deadlineDateTime = $null } }),
        (New-Assignment -GroupId 'g' -Settings @{ autoUpdateSettings = @{ autoUpdateSupersededAppsState = 'notConfigured' } }),
        (New-Assignment -GroupId 'g' -Settings @{ inUseSettings = @{ enabled = $false; count = 0; mode = 'none' } })
    )
    foreach ($assignment in $quiet) {
        # Through JSON, as Graph delivers it.
        $asGraph = ($assignment | ConvertTo-Json -Depth 10 | ConvertFrom-Json)
        Assert-Equal '' ((ConvertTo-PDIntuneAssignmentRow -Assignment $asGraph).Settings -join '; ') "a default is not a change: $($assignment.settings | ConvertTo-Json -Depth 5 -Compress)"
    }
    $loud = @(
        @{ S = @{ notifications = 'hideAll' }; Like = 'notifications = hideAll' },
        @{ S = @{ deliveryOptimizationPriority = 'foreground' }; Like = 'deliveryOptimizationPriority = foreground' },
        @{ S = @{ installTimeSettings = @{ useLocalTime = $true; startDateTime = $null; deadlineDateTime = '2026-12-31T08:00:00Z' } }; Like = '*installTimeSettings.deadlineDateTime = 2026-12-31T08:00:00Z*' },
        @{ S = @{ restartSettings = @{ gracePeriodInMinutes = 1440; countdownDisplayBeforeRestartInMinutes = 15; restartNotificationSnoozeDurationInMinutes = $null } }; Like = '*restartSettings.gracePeriodInMinutes = 1440*' },
        @{ S = @{ restartSettings = @{ gracePeriodInMinutes = 0 } }; Like = 'restartSettings.gracePeriodInMinutes = 0' },
        @{ S = @{ autoUpdateSettings = @{ autoUpdateSupersededAppsState = 'enabled' } }; Like = 'autoUpdateSettings.autoUpdateSupersededAppsState = enabled' },
        @{ S = @{ somethingNew = @{ level = 'high' } }; Like = 'somethingNew.level = high' }
    )
    foreach ($case in $loud) {
        $asGraph = (New-Assignment -GroupId 'g' -Settings $case.S | ConvertTo-Json -Depth 10 | ConvertFrom-Json)
        Assert-Like $case.Like ((ConvertTo-PDIntuneAssignmentRow -Assignment $asGraph).Settings -join '; ') 'a changed setting is reported'
    }
    Assert-Equal 'assigned through a policy set' (ConvertTo-PDIntuneAssignmentRow -Assignment (New-Assignment -GroupId 'g' -Source 'policySets')).Source 'an assignment made by a policy set is reported'
    Assert-Equal '' (ConvertTo-PDIntuneAssignmentRow -Assignment (New-Assignment -GroupId 'g')).Source 'a direct one is not'
}

Add-TestCase 'R06' 'what PowerDeploy itself sends on create has no settings and no filter' {
    # The baseline of R05: if the create payload ever starts to carry one of these, the comparison has to follow.
    $payload = New-PDIntuneAssignmentPayload -ResolvedGroups @((New-Group $script:ItPcs 'IT PCs'), (New-Group '/AllUsers' '' 'available'))
    foreach ($assignment in @($payload.mobileAppAssignments)) {
        Assert-Equal '@odata.type,intent,target' ((@($assignment.Keys) | Sort-Object) -join ',') 'only a type, an intent and a target'
        Assert-Equal 0 @($assignment.target.Keys | Where-Object { $_ -like '*filter*' }).Count 'no filter'
        $row = ConvertTo-PDIntuneAssignmentRow -Assignment $assignment
        Assert-Equal 'Include' $row.Kind 'read back as an inclusion'
        Assert-Equal 0 @($row.Settings).Count 'with nothing special about it'
    }
}

# ---------------------------------------------------------------------------
# The comparison
# ---------------------------------------------------------------------------

Add-TestCase 'R10' 'the same plain groups and built-in targets: nothing to say, and no name lookups' {
    Set-MockTenant -Apps @{ a1 = @((New-Assignment -GroupId $script:ItPcs.ToUpperInvariant()), (New-Assignment -Type 'allDevicesAssignmentTarget' -Intent 'available')) }
    $review = Get-Review -Apps @(New-OldApp 'a1') -NewGroups @((New-Group $script:ItPcs 'IT PCs'), (New-Group '/AllDevices' '' 'available'))
    Assert-True (-not $review.NeedsConfirmation) 'no extra question'
    Assert-Equal 0 ($review.BlockingLines.Count + $review.NoticeLines.Count) 'nothing changes'
    Assert-Equal 'Get /deviceAppManagement/mobileApps/a1/assignments' ($script:Calls -join '|') 'one read'
}

Add-TestCase 'R11' 'dropped, added and changed groups are listed exactly, without an extra question' {
    Set-MockTenant -Groups $script:Names -Apps @{ a1 = @((New-Assignment -GroupId $script:ItPcs), (New-Assignment -GroupId $script:Staff -Intent 'available'), (New-Assignment -Type 'allDevicesAssignmentTarget')) }
    $new = @((New-Group $script:ItPcs 'IT PCs' 'available'), (New-Group $script:Loaners ''), (New-Group '/AllUsers' '' 'available'))
    $review = Get-Review -Apps @(New-OldApp 'a1') -NewGroups $new
    Assert-Equal "All Staff ($($script:Staff)), 'available'|All devices (built-in Intune target), 'required'" ($review.DroppedGroups -join '|') 'dropped'
    Assert-Equal "Loaner PCs ($($script:Loaners)), 'required'|All users (built-in Intune target), 'available'" ($review.AddedGroups -join '|') 'added, with the name looked up'
    Assert-Equal "IT PCs ($($script:ItPcs)): 'required' becomes 'available'" ($review.ChangedGroups -join '|') 'changed'
    Assert-Equal 5 $review.NoticeLines.Count 'five changes to say'
    Assert-True (-not $review.NeedsConfirmation) 'groups alone need no question of their own'
    Assert-Equal '' ([string]$new[1].DisplayName) "the caller's group objects are not changed"
}

Add-TestCase 'R12' 'an exclusion or a filter needs its own yes, even when the groups are the same or the group is dropped' {
    Set-MockTenant -Groups $script:Names -Apps @{
        ex = @((New-Assignment -GroupId $script:ItPcs), (New-Assignment -GroupId $script:Loaners -Type 'exclusionGroupAssignmentTarget'))
        fi = @((New-Assignment -GroupId $script:ItPcs -FilterId $script:Filter -FilterType 'exclude'))
    }
    $same = @(New-Group $script:ItPcs 'IT PCs')

    $review = Get-Review -Apps @(New-OldApp 'ex') -NewGroups $same
    Assert-True $review.NeedsConfirmation 'exclusion'
    Assert-Equal "Exclusion lost: Loaner PCs ($($script:Loaners)) is excluded from 'required'" ($review.BlockingLines -join '|') 'named'
    Assert-Equal 0 $review.NoticeLines.Count 'and an exclusion is not also a dropped group'

    # The excluded group is now typed as a target: it is an exclusion lost AND a group added.
    $review = Get-Review -Apps @(New-OldApp 'ex') -NewGroups @($same + (New-Group $script:Loaners 'Loaner PCs'))
    Assert-Equal 1 $review.LostExclusions.Count 'the exclusion is still lost'
    Assert-Equal 1 $review.AddedGroups.Count 'and the group is new for the app'

    $review = Get-Review -Apps @(New-OldApp 'fi') -NewGroups $same
    Assert-True $review.NeedsConfirmation 'filter'
    Assert-Equal "Assignment filter lost: exclude filter $($script:Filter) on IT PCs ($($script:ItPcs)), 'required'" ($review.BlockingLines -join '|') 'named with its type'
    Assert-True (Get-Review -Apps @(New-OldApp 'fi') -NewGroups @(New-Group $script:Staff 'All Staff')).NeedsConfirmation 'also when its group is dropped'
    Assert-True (Get-Review -Apps @(New-OldApp 'ex') -NewGroups @()).NeedsConfirmation 'also when no groups were typed'
}

Add-TestCase 'R13' 'several apps are compared together, and a loss names its app' {
    Set-MockTenant -Groups $script:Names -Apps @{
        a1 = @(New-Assignment -GroupId $script:ItPcs)
        a2 = @((New-Assignment -GroupId $script:Staff -Settings @{ notifications = 'hideAll' }), (New-Assignment -GroupId $script:Loaners -Type 'exclusionGroupAssignmentTarget'))
        a3 = @()
    }
    $review = Get-Review -Apps @((New-OldApp 'a1'), (New-OldApp 'a2'), (New-OldApp 'a3')) -NewGroups @((New-Group $script:ItPcs 'IT PCs'), (New-Group $script:Staff 'All Staff'))
    Assert-Equal 3 @($script:Calls | Where-Object { $_ -like '*/assignments' }).Count 'every app is read once'
    Assert-Equal 0 ($review.DroppedGroups.Count + $review.AddedGroups.Count) 'a group on any of the old apps is not new, and none is dropped'
    Assert-Like '*in app a2' $review.LostExclusions[0] 'the exclusion names its app'
    Assert-Like 'notifications = hideAll on All Staff*in app a2' $review.LostSettings[0] 'so does the setting'
}

Add-TestCase 'R14' 'anything that cannot be read or understood is "cannot tell" and needs its own yes' {
    foreach ($case in @(
        @{ Name = 'refused';             Answer = 403 },
        @{ Name = 'gone';                Answer = 404 },
        @{ Name = 'server error';        Answer = 503 },
        @{ Name = 'empty answer';        Answer = '' },
        @{ Name = 'not JSON';            Answer = '<html>blocked</html>' },
        @{ Name = 'no list in it';       Answer = '{"id":"x"}' },
        @{ Name = 'null list';           Answer = '{"value":null}' },
        @{ Name = 'null entry';          Answer = '{"value":[null]}' },
        @{ Name = 'null entry first';    Answer = '{"value":[null,{"intent":"required","target":{"@odata.type":"#microsoft.graph.groupAssignmentTarget","groupId":"g"}}]}' },
        @{ Name = 'empty list entry';    Answer = '{"value":[[]]}' },
        @{ Name = 'unknown target';      Answer = @(New-Assignment -GroupId 'g' -Type 'configurationManagerCollectionAssignmentTarget') },
        @{ Name = 'no target';           Answer = @(@{ id = 'x'; intent = 'required' }) },
        @{ Name = 'no target type';      Answer = @(@{ id = 'x'; intent = 'required'; target = @{ groupId = 'g' } }) },
        @{ Name = 'group without an ID'; Answer = @(New-Assignment) },
        @{ Name = 'no intent';           Answer = @(New-Assignment -GroupId 'g' -Intent '') }
    )) {
        Set-MockTenant -Apps @{ a1 = $case.Answer }
        $review = Get-Review -Apps @(New-OldApp 'a1') -NewGroups @()
        Assert-Equal 1 $review.CannotTell.Count "$($case.Name): cannot tell"
        Assert-Like 'Cannot tell: *a1*' $review.BlockingLines[0] "$($case.Name): says which app"
        Assert-True $review.NeedsConfirmation "$($case.Name): needs a yes"
    }

    # A later page that comes back empty must not pass for the end of the list.
    Set-MockTenant -Apps @{ a1 = @(New-Assignment -GroupId $script:ItPcs) } -Pages @{ a1 = @('') }
    Assert-Equal 1 (Get-Review -Apps @(New-OldApp 'a1') -NewGroups @(New-Group $script:ItPcs 'IT PCs')).CannotTell.Count 'an empty second page is not "no more assignments"'

    # With an unread app, "this group is new" would be a guess, so it is not said.
    Set-MockTenant -Apps @{ a1 = 403; a2 = @(New-Assignment -GroupId $script:ItPcs) } -Groups $script:Names
    $review = Get-Review -Apps @((New-OldApp 'a1'), (New-OldApp 'a2')) -NewGroups @(New-Group $script:Staff 'All Staff')
    Assert-Equal 0 $review.AddedGroups.Count 'no guess about added groups'
    Assert-Equal 1 $review.DroppedGroups.Count 'what was read is still reported'

    Set-MockTenant -Apps @{ a1 = @() }
    Assert-Equal 0 (Get-Review -Apps @(New-OldApp 'a1') -NewGroups @()).BlockingLines.Count 'a real, empty list is "no assignments"'
}

Add-TestCase 'R16' 'a group that keeps its other intent has an assignment dropped, not an intent changed' {
    $both = @((New-Assignment -GroupId $script:ItPcs), (New-Assignment -GroupId $script:ItPcs -Intent 'available'))
    # On one app, and spread over two.
    foreach ($apps in @(@{ a1 = $both }, @{ a1 = @($both[0]); a2 = @($both[1]) })) {
        Set-MockTenant -Groups $script:Names -Apps $apps
        $review = Get-Review -Apps @($apps.Keys | Sort-Object | ForEach-Object { New-OldApp $_ }) -NewGroups @(New-Group $script:ItPcs 'IT PCs')
        Assert-Equal "Assignment dropped: IT PCs ($($script:ItPcs)), 'available' ('required' stays)" ($review.NoticeLines -join '|') "$($apps.Count) app(s): only the available assignment goes away"
        Assert-Equal 0 $review.ChangedGroups.Count "$($apps.Count) app(s): nothing becomes required"
    }
}

Add-TestCase 'R17' 'with an assignment that is not understood, no group is called added' {
    Set-MockTenant -Groups $script:Names -Apps @{ a1 = @((New-Assignment -GroupId $script:ItPcs), (New-Assignment -GroupId 'g' -Type 'somethingNewAssignmentTarget')) }
    $review = Get-Review -Apps @(New-OldApp 'a1') -NewGroups @((New-Group $script:ItPcs 'IT PCs'), (New-Group $script:Staff 'All Staff'))
    Assert-Equal 1 $review.CannotTell.Count 'one assignment is not understood'
    Assert-Equal 0 $review.AddedGroups.Count 'so whether All Staff is new is not known'
}

Add-TestCase 'R18' 'a policy set is described in words' {
    Set-MockTenant -Groups $script:Names -Apps @{ a1 = @(New-Assignment -GroupId $script:ItPcs -Source 'policySets') }
    $review = Get-Review -Apps @(New-OldApp 'a1') -NewGroups @(New-Group $script:ItPcs 'IT PCs')
    Assert-Equal "Policy set lost: IT PCs ($($script:ItPcs)), 'required' is assigned through a policy set; the new app is not" ($review.NoticeLines -join '|') 'the notice'
    Assert-Like '*[[]assigned through a policy set]' (Get-PDIntuneAssignmentText -Row @($review.Assignments)[0]) 'and the list of current assignments'
    Assert-True (-not $review.NeedsConfirmation) 'without a question of its own'
}

Add-TestCase 'R15' 'each group name is looked up once per cache' {
    Set-MockTenant -Groups @{ $script:ItPcs = 'IT PCs'; $script:Staff = 403 } -Apps @{ a1 = @((New-Assignment -GroupId $script:ItPcs), (New-Assignment -GroupId $script:Staff)) }
    $cache = @{}
    foreach ($round in 1..3) { $null = Get-Review -Apps @(New-OldApp 'a1') -NewGroups @() -Cache $cache }
    Assert-Equal 2 @($script:Calls | Where-Object { $_ -like '*/groups/*' }).Count 'one lookup per group, including the one that failed'
}

# ---------------------------------------------------------------------------
# The single-app path: Setup.ps1's Invoke-InTuneAutoUpload
# ---------------------------------------------------------------------------

$setupAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $repoRoot 'Setup.ps1'), [ref]$null, [ref]$null)
foreach ($name in @('Invoke-InTuneAutoUpload', 'Read-GraphUploadYesNo')) {
    $found = @($setupAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true))
    if ($found.Count -ne 1) { Write-Host "FATAL: Setup.ps1 should define $name once"; exit 2 }
    . ([scriptblock]::Create($found[0].Extent.Text))
}

# Everything around the replacement: the keyboard, the log, the credential and the uploader.
# $script:Calls is one timeline: 'Get ...' and 'Delete ...' from the mock tenant, 'ASK ...' for each
# prompt with its default, 'DRYRUN' and 'CREATE' from the uploader.
function Write-Log { param([Parameter(Position = 0)][AllowEmptyString()][string]$Message, [Parameter(Position = 1)][string]$Level = 'INFO', [switch]$LogOnly) $script:Screen += ('{0}|{1}' -f $Level, $Message) }
function Clear-Host { }
function Pause { }
function Read-Host {
    param([Parameter(Position = 0)][string]$Prompt)
    $question = (@($script:Screen | Where-Object { $_ -like 'WARNING|*`?' })[-1]) -replace '^WARNING\|', ''
    $script:Calls += ('ASK {0} {1}' -f $question, $Prompt)
    if ($script:Answers.Count -eq 0) { throw "unexpected question: $question" }
    $answer = $script:Answers[0]
    $script:Answers = @($script:Answers | Select-Object -Skip 1)
    return $answer
}
function Confirm-GraphUploadSecretFresh { return $true }
function Get-PDGraphCredential { return @{ Warnings = @() } }
function Get-PDGraphToken { param($Credential) return $script:FakeAuth }
function Show-GraphUploadError { param($Failure) $script:Screen += ('ERROR|{0}' -f $Failure) }
function Get-IntuneUploadFileHashes { param($Paths) return 'same' }
function Read-IntuneGroupList { param($Intent) return @() }
function Show-IntuneUploadReview { param($Review) }
function Invoke-PDIntuneUpload {
    param($IntuneWinPath, $DisplayName, $Description, $Publisher, $InstallCommandFile, $UninstallCommandFile, $DetectionScriptFile, $AppVersion, $Category, $Notes,
          $AllowAvailableUninstall, $IconFile, $InformationUrl, $PrivacyUrl, $RequiredGroups, $AvailableGroups, [switch]$DryRun, [switch]$AllowDuplicateName)
    $script:Calls += $(if ($DryRun) { 'DRYRUN' } else { 'CREATE' })
    return [pscustomobject]@{ Success = $true; ResolvedGroups = $script:Typed; DuplicateApps = @(); Warnings = @(); AppId = 'new-1'; PortalUrl = 'https://intune.example' }
}

$script:LossQuestion    = 'Continue and lose the exclusions or assignment filters listed above?'
$script:UnreadQuestion  = 'The current assignments could not be fully read, so exclusions or assignment filters may be lost without being listed. Continue anyway?'
$script:ReplaceQuestion = 'Replace the existing app(s) listed above with this new one?'
$script:CreateQuestion  = 'Create this app in Intune now?'

function Invoke-SingleApp {
    # Runs the replacement of the apps in OldIds with a new app for the Typed groups. Answers go to the
    # prompts in order ('' is the Enter key); a prompt without an answer fails the case.
    param([string[]]$OldIds, [object[]]$Typed, [string[]]$Answers, [object[]]$OtherMode = @())
    $script:Typed = @($Typed); $script:Answers = @($Answers); $script:Screen = @(); $script:Calls = @(); $script:AllowReplace = $true
    $GraphUploadAvailable = $true
    $Global:DeployMode = 'PUBLIC-TESTING'
    $WorkingDirectory = Join-Path ([System.IO.Path]::GetTempPath()) ('PowerDeploy-ReplaceTests-' + [guid]::NewGuid().ToString('N'))
    $same = @($OldIds | ForEach-Object { New-OldApp $_ })
    $lookup = { param($AuthContext) return [pscustomobject]@{ SameMode = $same; OtherMode = $OtherMode } }.GetNewClosure()
    try {
        $output = @(Invoke-InTuneAutoUpload -Metadata @{ DisplayName = 'APP: Test'; IntuneWinPath = 'x' } -ExistingAppLookup $lookup)
    } finally {
        if (Test-Path -LiteralPath $WorkingDirectory) { Remove-Item -LiteralPath $WorkingDirectory -Recurse -Force }
        Remove-Variable -Name DeployMode -Scope Global -ErrorAction SilentlyContinue
    }
    Assert-Equal 0 $script:Answers.Count "every expected question was asked (screen: $($script:Screen -join ' / '))"
    Assert-Equal 1 $output.Count 'the function returns one value and nothing else reaches the success stream'
    Assert-True ($output[0] -is [bool]) 'and it is a boolean'
    $asked = @($script:Calls | Where-Object { $_ -like 'ASK *' })
    return [pscustomobject]@{ Published = $output[0]; Asked = ($asked -join '|'); Screen = ($script:Screen -join "`n"); Calls = @($script:Calls) }
}

function Assert-NothingWritten {
    param([object]$Run, [string]$Message)
    Assert-Equal $false $Run.Published "$Message : not published"
    Assert-Equal 0 @($Run.Calls | Where-Object { $_ -notlike 'Get *' -and $_ -notlike 'ASK *' -and $_ -ne 'DRYRUN' }).Count "$Message : only reads, prompts and the dry run (got: $($Run.Calls -join '|'))"
    Assert-Like '*WARNING|Not replacing the existing app(s); nothing was created. Continuing with the guided manual setup.*' $Run.Screen "$Message : says so"
}

function Assert-WritesAfterAnswers {
    param([object]$Run, [string]$Message)
    $calls = @($Run.Calls)
    $lastAsk = -1; $firstWrite = -1
    for ($i = 0; $i -lt $calls.Count; $i++) {
        if ($calls[$i] -like 'ASK *') { $lastAsk = $i }
        elseif (($calls[$i] -eq 'CREATE' -or $calls[$i] -like 'Delete *') -and $firstWrite -lt 0) { $firstWrite = $i }
    }
    Assert-True ($lastAsk -ge 0 -and $firstWrite -gt $lastAsk) "$Message : the first write comes after the last answer (got: $($calls -join '|'))"
    Assert-Equal 'CREATE' $calls[$firstWrite] "$Message : and it is the create, not a delete"
}

Add-TestCase 'S01' 'single app, plain groups: no extra question, and nothing is written before the answers' {
    Set-MockTenant -Groups $script:Names -Apps @{ old = @(New-Assignment -GroupId $script:ItPcs) }
    $run = Invoke-SingleApp -OldIds 'old' -Typed @(New-Group $script:ItPcs 'IT PCs') -Answers @('y', 'y')
    Assert-Equal $true $run.Published 'published'
    Assert-Equal "ASK $($script:ReplaceQuestion) (y/n) [n]|ASK $($script:CreateQuestion) (y/n) [n]" $run.Asked 'only the two questions there were before'
    Assert-Like "*ASSIGNED TODAY:*APP: old (old)*required: IT PCs ($($script:ItPcs))*ASSIGNED AFTER REPLACING:*required: IT PCs ($($script:ItPcs))*Replacing does not change who gets this app.*" $run.Screen 'both sides are shown'
    Assert-WritesAfterAnswers $run 'plain groups'
    Assert-Equal 1 @($run.Calls | Where-Object { $_ -like 'Delete *' }).Count 'the old app is deleted at the end'

    # Changed groups are said, without a question of their own.
    $run = Invoke-SingleApp -OldIds 'old' -Typed @(New-Group $script:Staff 'All Staff' 'available') -Answers @('')
    Assert-Equal "ASK $($script:ReplaceQuestion) (y/n) [n]" $run.Asked 'straight to the replace question'
    Assert-Like "*WARNING|     Group dropped: IT PCs ($($script:ItPcs)), 'required'*WARNING|     Group added: All Staff ($($script:Staff)), 'available'*" $run.Screen 'dropped and added groups are named'
    Assert-NothingWritten $run 'replace declined'
}

Add-TestCase 'S02' 'single app, exclusion or filter: its own question first, Enter and n mean No and nothing is created' {
    $cases = @(
        @{ Name = 'exclusion'; List = @((New-Assignment -GroupId $script:ItPcs), (New-Assignment -GroupId $script:Loaners -Type 'exclusionGroupAssignmentTarget')); Like = "*WARNING|     Exclusion lost: Loaner PCs ($($script:Loaners)) is excluded from 'required'*" },
        @{ Name = 'filter';    List = @(New-Assignment -GroupId $script:ItPcs -FilterId $script:Filter -FilterType 'include'); Like = "*WARNING|     Assignment filter lost: include filter $($script:Filter) on IT PCs ($($script:ItPcs)), 'required'*" }
    )
    foreach ($case in $cases) {
        Set-MockTenant -Groups $script:Names -Apps @{ old = $case.List }
        foreach ($no in @('', 'n')) {
            $run = Invoke-SingleApp -OldIds 'old' -Typed @(New-Group $script:ItPcs 'IT PCs') -Answers @($no)
            Assert-Equal "ASK $($script:LossQuestion) (y/n) [n]" $run.Asked "$($case.Name), '$no': the one question, default No"
            Assert-Like $case.Like $run.Screen "$($case.Name): named on screen"
            Assert-NothingWritten $run "$($case.Name), '$no'"
        }

        $run = Invoke-SingleApp -OldIds 'old' -Typed @(New-Group $script:ItPcs 'IT PCs') -Answers @('y', '')
        Assert-Like "ASK $($script:LossQuestion)*|ASK $($script:ReplaceQuestion)*" ($run.Asked -replace '\[n\]', '') "$($case.Name): yes does not answer the replace question"
        Assert-NothingWritten $run "$($case.Name), replace declined"

        $run = Invoke-SingleApp -OldIds 'old' -Typed @(New-Group $script:ItPcs 'IT PCs') -Answers @('y', 'y', 'y')
        Assert-Equal $true $run.Published "$($case.Name): three times yes replaces the app"
        Assert-WritesAfterAnswers $run $case.Name
    }
}

Add-TestCase 'S03' 'single app, assignments that cannot be read: said clearly, never shown as "No assignments", default No' {
    Set-MockTenant -Apps @{ old = 403 }
    $run = Invoke-SingleApp -OldIds 'old' -Typed @(New-Group $script:ItPcs 'IT PCs') -Answers @('')
    Assert-Equal "ASK $($script:UnreadQuestion) (y/n) [n]" $run.Asked 'the question says it could not tell'
    Assert-Like '*WARNING|          COULD NOT BE READ. It is not known who has this app today.*WARNING|     Cannot tell: the assignments of app old could not be read*' $run.Screen 'on screen'
    Assert-True ($run.Screen -notlike '*No assignments*' -and $run.Screen -notlike '*does not change who gets*') 'it does not look like an app without assignments'
    Assert-NothingWritten $run 'unread'

    Set-MockTenant -Apps @{ old = @(New-Assignment -GroupId 'g' -Type 'somethingNewAssignmentTarget') }
    $run = Invoke-SingleApp -OldIds 'old' -Typed @(New-Group $script:ItPcs 'IT PCs') -Answers @('')
    Assert-Equal "ASK $($script:UnreadQuestion) (y/n) [n]" $run.Asked 'an assignment that is not understood asks the same'
    Assert-Like '*          Not understood: an assignment with an unrecognized target type*' $run.Screen 'and is listed'
    Assert-NothingWritten $run 'not understood'

    Set-MockTenant -Apps @{ old = @() }
    $run = Invoke-SingleApp -OldIds 'old' -Typed @() -Answers @('')
    Assert-Equal "ASK $($script:ReplaceQuestion) (y/n) [n]" $run.Asked 'an app that is really assigned to nobody needs no extra question'
    Assert-Like '*INFO|          No assignments*ASSIGNED AFTER REPLACING:*INFO|     No assignments*' $run.Screen 'and is shown as such on both sides'
    Assert-True ($run.Screen -notlike '*COULD NOT BE READ*') 'not as unread'
}

Add-TestCase 'S04' 'single app, All users and All devices: unchanged targets need no extra question' {
    Set-MockTenant -Apps @{ old = @((New-Assignment -Type 'allDevicesAssignmentTarget'), (New-Assignment -Type 'allLicensedUsersAssignmentTarget' -Intent 'available')) }
    $typed = @((New-Group '/AllDevices' 'All devices (built-in Intune target)'), (New-Group '/AllUsers' 'All users (built-in Intune target)' 'available'))
    $run = Invoke-SingleApp -OldIds 'old' -Typed $typed -Answers @('y', 'y')
    Assert-Equal $true $run.Published 'published'
    Assert-Like '*required: All devices (built-in Intune target)*available: All users (built-in Intune target)*does not change who gets this app*' $run.Screen 'shown by name'
    Assert-WritesAfterAnswers $run 'built-in targets'

    Set-MockTenant -Apps @{ old = @(New-Assignment -Type 'allDevicesAssignmentTarget' -FilterId $script:Filter -FilterType 'exclude') }
    $run = Invoke-SingleApp -OldIds 'old' -Typed $typed -Answers @('')
    Assert-Equal "ASK $($script:LossQuestion) (y/n) [n]" $run.Asked 'a filter on All devices is a loss like any other'
    Assert-NothingWritten $run 'filter on All devices'
}

Add-TestCase 'S05' 'single app, several existing apps: each is listed, each loss names its app, other modes are never read' {
    Set-MockTenant -Groups $script:Names -Apps @{
        old1 = @(New-Assignment -GroupId $script:ItPcs)
        old2 = @((New-Assignment -GroupId $script:ItPcs), (New-Assignment -GroupId $script:Loaners -Type 'exclusionGroupAssignmentTarget'))
        old3 = 503
    }
    $typed = @(New-Group $script:ItPcs 'IT PCs')
    $run = Invoke-SingleApp -OldIds @('old1', 'old2') -Typed $typed -Answers @('') -OtherMode @(New-OldApp 'prod')
    Assert-Equal "ASK $($script:LossQuestion) (y/n) [n]" $run.Asked 'an exclusion on the second app is found'
    Assert-Like "*APP: old1 (old1)*APP: old2 (old2)*required, EXCLUDED: Loaner PCs ($($script:Loaners))*Exclusion lost: Loaner PCs ($($script:Loaners)) is excluded from 'required' in app old2*" $run.Screen 'and names its app'
    Assert-Equal 0 @($run.Calls | Where-Object { $_ -like '*prod*' }).Count 'the app in another mode is not read'
    Assert-NothingWritten $run 'two apps'

    $run = Invoke-SingleApp -OldIds @('old1', 'old2', 'old3') -Typed $typed -Answers @('')
    Assert-Equal "ASK $($script:UnreadQuestion) (y/n) [n]" $run.Asked 'one unread app among several makes it "cannot tell"'
    Assert-Like '*APP: old3 (old3)*COULD NOT BE READ*Cannot tell: the assignments of app old3 could not be read*Exclusion lost:*in app old2*' $run.Screen 'both problems are listed, each with its app'
    Assert-Equal 1 ([regex]::Matches($run.Screen, 'COULD NOT BE READ')).Count 'only the unread app is marked so'
    Assert-NothingWritten $run 'three apps'

    $run = Invoke-SingleApp -OldIds @('old1', 'old2') -Typed $typed -Answers @('y', 'y', 'y') -OtherMode @(New-OldApp 'prod')
    Assert-WritesAfterAnswers $run 'two apps, accepted'
    Assert-Equal 'old1,old2' ((@($run.Calls | Where-Object { $_ -like 'Delete *' }) | ForEach-Object { ($_ -split '/')[-1] }) -join ',') 'both old apps are deleted, the other mode is not'
}

Add-TestCase 'S06' 'single app, nothing to replace: no assignment is read and the questions are as before' {
    Set-MockTenant
    $run = Invoke-SingleApp -OldIds @() -Typed @(New-Group $script:ItPcs 'IT PCs') -Answers @('y') -OtherMode @(New-OldApp 'prod')
    Assert-Equal 'DRYRUN|ASK Create this app in Intune now? (y/n) [n]|CREATE' ($run.Calls -join '|') 'dry run, one question, create'
    Assert-True ($run.Screen -notlike '*ASSIGNED TODAY*') 'no comparison is shown'
}

# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

Write-Host "================================================================"
Write-Host " AppReplacement tests"
Write-Host " Engine : PowerShell $($PSVersionTable.PSVersion)"
Write-Host "================================================================"

foreach ($case in $script:Cases) {
    $script:PDGraph.TestTransport = { param($Request) throw ("this case did not install a mock; refusing {0} {1}" -f $Request.Method, $Request.Uri) }
    $script:Calls = @()
    $script:AllowReplace = $false
    try {
        & $case.Body | Out-Null
        $script:Passed++
        Write-Host ("PASS  {0,-6} {1}" -f $case.Id, $case.Name) -ForegroundColor DarkGreen
    } catch {
        $script:Failures += @{ Id = $case.Id; Name = $case.Name; Reason = $_.Exception.Message; Site = $_.InvocationInfo.PositionMessage }
        Write-Host ("FAIL  {0,-6} {1}" -f $case.Id, $case.Name) -ForegroundColor Red
        Write-Host ("      {0}" -f $_.Exception.Message) -ForegroundColor Yellow
        Write-Host ("      {0}" -f $_.InvocationInfo.PositionMessage) -ForegroundColor DarkGray
    }
}
$script:PDGraph.TestTransport = $null

Write-Host ""
Write-Host "================================================================"
Write-Host (" Engine  : PowerShell {0}" -f $PSVersionTable.PSVersion)
Write-Host (" Passed  : {0} / {1}" -f $script:Passed, $script:Cases.Count)
Write-Host (" Failed  : {0}" -f $script:Failures.Count)
Write-Host "================================================================"

if ($script:Failures.Count -gt 0) { exit 1 }
exit 0
