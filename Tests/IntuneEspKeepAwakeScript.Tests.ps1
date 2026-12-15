<#

.SYNOPSIS
    Offline behavioural tests for the ESP keep-awake Intune Platform Script setup: the naming helpers
    (Other_Tools\EspKeepAwake-Intune_Helpers.ps1), the API upload engine
    (Other_Tools\Upload-InTuneEspKeepAwakeScript.ps1) and the Setup.ps1 wizard side
    (EspKeepAwake--InTune-Setup).

.DESCRIPTION
    Same dependency-free harness as Tests\IntuneOrgRegistryScripts.Tests.ps1. Every Graph call goes
    through the helper library's TestTransport seam into a small in-memory tenant (Intune Platform
    Scripts, Intune Remediations, their assignments, and groups), so nothing here reaches Microsoft.
    No power setting is touched and no generated script is run; the generator is replaced by a stub
    script for the wizard cases.

        powershell -NoProfile -ExecutionPolicy Bypass -File Tests\IntuneEspKeepAwakeScript.Tests.ps1
        pwsh       -NoProfile -ExecutionPolicy Bypass -File Tests\IntuneEspKeepAwakeScript.Tests.ps1

    Exit code 0 = every case passed.

#>

[CmdletBinding()]
param([switch]$KeepTemp)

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

function Assert-Throws {
    param([Parameter(Mandatory = $true)][scriptblock]$Body, [string]$MessagePattern, [string]$Message)
    $caught = $null
    try { & $Body | Out-Null } catch { $caught = $_ }
    if ($null -eq $caught) { throw "Expected a terminating error but none was thrown. $Message" }
    if ($MessagePattern -and (([string]$caught.Exception.Message) -notlike $MessagePattern)) {
        throw "Error message '$($caught.Exception.Message)' did not match '$MessagePattern'. $Message"
    }
    return $caught
}

# ---------------------------------------------------------------------------
# Load the code under test (same order as Setup.ps1)
# ---------------------------------------------------------------------------

$repoRoot      = Split-Path $PSScriptRoot -Parent
$graphPath     = Join-Path $repoRoot 'Other_Tools\InTune-GraphAPI_Helpers.ps1'
$orgNamingPath = Join-Path $repoRoot 'Other_Tools\OrgRegistry-Intune_Helpers.ps1'
$orgEnginePath = Join-Path $repoRoot 'Other_Tools\Upload-InTuneOrgRegistryScripts.ps1'
$namingPath    = Join-Path $repoRoot 'Other_Tools\EspKeepAwake-Intune_Helpers.ps1'
$enginePath    = Join-Path $repoRoot 'Other_Tools\Upload-InTuneEspKeepAwakeScript.ps1'
$setupPath     = Join-Path $repoRoot 'Setup.ps1'

foreach ($path in @($graphPath, $orgNamingPath, $orgEnginePath, $namingPath, $enginePath, $setupPath)) {
    if (-not (Test-Path -LiteralPath $path)) { Write-Host "FATAL: $path not found"; exit 2 }
}

$script:TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('PowerDeploy-EspKeepAwakeUploadTests-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $script:TempRoot -Force | Out-Null

Write-Host "================================================================"
Write-Host " IntuneEspKeepAwakeScript tests"
Write-Host " Engine : PowerShell $($PSVersionTable.PSVersion)"
Write-Host " Temp   : $script:TempRoot"
Write-Host "================================================================"
Write-Host ""

# Import purity, in a throwaway scope first: the new files alone, and the engine loading its own
# dependencies when nothing is loaded yet.
$script:NamingImportOutput = @(& { . $namingPath })
$script:EngineImportOutput = @(& { . $enginePath })

$script:FunctionsBefore = @(Get-ChildItem function: | ForEach-Object Name)
. $graphPath
. $orgNamingPath
. $orgEnginePath
$script:FunctionsBeforeEsp = @(Get-ChildItem function: | ForEach-Object Name)
. $namingPath
$script:NamingFunctions = @(Get-ChildItem function: | ForEach-Object Name | Where-Object { $script:FunctionsBeforeEsp -notcontains $_ })
. $enginePath
$script:EngineFunctions = @(Get-ChildItem function: | ForEach-Object Name | Where-Object { $script:FunctionsBeforeEsp -notcontains $_ -and $script:NamingFunctions -notcontains $_ })

# A read that fails must fail once, not sleep through retries.
$script:PDGraph.MaxAttempts = 1

$script:FakeAuth = @{ AccessToken = 'fake-token-never-real' }

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

# A distinctive marker inside the script: it must never appear in a log line, a result or a message.
$script:ContentMarker = 'ESPKEEPAWAKEMARKERq7Zp3Lw9XcVb2Nm4'

function New-ScriptFile {
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string]$Text, [switch]$Bom)
    $path = Join-Path $script:TempRoot ([guid]::NewGuid().ToString('N') + '-' + $Name)
    [System.IO.File]::WriteAllText($path, $Text, (New-Object System.Text.UTF8Encoding([bool]$Bom)))
    return $path
}

$script:ScriptFile = New-ScriptFile -Name 'PowerDeploy-EspKeepAwake_abc1234_20261211_100000.ps1' -Bom -Text ("# PowerDeploy ESP keep-awake`r`n`$marker = '{0}'`r`nexit 0`r`n" -f $script:ContentMarker)
$script:ContentBase64 = [System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes($script:ScriptFile))

function New-Metadata {
    param([string]$Mode = 'PRODUCTION', [string]$Commit = 'abc1234')
    return @{
        DisplayName = (Get-PDEspKeepAwakeIntuneDisplayName -DeployMode $Mode -SourceCommit $Commit)
        Description = (Get-PDEspKeepAwakeIntuneDescription -DeployMode $Mode -SourceCommit $Commit -GeneratedAt '2026-12-11 10:00:00')
        FileName    = (Get-PDEspKeepAwakePlatformScriptFileName -SourceCommit $Commit)
    }
}

$script:LogLines = @()
$script:TestLog = { param($Message, $Level) $script:LogLines += ('[{0}] {1}' -f $Level, $Message) }

$script:ProdName = 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script'
$script:OrgProdName = 'POWERDEPLOY ORG REGISTRY: Platform Script'

# ---------------------------------------------------------------------------
# Mock tenant behind the TestTransport seam (the org registry suite's tenant)
# ---------------------------------------------------------------------------

$script:AssignProperty = @{ PlatformScript = 'deviceManagementScriptAssignments'; Remediation = 'deviceHealthScriptAssignments' }

function New-MockResponse {
    param([int]$Status = 200, [AllowNull()][object]$Body = $null, [hashtable]$Headers = @{})
    $text = ''
    if ($null -ne $Body) { if ($Body -is [string]) { $text = $Body } else { $text = ($Body | ConvertTo-Json -Depth 30 -Compress) } }
    $all = @{ 'request-id' = 'mock-req' }
    foreach ($key in $Headers.Keys) { $all[$key] = $Headers[$key] }
    return @{ StatusCode = $Status; Body = $text; Headers = $all; TransportError = $null }
}

function Reset-Tenant {
    param([int]$PageSize = 50)
    $script:Tenant = @{
        PlatformScript = New-Object System.Collections.ArrayList
        Remediation    = New-Object System.Collections.ArrayList
        Groups         = @{
            '11111111-1111-1111-1111-111111111111' = 'IT PCs'
            '22222222-2222-2222-2222-222222222222' = 'Autopilot Devices'
            '33333333-3333-3333-3333-333333333333' = 'Lab PCs'
        }
        PageSize       = $PageSize
        NextId         = 100
    }
    $script:Calls = @()
    $script:Hook = $null
    $script:LogLines = @()
    $script:PDGraph.TestTransport = { param($Request) return (Invoke-MockTenant -Request $Request) }
}

function New-TenantId {
    $script:Tenant.NextId++
    return ('bbbbbbbb-0000-0000-0000-{0:D12}' -f $script:Tenant.NextId)
}

function Add-TenantObject {
    param(
        [ValidateSet('PlatformScript', 'Remediation')][string]$Type = 'PlatformScript',
        [Parameter(Mandatory = $true)][string]$DisplayName,
        [string]$Description = '',
        [object[]]$Assignments = @()
    )
    $Id = New-TenantId
    $object = @{ id = $Id; displayName = $DisplayName; description = $Description; lastModifiedDateTime = '2026-12-01T08:00:00Z'
                 runAsAccount = 'system'; enforceSignatureCheck = $false; runAs32Bit = $false; assignments = @() }
    if ($Type -eq 'PlatformScript') { $object['fileName'] = 'old.ps1'; $object['scriptContent'] = 'b2xk' }
    else { $object['publisher'] = 'Someone'; $object['detectionScriptContent'] = 'b2xk'; $object['remediationScriptContent'] = 'b2xk' }
    $stored = @()
    foreach ($assignment in @($Assignments)) {
        $copy = ($assignment | ConvertTo-Json -Depth 20 -Compress) | ConvertFrom-Json
        if ($null -eq $copy.PSObject.Properties['id']) { $copy | Add-Member -NotePropertyName id -NotePropertyValue ($Id + ':' + [guid]::NewGuid().ToString()) }
        $stored += $copy
    }
    $object['assignments'] = $stored
    [void]$script:Tenant[$Type].Add($object)
    return $Id
}

function Get-TenantObject {
    param([string]$Type = 'PlatformScript', [string]$Id)
    foreach ($object in $script:Tenant[$Type]) { if ($object.id -eq $Id) { return $object } }
    return $null
}

function New-GroupAssignment {
    param([string]$GroupId)
    return [pscustomobject][ordered]@{ target = [ordered]@{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = $GroupId; deviceAndAppManagementAssignmentFilterId = '00000000-0000-0000-0000-000000000000'; deviceAndAppManagementAssignmentFilterType = 'none' } }
}

function New-AllDevicesAssignment {
    return [pscustomobject][ordered]@{ target = [ordered]@{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget'; deviceAndAppManagementAssignmentFilterId = '00000000-0000-0000-0000-000000000000'; deviceAndAppManagementAssignmentFilterType = 'none' } }
}

function Invoke-MockTenant {
    param([hashtable]$Request)

    $method = [string]$Request.Method
    $uri = [System.Uri]::UnescapeDataString([string]$Request.Uri)
    $bodyText = ''
    if ($null -ne $Request.BodyBytes) { $bodyText = [System.Text.Encoding]::UTF8.GetString([byte[]]$Request.BodyBytes) }
    $script:Calls += [pscustomobject]@{ Method = $method; Uri = $uri; Body = $bodyText }

    if ($null -ne $script:Hook) {
        $hooked = & $script:Hook $method $uri $bodyText
        if ($null -ne $hooked) { return $hooked }
    }

    $groups = [regex]::Match($uri, '^https://graph\.microsoft\.com/v1\.0/groups(?:/(?<id>[^/?]+))?(?:\?(?<q>.*))?$')
    if ($groups.Success) {
        if ($groups.Groups['id'].Success) {
            $gid = $groups.Groups['id'].Value
            if ($script:Tenant.Groups.ContainsKey($gid)) { return (New-MockResponse -Body @{ id = $gid; displayName = $script:Tenant.Groups[$gid] }) }
            return (New-MockResponse -Status 404 -Body @{ error = @{ code = 'Request_ResourceNotFound'; message = 'not found' } })
        }
        $name = [regex]::Match($groups.Groups['q'].Value, "displayName eq '(?<n>(?:[^']|'')*)'").Groups['n'].Value.Replace("''", "'")
        $found = @($script:Tenant.Groups.Keys | Where-Object { $script:Tenant.Groups[$_] -eq $name } | ForEach-Object { @{ id = $_; displayName = $script:Tenant.Groups[$_] } })
        return (New-MockResponse -Body @{ value = $found })
    }

    $m = [regex]::Match($uri, '^https://graph\.microsoft\.com/beta/deviceManagement/(?<coll>deviceManagementScripts|deviceHealthScripts)(?:/(?<id>[^/?]+))?(?:/(?<sub>assignments|assign))?(?:\?(?<q>.*))?$')
    if (-not $m.Success) { throw ("mock tenant has no route for {0} {1}" -f $method, $uri) }

    $type = 'PlatformScript'
    if ($m.Groups['coll'].Value -eq 'deviceHealthScripts') { $type = 'Remediation' }
    $id = $m.Groups['id'].Value
    $sub = $m.Groups['sub'].Value
    $query = $m.Groups['q'].Value

    if (-not $id) {
        if ($method -eq 'Get') {
            $skip = 0
            $skipMatch = [regex]::Match($query, '\$skiptoken=(?<n>\d+)')
            if ($skipMatch.Success) { $skip = [int]$skipMatch.Groups['n'].Value }
            $select = [regex]::Match($query, '\$select=(?<s>[^&]*)').Groups['s'].Value
            $fields = @('id', 'displayName')
            if ($select) { $fields = @($select -split ',') }
            $all = @($script:Tenant[$type])
            $page = @()
            for ($i = $skip; $i -lt [Math]::Min($all.Count, $skip + $script:Tenant.PageSize); $i++) {
                $item = @{}
                foreach ($field in $fields) { if ($all[$i].ContainsKey($field)) { $item[$field] = $all[$i][$field] } }
                $page += $item
            }
            $body = @{ value = $page }
            if (($skip + $script:Tenant.PageSize) -lt $all.Count) {
                $body['@odata.nextLink'] = ('https://graph.microsoft.com/beta/deviceManagement/{0}?$select={1}&$skiptoken={2}' -f $m.Groups['coll'].Value, ($fields -join ','), ($skip + $script:Tenant.PageSize))
            }
            return (New-MockResponse -Body $body)
        }
        if ($method -eq 'Post') {
            $parsed = $bodyText | ConvertFrom-Json
            $newId = New-TenantId
            $object = @{ id = $newId; lastModifiedDateTime = '2026-12-11T10:00:00Z'; assignments = @() }
            foreach ($property in $parsed.PSObject.Properties) { if ($property.Name -ne '@odata.type') { $object[$property.Name] = $property.Value } }
            [void]$script:Tenant[$type].Add($object)
            return (New-MockResponse -Status 201 -Body @{ id = $newId; displayName = $object.displayName })
        }
        throw ("mock tenant: unexpected {0} on the collection" -f $method)
    }

    $object = Get-TenantObject -Type $type -Id $id
    if ($null -eq $object) { return (New-MockResponse -Status 404 -Body @{ error = @{ code = 'ResourceNotFound'; message = 'not found' } }) }

    if ($sub -eq 'assignments') {
        if ($method -ne 'Get') { throw 'mock tenant: assignments is read-only' }
        return (New-MockResponse -Body @{ value = @($object.assignments) })
    }

    if ($sub -eq 'assign') {
        $parsed = $bodyText | ConvertFrom-Json
        $list = @()
        foreach ($assignment in @($parsed.($script:AssignProperty[$type]))) {
            if ($null -eq $assignment) { continue }
            $copy = ($assignment | ConvertTo-Json -Depth 20 -Compress) | ConvertFrom-Json
            if ($null -ne $copy.PSObject.Properties['@odata.type']) { $copy.PSObject.Properties.Remove('@odata.type') }
            if ($null -eq $copy.PSObject.Properties['id']) { $copy | Add-Member -NotePropertyName id -NotePropertyValue ($id + ':' + [guid]::NewGuid().ToString()) }
            $list += $copy
        }
        $object['assignments'] = $list
        return (New-MockResponse -Status 204)
    }

    switch ($method) {
        'Get' {
            $full = @{ '@odata.type' = '#microsoft.graph.deviceManagementScript' }
            foreach ($key in $object.Keys) { if ($key -ne 'assignments') { $full[$key] = $object[$key] } }
            return (New-MockResponse -Body $full)
        }
        'Patch' {
            $parsed = $bodyText | ConvertFrom-Json
            foreach ($property in $parsed.PSObject.Properties) { if ($property.Name -ne '@odata.type') { $object[$property.Name] = $property.Value } }
            $object['lastModifiedDateTime'] = '2026-12-11T10:00:00Z'
            return (New-MockResponse -Status 204)
        }
        'Delete' {
            $script:Tenant[$type].Remove($object)
            return (New-MockResponse -Status 204)
        }
    }
    throw ("mock tenant: unexpected {0} {1}" -f $method, $uri)
}

function Get-Calls { param([string]$Method, [string]$Like = '*') return @($script:Calls | Where-Object { (-not $Method -or $_.Method -eq $Method) -and $_.Uri -like $Like }) }

function Get-GroupTargets {
    param([string[]]$Terms)
    return @(ConvertTo-PDOrgRegistryTargets -ResolvedGroups @(Resolve-PDGraphGroups -RequiredGroups $Terms -AuthContext $script:FakeAuth))
}

function Invoke-TestUpload {
    param([string]$Mode = 'PRODUCTION', [object[]]$Targets, [switch]$Keep, [string]$SelectedId, [hashtable]$Metadata, [string]$File = $script:ScriptFile)
    $inventory = @(Get-PDEspKeepAwakeIntuneObjects -AuthContext $script:FakeAuth -SkipGroupNames)
    $plan = New-PDEspKeepAwakeUploadPlan -Inventory $inventory -DeployMode $Mode -SelectedId $SelectedId
    if (-not $Metadata) { $Metadata = New-Metadata -Mode $Mode }
    $arguments = @{ AuthContext = $script:FakeAuth; Plan = $plan; Metadata = $Metadata; ScriptFile = (Get-PDOrgRegistryFileFingerprint -Path $File); Log = $script:TestLog }
    if ($Keep) { $arguments['KeepAssignments'] = $true } else { $arguments['Targets'] = @($Targets) }
    $script:Calls = @()
    return (Invoke-PDEspKeepAwakeUpload @arguments)
}

# ---------------------------------------------------------------------------
# Import, Setup.ps1 structure
# ---------------------------------------------------------------------------

$script:SetupParseErrors = $null
$script:SetupAst = [System.Management.Automation.Language.Parser]::ParseFile($setupPath, [ref]$null, [ref]$script:SetupParseErrors)
$script:SetupFunctions = @($script:SetupAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true))

$script:MenuFunction = 'EspKeepAwake--InTune-Setup'
$script:WizardHelpers = @('Test-EspKeepAwakeApiReady', 'Connect-EspKeepAwakeApi', 'Show-EspKeepAwakeGuidedPlatformScript', 'Read-EspKeepAwakeAssignment',
                          'Invoke-EspKeepAwakeIntuneDeletionList', 'Invoke-EspKeepAwakeIntuneDeletion', 'Invoke-EspKeepAwakeIntuneAutoUpload')
# Org registry wizard helpers the ESP keep-awake wizard calls as they are.
$script:ReusedHelpers = @('Read-OrgRegistryMenuChoice', 'Read-OrgRegistryYesNo', 'Write-OrgRegistryDescriptionLines', 'Read-OrgRegistryCopyChoice',
                          'Show-OrgRegistryUploadReview', 'Show-OrgRegistryMaaGuidance', 'Test-OrgRegistryApiReady')

Add-TestCase 'K01' 'the new files import silently, define no "--" function, and Setup.ps1 loads both at script scope; the menu entry exists' {
    Assert-Equal 0 @($script:SetupParseErrors).Count 'Setup.ps1 parses with zero errors'
    Assert-Equal 0 $script:NamingImportOutput.Count 'dot-sourcing the naming helpers produced output'
    Assert-Equal 0 $script:EngineImportOutput.Count 'dot-sourcing the engine (and its dependencies) produced output'
    Assert-True ($script:NamingFunctions.Count -ge 6) 'the naming helpers define their functions'
    Assert-True ($script:EngineFunctions.Count -ge 4) 'the engine defines its functions'
    foreach ($fn in @($script:NamingFunctions + $script:EngineFunctions)) { Assert-True ($fn -notlike '*--*') "function $fn contains -- and would appear in the Setup menu" }
    foreach ($fn in @('Get-PDEspKeepAwakeIntuneDisplayName', 'ConvertFrom-PDEspKeepAwakeIntuneDisplayName', 'Test-PDEspKeepAwakeIntuneNameMatch', 'Get-PDEspKeepAwakeIntuneDescription',
                      'Get-PDEspKeepAwakePlatformScriptFileName', 'Get-PDEspKeepAwakeSourceCommit', 'Get-PDEspKeepAwakeGeneratorRepoUrl',
                      'Get-PDEspKeepAwakeIntuneObjects', 'New-PDEspKeepAwakeUploadPlan', 'Invoke-PDEspKeepAwakeUpload', 'Remove-PDEspKeepAwakeIntuneObject')) {
        Assert-True ($null -ne (Get-Command -CommandType Function -Name $fn -ErrorAction SilentlyContinue)) "$fn is defined"
    }

    foreach ($target in @('. $EspKeepAwakeIntuneHelpersScriptPath', '. $EspKeepAwakeUploadScriptPath')) {
        $found = @($script:SetupAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.PipelineAst] -and [string]$n.Extent.Text -eq $target }, $true))
        Assert-Equal 1 $found.Count "Setup.ps1 runs '$target' exactly once"
        $node = $found[0]; $inFunction = $false
        while ($null -ne $node) { if ($node -is [System.Management.Automation.Language.FunctionDefinitionAst]) { $inFunction = $true; break }; $node = $node.Parent }
        Assert-True (-not $inFunction) "'$target' is at script scope"
    }

    $menu = @($script:SetupFunctions | Where-Object { $_.Name -eq $script:MenuFunction })
    Assert-Equal 1 $menu.Count 'the menu function is defined once'
    Assert-True ($script:MenuFunction -like '*--*') 'its name contains "--", so the Setup menu lists it'
    Assert-Equal 0 @($menu[0].FindAll({ param($n) $n -is [System.Management.Automation.Language.ExitStatementAst] }, $true)).Count 'the menu function never calls exit'

    foreach ($helper in @($script:WizardHelpers + $script:ReusedHelpers)) {
        $fn = @($script:SetupFunctions | Where-Object { $_.Name -eq $helper })
        Assert-Equal 1 $fn.Count "$helper is defined once"
        Assert-True ($helper -notlike '*--*') "$helper must not contain '--'"
        Assert-Equal 0 @($fn[0].FindAll({ param($n) $n -is [System.Management.Automation.Language.ExitStatementAst] }, $true)).Count "$helper must never call exit"
    }

    # Only the menu function carries "--" among the new Setup functions.
    $newEspFunctions = @($script:SetupFunctions | Where-Object { $_.Name -like '*EspKeepAwake*' } | ForEach-Object Name)
    Assert-Equal (($script:WizardHelpers + $script:MenuFunction | Sort-Object) -join ',') (($newEspFunctions | Sort-Object) -join ',') 'exactly the expected ESP keep-awake functions in Setup.ps1'
}

# ---------------------------------------------------------------------------
# Naming
# ---------------------------------------------------------------------------

Add-TestCase 'K02' 'names: builder and parser round trip; PRODUCTION has no tail; other modes carry MODE and VER' {
    Assert-Equal $script:ProdName (Get-PDEspKeepAwakeIntuneDisplayName -DeployMode 'PRODUCTION' -SourceCommit 'abc1234') 'PRODUCTION name'
    Assert-Equal $script:ProdName (Get-PDEspKeepAwakeIntuneDisplayName -DeployMode 'Production' -SourceCommit 'abc1234') 'PRODUCTION compares case-insensitively, like the org registry builder'
    Assert-Equal 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: PUBLIC-TESTING] [VER: abc1234]' (Get-PDEspKeepAwakeIntuneDisplayName -DeployMode 'PUBLIC-TESTING' -SourceCommit 'abc1234') 'other mode'
    Assert-Equal 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: PRIVATE-DEVELOPMENT] [VER: unknown]' (Get-PDEspKeepAwakeIntuneDisplayName -DeployMode 'PRIVATE-DEVELOPMENT' -SourceCommit '') 'blank commit is unknown'
    Assert-Throws { Get-PDEspKeepAwakeIntuneDisplayName -DeployMode ' ' -SourceCommit 'x' } -MessagePattern '*DeployMode is required*' | Out-Null

    foreach ($mode in @('PRODUCTION', 'PUBLIC-DEVELOPMENT', 'PUBLIC-TESTING', 'PRIVATE-DEVELOPMENT')) {
        foreach ($commit in @('abc1234', '1a2b3c4.UnstagedChanges', 'unknown')) {
            $name = Get-PDEspKeepAwakeIntuneDisplayName -DeployMode $mode -SourceCommit $commit
            $parsed = ConvertFrom-PDEspKeepAwakeIntuneDisplayName -DisplayName $name
            Assert-True $parsed.IsEspKeepAwake "'$name' parses"
            Assert-Equal $mode $parsed.DeployMode "mode of '$name'"
            if ($mode -eq 'PRODUCTION') { Assert-Equal '' $parsed.Version 'PRODUCTION carries no version' } else { Assert-Equal $commit $parsed.Version "version of '$name'" }
            Assert-True (Test-PDEspKeepAwakeIntuneNameMatch -DisplayName $name -DeployMode $mode) "'$name' matches $mode"
            Assert-True (Test-PDEspKeepAwakeIntuneNameMatch -DisplayName (Get-PDEspKeepAwakeIntuneDisplayName -DeployMode $mode -SourceCommit 'ffff000') -DeployMode $mode) 'another VER of the same mode matches'
            foreach ($other in @('PRODUCTION', 'PUBLIC-DEVELOPMENT', 'PUBLIC-TESTING', 'PRIVATE-DEVELOPMENT')) {
                if ($other -ne $mode) { Assert-True (-not (Test-PDEspKeepAwakeIntuneNameMatch -DisplayName $name -DeployMode $other)) "'$name' must not match $other" }
            }
        }
    }
    Assert-True (Test-PDEspKeepAwakeIntuneNameMatch -DisplayName ("  " + $script:ProdName + " ") -DeployMode 'PRODUCTION') 'surrounding whitespace is trimmed, like the org registry parser'
    Assert-True (-not (Test-PDEspKeepAwakeIntuneNameMatch -DisplayName $script:ProdName -DeployMode '')) 'no deploy mode, no match'
    Assert-True (-not (Test-PDEspKeepAwakeIntuneNameMatch -DisplayName $script:ProdName -DeployMode $null)) 'null deploy mode, no match'
    foreach ($value in @($null, '', '   ', 42, @($script:ProdName, $script:ProdName))) {
        Assert-True (-not (ConvertFrom-PDEspKeepAwakeIntuneDisplayName -DisplayName $value).IsEspKeepAwake) 'only a single string can be a name'
    }
}

Add-TestCase 'K03' 'names: near-copies, other case, and org registry names never match; keep-awake names never match the org registry parser' {
    $nearCopies = @(
        'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE:  PUBLIC-TESTING] [VER: abc]',
        'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: PUBLIC-TESTING ] [VER: abc]',
        'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: PUBLIC TESTING] [VER: abc]',
        'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: public-testing] [VER: abc]',
        'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: -TESTING] [VER: abc]',
        'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: 1TEST] [VER: abc]',
        "POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: PUBLIC-TESTING`t] [VER: abc]",
        'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: PUBLIC_TESTING] [VER: abc]',
        'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: PUBLIC-TESTING]',
        'POWERDEPLOY ESP KEEP-AWAKE: Platform Script copy',
        'POWERDEPLOY ESP KEEP-AWAKE: Remediation',
        'POWERDEPLOY ESP KEEP-AWAKE:Platform Script',
        'powerdeploy esp keep-awake: Platform Script',
        'POWERDEPLOY ESP KEEP-AWAKE: platform script',
        'POWERDEPLOY ESP KEEPAWAKE: Platform Script',
        'PowerDeploy ESP Keep-Awake'
    )
    foreach ($name in $nearCopies) {
        Assert-True (-not (ConvertFrom-PDEspKeepAwakeIntuneDisplayName -DisplayName $name).IsEspKeepAwake) "'$name' must not parse"
        foreach ($mode in @('PRODUCTION', 'PUBLIC-TESTING')) {
            Assert-True (-not (Test-PDEspKeepAwakeIntuneNameMatch -DisplayName $name -DeployMode $mode)) "'$name' must not match $mode"
        }
    }

    foreach ($orgName in @($script:OrgProdName, 'POWERDEPLOY ORG REGISTRY: Remediation', 'POWERDEPLOY ORG REGISTRY: Platform Script [MODE: PUBLIC-TESTING] [VER: abc]')) {
        Assert-True (-not (ConvertFrom-PDEspKeepAwakeIntuneDisplayName -DisplayName $orgName).IsEspKeepAwake) "org registry name '$orgName' is not an ESP keep-awake name"
        Assert-True (-not (Test-PDEspKeepAwakeIntuneNameMatch -DisplayName $orgName -DeployMode 'PRODUCTION')) "'$orgName' never matches PRODUCTION"
        Assert-True (-not (Test-PDEspKeepAwakeIntuneNameMatch -DisplayName $orgName -DeployMode 'PUBLIC-TESTING')) "'$orgName' never matches PUBLIC-TESTING"
    }
    foreach ($espName in @($script:ProdName, 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: PUBLIC-TESTING] [VER: abc]')) {
        Assert-True (-not (ConvertFrom-PDOrgRegistryIntuneDisplayName -DisplayName $espName).IsOrgRegistry) "ESP keep-awake name '$espName' is not an org registry name"
        Assert-True (-not (Test-PDOrgRegistryIntuneNameMatch -DisplayName $espName -Type PlatformScript -DeployMode 'PRODUCTION')) "'$espName' never matches the org registry PRODUCTION Platform Script"
        Assert-True (-not (Test-PDOrgRegistryIntuneNameMatch -DisplayName $espName -Type PlatformScript -DeployMode 'PUBLIC-TESTING')) "'$espName' never matches the org registry PUBLIC-TESTING Platform Script"
    }
}

Add-TestCase 'K04' 'description, file name, source commit and the credential-free generator URL' {
    $description = Get-PDEspKeepAwakeIntuneDescription -DeployMode 'PUBLIC-TESTING' -SourceCommit 'abc1234' -GeneratedAt '2026-12-11 10:00:00'
    $lines = @($description -split "`n")
    Assert-Equal 6 $lines.Count 'six lines'
    Assert-Like '*awake during the Enrollment Status Page account setup phase*temporary power plan*' $lines[0] 'what it does'
    Assert-Like '*Restores the normal power plan and removes itself when account setup finishes or after a time limit*' $lines[0] 'how it ends'
    Assert-Like '*Changes nothing on devices that already finished setup*' $lines[0] 'what it leaves alone'
    Assert-Like '*Self-contained: no Git, no network.' $lines[0] 'self-contained'
    Assert-Equal 'Deploy mode: PUBLIC-TESTING' $lines[1] 'deploy mode'
    Assert-Equal 'Source commit: abc1234' $lines[2] 'source commit'
    Assert-Equal 'Generated: 2026-12-11 10:00:00' $lines[3] 'generated'
    Assert-Equal 'Generated by PowerDeploy Setup' $lines[4] 'generated by'
    Assert-Equal 'More information: https://github.com/Santa-Cruz-COE/PowerDeploy' $lines[5] 'repo link'
    Assert-Like 'Generated: 2026-01-02 03:04:05' (@((Get-PDEspKeepAwakeIntuneDescription -DeployMode 'PRODUCTION' -SourceCommit '' -GeneratedAt (Get-Date -Year 2026 -Month 1 -Day 2 -Hour 3 -Minute 4 -Second 5)) -split "`n")[3]) 'a DateTime is formatted'
    Assert-Equal 'Source commit: unknown' (@((Get-PDEspKeepAwakeIntuneDescription -DeployMode 'PRODUCTION' -SourceCommit '') -split "`n")[2]) 'blank commit is unknown'

    Assert-Equal 'PowerDeploy-EspKeepAwake_abc1234.ps1' (Get-PDEspKeepAwakePlatformScriptFileName -SourceCommit 'abc1234') 'file name'
    Assert-Equal 'PowerDeploy-EspKeepAwake_abc1234.UnstagedChanges.ps1' (Get-PDEspKeepAwakePlatformScriptFileName -SourceCommit 'abc1234.UnstagedChanges') 'unstaged marker kept'
    Assert-Equal 'PowerDeploy-EspKeepAwake_unknown.ps1' (Get-PDEspKeepAwakePlatformScriptFileName -SourceCommit $null) 'unknown'
    Assert-Equal 'PowerDeploy-EspKeepAwake_a_b_c.ps1' (Get-PDEspKeepAwakePlatformScriptFileName -SourceCommit 'a/b c') 'unsafe characters replaced'

    # The source commit, in a fresh process where only the ESP keep-awake helpers are loaded: they load
    # the org registry helper on their own, and the result is a plain commit (optionally marked) or unknown.
    $engine = (Get-Process -Id $PID).Path
    $commit = [string](& $engine -NoProfile -NonInteractive -Command ". '$namingPath'; if (Get-Command Get-PDOrgRegistrySourceCommit -ErrorAction SilentlyContinue) { 'LEAKED' } else { Get-PDEspKeepAwakeSourceCommit -RepoRoot '$repoRoot'; if (Get-Command Get-PDOrgRegistrySourceCommit -ErrorAction SilentlyContinue) { 'LEAKED' } }")
    Assert-True ($commit.Trim() -cmatch '^([0-9a-f]{4,40}(\.UnstagedChanges)?|unknown)$') "a commit string from the repository: '$commit'"
    Assert-Equal 'unknown' (Get-PDEspKeepAwakeSourceCommit -RepoRoot (Join-Path $script:TempRoot 'not-a-repo')) 'not a repository'

    Assert-Equal 'https://github.com/org/repo.git' (Get-PDEspKeepAwakeGeneratorRepoUrl -Url 'https://oauth2:ghp_FAKEtoken123456@github.com/org/repo.git') 'token removed'
    Assert-Equal 'https://github.com/org/repo.git' (Get-PDEspKeepAwakeGeneratorRepoUrl -Url 'https://user@github.com/org/repo.git') 'user removed'
    Assert-Equal 'HTTPS://github.com/org/repo.git' (Get-PDEspKeepAwakeGeneratorRepoUrl -Url 'HTTPS://a:b@c@github.com/org/repo.git') 'every @ before the host is removed, scheme case ignored'
    Assert-Equal 'https://github.com/org/repo@v1.git' (Get-PDEspKeepAwakeGeneratorRepoUrl -Url 'https://github.com/org/repo@v1.git') 'an @ in the path is not userinfo'
    Assert-Equal 'https://github.com/Santa-Cruz-COE/PowerDeploy.git' (Get-PDEspKeepAwakeGeneratorRepoUrl -Url 'https://github.com/Santa-Cruz-COE/PowerDeploy.git') 'a public URL is unchanged'
    Assert-Equal '' (Get-PDEspKeepAwakeGeneratorRepoUrl -Url $null) 'null'
}

# ---------------------------------------------------------------------------
# Inventory and plan
# ---------------------------------------------------------------------------

Add-TestCase 'K10' 'the listing follows every page, uses $select, never asks for content, and keeps only the ESP keep-awake prefix' {
    Reset-Tenant -PageSize 2
    Add-TenantObject -DisplayName 'Some other script' | Out-Null
    $prod = Add-TenantObject -DisplayName $script:ProdName -Description "x`nSource commit: 1234abc`ny" -Assignments @(New-GroupAssignment -GroupId '22222222-2222-2222-2222-222222222222')
    Add-TenantObject -DisplayName $script:OrgProdName -Assignments @(New-AllDevicesAssignment) | Out-Null
    Add-TenantObject -DisplayName 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: PUBLIC-TESTING] [VER: f00d123]' | Out-Null
    Add-TenantObject -DisplayName 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE:  PUBLIC-TESTING] [VER: f00d123]' | Out-Null
    Add-TenantObject -DisplayName 'powerdeploy esp keep-awake: Platform Script' | Out-Null
    Add-TenantObject -Type Remediation -DisplayName 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script' | Out-Null

    $script:Calls = @()
    $inventory = @(Get-PDEspKeepAwakeIntuneObjects -AuthContext $script:FakeAuth)

    Assert-Equal 3 $inventory.Count 'three Intune Platform Scripts with the prefix (one a near-copy); the org registry one, the lower-case one and the Intune Remediation are not listed'
    Assert-Equal 0 @(Get-Calls -Like '*deviceHealthScripts*').Count 'Intune Remediations are never read'
    $lists = @(Get-Calls -Method Get | Where-Object { $_.Uri -match '/deviceManagementScripts\?' })
    Assert-Equal 3 $lists.Count 'six Intune Platform Scripts in pages of two'
    foreach ($call in @(Get-Calls -Method Get -Like '*/deviceManagement/*')) {
        Assert-True ($call.Uri -notmatch '(?i)scriptContent') "no listing or assignments read asks for content: $($call.Uri)"
    }
    foreach ($call in $lists) { Assert-Like '*$select=id,displayName,description,lastModifiedDateTime*' $call.Uri 'every page carries $select' }

    $p = @($inventory | Where-Object { $_.Id -eq $prod })[0]
    Assert-Equal 'PlatformScript' $p.Type 'the org registry type key, so the org registry stages accept it'
    Assert-Equal 'ESP keep-awake Intune Platform Script' $p.TypeLabel 'the ESP keep-awake label'
    Assert-Equal 'PRODUCTION' $p.DeployMode 'production parsed'
    Assert-Equal '1234abc' $p.Commit 'a production commit comes from the description'
    Assert-Equal 'Autopilot Devices (22222222-2222-2222-2222-222222222222)' $p.AssignmentLines[0] 'group names are resolved for display'
    Assert-Equal 'f00d123' (@($inventory | Where-Object { $_.DeployMode -eq 'PUBLIC-TESTING' })[0]).Commit 'the VER part is the commit'
    Assert-Equal 1 @($inventory | Where-Object { -not $_.IsRecognized }).Count 'the near-copy is listed but not recognized'
}

Add-TestCase 'K11' 'plan: no match creates, one match updates, several need a choice, a choice updates only that one' {
    Reset-Tenant
    $plan = New-PDEspKeepAwakeUploadPlan -Inventory @() -DeployMode 'PRODUCTION'
    Assert-Equal 1 @($plan.Entries).Count 'one entry'
    Assert-Equal 'Create' $plan.Entries[0].Action 'nothing in Intune: create'
    Assert-Equal 'PlatformScript' $plan.Entries[0].Type 'Intune Platform Script'
    Assert-True (-not $plan.NeedsChoice) 'no choice'
    Assert-Equal 0 @($plan.PartnerIds['PlatformScript']).Count 'no partner object'

    $one = Add-TenantObject -DisplayName $script:ProdName
    Add-TenantObject -DisplayName $script:OrgProdName | Out-Null
    $near = Add-TenantObject -DisplayName 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: public-testing] [VER: a]'
    $a = Add-TenantObject -DisplayName 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: PUBLIC-TESTING] [VER: a]'
    $b = Add-TenantObject -DisplayName 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: PUBLIC-TESTING] [VER: b]'
    $inventory = @(Get-PDEspKeepAwakeIntuneObjects -AuthContext $script:FakeAuth -SkipGroupNames)

    $plan = New-PDEspKeepAwakeUploadPlan -Inventory $inventory -DeployMode 'PRODUCTION'
    Assert-Equal 'Update' $plan.Entries[0].Action 'one production copy: update it'
    Assert-Equal $one $plan.Entries[0].Target.Id 'the production copy, never the org registry one'

    $plan = New-PDEspKeepAwakeUploadPlan -Inventory $inventory -DeployMode 'PUBLIC-TESTING'
    Assert-Equal 'Choose' $plan.Entries[0].Action 'two PUBLIC-TESTING copies: a choice'
    Assert-Equal (($a, $b) -join ',') ((@($plan.Entries[0].Candidates | ForEach-Object Id) | Sort-Object) -join ',') 'both are candidates whatever their VER; the near-copy is not'
    Assert-True $plan.NeedsChoice 'the plan says so'

    Reset-Tenant
    Add-TenantObject -DisplayName 'x' | Out-Null
    $script:Calls = @()
    $result = Invoke-PDEspKeepAwakeUpload -AuthContext $script:FakeAuth -Plan $plan -Metadata (New-Metadata -Mode 'PUBLIC-TESTING') -ScriptFile (Get-PDOrgRegistryFileFingerprint -Path $script:ScriptFile) -Targets @(Get-GroupTargets -Terms @('IT PCs'))
    Assert-True (-not $result.Success) 'a plan that still needs a choice writes nothing'
    Assert-Equal 0 (@(Get-Calls -Method Post).Count + @(Get-Calls -Method Patch).Count + @(Get-Calls -Method Delete).Count) 'no write at all'

    $plan = New-PDEspKeepAwakeUploadPlan -Inventory $inventory -DeployMode 'PUBLIC-TESTING' -SelectedId $b
    Assert-Equal 'Update' $plan.Entries[0].Action 'chosen'
    Assert-Equal $b $plan.Entries[0].Target.Id 'the chosen copy'
    Assert-True (-not $plan.NeedsChoice) 'no longer needs a choice'
    Assert-Throws { New-PDEspKeepAwakeUploadPlan -Inventory $inventory -DeployMode 'PUBLIC-TESTING' -SelectedId $one } -MessagePattern '*is not one of the existing ESP keep-awake Intune Platform Script copies*' | Out-Null
    Assert-Throws { New-PDEspKeepAwakeUploadPlan -Inventory $inventory -DeployMode 'PUBLIC-TESTING' -SelectedId $near } -MessagePattern '*is not one of the existing*' | Out-Null
}

# ---------------------------------------------------------------------------
# Upload: create, update, keep
# ---------------------------------------------------------------------------

Add-TestCase 'K20' 'create: exact body, one POST, assigned, read back and verified, Intune admin center link' {
    Reset-Tenant
    Add-TenantObject -DisplayName $script:OrgProdName -Assignments @(New-GroupAssignment -GroupId '22222222-2222-2222-2222-222222222222') | Out-Null
    $result = Invoke-TestUpload -Targets @(Get-GroupTargets -Terms @('Autopilot Devices'))

    Assert-True $result.Success "verified: $(@($result.Objects | ForEach-Object Message) -join ' | ')"
    $object = $result.Objects[0]
    Assert-Equal 'Verified' $object.Status 'verified'
    Assert-Equal 'Create' $object.Action 'created'
    Assert-True $object.Created 'created in this run'
    Assert-Equal 'ESP keep-awake Intune Platform Script' $object.TypeLabel 'labelled'
    Assert-Equal 1 @(Get-Calls -Method Post -Like '*/deviceManagementScripts').Count 'one create'
    Assert-Equal 0 @(Get-Calls -Method Patch).Count 'no PATCH'

    $body = (Get-Calls -Method Post -Like '*/deviceManagementScripts')[0].Body | ConvertFrom-Json
    Assert-Equal '#microsoft.graph.deviceManagementScript' $body.'@odata.type' 'platform script type'
    Assert-Equal $script:ProdName $body.displayName 'name'
    Assert-Like 'Keeps Windows Autopilot devices awake*' $body.description 'description'
    Assert-Equal 'system' $body.runAsAccount 'runs as system'
    Assert-True ($body.enforceSignatureCheck -eq $false) 'signature check off'
    Assert-True ($body.runAs32Bit -eq $false) '64-bit'
    Assert-Equal 'PowerDeploy-EspKeepAwake_abc1234.ps1' $body.fileName 'file name'
    Assert-Equal $script:ContentBase64 $body.scriptContent 'base64 of the file bytes as written, BOM included'

    $assign = (Get-Calls -Method Post -Like '*/deviceManagementScripts/*/assign')[0].Body | ConvertFrom-Json
    Assert-Equal 1 @($assign.deviceManagementScriptAssignments).Count 'one assignment'
    Assert-Equal '#microsoft.graph.deviceManagementScriptAssignment' $assign.deviceManagementScriptAssignments[0].'@odata.type' 'assignment type'
    Assert-Equal '22222222-2222-2222-2222-222222222222' $assign.deviceManagementScriptAssignments[0].target.groupId 'group target'
    Assert-Equal 1 @(Get-Calls -Method Get -Like ('*/deviceManagementScripts/' + $object.Id)).Count 'read back once'

    Assert-Like 'https://intune.microsoft.com/*' $object.PortalUrl 'Intune admin center link'
    Assert-Like ('*' + $object.Id + '*') $object.PortalUrl 'the link names the object'
    Assert-Equal 0 @(Get-Calls -Method Delete).Count 'nothing deleted'
    Assert-Equal 2 $script:Tenant.PlatformScript.Count 'the org registry script is untouched beside the new one'
    Assert-Equal $script:OrgProdName (Get-TenantObject -Id $script:Tenant.PlatformScript[0].id).displayName 'the org registry name is unchanged'

    # /AllDevices is a built-in target.
    Reset-Tenant
    $result = Invoke-TestUpload -Mode 'PUBLIC-TESTING' -Targets @(Get-GroupTargets -Terms @('/AllDevices'))
    Assert-True $result.Success 'All devices verified'
    $assign = (Get-Calls -Method Post -Like '*/assign')[0].Body | ConvertFrom-Json
    Assert-Equal '#microsoft.graph.allDevicesAssignmentTarget' $assign.deviceManagementScriptAssignments[0].target.'@odata.type' 'all devices target'
    Assert-Equal 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: PUBLIC-TESTING] [VER: abc1234]' $script:Tenant.PlatformScript[0].displayName 'mode name'
}

Add-TestCase 'K21' 'update: PATCH in place (never a second copy), name, content and file name replaced' {
    Reset-Tenant
    $old = Add-TenantObject -DisplayName 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: PUBLIC-TESTING] [VER: 0000aaa]' -Assignments @(New-GroupAssignment -GroupId '33333333-3333-3333-3333-333333333333')
    $result = Invoke-TestUpload -Mode 'PUBLIC-TESTING' -Targets @(Get-GroupTargets -Terms @('Lab PCs'))

    Assert-True $result.Success "verified: $($result.Objects[0].Message)"
    Assert-Equal 'Update' $result.Objects[0].Action 'updated'
    Assert-Equal $old $result.Objects[0].Id 'the same object'
    Assert-True (-not $result.Objects[0].Created) 'not created in this run'
    Assert-Equal 0 @(Get-Calls -Method Post -Like '*/deviceManagementScripts').Count 'no create'
    Assert-Equal 1 @(Get-Calls -Method Patch).Count 'one PATCH'
    Assert-Like ('*/deviceManagementScripts/' + $old) (Get-Calls -Method Patch)[0].Uri 'PATCH addresses the existing id'
    Assert-Equal 1 $script:Tenant.PlatformScript.Count 'still one copy'
    $stored = Get-TenantObject -Id $old
    Assert-Equal 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: PUBLIC-TESTING] [VER: abc1234]' $stored.displayName 'the new VER'
    Assert-Equal 'PowerDeploy-EspKeepAwake_abc1234.ps1' $stored.fileName 'new file name'
    Assert-Equal $script:ContentBase64 $stored.scriptContent 'content replaced'
}

Add-TestCase 'K30' 'keep assignments: offered only for an update; Enter re-sends the current assignments as Intune returned them' {
    Reset-Tenant
    $plan = New-PDEspKeepAwakeUploadPlan -Inventory @() -DeployMode 'PRODUCTION'
    $keep = Get-PDOrgRegistryKeepOption -Plan $plan
    Assert-True (-not $keep.Available) 'a new object needs groups'
    Assert-Equal 'The ESP keep-awake Intune Platform Script is new, so it needs groups.' $keep.Reason 'the reason names the object'

    $id = Add-TenantObject -DisplayName $script:ProdName -Assignments @((New-AllDevicesAssignment), (New-GroupAssignment -GroupId '11111111-1111-1111-1111-111111111111'))
    $plan = New-PDEspKeepAwakeUploadPlan -Inventory @(Get-PDEspKeepAwakeIntuneObjects -AuthContext $script:FakeAuth -SkipGroupNames) -DeployMode 'PRODUCTION'
    $keep = Get-PDOrgRegistryKeepOption -Plan $plan
    Assert-True $keep.Available 'an update can keep'
    Assert-Equal 2 @($keep.Assignments).Count 'both current assignments'

    $before = @((Get-TenantObject -Id $id).assignments | ForEach-Object { [string]$_.id }) | Sort-Object
    $result = Invoke-TestUpload -Keep
    Assert-True $result.Success "verified: $($result.Objects[0].Message)"
    $sent = (Get-Calls -Method Post -Like '*/assign')[0].Body | ConvertFrom-Json
    Assert-Equal ($before -join ',') ((@($sent.deviceManagementScriptAssignments | ForEach-Object { [string]$_.id }) | Sort-Object) -join ',') 'the kept assignments are re-sent with their ids'
    Assert-Equal 2 @((Get-TenantObject -Id $id).assignments).Count 'still two assignments'

    # Keep with a plan that creates: refused, nothing written.
    Reset-Tenant
    $result = Invoke-TestUpload -Keep
    Assert-Equal 'NotAttempted' $result.Objects[0].Status 'refused'
    Assert-Like '*groups are needed*' $result.Objects[0].Message 'says why'
    Assert-Equal 0 @(Get-Calls -Method Post).Count 'nothing written'
}

Add-TestCase 'K40' 'overlap: other ESP keep-awake copies sharing a group are reported; the updated copy, org registry scripts and exclusions are not' {
    Reset-Tenant
    $prod = Add-TenantObject -DisplayName $script:ProdName -Assignments @(New-AllDevicesAssignment)
    $test = Add-TenantObject -DisplayName 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: PUBLIC-TESTING] [VER: a]' -Assignments @(New-GroupAssignment -GroupId '11111111-1111-1111-1111-111111111111')
    $exclusion = [pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.exclusionGroupAssignmentTarget'; groupId = '33333333-3333-3333-3333-333333333333' } }
    Add-TenantObject -DisplayName 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: PUBLIC-DEVELOPMENT] [VER: a]' -Assignments @($exclusion) | Out-Null
    Add-TenantObject -DisplayName $script:OrgProdName -Assignments @(New-GroupAssignment -GroupId '33333333-3333-3333-3333-333333333333') | Out-Null
    $inventory = @(Get-PDEspKeepAwakeIntuneObjects -AuthContext $script:FakeAuth -SkipGroupNames)

    $plan = New-PDEspKeepAwakeUploadPlan -Inventory $inventory -DeployMode 'PRODUCTION'
    $overlaps = @(Find-PDOrgRegistryAssignmentOverlap -Inventory $inventory -Plan $plan -Targets @(Get-GroupTargets -Terms @('/AllDevices', 'IT PCs', 'Lab PCs')) -AuthContext $script:FakeAuth)
    Assert-Equal $test (@($overlaps | ForEach-Object Id) -join ',') 'only the PUBLIC-TESTING copy shares a group (IT PCs); the PRODUCTION copy being updated, the exclusion and the org registry script are not overlaps'
    Assert-Like 'IT PCs (11111111-*' $overlaps[0].SharedTarget 'the shared group is named'

    $plan = New-PDEspKeepAwakeUploadPlan -Inventory $inventory -DeployMode 'PUBLIC-TESTING'
    $overlaps = @(Find-PDOrgRegistryAssignmentOverlap -Inventory $inventory -Plan $plan -Targets @(Get-GroupTargets -Terms @('/AllDevices')) -AuthContext $script:FakeAuth)
    Assert-Equal $prod (@($overlaps | ForEach-Object Id) -join ',') 'All devices compares as itself'
    Assert-Equal 'All devices (built-in Intune target)' $overlaps[0].SharedTarget 'named'
}

# ---------------------------------------------------------------------------
# Failures: read-back, rollback, guards
# ---------------------------------------------------------------------------

Add-TestCase 'K50' 'read-back mismatch: a copy created in this run is deleted by its id; a pre-existing copy never is' {
    Reset-Tenant
    $org = Add-TenantObject -DisplayName $script:OrgProdName
    $script:Hook = {
        param($Method, $Uri, $Body)
        if ($Method -eq 'Get' -and $Uri -match '/deviceManagementScripts/[^/?]+$') {
            return (New-MockResponse -Body @{ id = 'x'; displayName = 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script'; scriptContent = 'b3RoZXI='; runAsAccount = 'user'; enforceSignatureCheck = $true; runAs32Bit = $true; fileName = 'other.ps1'; description = 'wrong' })
        }
        return $null
    }
    $result = Invoke-TestUpload -Targets @(Get-GroupTargets -Terms @('IT PCs'))
    $object = $result.Objects[0]
    Assert-True (-not $result.Success) 'not a success'
    Assert-Equal 'Failed' $object.Status 'failed'
    foreach ($why in @('*description differs*', '*does not run as System*', '*signature check is not off*', '*does not run in 64-bit PowerShell*', '*file name differs*', '*SHA256 differs*')) {
        Assert-Like $why $object.Message 'every difference is named'
    }
    Assert-Equal 'Deleted' $object.CleanupStatus 'rolled back'
    Assert-Like '*created*and then deleted again*' $object.Message 'says exactly what happened'
    $deletes = @(Get-Calls -Method Delete)
    Assert-Equal 1 $deletes.Count 'one delete'
    Assert-Like ('*/deviceManagementScripts/' + $object.Id) $deletes[0].Uri 'the id created in this run'
    Assert-True ($null -ne (Get-TenantObject -Id $org)) 'the org registry script is never deleted'
    Assert-Equal 1 $script:Tenant.PlatformScript.Count 'only the org registry script is left'

    # The same mismatch on a pre-existing copy: updated, never deleted.
    Reset-Tenant
    $existing = Add-TenantObject -DisplayName $script:ProdName
    $script:Hook = {
        param($Method, $Uri, $Body)
        if ($Method -eq 'Get' -and $Uri -match '/deviceManagementScripts/[^/?]+$') { return (New-MockResponse -Body @{ id = 'x'; displayName = 'other' }) }
        return $null
    }
    $result = Invoke-TestUpload -Targets @(Get-GroupTargets -Terms @('IT PCs'))
    Assert-Equal 'Failed' $result.Objects[0].Status 'failed'
    Assert-Equal 'NotNeeded' $result.Objects[0].CleanupStatus 'no rollback of a pre-existing copy'
    Assert-Like '*It was not deleted, because it existed before this run.*' $result.Objects[0].Message 'says so'
    Assert-Equal 0 @(Get-Calls -Method Delete).Count 'never deleted'
    Assert-True ($null -ne (Get-TenantObject -Id $existing)) 'still there'
}

Add-TestCase 'K51' 'guards: a plan or name that is not ESP keep-awake for this deploy mode writes nothing' {
    Reset-Tenant
    $org = Add-TenantObject -DisplayName $script:OrgProdName
    $fingerprint = Get-PDOrgRegistryFileFingerprint -Path $script:ScriptFile
    $targets = @(Get-GroupTargets -Terms @('IT PCs'))
    $orgInventory = @(Get-PDOrgRegistryIntuneObjects -AuthContext $script:FakeAuth -Types @('PlatformScript') -SkipGroupNames)

    $cases = @(
        @{ Why = 'an org registry name to write'; Plan = (New-PDEspKeepAwakeUploadPlan -Inventory @() -DeployMode 'PRODUCTION'); Metadata = @{ DisplayName = $script:OrgProdName; Description = 'd'; FileName = 'f.ps1' } },
        @{ Why = 'a name for another deploy mode'; Plan = (New-PDEspKeepAwakeUploadPlan -Inventory @() -DeployMode 'PRODUCTION'); Metadata = (New-Metadata -Mode 'PUBLIC-TESTING') },
        @{ Why = 'an org registry object to update'; Plan = (New-PDOrgRegistryUploadPlan -Inventory $orgInventory -Types @('PlatformScript') -DeployMode 'PRODUCTION'); Metadata = (New-Metadata) },
        @{ Why = 'a plan with two entries'; Plan = (New-PDOrgRegistryUploadPlan -Inventory @() -Types @('PlatformScript', 'Remediation') -DeployMode 'PRODUCTION'); Metadata = (New-Metadata) },
        @{ Why = 'a Remediation plan'; Plan = (New-PDOrgRegistryUploadPlan -Inventory @() -Types @('Remediation') -DeployMode 'PRODUCTION'); Metadata = (New-Metadata) }
    )
    foreach ($case in $cases) {
        $script:Calls = @(); $script:LogLines = @()
        $result = Invoke-PDEspKeepAwakeUpload -AuthContext $script:FakeAuth -Plan $case.Plan -Metadata $case.Metadata -ScriptFile $fingerprint -Targets $targets -Log $script:TestLog
        Assert-True (-not $result.Success) "$($case.Why): not a success"
        Assert-True (@($result.Objects).Count -ge 1) "$($case.Why): a result object"
        foreach ($object in @($result.Objects)) {
            Assert-Equal 'NotAttempted' $object.Status "$($case.Why): not attempted"
            Assert-Like 'Not attempted:*Nothing was changed.' $object.Message "$($case.Why): says so"
        }
        Assert-Equal 0 @($script:Calls).Count "$($case.Why): no Graph call at all"
        Assert-Equal 1 @($script:LogLines | Where-Object { $_ -like '`[ERROR`]*Not attempted*' }).Count "$($case.Why): logged"
    }
    Assert-Equal $script:OrgProdName (Get-TenantObject -Id $org).displayName 'the org registry script is untouched'
}

Add-TestCase 'K52' 'Multi-Admin Approval is reported and nothing is created; a script that changed after the review is not sent' {
    Reset-Tenant
    $script:Hook = {
        param($Method, $Uri, $Body)
        if ($Method -eq 'Post' -and $Uri -like '*/deviceManagementScripts') { return (New-MockResponse -Status 412 -Headers @{ 'x-msft-approval-code' = 'abc' }) }
        return $null
    }
    $result = Invoke-TestUpload -Targets @(Get-GroupTargets -Terms @('IT PCs'))
    Assert-True $result.ApprovalRequired 'MAA is reported'
    Assert-Like '*Nothing was created.*' $result.Objects[0].Message 'nothing was created'
    Assert-Equal 1 @(Get-Calls -Method Post).Count 'the write was not retried'
    Assert-Equal 0 $script:Tenant.PlatformScript.Count 'the tenant is unchanged'

    Reset-Tenant
    $copy = New-ScriptFile -Name 'changed.ps1' -Text 'first'
    $plan = New-PDEspKeepAwakeUploadPlan -Inventory @() -DeployMode 'PRODUCTION'
    $fingerprint = Get-PDOrgRegistryFileFingerprint -Path $copy
    [System.IO.File]::WriteAllText($copy, 'second')
    $script:Calls = @()
    $result = Invoke-PDEspKeepAwakeUpload -AuthContext $script:FakeAuth -Plan $plan -Metadata (New-Metadata) -ScriptFile $fingerprint -Targets @(Get-GroupTargets -Terms @('IT PCs'))
    Assert-Like '*changed after the review*' $result.Objects[0].Message 'refused'
    Assert-Equal 0 @(Get-Calls -Method Post -Like '*/deviceManagementScripts').Count 'nothing was sent'
}

Add-TestCase 'K53' 'no script content reaches a log line, a result or a message' {
    Reset-Tenant
    $result1 = Invoke-TestUpload -Targets @(Get-GroupTargets -Terms @('IT PCs'))
    Assert-True $result1.Success 'the happy path ran'
    $logs1 = @($script:LogLines)
    Assert-True ($logs1.Count -gt 0) 'the engine logged its steps'

    # A service error that echoes the request body back.
    Reset-Tenant
    $script:Hook = {
        param($Method, $Uri, $Body)
        if ($Method -eq 'Post' -and $Uri -like '*/deviceManagementScripts') {
            $echo = ($Body | ConvertFrom-Json).scriptContent
            return (New-MockResponse -Status 400 -Body @{ error = @{ code = 'ModelValidationFailure'; message = ("Cannot convert the literal '{0}' to the expected type." -f $echo) } })
        }
        return $null
    }
    $result2 = Invoke-TestUpload -Targets @(Get-GroupTargets -Terms @('IT PCs'))
    Assert-Like '*<redacted>*' $result2.Objects[0].Message 'the echoed content is redacted'

    $everything = (@($logs1) + @($script:LogLines) + @(($result1 | ConvertTo-Json -Depth 10), ($result2 | ConvertTo-Json -Depth 10))) -join "`n"
    Assert-True (-not $everything.Contains($script:ContentMarker)) 'the script text never appears'
    for ($i = 0; $i + 40 -le $script:ContentBase64.Length; $i += 20) {
        Assert-True (-not $everything.Contains($script:ContentBase64.Substring($i, 40))) 'no 40-character piece of the base64 content appears'
    }
}

# ---------------------------------------------------------------------------
# Deletion list
# ---------------------------------------------------------------------------

Add-TestCase 'K60' 'deletion list: every ESP keep-awake copy in all modes, numbered; just uploaded listed but not selectable; selection parsing' {
    Reset-Tenant
    $p1 = Add-TenantObject -DisplayName $script:ProdName -Assignments @(New-AllDevicesAssignment)
    $p2 = Add-TenantObject -DisplayName 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: PUBLIC-TESTING] [VER: abc]'
    $odd = Add-TenantObject -DisplayName 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script copy'
    Add-TenantObject -DisplayName $script:OrgProdName | Out-Null
    Add-TenantObject -Type Remediation -DisplayName 'POWERDEPLOY ORG REGISTRY: Remediation' | Out-Null
    $list = @(Get-PDOrgRegistryDeletionList -Inventory @(Get-PDEspKeepAwakeIntuneObjects -AuthContext $script:FakeAuth) -JustUploadedIds @($p1))

    Assert-Equal 3 $list.Count 'every ESP keep-awake copy; no org registry object'
    Assert-Equal '1,2,3' (@($list | ForEach-Object Number) -join ',') 'numbered from 1'
    $just = @($list | Where-Object { $_.Id -eq $p1 })[0]
    Assert-True ($just.JustUploaded -and -not $just.Selectable) 'the copy just uploaded is labelled and cannot be selected'
    Assert-Equal 'All devices (built-in Intune target)' $just.AssignmentLines[0] 'assignments are shown'
    Assert-Equal 'PRODUCTION' $just.DeployMode 'mode shown'
    Assert-Equal 'abc' (@($list | Where-Object { $_.Id -eq $p2 })[0]).Commit 'version shown'
    Assert-Equal '(name not recognized)' (@($list | Where-Object { $_.Id -eq $odd })[0]).DeployMode 'an unrecognized name is still listed'

    Assert-Equal 0 @((ConvertFrom-PDOrgRegistryDeletionSelection -Text '' -List $list).Selected).Count 'Enter deletes nothing'
    $others = @($list | Where-Object { $_.Selectable } | ForEach-Object Number)
    $pick = ConvertFrom-PDOrgRegistryDeletionSelection -Text (" {0} ,{1},{0}" -f $others[1], $others[0]) -List $list
    Assert-Equal 0 @($pick.Errors).Count 'valid'
    Assert-Equal (($others[0], $others[1]) -join ',') (@($pick.Selected | ForEach-Object Number) -join ',') 'each once, in list order'
    $bad = ConvertFrom-PDOrgRegistryDeletionSelection -Text ("{0}, x, 99, {1}" -f $others[0], $just.Number) -List $list
    Assert-Equal 0 @($bad.Selected).Count 'any problem selects nothing'
    Assert-Like "*'x' is not a number*99 is not in the list*was just uploaded*" (@($bad.Errors) -join ' | ') 'every problem is reported'
}

Add-TestCase 'K61' 'delete: name, ID and assignments logged first; anything that is not an ESP keep-awake script is refused without a Graph call' {
    Reset-Tenant
    $id = Add-TenantObject -DisplayName $script:ProdName -Assignments @(New-AllDevicesAssignment)
    $entry = @(Get-PDOrgRegistryDeletionList -Inventory @(Get-PDEspKeepAwakeIntuneObjects -AuthContext $script:FakeAuth))[0]
    $script:Calls = @(); $script:LogLines = @()

    $outcome = Remove-PDEspKeepAwakeIntuneObject -AuthContext $script:FakeAuth -Entry $entry -Log $script:TestLog
    Assert-Equal 'Deleted' $outcome.Result 'deleted'
    Assert-Equal 'Get|Delete' (@($script:Calls | ForEach-Object Method) -join '|') 'assignments read fresh, then the delete'
    $logged = @($script:LogLines | Where-Object { $_ -like '*Deleting the Intune Platform Script*' })
    Assert-Equal 1 $logged.Count 'one line before the delete'
    Assert-Like ('*' + $script:ProdName + '*' + $id + '*allDevicesAssignmentTarget*') $logged[0] 'it carries the name, the ID and the assignments'
    Assert-Equal 'AlreadyGone' (Remove-PDEspKeepAwakeIntuneObject -AuthContext $script:FakeAuth -Entry $entry).Result 'a second delete finds it gone'

    Reset-Tenant
    $org = Add-TenantObject -DisplayName $script:OrgProdName
    $orgEntry = @(Get-PDOrgRegistryDeletionList -Inventory @(Get-PDOrgRegistryIntuneObjects -AuthContext $script:FakeAuth -Types @('PlatformScript')))[0]
    $rem = Add-TenantObject -Type Remediation -DisplayName $script:ProdName
    $remEntry = [pscustomobject]@{ Type = 'Remediation'; DisplayName = $script:ProdName; Id = $rem }
    $script:Calls = @(); $script:LogLines = @()
    foreach ($bad in @($orgEntry, $remEntry, [pscustomobject]@{ Type = 'PlatformScript'; DisplayName = $script:ProdName; Id = '' })) {
        Assert-Equal 'Refused' (Remove-PDEspKeepAwakeIntuneObject -AuthContext $script:FakeAuth -Entry $bad -Log $script:TestLog).Result "refused: $($bad.DisplayName) / $($bad.Type)"
    }
    Assert-Equal 0 @($script:Calls).Count 'no Graph call'
    Assert-True ($null -ne (Get-TenantObject -Id $org)) 'the org registry script is still there'
    Assert-True ($null -ne (Get-TenantObject -Type Remediation -Id $rem)) 'the Remediation is still there'
}

Add-TestCase 'K70' 'the credential check is the org registry one: the scripts permission is required' {
    $realCredential = (Get-Command -CommandType Function -Name 'Get-PDGraphCredential').ScriptBlock
    $realToken = (Get-Command -CommandType Function -Name 'Get-PDGraphToken').ScriptBlock
    try {
        Set-Item -Path function:global:Get-PDGraphCredential -Value { param($Path) [pscustomobject]@{ Warnings = @(); SecretExpiresOn = [DateTimeOffset]::UtcNow.AddHours(5) } }
        Set-Item -Path function:global:Get-PDGraphToken -Value { param($Credential) @{ AccessToken = 'x'; Roles = @('DeviceManagementApps.ReadWrite.All', 'Group.Read.All') } }
        Assert-Throws { Get-PDOrgRegistryAuthContext } -MessagePattern "*DeviceManagementScripts.ReadWrite.All*" | Out-Null
        Set-Item -Path function:global:Get-PDGraphToken -Value { param($Credential) @{ AccessToken = 'x'; Roles = @($script:PDGraph.RequiredAppRoles) } }
        $auth = Get-PDOrgRegistryAuthContext
        Assert-True ($null -ne $auth.AuthContext) 'all roles: an auth context'
        Assert-True ($null -eq $auth.PSObject.Properties['Token']) 'no token in the result'
    } finally {
        Set-Item -Path function:global:Get-PDGraphCredential -Value $realCredential
        Set-Item -Path function:global:Get-PDGraphToken -Value $realToken
    }
}

# ---------------------------------------------------------------------------
# Wizard text
# ---------------------------------------------------------------------------

Add-TestCase 'K71' 'wizard text: product voice, the agreed menu, the Intune settings and the manual path' {
    $strings = @()
    foreach ($name in @($script:MenuFunction) + $script:WizardHelpers) {
        $fn = @($script:SetupFunctions | Where-Object { $_.Name -eq $name })[0]
        $strings += @($fn.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true) | ForEach-Object { [string]$_.Value })
    }
    $text = $strings -join "`n"

    foreach ($required in @('ESP KEEP-AWAKE - INTUNE SETUP', '1 - Generate the ESP keep-awake Intune Platform Script and set it up', '2 - View and delete existing ESP keep-awake Intune Platform Scripts',
                            'How do you want to set it up?', '1 - Guided manual steps', '2 - Automatic via API', 'account setup follows the device''s normal power plan',
                            'Modern Standby', 'It changes nothing on devices that have already finished setup.', 'restores the normal power plan and removes itself',
                            'UPLOAD ESP KEEP-AWAKE PLATFORM SCRIPT TO INTUNE', 'Devices > Scripts and remediations', 'Platform scripts tab', '""Windows 10 and later""',
                            'Run this script using the logged on credentials', 'Enforce script signature check', 'Run script in 64-bit PowerShell host',
                            'Device groups and user groups both work', 'Assign device groups or user groups', 'device groups or user groups (or All devices / All users)',
                            'To delete old copies, enter their numbers, separated by commas. Press Enter to keep them all and delete nothing.', '(just uploaded)',
                            'OPTIONAL CLEANUP: DELETE OLD ESP KEEP-AWAKE COPIES FROM INTUNE', 'VIEW AND DELETE ESP KEEP-AWAKE COPIES IN INTUNE',
                            'The upload is finished. This last step is optional cleanup', 'No cleanup needed: the copy just uploaded is the only ESP keep-awake Intune Platform Script in Intune.',
                            'Next: an optional cleanup step lists any older ESP keep-awake copies in Intune','POWERDEPLOY ESP KEEP-AWAKE:', '(for example: Test Devices; Lab Devices)', 'AUTOMATIC SETUP VIA API',
                            'Platform script file: ', 'The ESP keep-awake script file could not be generated. See the Generator_Logs folder for details.')) {
        Assert-True ($text.Contains($required.Replace('""', '"'))) "the wizard says: $required"
    }
    foreach ($line in $strings) {
        Assert-True ($line -cnotmatch '\bI\b') "no 'I': $line"
        Assert-True ($line -notmatch '(?i)\b(my|we|our|us)\b') "no my/we/our/us: $line"
        Assert-True ($line -notmatch '(?i)your Autopilot|your group|I recommend|personally') "no personal or organization-specific references: $line"
        $prose = [regex]::Replace($line, '\S*--\S*', '')
        Assert-True ($prose -cnotmatch 'InTune') "Intune is spelled one way: $line"
        Assert-True ($line -notmatch '(?i)\b(the the|to to|a a)\b') "no doubled words: $line"
    }
}

# ---------------------------------------------------------------------------
# The wizard side, driven end to end with scripted answers against the mock tenant
# ---------------------------------------------------------------------------

$script:WizardFunctionText = (@(@($script:MenuFunction) + $script:WizardHelpers + $script:ReusedHelpers + @('Read-IntuneGroupList', 'Read-GraphUploadYesNo', 'Show-GraphUploadError')) | ForEach-Object {
    $name = $_
    @($script:SetupFunctions | Where-Object { $_.Name -eq $name })[0].Extent.Text
}) -join "`r`n"

# Generator stand-in: records what it was given, writes a small script, returns the generator's keys.
$script:GeneratorStub = Join-Path $script:TempRoot 'Generate_Install-Command.stub.ps1'
[System.IO.File]::WriteAllText($script:GeneratorStub, (@(
    'param([string]$DesiredFunction, [hashtable]$FunctionParams, [string]$RepoURL, [string]$RepoNickName, [string]$RepoBranch, [string]$TargetWorkingDirectory)'
    '$global:EspStubCall = [pscustomobject]@{ DesiredFunction = $DesiredFunction; Keys = @($FunctionParams.Keys); DeployMode = [string]$FunctionParams.DeployMode; RepoURL = $RepoURL }'
    'if ($global:EspStubMode -eq ''Fail'') { return }'
    '$path = Join-Path $global:EspStubOutDir ''PowerDeploy-EspKeepAwake_abc1234_20261211_100000.ps1'''
    '[System.IO.File]::Copy($global:EspStubSource, $path, $true)'
    '$mode = [string]$FunctionParams.DeployMode'
    'if ($global:EspStubMode -eq ''WrongMode'') { $mode = ''PUBLIC-TESTING'' }'
    'return @{ PlatformScript = $path; PlatformScriptSourceCommit = ''abc1234''; PlatformScriptGeneratedAt = ''2026-12-11 10:00:00''; PlatformScriptDeployMode = $mode }'
) -join "`r`n"))
$global:EspStubOutDir = $script:TempRoot
$global:EspStubSource = $script:ScriptFile

function Invoke-WizardScript {
    # Runs one Setup.ps1 wizard call with every prompt answered from -Answers, in a child scope where
    # the Setup-only dependencies are stubbed. Returns { Result; Log; Left }.
    param([Parameter(Mandatory = $true)][scriptblock]$Call, [string[]]$Answers = @(), [string]$UploadLoadError = $null, [string]$Mode = 'PRODUCTION')

    $script:Answers = @($Answers)
    $script:WizardLog = @()
    $script:WizardMode = $Mode
    $global:EspStubCall = $null
    $result = & {
        function Write-Log { param([string]$Message, [string]$Level = 'INFO', [switch]$LogOnly) $script:WizardLog += ('[{0}]{1} {2}' -f $Level, $(if ($LogOnly) { '[log]' } else { '' }), $Message) }
        function Read-Host {
            param($Prompt, [switch]$AsSecureString)
            if (@($script:Answers).Count -eq 0) { throw "the wizard asked more than the script answers: $Prompt" }
            $answer = [string]$script:Answers[0]
            $script:Answers = @($script:Answers | Select-Object -Skip 1)
            $script:WizardLog += ('[ANSWER] {0} -> {1}' -f $Prompt, $answer)
            return $answer
        }
        function Pause { }
        # 'Clear' is an alias of Clear-Host, and an alias wins over a function of the same name.
        function Clear-Host { }
        function Confirm-GraphUploadSecretFresh { return $true }
        function Get-PDGraphCredentialSummary { param($CredentialPath) return @{ Stored = $true; Usable = $true; AppDisplayName = 'PowerDeploy Intune Upload'; ClientId = '99999999-9999-9999-9999-999999999999' } }
        function Get-PDOrgRegistryAuthContext { param($CredentialPath) return [pscustomobject]@{ AuthContext = $script:FakeAuth; Warnings = @(); SecretExpiresOn = [DateTimeOffset]::UtcNow.AddHours(5) } }
        function Set-URL {
            $Global:DeployMode = $script:WizardMode
            $Global:RepoBranch = 'main'
            return 'https://oauth2:ghp_FAKEREPOTOKENa8s7d6f5g4h3j2k1@github.com/example/PowerDeploy.git'
        }
        $GraphUploadAvailable = $true
        $GraphUploadLoadError = $null
        $OrgRegistryUploadLoadError = $null
        $EspKeepAwakeIntuneHelpersLoadError = $null
        $EspKeepAwakeUploadLoadError = $UploadLoadError
        $GenerateInstallCommand_ScriptPath = $script:GeneratorStub
        $RepoRoot = $repoRoot
        $LocalFileName = 'Setup.ps1'
        $LogPath = 'C:\Logs\Setup.log'
        . ([scriptblock]::Create($script:WizardFunctionText))
        & $Call
    }
    return [pscustomobject]@{ Result = $result; Log = @($script:WizardLog); Left = @($script:Answers) }
}

Add-TestCase 'K80' 'wizard, menu 1 + automatic via API: generate (DeployMode only, no token), plan, groups, overlap warning, review, write, deletion list' {
    Reset-Tenant
    $other = Add-TenantObject -DisplayName 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: PUBLIC-TESTING] [VER: a]' -Assignments @(New-GroupAssignment -GroupId '22222222-2222-2222-2222-222222222222')
    Add-TenantObject -DisplayName $script:OrgProdName -Assignments @(New-GroupAssignment -GroupId '22222222-2222-2222-2222-222222222222') | Out-Null
    $global:EspStubMode = 'Ok'

    $run = Invoke-WizardScript -Answers @('1', '2', 'Autopilot Devices', 'y', 'y', '') -Call { EspKeepAwake--InTune-Setup }
    $log = $run.Log -join "`n"

    Assert-Equal 0 $run.Left.Count "every scripted answer was used: $log"
    Assert-Equal 'EspKeepAwakePlatformScript' $global:EspStubCall.DesiredFunction 'the generator function'
    Assert-Equal 'DeployMode' ($global:EspStubCall.Keys -join ',') 'only DeployMode is passed in FunctionParams'
    Assert-Equal 'PRODUCTION' $global:EspStubCall.DeployMode 'the chosen deploy mode'
    Assert-Equal 'https://github.com/example/PowerDeploy.git' $global:EspStubCall.RepoURL 'the generator never receives the repository token'
    Assert-Like '*The ESP keep-awake script file has been created.*' $log 'generated'
    Assert-Like '*Platform script file: *PowerDeploy-EspKeepAwake_abc1234_*' $log 'the output path is shown'
    Assert-Like '*ESP keep-awake Intune Platform Script: none exists for deploy mode PRODUCTION, so a new one will be created.*' $log 'the plan is stated'
    Assert-Like '*NOTE: Device groups and user groups both work*User groups run it when the user signs in*' $log 'the group note allows user groups'
    Assert-Like ('*Other ESP keep-awake Intune Platform Scripts are already assigned*' + $other + '*Autopilot Devices*') $log 'the overlap is shown with its ID and group'
    Assert-True ($log -notlike '*POWERDEPLOY ORG REGISTRY*') 'org registry scripts are never part of the overlap or the list'
    Assert-Like '*REVIEW - nothing has been changed in Intune yet*ESP KEEP-AWAKE INTUNE PLATFORM SCRIPT*File name: PowerDeploy-EspKeepAwake_abc1234.ps1*' $log 'the review'
    Assert-Like '*ESP keep-awake Intune Platform Script created, assigned and verified.*' $log 'reported'
    Assert-Like '*Intune admin center: https://intune.microsoft.com/*' $log 'with the link'
    Assert-Like '*Next: an optional cleanup step*OPTIONAL CLEANUP: DELETE OLD ESP KEEP-AWAKE COPIES FROM INTUNE*The upload is finished*(just uploaded)*' $log 'the cleanup list follows, announced and titled as optional cleanup, marking the new copy'
    Assert-Like '*Nothing was deleted.*' $log 'Enter deleted nothing'
    Assert-True ($log -notlike '*UPLOAD ESP KEEP-AWAKE PLATFORM SCRIPT TO INTUNE*') 'no guided steps after a verified upload'
    Assert-Like '*Done. Give the assigned devices time*' $log 'done'
    foreach ($leak in @('ghp_FAKEREPOTOKEN', $script:ContentMarker)) { Assert-True (-not $log.Contains($leak)) "'$leak' is never on screen or in the log" }

    $created = @($script:Tenant.PlatformScript | Where-Object { $_.displayName -eq $script:ProdName })
    Assert-Equal 1 $created.Count 'one PRODUCTION copy was created'
    Assert-Equal '22222222-2222-2222-2222-222222222222' ([string]$created[0].assignments[0].target.groupId) 'assigned to the group'
    Assert-Equal 3 $script:Tenant.PlatformScript.Count 'nothing was deleted'
}

Add-TestCase 'K81' 'wizard, update in place: several copies -> choose one; Enter keeps the current assignments' {
    Reset-Tenant
    $a = Add-TenantObject -DisplayName 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: PUBLIC-TESTING] [VER: a]' -Assignments @(New-AllDevicesAssignment)
    $b = Add-TenantObject -DisplayName 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: PUBLIC-TESTING] [VER: b]' -Assignments @(New-GroupAssignment -GroupId '33333333-3333-3333-3333-333333333333')
    $metadata = New-Metadata -Mode 'PUBLIC-TESTING'
    $file = $script:ScriptFile

    $run = Invoke-WizardScript -Answers @('2', '', 'y', '') -Call { Invoke-EspKeepAwakeIntuneAutoUpload -DeployMode 'PUBLIC-TESTING' -PlatformScript $file -Metadata $metadata }
    $log = $run.Log -join "`n"

    Assert-Equal 'Done' $run.Result.Reason "finished: $log"
    Assert-True (-not $run.Result.Pending) 'nothing pending'
    Assert-Equal 0 $run.Left.Count 'every answer used'
    Assert-Like '*There are 2 copies of the ESP keep-awake Intune Platform Script for deploy mode PUBLIC-TESTING*' $log 'the choice is offered'
    Assert-Like ('*the existing one will be updated: *' + $b + '*') $log 'the chosen copy'
    Assert-Like '*Press Enter to keep the current assignments*' $log 'keep is offered'
    Assert-Equal 0 @(Get-Calls -Method Post -Like '*/deviceManagementScripts').Count 'no create'
    Assert-Equal 2 $script:Tenant.PlatformScript.Count 'no duplicate'
    Assert-Equal $metadata.DisplayName (Get-TenantObject -Id $b).displayName 'the chosen copy was renamed to the new VER'
    Assert-Equal '33333333-3333-3333-3333-333333333333' ([string]@((Get-TenantObject -Id $b).assignments)[0].target.groupId) 'its assignment kept'
    Assert-Equal 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: PUBLIC-TESTING] [VER: a]' (Get-TenantObject -Id $a).displayName 'the other copy is untouched'
}

Add-TestCase 'K82' 'wizard, view and delete: one confirmation, then the selected copy is deleted and logged' {
    Reset-Tenant
    $keep = Add-TenantObject -DisplayName $script:ProdName
    $gone = Add-TenantObject -DisplayName 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script [MODE: PUBLIC-TESTING] [VER: a]'
    $org = Add-TenantObject -DisplayName $script:OrgProdName

    $run = Invoke-WizardScript -Answers @('2', '7', '2', 'y') -Call { EspKeepAwake--InTune-Setup }
    $log = $run.Log -join "`n"
    Assert-Equal 0 $run.Left.Count "every answer used: $log"
    Assert-Equal $null $global:EspStubCall 'view and delete generates nothing'
    Assert-Like "*7 is not in the list.*" $log 'a bad number is refused and asked again'
    Assert-Like '*These will be deleted from Intune:*' $log 'the selection is shown'
    Assert-Like '*Deleting them changes nothing on devices*' $log 'and what deleting means'
    Assert-Like ('*Deleted: POWERDEPLOY ESP KEEP-AWAKE: Platform Script*' + $gone + '*') $log 'reported'
    Assert-Like ('*[log]*Deleting the Intune Platform Script*' + $gone + '*Its assignments*') $log 'logged before the delete'
    Assert-True ($null -eq (Get-TenantObject -Id $gone)) 'deleted'
    Assert-True ($null -ne (Get-TenantObject -Id $keep)) 'the other one is kept'
    Assert-True ($null -ne (Get-TenantObject -Id $org)) 'the org registry script is never listed or deleted'
    Assert-True ($log -notlike '*POWERDEPLOY ORG REGISTRY*') 'and never shown'

    # Declining the confirmation deletes nothing.
    Reset-Tenant
    Add-TenantObject -DisplayName $script:ProdName | Out-Null
    $run = Invoke-WizardScript -Answers @('2', '1', '') -Call { EspKeepAwake--InTune-Setup }
    Assert-Like '*Nothing was deleted.*' ($run.Log -join "`n") 'the default is no'
    Assert-Equal 1 $script:Tenant.PlatformScript.Count 'still there'
    Assert-Equal 0 @(Get-Calls -Method Delete).Count 'no delete sent'
}

Add-TestCase 'K83' 'wizard, guided manual steps: the Intune settings, the name and description, and the file to upload' {
    Reset-Tenant
    $global:EspStubMode = 'Ok'
    $run = Invoke-WizardScript -Mode 'PUBLIC-TESTING' -Answers @('1', '1', 'y') -Call { EspKeepAwake--InTune-Setup }
    $log = $run.Log -join "`n"

    Assert-Equal 0 $run.Left.Count "every answer used: $log"
    Assert-Equal 0 @($script:Calls).Count 'the manual path makes no Graph call'
    Assert-Like '*UPLOAD ESP KEEP-AWAKE PLATFORM SCRIPT TO INTUNE*' $log 'the guided steps'
    Assert-Like '*Look for the ESP keep-awake Intune Platform Script for this deploy mode (PUBLIC-TESTING): "POWERDEPLOY ESP KEEP-AWAKE: Platform Script `[MODE: PUBLIC-TESTING`] `[VER: ...`]"*' $log 'how an existing copy is named'
    Assert-Like '*Click "Add", then select "Windows 10 and later".*' $log 'Add > Windows 10 and later'
    Assert-Like '*Name: "POWERDEPLOY ESP KEEP-AWAKE: Platform Script `[MODE: PUBLIC-TESTING`] `[VER: abc1234`]"*' $log 'the name'
    Assert-Like '*Keeps Windows Autopilot devices awake*Deploy mode: PUBLIC-TESTING*Source commit: abc1234*Generated by PowerDeploy Setup*' $log 'the description lines'
    Assert-Like '*For "Script location", select: *PowerDeploy-EspKeepAwake_abc1234_20261211_100000.ps1*' $log 'the file'
    Assert-Like '*"Run this script using the logged on credentials", select: No*' $log 'runs as SYSTEM'
    Assert-Like '*"Enforce script signature check", select: No*' $log 'no signature check'
    Assert-Like '*"Run script in 64-bit PowerShell host", select: Yes*' $log '64-bit'
    Assert-Like '*Assign device groups or user groups*User groups run it when the user signs in*' $log 'device or user groups'

    # Updating an existing copy instead.
    $run = Invoke-WizardScript -Answers @('1', '1', 'n') -Call { EspKeepAwake--InTune-Setup }
    $log = $run.Log -join "`n"
    Assert-Like '*To update the existing Intune Platform Script, open it, select Properties*' $log 'update steps'
    Assert-Like ('*Name: "' + $script:ProdName + '"*') $log 'PRODUCTION name'

    # API not available: straight to the guided steps, with the reason.
    $run = Invoke-WizardScript -UploadLoadError 'The ESP keep-awake script uploader was not found' -Answers @('1', 'y') -Call { EspKeepAwake--InTune-Setup }
    $log = $run.Log -join "`n"
    Assert-Equal 0 $run.Left.Count "every answer used: $log"
    Assert-Like '*Automatic setup via API is not available: The ESP keep-awake script uploader was not found*Continuing with the guided manual steps.*UPLOAD ESP KEEP-AWAKE PLATFORM SCRIPT TO INTUNE*' $log 'the reason, then the guided steps'
}

Add-TestCase 'K84' 'wizard, generation failures stop before anything else' {
    Reset-Tenant
    $global:EspStubMode = 'Fail'
    $run = Invoke-WizardScript -Answers @('1') -Call { EspKeepAwake--InTune-Setup }
    $log = $run.Log -join "`n"
    Assert-Like '*`[ERROR`] The ESP keep-awake script file could not be generated. See the Generator_Logs folder for details.*' $log 'the failure is reported'
    Assert-True ($log -notlike '*How do you want to set it up?*') 'nothing more is asked'
    Assert-Equal 0 @($script:Calls).Count 'no Graph call'

    $global:EspStubMode = 'WrongMode'
    $run = Invoke-WizardScript -Answers @('1') -Call { EspKeepAwake--InTune-Setup }
    Assert-Like '*generated for a different deploy mode*' ($run.Log -join "`n") 'a deploy mode mismatch is refused'
    $global:EspStubMode = 'Ok'
}

Add-TestCase 'K85' 'wizard: a script file that changed after it was generated is never uploaded, and no guided steps are offered for it' {
    # Changed while the group question is answered (the group lookup is the moment it is touched).
    Reset-Tenant
    $global:EspStubMode = 'Ok'
    $script:Hook = {
        param($Method, $Uri, $Body)
        if ($Uri -like '*/v1.0/groups*') {
            $generated = Join-Path $global:EspStubOutDir 'PowerDeploy-EspKeepAwake_abc1234_20261211_100000.ps1'
            [System.IO.File]::AppendAllText($generated, "# changed`r`n")
        }
        return $null
    }
    $run = Invoke-WizardScript -Answers @('1', '2', 'IT PCs') -Call { EspKeepAwake--InTune-Setup }
    $script:Hook = $null
    $log = $run.Log -join "`n"
    Assert-Equal 0 $run.Left.Count "every answer used: $log"
    Assert-Like '*`[ERROR`] The ESP keep-awake script file changed after it was generated, so it was not uploaded. Nothing was changed in Intune.*' $log 'refused and said so'
    Assert-True ($log -notlike '*REVIEW - nothing has been changed*') 'no review'
    Assert-True ($log -notlike '*UPLOAD ESP KEEP-AWAKE PLATFORM SCRIPT TO INTUNE*') 'no guided steps for a changed file'
    Assert-True ($log -notlike '*Done. Give the assigned devices time*') 'not reported as done'
    Assert-Equal 0 (@(Get-Calls -Method Post).Count + @(Get-Calls -Method Patch).Count + @(Get-Calls -Method Delete).Count) 'no write at all'

    # Called directly with a hash that does not match.
    Reset-Tenant
    $metadata = New-Metadata
    $file = $script:ScriptFile
    $run = Invoke-WizardScript -Answers @('IT PCs') -Call { Invoke-EspKeepAwakeIntuneAutoUpload -DeployMode 'PRODUCTION' -PlatformScript $file -Metadata $metadata -ExpectedSha256 ('0' * 64) }
    Assert-Equal 'Changed' $run.Result.Reason 'refused'
    Assert-True (-not $run.Result.Pending) 'no guided steps'
    Assert-Equal 0 @(Get-Calls -Method Post).Count 'nothing written'

    # The matching hash (any letter case) goes through.
    $run = Invoke-WizardScript -Answers @('IT PCs', 'y') -Call { Invoke-EspKeepAwakeIntuneAutoUpload -DeployMode 'PRODUCTION' -PlatformScript $file -Metadata $metadata -ExpectedSha256 ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()) }
    Assert-Equal 'Done' $run.Result.Reason ("uploaded: " + ($run.Log -join "`n"))
    Assert-Equal 0 $run.Left.Count 'every answer used'
}

# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

foreach ($case in $script:Cases) {
    try {
        & $case.Body | Out-Null
        $script:Passed++
        Write-Host ("PASS  {0,-6} {1}" -f $case.Id, $case.Name) -ForegroundColor DarkGreen
    } catch {
        $script:Failures += @{ Id = $case.Id; Name = $case.Name; Reason = $_.Exception.Message; Site = $_.InvocationInfo.PositionMessage }
        Write-Host ("FAIL  {0,-6} {1}" -f $case.Id, $case.Name) -ForegroundColor Red
        Write-Host ("      {0}" -f $_.Exception.Message) -ForegroundColor Yellow
    } finally {
        $script:Hook = $null
    }
}

$script:PDGraph.TestTransport = $null
foreach ($name in @('EspStubCall', 'EspStubMode', 'EspStubOutDir', 'EspStubSource')) { Remove-Variable -Name $name -Scope Global -ErrorAction SilentlyContinue }

if (-not $KeepTemp) {
    try { Remove-Item -LiteralPath $script:TempRoot -Recurse -Force -ErrorAction SilentlyContinue } catch { }
} else {
    Write-Host "Temp kept at $script:TempRoot"
}

Write-Host ""
Write-Host "================================================================"
Write-Host (" Engine  : PowerShell {0}" -f $PSVersionTable.PSVersion)
Write-Host (" Passed  : {0} / {1}" -f $script:Passed, $script:Cases.Count)
Write-Host (" Failed  : {0}" -f $script:Failures.Count)
Write-Host "================================================================"

if ($script:Failures.Count -gt 0) {
    Write-Host ""
    foreach ($failure in $script:Failures) {
        Write-Host ("FAIL {0} {1}" -f $failure.Id, $failure.Name) -ForegroundColor Red
        Write-Host ("     {0}" -f $failure.Reason)
        Write-Host ("     {0}" -f $failure.Site) -ForegroundColor DarkGray
    }
    exit 1
}

exit 0
