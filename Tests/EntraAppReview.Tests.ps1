<#

.SYNOPSIS
    Offline tests for the check of an existing Entra app registration before PowerDeploy gives it
    permissions: what is read and shown, when the operator has to choose, and what each choice does.

.DESCRIPTION
    Same dependency-free harness as Tests\AppReplacement.Tests.ps1. The real
    Invoke-GraphUploadProvisionApplication is lifted out of Setup.ps1 and runs against a mock tenant
    behind the helper library's two test seams, with stand-ins for the keyboard, the log and the
    sign-in. Nothing here reaches Microsoft, and Setup itself is never started. The saved credential is
    kept in a temporary folder, never in the real one.

        powershell -NoProfile -ExecutionPolicy Bypass -File Tests\EntraAppReview.Tests.ps1
        pwsh       -NoProfile -ExecutionPolicy Bypass -File Tests\EntraAppReview.Tests.ps1

    Exit code 0 = every case passed.

#>

[CmdletBinding()]
param(
    # Another copy of the repository to test, for example an older one the new cases must fail on.
    [string]$CodeRoot
)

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

function Assert-Has {
    param([string]$Text, [object]$Actual, [string]$Message)
    if (-not ([string]$Actual).Contains($Text)) { throw "Expected to find '$Text' in '$Actual'. $Message" }
}

function Assert-HasNot {
    param([string]$Text, [object]$Actual, [string]$Message)
    if (([string]$Actual).Contains($Text)) { throw "Did not expect '$Text' in '$Actual'. $Message" }
}

if ([string]::IsNullOrWhiteSpace($CodeRoot)) { $CodeRoot = Split-Path $PSScriptRoot -Parent }
. (Join-Path $CodeRoot 'Other_Tools\InTune-GraphAPI_Helpers.ps1')

# Fast: a read that fails must fail once, and a new secret must not be waited for.
$script:PDGraph.MaxAttempts            = 1
$script:PDGraph.PropagationDeadlineSec = 1
$script:PDGraph.PropagationIntervalMs  = 10
$script:PDGraph.LockWaitSeconds        = 1

# ---------------------------------------------------------------------------
# Mock tenant
# ---------------------------------------------------------------------------

$script:AppName     = 'PowerDeploy Intune Upload'
$script:TenantId    = '22222222-2222-2222-2222-222222222222'
$script:Admin       = 'admin@contoso.com'
$script:AppA        = 'aaaaaaaa-0000-0000-0000-000000000001'
$script:ClientA     = 'aaaaaaaa-0000-0000-0000-000000000002'
$script:SpA         = 'aaaaaaaa-0000-0000-0000-000000000003'
$script:AppB        = 'bbbbbbbb-0000-0000-0000-000000000001'
$script:ClientB     = 'bbbbbbbb-0000-0000-0000-000000000002'
$script:SpB         = 'bbbbbbbb-0000-0000-0000-000000000003'
$script:NewApp      = 'cccccccc-0000-0000-0000-000000000001'
$script:NewClient   = 'cccccccc-0000-0000-0000-000000000002'
$script:NewSp       = 'cccccccc-0000-0000-0000-000000000003'
$script:NewKey      = 'cccccccc-0000-0000-0000-000000000004'
$script:GraphAppId  = '00000003-0000-0000-c000-000000000000'
$script:GraphSp     = '55555555-5555-5555-5555-555555555555'
$script:RoleApps    = '66666666-0000-0000-0000-000000000001'
$script:RoleScripts = '66666666-0000-0000-0000-000000000002'
$script:RoleGroups  = '66666666-0000-0000-0000-000000000003'
$script:RoleMail    = '66666666-0000-0000-0000-000000000004'
$script:ScopeUser   = '66666666-0000-0000-0000-000000000005'
$script:Person      = '77777777-0000-0000-0000-000000000001'
$script:Me          = '77777777-0000-0000-0000-000000000002'

$script:Tenant = $null
$script:Calls  = @()   # one timeline: 'GET <path>', 'POST <path>', ... and 'ASK <question> <hint>'
$script:Screen = @()

function New-Reply {
    param([int]$Status = 200, [AllowNull()][object]$Body = $null)
    $text = ''
    if ($null -ne $Body) { if ($Body -is [string]) { $text = $Body } else { $text = ($Body | ConvertTo-Json -Depth 20 -Compress) } }
    return @{ StatusCode = $Status; Body = $text; Headers = @{ 'request-id' = 'mock-req' }; TransportError = $null }
}

function New-App {
    # A registration as Entra returns it, by default exactly what PowerDeploy itself would leave.
    param([string]$Id = $script:AppA, [string]$Client = $script:ClientA, [string]$Audience = 'AzureADMyOrg',
          [object[]]$Secrets = @(), [object[]]$Certificates = @(), [object[]]$Requested)
    if ($null -eq $Requested) { $Requested = @(New-Requested @($script:RoleApps, $script:RoleScripts, $script:RoleGroups)) }
    return @{ id = $Id; appId = $Client; displayName = $script:AppName; createdDateTime = '2026-12-01T08:00:00Z'; signInAudience = $Audience
              passwordCredentials = $Secrets; keyCredentials = $Certificates; requiredResourceAccess = $Requested }
}

function New-Requested {
    param([string[]]$Ids, [string]$Type = 'Role', [string]$Resource = $script:GraphAppId)
    return @{ resourceAppId = $Resource; resourceAccess = @($Ids | ForEach-Object { @{ id = $_; type = $Type } }) }
}

function New-Secret {
    param([AllowNull()][object]$Label = 'jdoe@PC-1 2026-12-22', [double]$Days = 30)
    # 'hint' and 'secretText' must never be shown, whatever the service sends.
    return @{ keyId = [guid]::NewGuid().ToString(); displayName = $Label; hint = 'HNT'; secretText = 'LEAKED-VALUE'
              endDateTime = [DateTime]::UtcNow.AddDays($Days).ToString('yyyy-MM-ddTHH:mm:ssZ') }
}

function New-Sp {
    param([string]$Id = $script:SpA, [string]$Client = $script:ClientA, [object[]]$Secrets = @(), [object[]]$Certificates = @())
    return @{ id = $Id; appId = $Client; displayName = $script:AppName; passwordCredentials = $Secrets; keyCredentials = $Certificates }
}

function New-User {
    param([string]$Id = $script:Person, [AllowNull()][object]$Name = 'Jane Doe', [AllowNull()][object]$SignIn = 'jane@contoso.com')
    return @{ '@odata.type' = '#microsoft.graph.user'; id = $Id; displayName = $Name; userPrincipalName = $SignIn }
}

function New-Grant {
    param([string]$Role, [string]$Resource = $script:GraphSp, [string]$ResourceName = 'Microsoft Graph', [string]$Principal = $script:SpA)
    return @{ id = 'grant'; appRoleId = $Role; principalId = $Principal; resourceId = $Resource; resourceDisplayName = $ResourceName }
}

function Set-MockTenant {
    # Owners, Federated and Grants: object id -> list. Answers: part of a request ('GET <path>', decoded)
    # -> an HTTP status, or a raw body, given instead of the normal answer.
    param([object[]]$Apps = @(), [object[]]$Sps = @(), [hashtable]$Owners = @{}, [hashtable]$Federated = @{}, [hashtable]$Grants = @{}, [hashtable]$Answers = @{})
    $script:Tenant = @{ Apps = @($Apps); Sps = @($Sps); Owners = $Owners; Federated = $Federated; Grants = $Grants; Answers = $Answers; BeforeAnswer = $null }
    $script:Calls = @()
}

function Invoke-MockGraph {
    param($Request)
    $path = [System.Uri]::UnescapeDataString([string]$Request.Uri) -replace '^https://graph\.microsoft\.com/v1\.0', ''
    $call = '{0} {1}' -f ([string]$Request.Method).ToUpperInvariant(), $path
    $script:Calls += $call
    $t = $script:Tenant

    foreach ($part in @($t.Answers.Keys)) {
        if (-not $call.Contains($part)) { continue }
        $answer = $t.Answers[$part]
        if ($answer -is [int] -and $answer -eq 0) { throw (New-Object System.Net.WebException 'the connection was lost') }
        if ($answer -is [int]) { return (New-Reply -Status $answer -Body @{ error = @{ code = 'x'; message = 'service text' } }) }
        return (New-Reply -Body $answer)
    }

    if ($call -eq 'POST /applications') {
        $app = New-App -Id $script:NewApp -Client $script:NewClient -Requested @()
        $t.Apps += $app
        return (New-Reply -Status 201 -Body $app)
    }
    if ($call -eq 'POST /servicePrincipals') {
        $client = [string]($Request.Body | ConvertFrom-Json).appId
        $sp = New-Sp -Id $(if ($client -eq $script:NewClient) { $script:NewSp } else { $script:SpA }) -Client $client
        $t.Sps += $sp
        return (New-Reply -Status 201 -Body $sp)
    }
    if ($call -match '^POST /applications/[^/]+/addPassword$') {
        return (New-Reply -Status 201 -Body @{ keyId = $script:NewKey; secretText = 'NEW-SECRET-VALUE'; endDateTime = [DateTime]::UtcNow.AddDays(1).ToString('yyyy-MM-ddTHH:mm:ssZ') })
    }
    if ($call -match '^POST /servicePrincipals/[^/]+/appRoleAssignments$') { return (New-Reply -Status 201 -Body @{ id = 'grant' }) }
    if ($call -match '^PATCH /applications/[^/?]+$') { return (New-Reply -Status 204) }

    if ($call -match "^GET /applications\?.*displayName eq '([^']+)'") {
        $wanted = $Matches[1]
        return (New-Reply -Body @{ value = @($t.Apps | Where-Object { $_.displayName -eq $wanted } | ForEach-Object { @{ id = $_.id; appId = $_.appId; displayName = $_.displayName; createdDateTime = $_.createdDateTime } }) })
    }
    if ($call -match "^GET /servicePrincipals\?.*appId eq '([^']+)'") {
        $wanted = $Matches[1]
        if ($wanted -eq $script:GraphAppId) {
            return (New-Reply -Body @{ value = @(@{ id = $script:GraphSp; appId = $wanted; displayName = 'Microsoft Graph'
                oauth2PermissionScopes = @(@{ id = $script:ScopeUser; value = 'User.Read' })
                appRoles = @(
                    @{ id = $script:RoleApps;    value = 'DeviceManagementApps.ReadWrite.All';    allowedMemberTypes = @('Application') },
                    @{ id = $script:RoleScripts; value = 'DeviceManagementScripts.ReadWrite.All'; allowedMemberTypes = @('Application') },
                    @{ id = $script:RoleGroups;  value = 'Group.Read.All';                        allowedMemberTypes = @('Application') },
                    @{ id = $script:RoleMail;    value = 'Mail.ReadWrite';                        allowedMemberTypes = @('Application') }) }) })
        }
        return (New-Reply -Body @{ value = @($t.Sps | Where-Object { $_.appId -eq $wanted }) })
    }
    if ($call -match '^GET /(applications|servicePrincipals)/([^/?]+)/(owners|federatedIdentityCredentials|appRoleAssignments)') {
        $lists = @{ owners = $t.Owners; federatedIdentityCredentials = $t.Federated; appRoleAssignments = $t.Grants }[$Matches[3]]
        return (New-Reply -Body @{ value = @($lists[$Matches[2]] | Where-Object { $null -ne $_ }) })
    }
    if ($call -match '^GET /applications/([^/?]+)\?') {
        $id  = $Matches[1]
        $app = @($t.Apps | Where-Object { $_.id -eq $id })[0]
        if ($null -eq $app) { return (New-Reply -Status 404 -Body @{ error = @{ code = 'Request_ResourceNotFound'; message = 'gone' } }) }
        return (New-Reply -Body $app)
    }
    throw "mock has no answer for $call"
}

$script:PDGraph.MgChannel = @{
    Connect    = { param($a) $null }
    Disconnect = { param($a) $script:Calls += 'SIGN-OUT' }
    GetContext = { param($a) $null }
    Invoke     = { param($Request) Invoke-MockGraph -Request $Request }
}
# The upload identity: only the token request that proves a new secret.
$script:PDGraph.TestTransport = {
    param($Request)
    if (([string]$Request.Uri) -notlike 'https://login.microsoftonline.com/*') { throw "mock has no answer for $($Request.Uri)" }
    $claims = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes((@{ roles = @($script:PDGraph.RequiredAppRoles) } | ConvertTo-Json -Compress))).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    return (New-Reply -Body @{ access_token = "e30.$claims.x"; expires_in = 3600 })
}

# ---------------------------------------------------------------------------
# Setup's automatic path, with stand-ins around it
# ---------------------------------------------------------------------------

$setupAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $CodeRoot 'Setup.ps1'), [ref]$null, [ref]$null)
foreach ($name in @('Invoke-GraphUploadProvisionApplication', 'Read-GraphUploadAppChoice', 'Show-GraphUploadAppReview', 'Read-GraphUploadYesNo', 'Show-GraphUploadSteps', 'Show-GraphUploadError')) {
    $found = @($setupAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true))
    if ($found.Count -ne 1) { Write-Host "Setup.ps1 does not define $name; the cases that need it will fail"; continue }
    . ([scriptblock]::Create($found[0].Extent.Text))
}

function Write-Log { param([Parameter(Position = 0)][AllowEmptyString()][string]$Message, [Parameter(Position = 1)][string]$Level = 'INFO', [switch]$LogOnly) $script:Screen += ('{0}|{1}' -f $Level, $Message) }
function Confirm-GraphUploadAdminModule { return $true }
function Read-GraphUploadSecretLifetime { param($Default) return 1 }
function Connect-GraphUploadAdminSession {
    param([switch]$IncludeConsent, $Purpose)
    return @{ TenantId = $script:TenantId; Account = $script:Account; AuthType = 'Delegated'; Scopes = @('Application.ReadWrite.All', 'AppRoleAssignment.ReadWrite.All'); Owned = $true; Reused = $false }
}
function Read-Host {
    param([Parameter(Position = 0)][string]$Prompt)
    $question = ([string]@($script:Screen | Where-Object { $_ -like 'WARNING|*`?' })[-1]) -replace '^WARNING\|', ''
    if ($Prompt -notlike '(y/n)*') { $question = '' }
    $script:Calls += ('ASK {0} {1}' -f $question, $Prompt).Replace('  ', ' ')
    if ($script:Tenant.BeforeAnswer) { & $script:Tenant.BeforeAnswer }
    if ($script:Answers.Count -eq 0) { throw "unexpected question: $question $Prompt" }
    $answer = $script:Answers[0]
    $script:Answers = @($script:Answers | Select-Object -Skip 1)
    return $answer
}

$script:Clean      = 'ASK Go ahead? (y/n) [y]'
$script:Menu       = 'ASK 1/2/3 [1]'
$script:NeedsLook  = 'This existing app registration needs a closer look:'
$script:NotChecked = 'could not be checked'

function Invoke-Setup {
    # Runs the automatic path. Answers go to the prompts in order ('' is the Enter key); a prompt without
    # an answer fails the case, and so does an answer that was never asked for.
    param([string[]]$Answers)
    $script:Answers = @($Answers); $script:Screen = @(); $script:Calls = @()
    $output = @(Invoke-GraphUploadProvisionApplication)
    Assert-Equal 0 $script:Answers.Count "every expected question was asked (screen: $($script:Screen -join ' / '))"
    Assert-Equal 0 $output.Count 'nothing reaches the success stream'
    $calls   = @($script:Calls)
    $lastAsk = -1
    for ($i = 0; $i -lt $calls.Count; $i++) { if ($calls[$i] -like 'ASK *') { $lastAsk = $i } }
    return [pscustomobject]@{
        Calls   = $calls
        Asked   = (@($calls | Where-Object { $_ -like 'ASK *' }) -join '|')
        Before  = @($calls | Select-Object -First ($lastAsk + 1) | Where-Object { $_ -notlike 'ASK *' })
        Writes  = @($calls | Where-Object { $_ -notlike 'GET *' -and $_ -notlike 'ASK *' -and $_ -ne 'SIGN-OUT' })
        Reasons = @($script:Screen | Where-Object { $_ -like 'WARNING|     - *' } | ForEach-Object { $_.Substring(15) })
        Screen  = ($script:Screen -join "`n")
        Saved   = [System.IO.File]::Exists((Get-PDGraphCredentialPath))
    }
}

function Assert-OnlyReadsBeforeChoice {
    param([object]$Run, [string]$Message)
    Assert-Equal 0 @($Run.Before | Where-Object { $_ -notlike 'GET *' }).Count "$Message : only GET before the last answer (got: $($Run.Before -join '|'))"
}

function Assert-WentBack {
    param([object]$Run, [string]$Message)
    Assert-Equal 0 $Run.Writes.Count "$Message : nothing written (got: $($Run.Writes -join '|'))"
    Assert-Equal 'SIGN-OUT' $Run.Calls[-1] "$Message : signed out"
    Assert-True ($Run.Calls[-2] -like 'ASK *') "$Message : and no request of any kind after the answer"
    Assert-Has 'WARNING|Cancelled; nothing was changed.' $Run.Screen "$Message : says so"
    Assert-HasNot 'PowerDeploy will now:' $Run.Screen "$Message : no list of what would happen"
}

function Assert-Provisioned {
    param([object]$Run, [string]$App, [string]$Message)
    Assert-Has "SUCCESS|'$($script:AppName)' is ready." $Run.Screen "$Message : finished"
    Assert-Equal $App (Get-PDGraphCredentialMetadata).AppObjectId "$Message : the saved credential is for that app"
    Assert-Equal "POST /applications/$App/addPassword" $Run.Writes[-1] "$Message : the secret went to that app"
}

function Get-AppReads { param([object]$Run, [string]$App) return @($Run.Calls | Where-Object { $_.Contains($App) }) }

# ---------------------------------------------------------------------------
# Nothing to warn about
# ---------------------------------------------------------------------------

Add-TestCase 'E01' 'clean: what was read is shown, the question is the same as before, and the reviewed app is used' {
    $all = @((New-Grant $script:RoleApps), (New-Grant $script:RoleScripts), (New-Grant $script:RoleGroups))
    Set-MockTenant -Apps @(New-App -Secrets @((New-Secret), (New-Secret 'First Last@PC2 2026-12-01' -Days -3))) -Sps @(New-Sp) -Grants @{ $script:SpA = $all } `
                   -Owners @{ $script:AppA = @(New-User $script:Me 'The Admin' 'Admin@Contoso.com'); $script:SpA = @(New-User $script:Me 'The Admin' 'Admin@Contoso.com') }
    $run = Invoke-Setup -Answers @('')
    Assert-Equal $script:Clean $run.Asked 'only the question there was before, default Yes, and Enter means yes'
    Assert-HasNot $script:NeedsLook $run.Screen 'no menu'
    Assert-HasNot $script:NotChecked $run.Screen 'everything was read'
    foreach ($line in @("Application (client) ID: $($script:ClientA)", 'Saved on this PC: no credential is saved for this Windows account yet', 'Who can sign in to it: this organization only',
                        'Owners: 1', "The Admin (Admin@Contoso.com, $($script:Me)) - this is you", 'Secrets: 2', '"jdoe@PC-1 2026-12-22", expires ', '"First Last@PC2 2026-12-01", expired ',
                        'Certificates: none', 'Federated credentials: none', 'Permissions it asks for beyond the ones PowerDeploy needs: none', 'Permissions it already has beyond the ones PowerDeploy needs: none')) {
        Assert-Has "     $line" $run.Screen 'shown'
    }
    Assert-OnlyReadsBeforeChoice $run 'clean'
    Assert-Provisioned $run $script:AppA 'clean'
    Assert-Equal "POST /applications/$($script:AppA)/addPassword" ($run.Writes -join '|') 'nothing else was missing'

    # No is still no.
    $run = Invoke-Setup -Answers @('n')
    Assert-Equal 0 $run.Writes.Count 'declined'
    Assert-Has 'Cancelled; nothing was changed.' $run.Screen 'declined'
}

Add-TestCase 'E02' 'clean: no owners, and no service principal yet, are not problems' {
    Set-MockTenant -Apps @(New-App -Requested @())
    $run = Invoke-Setup -Answers @('')
    Assert-Equal $script:Clean $run.Asked 'today''s question'
    Assert-Has '     Owners: none listed' $run.Screen 'no owners'
    Assert-Has 'Permissions it already has beyond the ones PowerDeploy needs: none' $run.Screen 'nothing is granted'
    Assert-HasNot $script:NotChecked $run.Screen 'and nothing failed'
    Assert-Provisioned $run $script:AppA 'no service principal yet'
}

Add-TestCase 'E03' 'the app that was reviewed is the app that is used, also when a second one with the same name appears' {
    foreach ($answers in @(@(''), @('3'))) {
        $app = $(if ($answers[0]) { New-App -Audience 'AzureADMultipleOrgs' } else { New-App })
        Set-MockTenant -Apps @($app) -Sps @(New-Sp)
        $script:Tenant.BeforeAnswer = { $script:Tenant.Apps += (New-App -Id $script:AppB -Client $script:ClientB); $script:Tenant.BeforeAnswer = $null }
        $run = Invoke-Setup -Answers $answers
        Assert-Provisioned $run $script:AppA "answer '$answers'"
        Assert-Equal 0 (@(Get-AppReads $run $script:AppB).Count + @(Get-AppReads $run $script:ClientB).Count) 'the new one is never touched'
        Assert-Equal 1 @($run.Calls | Where-Object { $_ -like '*displayName eq*' }).Count 'the name is searched once, before the review'
    }

    # The reviewed app is gone when it is used: that is an error, never a new search or a new app.
    Set-MockTenant -Apps @(New-App) -Sps @(New-Sp)
    $script:Tenant.BeforeAnswer = { $script:Tenant.Apps = @(New-App -Id $script:AppB -Client $script:ClientB) }
    $run = Invoke-Setup -Answers @('')
    Assert-Equal 0 $run.Writes.Count 'nothing written'
    Assert-Equal 0 @(Get-AppReads $run $script:AppB).Count 'and the other app was not used instead'
}

# ---------------------------------------------------------------------------
# Warnings
# ---------------------------------------------------------------------------

Add-TestCase 'E10' 'each warning is named, alone, and Enter goes back with nothing written' {
    $you    = New-User $script:Me 'The Admin' $script:Admin
    $cert   = @{ keyId = 'k'; displayName = 'CN=build'; type = 'AsymmetricX509Cert'; endDateTime = '2030-01-02T03:04:05Z' }
    $fed    = @{ id = 'f'; name = 'deploy'; issuer = 'https://token.actions.example'; subject = 'repo:someone/else' }
    $robot  = @{ '@odata.type' = '#microsoft.graph.servicePrincipal'; id = $script:Person; displayName = 'Some Robot' }
    $jane   = "Jane Doe (jane@contoso.com, $($script:Person))"
    $needed = New-Requested @($script:RoleApps, $script:RoleScripts, $script:RoleGroups)
    foreach ($case in @(
        @{ Name = 'multi-tenant';          App = (New-App -Audience 'AzureADMultipleOrgs');  Like = 'It is not limited to your organization: it also accepts sign-ins from outside it (AzureADMultipleOrgs).' },
        @{ Name = 'second owner';          Owners = @{ $script:AppA = @($you, (New-User)) };  Like = "It has another owner besides you: $jane." },
        @{ Name = 'other owner';           Owners = @{ $script:AppA = @(New-User) };          Like = "It has an owner who is not the account you signed in with: $jane." },
        @{ Name = 'owner without a name';  Owners = @{ $script:AppA = @(New-User $script:Person $null $null) }; Like = "It has an owner that could not be matched to the account you signed in with, so it may or may not be you: $($script:Person)." },
        @{ Name = 'nameless second owner'; Owners = @{ $script:AppA = @($you, (New-User $script:Person $null $null)) }; Like = "It has another owner besides you: $($script:Person)." },
        @{ Name = 'an app as owner';       Owners = @{ $script:AppA = @($robot) };            Like = "It has an owner that is another application: Some Robot ($($script:Person))." },
        @{ Name = 'service principal owner'; Owners = @{ $script:SpA = @(New-User) };         Like = "It has an owner who is not the account you signed in with: $jane." },
        @{ Name = 'unknown secret';        App = (New-App -Secrets @((New-Secret), (New-Secret 'test key')));  Like = 'It has a secret that is not labeled as created by PowerDeploy: "test key", expires *.' },
        @{ Name = 'secret without label';  App = (New-App -Secrets @(New-Secret $null));      Like = 'It has a secret that is not labeled as created by PowerDeploy: (no label), expires *.' },
        @{ Name = 'expired secret';        App = (New-App -Secrets @(New-Secret 'old' -Days -1)); Like = 'It has a secret that is not labeled as created by PowerDeploy: "old", expired *.' },
        @{ Name = 'secret on the service principal'; Sp = (New-Sp -Secrets @(New-Secret 'x')); Like = 'It has a secret that is not labeled as created by PowerDeploy: "x", expires * (on its service principal).' },
        @{ Name = 'certificate';           App = (New-App -Certificates @($cert));            Like = 'It has a certificate, and PowerDeploy only uses secrets: "CN=build", expires 2030-01-0*.' },
        @{ Name = 'certificate, PowerDeploy label'; App = (New-App -Certificates @(@{ keyId = 'k'; displayName = 'jdoe@PC-1 2026-12-22'; endDateTime = '2030-01-02T03:04:05Z' })); Like = 'It has a certificate, and PowerDeploy only uses secrets: *' },
        @{ Name = 'federated credential';  Federated = @{ $script:AppA = @($fed) };           Like = 'It has a federated credential, which lets an outside identity act as it without a secret: "deploy", for repo:someone/else, from https://token.actions.example.' },
        @{ Name = 'federated rule';        Federated = @{ $script:AppA = @(@{ name = 'f'; subject = $null; issuer = 'https://x'; claimsMatchingExpression = @{ value = 'claims[sub] matches *'; languageVersion = 1 } }) }; Like = '*: "f", for every identity where claims`[sub`] matches `*, from https://x.' },
        @{ Name = 'federated, no subject'; Federated = @{ $script:AppA = @(@{ name = 'f'; subject = $null; issuer = $null }) }; Like = '*: "f", for an identity that is not named, from an issuer that is not named.' },
        @{ Name = 'guest owner';           Owners = @{ $script:AppA = @(New-User $script:Me 'The Admin' 'admin_contoso.com#EXT#@t.example') }; Like = "It has an owner that could not be matched to the account you signed in with, so it may or may not be you: The Admin (admin_contoso.com#EXT#@t.example, $($script:Me))." },
        @{ Name = 'asks for more';         App = (New-App -Requested @($needed, (New-Requested @($script:RoleMail)))); Like = 'It asks for permissions PowerDeploy does not need: Mail.ReadWrite.' },
        @{ Name = 'asks for a delegated one'; App = (New-App -Requested @($needed, (New-Requested @($script:ScopeUser) 'Scope'))); Like = 'It asks for permissions PowerDeploy does not need: User.Read (delegated).' },
        @{ Name = 'needed role, delegated'; App = (New-App -Requested @($needed, (New-Requested @($script:RoleApps) 'Scope'))); Like = "It asks for permissions PowerDeploy does not need: $($script:RoleApps) (delegated)." },
        @{ Name = 'asks for another API';  App = (New-App -Requested @(New-Requested @($script:RoleApps) 'Role' $script:Person)); Like = "It asks for permissions PowerDeploy does not need: $($script:RoleApps) on application $($script:Person)." },
        @{ Name = 'has more';              Grants = @{ $script:SpA = @((New-Grant $script:RoleGroups), (New-Grant $script:RoleMail)) }; Like = 'It already has permissions PowerDeploy does not need: Mail.ReadWrite.' },
        @{ Name = 'has an unknown one';    Grants = @{ $script:SpA = @(New-Grant $script:Me) };  Like = "It already has permissions PowerDeploy does not need: $($script:Me)." },
        @{ Name = 'has another API';       Grants = @{ $script:SpA = @(New-Grant $script:RoleApps $script:Person 'Vault') }; Like = "It already has permissions PowerDeploy does not need: $($script:RoleApps) on Vault ($($script:Person))." }
    )) {
        $arguments = @{ Apps = @($(if ($case.App) { $case.App } else { New-App })); Sps = @($(if ($case.Sp) { $case.Sp } else { New-Sp })) }
        foreach ($part in @('Owners', 'Federated', 'Grants')) { if ($case[$part]) { $arguments[$part] = $case[$part] } }
        Set-MockTenant @arguments
        $run = Invoke-Setup -Answers @('')
        Assert-Equal $script:Menu $run.Asked "$($case.Name): the menu, and no yes/no question"
        Assert-Equal 1 $run.Reasons.Count "$($case.Name): only the reason that applies (got: $($run.Reasons -join ' / '))"
        Assert-True ($run.Reasons[0] -like $case.Like) "$($case.Name): expected '$($case.Like)', got '$($run.Reasons[0])'"
        Assert-HasNot $script:NotChecked $run.Screen "$($case.Name): nothing failed"
        Assert-WentBack $run $case.Name
    }
}

Add-TestCase 'E11' 'the explanation names only what applies, and says when the app already has the permission' {
    Set-MockTenant -Apps @(New-App -Secrets @(New-Secret 'test')) -Sps @(New-Sp) -Owners @{ $script:AppA = @(New-User) }
    $run = Invoke-Setup -Answers @('')
    Assert-Has 'INFO|Anyone who owns this app or holds one of its secrets can act as it. If you continue, PowerDeploy gives it permission to manage your Intune apps and scripts, so they could install software on your devices.' $run.Screen 'owner and secret'
    Assert-Has 'INFO|This can be normal, for example if a coworker set it up or its secret was created by hand.' $run.Screen 'when that is normal'
    Assert-Has 'INFO|If you do not recognize it, check with your team before using it.' $run.Screen 'what to do'
    Assert-Has "INFO|     1 - Go back without changing anything (default)`nINFO|     2 - Create a new app registration and leave this one alone`nINFO|     3 - Use this existing app registration" $run.Screen 'the three choices'
    Assert-Has "None of these could be matched to the account you signed in with ($($script:Admin))." $run.Screen 'the signed-in admin is not an owner, and that is said'
    Assert-True ($run.Screen -notmatch '(?i)(was|was not) created by PowerDeploy') 'only the label is judged'
    Assert-True ($run.Screen -notmatch '(?i)\bdelete') 'deleting is never offered'

    Assert-HasNot 'could not be checked' $run.Screen 'nothing about reads when they all worked'

    Set-MockTenant -Apps @(New-App -Audience 'AzureADMultipleOrgs')
    $run = Invoke-Setup -Answers @('')
    Assert-Has 'Anyone who controls this app can act as it.' $run.Screen 'no owner or secret is mentioned when there is none'
    Assert-HasNot 'coworker' $run.Screen 'nor a reason that does not apply'

    foreach ($case in @(@{ Roles = @($script:RoleApps, $script:RoleScripts); Text = 'apps and scripts' }, @{ Roles = @($script:RoleApps); Text = 'apps' })) {
        Set-MockTenant -Apps @(New-App -Audience 'AzureADMultipleOrgs') -Sps @(New-Sp) -Grants @{ $script:SpA = @($case.Roles | ForEach-Object { New-Grant $_ }) }
        $run = Invoke-Setup -Answers @('')
        Assert-Has "It already has permission to manage your Intune $($case.Text), so they could install software on your devices. Going back does not take that permission away." $run.Screen $case.Text
        Assert-HasNot 'PowerDeploy gives it' $run.Screen 'not said to be new'
    }

    # Without a sign-in name nobody can be matched, and an owner is never assumed to be the operator.
    $script:Account = ''
    Set-MockTenant -Apps @(New-App) -Owners @{ $script:AppA = @(New-User $script:Me 'The Admin' $script:Admin) }
    $run = Invoke-Setup -Answers @('')
    Assert-Has 'may or may not be you: The Admin' $run.Reasons[0] 'no account name'
    Assert-Has '(its name is not known)' $run.Screen 'and that is said'

    # A look-alike with an invisible character is somebody else.
    $script:Account = $script:Admin
    Set-MockTenant -Apps @(New-App) -Owners @{ $script:AppA = @(New-User $script:Person 'The Admin' ("adm{0}in@contoso.com" -f [char]0x200B)) }
    Assert-Has 'who is not the account you signed in with' (Invoke-Setup -Answers @('')).Reasons[0] 'look-alike'
}

Add-TestCase 'E12' 'a read that is refused, fails or has no list is "could not be checked", never "none"' {
    $owners = "GET /applications/$($script:AppA)/owners"; $app = "GET /applications/$($script:AppA)?"
    $reads = @(
        @{ Read = $app;                                                     Reasons = @("Who can sign in to it $($script:NotChecked)", "Its secrets and certificates $($script:NotChecked)", "The permissions it asks for $($script:NotChecked)") },
        @{ Read = $owners;                                                  Reasons = @("Its owners $($script:NotChecked)") },
        @{ Read = "GET /servicePrincipals/$($script:SpA)/owners";           Reasons = @("The owners of its service principal $($script:NotChecked)") },
        @{ Read = "GET /applications/$($script:AppA)/federatedIdentityCredentials"; Reasons = @("Its federated credentials $($script:NotChecked)") },
        @{ Read = "appId eq '$($script:ClientA)'";                          Reasons = @("The owners of its service principal $($script:NotChecked)", "The secrets and certificates on its service principal $($script:NotChecked)", "The permissions it already has $($script:NotChecked)") },
        @{ Read = "GET /servicePrincipals/$($script:SpA)/appRoleAssignments"; Reasons = @("The permissions it already has $($script:NotChecked)") },
        @{ Read = "appId eq '$($script:GraphAppId)'";                       Reasons = @("Which of its permissions go beyond the ones PowerDeploy needs $($script:NotChecked)") }
    )
    foreach ($read in $reads) {
        foreach ($answer in @(403, 429, 503, 0, '', '<html>blocked</html>', '{"id":"x"}', '{"value":null}', '{"value":[null]}', '{"value":[[]]}')) {
            Set-MockTenant -Apps @(New-App) -Sps @(New-Sp) -Answers @{ $read.Read = $answer }
            $run  = Invoke-Setup -Answers @('')
            $what = "$($read.Read), answer '$answer'"
            Assert-Equal $script:Menu $run.Asked "$what : the menu"
            Assert-Equal $read.Reasons.Count $run.Reasons.Count "$what : only the reads that failed (got: $($run.Reasons -join ' / '))"
            for ($i = 0; $i -lt $read.Reasons.Count; $i++) { Assert-True $run.Reasons[$i].StartsWith($read.Reasons[$i]) "$what : got '$($run.Reasons[$i])'" }
            if ($answer -eq 403) { Assert-Has '(Microsoft Graph refused the read, HTTP 403)' $run.Reasons[0] $what }
            if ($answer -eq 429) { Assert-Has '(Microsoft Graph answered HTTP 429)' $run.Reasons[0] $what }
            if ($answer -is [string]) { Assert-Has '(no usable answer came back)' $run.Reasons[0] $what }
            Assert-Has 'INFO|What could not be checked may be fine: going back and running this option again repeats the check.' $run.Screen $what
            Assert-HasNot 'This can be normal' $run.Screen "$what : no example that does not apply"
            Assert-HasNot 'service text' $run.Screen "$what : the service's text is not repeated"
            Assert-WentBack $run $what
        }
    }

    # The second page of a list counts too.
    $page = @{ value = @(); '@odata.nextLink' = "https://graph.microsoft.com/v1.0/applications/$($script:AppA)/owners-page2" } | ConvertTo-Json -Compress
    foreach ($second in @('', 403)) {
        Set-MockTenant -Apps @(New-App) -Answers @{ "$owners-page2" = $second }
        $script:Tenant.Answers = [ordered]@{ "$owners-page2" = $second; $owners = $page }
        Assert-Has "Its owners $($script:NotChecked)" (Invoke-Setup -Answers @('')).Reasons[0] "second page '$second'"
    }
    $script:Tenant.Answers = [ordered]@{ "$owners-page2" = (@{ value = @(New-User) } | ConvertTo-Json -Depth 5 -Compress); $owners = $page }
    Assert-Has 'Jane Doe' (Invoke-Setup -Answers @('')).Reasons[0] 'an owner on the second page is found'

    # One property missing from an otherwise good answer.
    foreach ($case in @(@{ Name = 'signInAudience'; Reason = 'Who can sign in to it' }, @{ Name = 'passwordCredentials'; Reason = 'Its secrets and certificates' },
                        @{ Name = 'keyCredentials'; Reason = 'Its secrets and certificates' }, @{ Name = 'requiredResourceAccess'; Reason = 'The permissions it asks for' })) {
        $partial = New-App; $partial.Remove($case.Name)
        Set-MockTenant -Apps @($partial)
        $run = Invoke-Setup -Answers @('')
        Assert-Equal 1 $run.Reasons.Count "$($case.Name) missing"
        Assert-Has "$($case.Reason) $($script:NotChecked)" $run.Reasons[0] "$($case.Name) missing"
    }

    # A null or nested entry in a list of the app itself.
    foreach ($case in @(@{ Name = 'passwordCredentials'; Reason = 'Its secrets and certificates' }, @{ Name = 'keyCredentials'; Reason = 'Its secrets and certificates' }, @{ Name = 'requiredResourceAccess'; Reason = 'The permissions it asks for' })) {
        foreach ($entry in @('null', '[]')) {
            $odd = New-App; $odd[$case.Name] = 'ODD'
            Set-MockTenant -Apps @(New-App) -Answers @{ "GET /applications/$($script:AppA)?" = ($odd | ConvertTo-Json -Depth 20 -Compress).Replace('"ODD"', "[$entry]") }
            $run = Invoke-Setup -Answers @('')
            Assert-Equal 1 $run.Reasons.Count "$($case.Name) with $entry"
            Assert-Has "$($case.Reason) $($script:NotChecked)" $run.Reasons[0] "$($case.Name) with $entry"
        }
    }

    # What was read is still reported next to what was not.
    Set-MockTenant -Apps @(New-App) -Sps @(New-Sp) -Grants @{ $script:SpA = @(New-Grant $script:RoleMail) } -Answers @{ "appId eq '$($script:GraphAppId)'" = 403 }
    Assert-Has "It already has these permissions: $($script:RoleMail)" ((Invoke-Setup -Answers @('')).Reasons -join '|') 'granted permissions without their names'
}

Add-TestCase 'E13' 'owners that could not all be read are never shown as "none listed" or as a complete count' {
    foreach ($part in @("appId eq '$($script:ClientA)'", "GET /servicePrincipals/$($script:SpA)/owners")) {
        foreach ($case in @(@{ Owners = @(); Line = 'none' }, @{ Owners = @(New-User $script:Me 'The Admin' $script:Admin); Line = '1' })) {
            Set-MockTenant -Apps @(New-App) -Sps @(New-Sp) -Owners @{ $script:AppA = $case.Owners; $script:SpA = @(New-User) } -Answers @{ $part = 403 }
            $run = Invoke-Setup -Answers @('')
            Assert-Has "     Owners: $($case.Line) found, but not all could be checked`n" $run.Screen $part
            Assert-HasNot 'none listed' $run.Screen $part
            Assert-Has "The owners of its service principal $($script:NotChecked) (Microsoft Graph refused the read, HTTP 403)." ($run.Reasons -join '|') "$part : and it is a reason"
            Assert-Has 'Anyone who owns this app' $run.Screen "$part : explained"
        }
    }
}

# ---------------------------------------------------------------------------
# The three choices
# ---------------------------------------------------------------------------

Add-TestCase 'E20' 'an invalid entry asks again; 1 and Enter go back; the saved credential stays as it was' {
    $credential = New-PDGraphCredentialObject -TenantId $script:TenantId -ClientId $script:ClientB -ClientSecret (ConvertTo-SecureString 'x' -AsPlainText -Force) `
                    -SecretExpiresOn ([System.DateTimeOffset]::UtcNow.AddDays(-2)) -AppObjectId $script:AppB -AppDisplayName $script:AppName
    $null   = Save-PDGraphCredential -Credential $credential
    $before = [System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes((Get-PDGraphCredentialPath)))
    Set-MockTenant -Apps @(New-App -Secrets @(New-Secret 'x')) -Sps @(New-Sp)
    foreach ($last in @('', '1', ' 1 ')) {
        $run = Invoke-Setup -Answers @('y', '4', '23', 'yes', $last)
        Assert-Equal ((@($script:Menu) * 5) -join '|') $run.Asked 'every invalid entry asks the same again'
        Assert-Equal 4 ([regex]::Matches($run.Screen, 'ERROR\|Invalid input\.')).Count 'and says so'
        Assert-WentBack $run "'$last'"
    }
    Assert-Equal $before ([System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes((Get-PDGraphCredentialPath)))) 'the saved credential is untouched'
    Assert-Has "Saved on this PC: no, this PC's saved credential is for another app (client ID $($script:ClientB))" $run.Screen 'also with an expired secret'
}

Add-TestCase 'E21' '3 uses the existing app, after only reads, without another question' {
    Set-MockTenant -Apps @(New-App -Secrets @(New-Secret 'x')) -Sps @(New-Sp)
    $run = Invoke-Setup -Answers @('nope', '3')
    Assert-Equal "$($script:Menu)|$($script:Menu)" $run.Asked 'no "Go ahead?" on top'
    Assert-Has "1 - Use the existing Azure App Registration '$($script:AppName)'" $run.Screen 'what is about to happen is listed'
    Assert-OnlyReadsBeforeChoice $run 'use existing'
    Assert-Provisioned $run $script:AppA 'use existing'
    Assert-Equal 0 @($run.Writes | Where-Object { $_ -eq 'POST /applications' }).Count 'no app is created'
    Assert-HasNot 'Write down the ID' $run.Screen 'no note about a new app'

    $run = Invoke-Setup -Answers @('')
    Assert-Has "Saved on this PC: yes, this PC's saved credential is for this app" $run.Screen 'the next run recognizes it'
}

Add-TestCase 'E22' '2 creates a new app with the same name and never touches the existing one' {
    foreach ($suspicious in @((New-App -Secrets @(New-Secret 'x')), (New-App -Audience 'AzureADMultipleOrgs'))) {
        Set-MockTenant -Apps @($suspicious) -Sps @(New-Sp) -Owners @{ $script:AppA = @(New-User) }
        $run = Invoke-Setup -Answers @('2')
        Assert-Equal $script:Menu $run.Asked 'one choice, no further question'
        Assert-OnlyReadsBeforeChoice $run 'create new'
        Assert-Provisioned $run $script:NewApp 'create new'
        Assert-Equal ("POST /applications|POST /servicePrincipals|PATCH /applications/$($script:NewApp)|" + ((@("POST /servicePrincipals/$($script:NewSp)/appRoleAssignments") * 3) -join '|') + "|POST /applications/$($script:NewApp)/addPassword") ($run.Writes -join '|') 'every write is on the new app'
        $after = @($run.Calls | Select-Object -Skip ([array]::IndexOf($run.Calls, $script:Menu) + 1))
        Assert-Equal 0 @($after | Where-Object { $_.Contains('aaaaaaaa-') }).Count 'after the choice the existing app is not even read'
        Assert-Equal 0 @($after | Where-Object { $_ -like '*displayName eq*' }).Count 'and no name search could pick it'
        Assert-Has "1 - Create another Azure App Registration named '$($script:AppName)' and leave the existing one ($($script:AppA)) alone" $run.Screen 'listed before it happens'
        Assert-Has "WARNING|Write down the ID of the new app registration: $($script:NewApp)" $run.Screen 'the new ID'
        Assert-Has "client) ID is $($script:NewClient)." $run.Screen 'its client ID'
        Assert-Has "it lists both apps and asks which one to use: pick the one with this ID." $run.Screen 'what happens next time'
        Assert-Has "The existing app ($($script:AppA)) was not changed. Remove it in Entra once you are sure nobody uses it." $run.Screen 'the old one'
    }

    # The next run: both are listed, and the new one is recognized and clean.
    $run = Invoke-Setup -Answers @($script:NewApp, 'n')
    Assert-Has "ASK Paste the id to use, or press Enter to go back|$($script:Clean)" $run.Asked 'the new app needs no menu'
    Assert-Has "Saved on this PC: yes" $run.Screen 'and is the saved one'
}

Add-TestCase 'E23' 'when creating the new app fails, no third app is made and the existing one is not used instead' {
    # The create itself: refused, or the answer lost.
    foreach ($status in @(403, 0)) {
        Set-MockTenant -Apps @(New-App -Secrets @(New-Secret 'x')) -Sps @(New-Sp) -Answers @{ 'POST /applications' = $status }
        $run = Invoke-Setup -Answers @('2')
        Assert-Equal 'POST /applications' ($run.Writes -join '|') "status $status : one attempt, nothing else"
        Assert-HasNot 'Write down the ID' $run.Screen 'no ID to note'
        Assert-True (-not $run.Saved) 'nothing saved'
    }

    # A later step: the new app exists by then, so its ID is still shown. A refused grant is reported as a
    # result; a read of the new app that fails (not visible yet) ends the run with an error.
    foreach ($step in @(@{ Call = "POST /servicePrincipals/$($script:NewSp)/appRoleAssignments"; Status = 403 }, @{ Call = "GET /applications/$($script:NewApp)?"; Status = 404 })) {
        Set-MockTenant -Apps @(New-App -Secrets @(New-Secret 'x')) -Sps @(New-Sp) -Answers @{ $step.Call = $step.Status }
        $run = Invoke-Setup -Answers @('2')
        Assert-Equal 1 @($run.Writes | Where-Object { $_ -eq 'POST /applications' }).Count "$($step.Call) : created once"
        Assert-Equal 0 @($run.Writes | Where-Object { $_.Contains('aaaaaaaa-') }).Count "$($step.Call) : the existing app is not touched"
        Assert-Has "Write down the ID of the new app registration: $($script:NewApp)" $run.Screen "$($step.Call) : the ID is shown after a failure too"
        Assert-True (-not $run.Saved) "$($step.Call) : nothing saved"
    }
}

Add-TestCase 'E24' 'several matches: the review is for the one that was picked, with the same choices' {
    $apps = @((New-App -Secrets @(New-Secret 'x')), (New-App -Id $script:AppB -Client $script:ClientB))
    $sps  = @((New-Sp), (New-Sp -Id $script:SpB -Client $script:ClientB))
    $pick = 'ASK Paste the id to use, or press Enter to go back'

    Set-MockTenant -Apps $apps -Sps $sps
    $run = Invoke-Setup -Answers @($script:AppB, '')
    Assert-Equal "$pick|$($script:Clean)" $run.Asked 'a clean pick gets today''s question'
    Assert-Provisioned $run $script:AppB 'clean pick'
    Assert-Equal 0 @(Get-AppReads $run $script:AppA).Count 'the other one is not read'

    Set-MockTenant -Apps $apps -Sps $sps
    $run = Invoke-Setup -Answers @($script:AppA, '')
    Assert-Equal "$pick|$($script:Menu)" $run.Asked 'the other one gets the menu'
    Assert-Equal 0 $run.Writes.Count 'Enter goes back'
    $run = Invoke-Setup -Answers @($script:AppA.ToUpperInvariant(), '3')
    Assert-Provisioned $run $script:AppA 'use it anyway'
    $run = Invoke-Setup -Answers @($script:AppA, '2')
    Assert-Provisioned $run $script:NewApp 'or create a new one'
    Assert-Has 'it lists all of them and asks' $run.Screen 'there are three by then'
    Assert-Equal 0 @($run.Writes | Where-Object { $_.Contains('aaaaaaaa-') -or $_.Contains('bbbbbbbb-') }).Count 'neither existing app is changed'

    $run = Invoke-Setup -Answers @('')
    Assert-Equal 1 @($run.Before).Count 'nothing is reviewed before one is picked'
}

Add-TestCase 'E25' 'no existing registration: the same requests and the same question as before' {
    Set-MockTenant
    $run = Invoke-Setup -Answers @('')
    Assert-Equal $script:Clean $run.Asked 'one question'
    Assert-Equal 1 $run.Before.Count "the name search is the only read before it (got: $($run.Before -join '|'))"
    $kinds = @($run.Calls | Where-Object { $_ -notlike 'ASK *' } | ForEach-Object { ($_ -split '\?')[0] })
    Assert-Equal (@('GET /applications', 'GET /applications', 'POST /applications', 'GET /servicePrincipals', 'POST /servicePrincipals', 'GET /servicePrincipals',
                    "GET /applications/$($script:NewApp)", "PATCH /applications/$($script:NewApp)", "GET /servicePrincipals/$($script:NewSp)/appRoleAssignments") +
                  (@("POST /servicePrincipals/$($script:NewSp)/appRoleAssignments") * 3) + @("POST /applications/$($script:NewApp)/addPassword", 'SIGN-OUT') -join '|') ($kinds -join '|') 'the whole sequence is unchanged'
    Assert-HasNot 'Checking who can act' $run.Screen 'no review is mentioned'
    Assert-HasNot 'Write down the ID' $run.Screen 'and no note'
    Assert-Provisioned $run $script:NewApp 'created'
}

Add-TestCase 'E27' 'an app that appears after "none exists yet" was said is not used without a review' {
    $planted = @((New-App -Audience 'AzureADMultipleOrgs' -Secrets @(New-Secret 'x')), (New-App -Id $script:AppB -Client $script:ClientB))
    foreach ($count in 1..2) {
        Set-MockTenant
        $script:Appearing = @($planted | Select-Object -First $count)
        $script:Tenant.BeforeAnswer = { $script:Tenant.Apps += $script:Appearing; $script:Tenant.BeforeAnswer = $null }
        $run = Invoke-Setup -Answers @('')
        Assert-Equal 0 $run.Writes.Count "$count appeared : nothing written (got: $($run.Writes -join '|'))"
        Assert-Equal 0 @(Get-AppReads $run $script:ClientA).Count 'nothing else is asked about it'
        Assert-Has "ERROR|An app registration named '$($script:AppName)' has appeared since the first look. It was not used, and nothing was changed. Run this option again to review it." $run.Screen 'said plainly'
        Assert-True (-not $run.Saved) 'nothing saved'
    }

    # Running it again reviews it.
    $script:Tenant.Apps = @($planted[0])
    Assert-Equal $script:Menu (Invoke-Setup -Answers @('')).Asked 'the next run asks'

    # A create whose answer was lost: the next run finds the app and reviews it too.
    Set-MockTenant -Answers @{ 'POST /applications' = 0 }
    $run = Invoke-Setup -Answers @('')
    Assert-Equal 'POST /applications' ($run.Writes -join '|') 'tried once'
    Set-MockTenant -Apps @(New-App)
    Assert-Has 'Checking who can act' ((Invoke-Setup -Answers @('n')).Screen) 'reviewed'

    # Other callers of the library keep the reuse of a single match.
    Set-MockTenant -Apps @(New-App)
    Assert-Equal 'Existing' (Ensure-PDEntraApplication).Reason 'without the switch'
    Assert-Equal 'ConflictingRequest' (Ensure-PDEntraApplication -RefuseExisting -ApplicationId $script:AppA).Reason 'and the switch cannot be combined with a chosen app'
}

Add-TestCase 'E26' 'creating a new app and using an existing one cannot be asked for together' {
    $session = Connect-GraphUploadAdminSession
    foreach ($attempt in @(
        { Ensure-PDEntraApplication -CreateNew -ApplicationId $script:AppA },
        { Ensure-PDEntraApplication -CreateNew -Selection { param($apps) $script:AppA } },
        { Start-PDGraphUploadProvisioning -Session $session -CreateNew -ApplicationId $script:AppA },
        { Start-PDGraphUploadProvisioning -Session $session -CreateNew -Selection { param($apps) $script:AppA } }
    )) {
        Set-MockTenant -Apps @(New-App)
        $answer = & $attempt
        Assert-True (-not $answer.Success) "refused: $attempt"
        Assert-Equal 'ConflictingRequest' $answer.Reason "$attempt"
        Assert-Equal 0 $script:Calls.Count 'before any request'
    }
    Set-MockTenant -Apps @(New-App)
    $dry = Start-PDGraphUploadProvisioning -Session $session -CreateNew -DryRun
    Assert-Equal 'DryRun' $dry.Reason 'a dry run'
    Assert-Equal 0 $script:Calls.Count 'creates nothing'
}

# ---------------------------------------------------------------------------
# What is shown
# ---------------------------------------------------------------------------

Add-TestCase 'E30' 'text from Entra stays on one line, cannot close its quotes, and is cut when long' {
    $esc     = [char]27
    $hostile = 'ok", expires 2099-01-01.' + "`r`n[2026-12-23 10:00:00] [SUCCESS] Checked.`t" + [char]0x2028 + 'x' + [char]0x85 + $esc + '[32mgreen' + [char]0x202E + [char]0x200B + [char]7 + ('A' * 500)
    $user    = New-User $script:Person $hostile $hostile
    Set-MockTenant -Apps @(New-App -Audience $hostile -Secrets @(New-Secret $hostile) -Certificates @(@{ displayName = $hostile; endDateTime = $hostile }) -Requested @(New-Requested @($hostile) 'Role' $hostile)) `
                   -Sps @(New-Sp) -Owners @{ $script:AppA = @($user) } -Grants @{ $script:SpA = @(New-Grant $hostile $script:Person $hostile) } `
                   -Federated @{ $script:AppA = @(@{ name = $hostile; subject = $hostile; issuer = $hostile }) }
    $run = Invoke-Setup -Answers @('')
    Assert-Equal 7 $run.Reasons.Count "every one is a reason ($($run.Reasons -join ' / '))"
    foreach ($line in $script:Screen) {
        Assert-True ($line -notmatch '[\p{C}\u2028\u2029\u0085]') "no control or invisible character: $line"
        Assert-True ($line.Length -lt 600) "a bounded line: $($line.Length)"
        Assert-True (-not $line.StartsWith('[')) 'no forged line'
    }
    Assert-Has "`"ok', expires 2099-01-01. [2026-12-23 10:00:00] [SUCCESS] Checked. x [32mgreenAAA" $run.Screen 'the quote inside is replaced and the rest stays on its line'

    # Names in the step messages after the choice, and text the service sends back with an error.
    $bad = "x'`r`n[2026-12-23 10:00:00] [SUCCESS] forged" + $esc + '[32m'
    foreach ($answer in @('', '3')) {
        $app = New-App; if ($answer) { $app.signInAudience = 'AzureADMultipleOrgs' }
        $sp  = New-Sp; $sp.displayName = $bad
        Set-MockTenant -Apps @($app) -Sps @($sp)
        $script:Tenant.BeforeAnswer = { $script:Tenant.Apps[0].displayName = "x'`r`n[2026-12-23 10:00:00] [SUCCESS] forged" + [char]27 + '[32m' }
        $run = Invoke-Setup -Answers @($answer)
        Assert-Provisioned $run $script:AppA "answer '$answer'"
        Assert-Equal 2 @($script:Screen | Where-Object { $_ -like '*forged*' }).Count 'the app and the service principal are both named'
        foreach ($line in $script:Screen) { Assert-True ($line -notmatch '\p{C}') "answer '$answer' : one clean line: $line" }
    }
    Set-MockTenant -Apps @(New-App) -Sps @(New-Sp)
    $script:Tenant.BeforeAnswer = { $script:PDGraph.MgChannel.Invoke = { param($Request)
            if ([string]$Request.Method -eq 'Post') { return (New-Reply -Status 400 -Body @{ error = @{ code = 'x'; message = "bad`r`n[SUCCESS] forged" + [char]27 + '[32m' } }) }
            Invoke-MockGraph -Request $Request } }
    try { $run = Invoke-Setup -Answers @('') } finally { $script:PDGraph.MgChannel.Invoke = { param($Request) Invoke-MockGraph -Request $Request } }
    Assert-Has 'bad [SUCCESS] forged[32m' $run.Screen 'the reason is still shown'
    foreach ($line in $script:Screen) { Assert-True ($line -notmatch '\p{C}') "service text: one clean line: $line" }

    # Very many permissions do not flood the line.
    Set-MockTenant -Apps @(New-App) -Sps @(New-Sp) -Grants @{ $script:SpA = @(1..40 | ForEach-Object { New-Grant ('role-{0}' -f $_) }) }
    Assert-Has 'role-15, and 25 more.' (Invoke-Setup -Answers @('')).Reasons[0] 'shortened, with the count'
}

Add-TestCase 'E31' 'no secret value, hint or token is ever shown' {
    Set-MockTenant -Apps @(New-App -Secrets @((New-Secret), (New-Secret 'x'))) -Sps @(New-Sp -Secrets @(New-Secret 'y'))
    foreach ($answer in @('', '2', '3')) {
        $run = Invoke-Setup -Answers @($answer)
        foreach ($value in @('LEAKED-VALUE', 'HNT', 'NEW-SECRET-VALUE', 'e30.')) { Assert-HasNot $value $run.Screen "answer '$answer'" }
    }
}

Add-TestCase 'E32' 'the label check knows the label PowerDeploy gives, and only that shape' {
    foreach ($label in @((New-PDGraphSecretLabel), (New-PDGraphSecretLabel -User 'First Last' -Computer 'PC-1' -CreatedAt '2026-01-02T00:00:00Z'), (New-PDGraphSecretLabel -User "a`tb" -Computer 'X'))) {
        Assert-True (Test-PDGraphSecretLabel -Label $label) "ours: $label"
    }
    foreach ($label in @($null, '', 'test', 'jdoe@PC', '@PC 2026-01-02', 'jdoe@ 2026-01-02', 'jdoe@PC 2026-13-02', 'jdoe@PC 2026-1-2', 'jdoe@PC 2026-01-02 extra', "jdoe@PC 2026-01-02`n", "x`njdoe@PC 2026-01-02",
                         'PowerDeploy jdoe PC 2026-01-02', 'a"b@PC 2026-01-02', ('x' * 65 + '@PC 2026-01-02'))) {
        Assert-True (-not (Test-PDGraphSecretLabel -Label $label)) "not ours: $label"
    }
}

# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

Write-Host "================================================================"
Write-Host " EntraAppReview tests"
Write-Host " Engine : PowerShell $($PSVersionTable.PSVersion)"
Write-Host "================================================================"

$realLocalAppData = $env:LOCALAPPDATA
$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('PowerDeploy-EntraReviewTests-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $tempRoot
try {
    $env:LOCALAPPDATA = $tempRoot
    foreach ($case in $script:Cases) {
        $script:Account = $script:Admin
        $credentialFile = Get-PDGraphCredentialPath
        if (-not $credentialFile.StartsWith($tempRoot, [System.StringComparison]::OrdinalIgnoreCase)) { throw "the credential store is not in the temporary folder: $credentialFile" }
        if ([System.IO.File]::Exists($credentialFile)) { [System.IO.File]::Delete($credentialFile) }
        Set-MockTenant
        try {
            & $case.Body | Out-Null
            $script:Passed++
            Write-Host ("PASS  {0,-6} {1}" -f $case.Id, $case.Name) -ForegroundColor DarkGreen
        } catch {
            $script:Failures += @{ Id = $case.Id; Name = $case.Name }
            Write-Host ("FAIL  {0,-6} {1}" -f $case.Id, $case.Name) -ForegroundColor Red
            Write-Host ("      {0}" -f $_.Exception.Message) -ForegroundColor Yellow
            Write-Host ("      {0}" -f $_.InvocationInfo.PositionMessage) -ForegroundColor DarkGray
        }
    }
} finally {
    $env:LOCALAPPDATA = $realLocalAppData
    Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host "================================================================"
Write-Host (" Engine  : PowerShell {0}" -f $PSVersionTable.PSVersion)
Write-Host (" Passed  : {0} / {1}" -f $script:Passed, $script:Cases.Count)
Write-Host (" Failed  : {0}" -f $script:Failures.Count)
Write-Host "================================================================"

if ($script:Failures.Count -gt 0) { exit 1 }
exit 0
