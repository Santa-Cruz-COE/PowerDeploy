<#

.SYNOPSIS
    Behavioural tests for the ESP keep-awake Intune Platform Script: the template
    (Templates\EspKeepAwake-PlatformScript_TEMPLATE.ps1), the restore script it writes, and the
    generator (Generate_Install-Command.ps1 EspKeepAwakePlatformScript).

.DESCRIPTION
    Same dependency-free harness as Tests\OrgRegistryPlatformScript.Tests.ps1 (not Pester).

        powershell -NoProfile -ExecutionPolicy Bypass -File Tests\EspKeepAwakePlatformScript.Tests.ps1
        pwsh       -NoProfile -ExecutionPolicy Bypass -File Tests\EspKeepAwakePlatformScript.Tests.ps1

    Exit code 0 = every case that ran passed. A SKIPPED case is reported as skipped, never as passed.

    NOTHING ON THIS DEVICE IS CHANGED. The template's functions are loaded from its own AST and every
    function that touches the device is replaced by a fake before any flow runs:
      - powercfg.exe: a fake power plan store (Invoke-PDPowerCfg). The real powercfg path is
        pointed at a file that does not exist, as a second guard.
      - Scheduled tasks: fake Get / Register / Unregister. The task DEFINITION is built for real
        (New-ScheduledTask objects) and inspected, never registered.
      - Registry (Enrollments\FirstSync), CIM (signed-in user), clock, elevation: fakes.
      - Power policy registry values and System log power events (logging only): fakes. P11 runs
        the shipped readers once against this device, read only (registry reads, Get-WinEvent).
      - The work folder is a fresh folder under %TEMP%, never C:\Program Files\PowerDeploy-EspKeepAwake.
    The scripts run as child processes (template, generated script, restore script) are run only
    when this session is NOT elevated: they stop at their elevation check (exit 1) before changing
    anything. Elevated, those cases are SKIPPED.

    The only elevated-only case (E1) creates and locks down a folder under %TEMP% with the real
    work-folder function; not elevated it is SKIPPED.

    The generator writes its usual log under <repo parent>\Logs\Generator_Logs.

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
$script:Skipped  = @()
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

function Skip-TestCase {
    param([string]$Reason)
    throw "PDTEST-SKIP: $Reason"
}

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

$repoRoot      = Split-Path $PSScriptRoot -Parent
$generatorPath = Join-Path $repoRoot 'Other_Tools\Generate_Install-Command.ps1'
$helpersPath   = Join-Path $repoRoot 'Other_Tools\OrgRegistry-Intune_Helpers.ps1'
$templatePath  = Join-Path $repoRoot 'Templates\EspKeepAwake-PlatformScript_TEMPLATE.ps1'
$templateRel   = 'Templates/EspKeepAwake-PlatformScript_TEMPLATE.ps1'

foreach ($path in @($generatorPath, $helpersPath, $templatePath)) {
    if (-not (Test-Path -LiteralPath $path)) { Write-Host "FATAL: $path not found"; exit 2 }
}

$script:TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('PowerDeploy-EspKeepAwakeTests-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $script:TempRoot -Force | Out-Null

$script:IsElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

$script:WinPS64 = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
if (-not [Environment]::Is64BitProcess) { $script:WinPS64 = "$env:SystemRoot\Sysnative\WindowsPowerShell\v1.0\powershell.exe" }

Write-Host "================================================================"
Write-Host " EspKeepAwakePlatformScript tests"
Write-Host " Engine   : PowerShell $($PSVersionTable.PSVersion)"
Write-Host " Elevated : $script:IsElevated"
Write-Host " Temp     : $script:TempRoot"
Write-Host "================================================================"
Write-Host ""

$script:Balanced = '381b4222-f694-41f0-9685-ff5bb260df2e'
$script:Temp     = '9d1f3c5e-7a2b-4e6d-8c0f-1b3a5d7e9f20'
$script:Custom   = 'c0ffee00-1111-4222-8333-444455556666'

# ---------------------------------------------------------------------------
# Template functions (from the template's own AST: the tests exercise the shipped code)
# ---------------------------------------------------------------------------

$script:TemplateTokens = $null
$script:TemplateParseErrors = $null
$script:TemplateAst = [System.Management.Automation.Language.Parser]::ParseFile($templatePath, [ref]$script:TemplateTokens, [ref]$script:TemplateParseErrors)
if (@($script:TemplateParseErrors).Count -gt 0) { Write-Host "FATAL: the template does not parse"; exit 2 }
$script:TemplateFunctions = @($script:TemplateAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true))
foreach ($def in $script:TemplateFunctions) { . ([scriptblock]::Create($def.Extent.Text)) }
$script:TemplateFunctionNames = @($script:TemplateFunctions | ForEach-Object { $_.Name })

# Real constants, then every path that could reach the device is pointed into %TEMP%.
function Reset-PDTestConstants {
    Initialize-PDEspConstants
    $script:PDWorkFolder   = Join-Path $script:TempRoot ('work-' + [guid]::NewGuid().ToString('N'))
    $script:PDPowerCfgPath = Join-Path $script:TempRoot 'no-such-powercfg.exe'
    # Unstamped (no log file) unless a case stamps a temp working directory. Never C:\ProgramData.
    $script:PDWorkingDirectory = ''
    $script:PDLogWritable = $false
    $script:PDLogPath = $null
}
Reset-PDTestConstants
$script:RealConstants = & {
    Initialize-PDEspConstants
    [pscustomobject]@{ WorkFolder = $script:PDWorkFolder; PowerCfg = $script:PDPowerCfgPath; PowerShell = $script:PDPowerShellPath; Settings = $script:PDKeepAwakeSettings }
}
Reset-PDTestConstants

# Captured BEFORE any fake replaces a function: the restore script text exactly as shipped, and the
# real logging function.
$script:RestoreText = Get-PDRestoreScriptText
# The same, with a temp working directory baked in (so the restore script logs there).
$script:RestoreWorkingDirectory = Join-Path $script:TempRoot 'restore-wd'
$script:PDWorkingDirectory = $script:RestoreWorkingDirectory
$script:RestoreTextWithLog = Get-PDRestoreScriptText
$script:PDWorkingDirectory = ''
$script:RealWriteLog = (Get-Command Write-Log -CommandType Function).ScriptBlock

# ---------------------------------------------------------------------------
# Fakes (replace the seams; defined after the capture above)
# ---------------------------------------------------------------------------

$script:LogLines = @()
function Write-Log { param([string]$Message, [string]$Level = 'INFO') $script:LogLines += "[$Level] $Message" }

function New-PDFakeDevice {
    param([string]$Active = $script:Balanced, [string[]]$Extra = @())
    $schemes = New-Object System.Collections.Specialized.OrderedDictionary
    $schemes[$script:Balanced] = 'Balanced'
    foreach ($g in $Extra) { $schemes[$g] = 'Custom plan' }
    $script:Fake = @{
        Schemes       = $schemes
        Active        = $Active
        ActivePrefix  = 'Power Scheme GUID:'
        Values        = @{}
        Calls         = New-Object System.Collections.Generic.List[string]
        FailOn        = @()
        StuckActive   = $false
        Task          = $null
        RegisterFails = $false
        RegisterStoresBad = $false
        UnregisterFails = $false
        TaskLookupUnknown = $false
        FirstSync     = @()
        UserName      = ''
        Now           = [DateTime]::SpecifyKind([datetime]'2026-12-11T12:00:00', [DateTimeKind]::Utc)
        Elevated      = $true
        FolderFails   = $false
        FolderSecure  = $null
        Policy        = (New-PDFakePolicy)
        PolicyThrows  = $false
        Events        = New-Object System.Collections.Generic.List[object]
        EventsThrow   = $false
        EventQueries  = New-Object System.Collections.Generic.List[string]
    }
    $script:LogLines = @()
    Reset-PDTestConstants
    $script:PDStamped          = $true
    $script:PDKeepAwakeHours   = 8
    $script:PDMaxDays          = 30
    $script:PDDeployModeSafe   = 'PUBLIC-TESTING'
    $script:PDSourceCommitSafe = 'abc1234'
    $script:PDDeployMode       = 'PUBLIC-TESTING'
    $script:PDSourceCommit     = 'abc1234'
}

function Invoke-PDPowerCfg {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)
    $f = $script:Fake
    $line = $Arguments -join ' '
    $f.Calls.Add($line)
    $fail = [pscustomobject]@{ ExitCode = 1; Output = @('Fake failure') }
    foreach ($pattern in @($f.FailOn)) { if ($line -like $pattern) { return $fail } }
    switch ($Arguments[0]) {
        '/getactivescheme' {
            return [pscustomobject]@{ ExitCode = 0; Output = @("$($f.ActivePrefix) $($f.Active)  ($($f.Schemes[$f.Active]))") }
        }
        '/list' {
            $out = @('', 'Existing Power Schemes (* Active)', '-----------------------------------')
            foreach ($k in @($f.Schemes.Keys)) {
                $mark = ''
                if ($k -eq $f.Active) { $mark = ' *' }
                $out += "Power Scheme GUID: $k  ($($f.Schemes[$k]))$mark"
            }
            return [pscustomobject]@{ ExitCode = 0; Output = $out }
        }
        '/duplicatescheme' {
            if (-not $f.Schemes.Contains($Arguments[1])) { return $fail }
            if ($f.Schemes.Contains($Arguments[2])) { return $fail }
            $f.Schemes[$Arguments[2]] = 'Copy'
            return [pscustomobject]@{ ExitCode = 0; Output = @("Power Scheme GUID: $($Arguments[2])  (Copy)") }
        }
        '/changename' {
            if (-not $f.Schemes.Contains($Arguments[1])) { return $fail }
            $f.Schemes[$Arguments[1]] = $Arguments[2]
            return [pscustomobject]@{ ExitCode = 0; Output = @() }
        }
        { ($_ -eq '/setacvalueindex') -or ($_ -eq '/setdcvalueindex') } {
            if (-not $f.Schemes.Contains($Arguments[1])) { return $fail }
            $f.Values["$($Arguments[0])|$($Arguments[1])|$($Arguments[2])|$($Arguments[3])"] = $Arguments[4]
            return [pscustomobject]@{ ExitCode = 0; Output = @() }
        }
        '/setactive' {
            if (-not $f.Schemes.Contains($Arguments[1])) { return $fail }
            if (-not $f.StuckActive) { $f.Active = $Arguments[1] }
            return [pscustomobject]@{ ExitCode = 0; Output = @() }
        }
        '/delete' {
            if ($Arguments[1] -eq $f.Active) { return $fail }
            if (-not $f.Schemes.Contains($Arguments[1])) { return $fail }
            $f.Schemes.Remove($Arguments[1])
            return [pscustomobject]@{ ExitCode = 0; Output = @() }
        }
    }
    return $fail
}

function Test-PDIsElevated { return [bool]$script:Fake.Elevated }
function Get-PDUtcNow { return $script:Fake.Now }
function Get-PDFirstSyncInfo { return @($script:Fake.FirstSync) }
function Get-PDInteractiveUserName { return [string]$script:Fake.UserName }

# Power policy registry seam: a fake snapshot (no policy unless a case sets one).
function New-PDFakePolicy {
    param([hashtable]$Values = @{}, [object]$ActiveScheme = $null, [string[]]$Mdm = @(), [object]$Inactivity = $null, [bool]$InactivityMdm = $false)
    $settings = @{}
    foreach ($k in $Values.Keys) { $settings[$k] = $Values[$k] }
    return [pscustomobject]@{ Settings = $settings; ActiveScheme = $ActiveScheme; MdmPolicies = @($Mdm); InactivitySeconds = $Inactivity; InactivityMdm = $InactivityMdm }
}
function Get-PDPowerPolicySnapshot {
    if ($script:Fake.PolicyThrows) { throw (New-Object System.UnauthorizedAccessException 'fake policy read failure') }
    return $script:Fake.Policy
}

# System log seam: fake records, filtered like the shipped XPath query (provider, Id,
# AfterUtc < UTC time <= UntilUtc), in log order (oldest first), at most $script:PDPowerEventMax.
function Get-PDPowerEventRecords {
    param([Parameter(Mandatory = $true)][string]$ProviderName, [Parameter(Mandatory = $true)][int[]]$Id, [Parameter(Mandatory = $true)][datetime]$AfterUtc, [Parameter(Mandatory = $true)][datetime]$UntilUtc)
    $script:Fake.EventQueries.Add("$ProviderName|$(ConvertTo-PDIsoUtc -Date $AfterUtc)")
    if ($script:Fake.EventsThrow) { throw (New-Object System.InvalidOperationException 'fake event log failure') }
    $matched = @($script:Fake.Events | Where-Object { ($_.ProviderName -eq $ProviderName) -and ($Id -contains $_.Id) -and ($_.TimeCreated.ToUniversalTime() -gt $AfterUtc) -and ($_.TimeCreated.ToUniversalTime() -le $UntilUtc) } | Sort-Object -Property RecordId)
    return @($matched | Select-Object -First $script:PDPowerEventMax)
}

$script:FakeRecordId = 1000
# A record shaped like Get-WinEvent output: ProviderName, Id, TimeCreated (local), RecordId, Message,
# ToXml(). -Message '' = no message text (the reason code then comes from the event data).
function New-PDFakeEvent {
    param([Parameter(Mandatory = $true)][int]$Id, [Parameter(Mandatory = $true)][datetime]$AtUtc, [string]$Reason = 'Idle Timeout', [string]$Provider = 'Microsoft-Windows-Kernel-Power', [string]$Message = '<english>', [int]$ReasonCode = 12)
    if ($Message -eq '<english>') {
        switch ($Id) {
            506 { $Message = "The system is entering Modern Standby `r`n`r`nReason: $Reason." }
            507 { $Message = "The system is exiting Modern Standby `r`n`r`nReason: $Reason." }
            42  { $Message = "The system is entering sleep.`r`n`r`nSleep Reason: $Reason" }
            1   { $Message = "The system has returned from a low power state.`r`n`r`nSleep Time: $([char]0x200E)2026$([char]0x200E)-12-11T12:00:00Z`r`nWake Time: 2026-12-11T12:05:00Z`r`n`r`nWake Source: $Reason" }
        }
    }
    $script:FakeRecordId++
    $record = [pscustomobject]@{
        ProviderName = $Provider
        Id           = $Id
        TimeCreated  = ([DateTime]::SpecifyKind($AtUtc, [DateTimeKind]::Utc)).ToLocalTime()
        RecordId     = [long]$script:FakeRecordId
        Message      = $Message
        ReasonCode   = $ReasonCode
    }
    $record | Add-Member -MemberType ScriptMethod -Name ToXml -Value { "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventData><Data Name='Reason'>$($this.ReasonCode)</Data></EventData></Event>" }
    return $record
}
function Add-PDFakeEvent {
    param([Parameter(Mandatory = $true)][int]$Id, [Parameter(Mandatory = $true)][datetime]$AtUtc, [string]$Reason = 'Idle Timeout', [string]$Provider = 'Microsoft-Windows-Kernel-Power')
    $script:Fake.Events.Add((New-PDFakeEvent -Id $Id -AtUtc $AtUtc -Reason $Reason -Provider $Provider))
}
# The tri-state lookup seam (the real Get-PDRestoreTask / Get-PDRestoreTaskState sit on top of it).
function Get-PDRestoreTaskLookup {
    if ($script:Fake.TaskLookupUnknown) { return [pscustomobject]@{ State = 'Unknown'; Task = $null } }
    if ($null -ne $script:Fake.Task) { return [pscustomobject]@{ State = 'Present'; Task = $script:Fake.Task } }
    return [pscustomobject]@{ State = 'Absent'; Task = $null }
}
function Register-PDRestoreTask {
    param([Parameter(Mandatory = $true)][object]$Task)
    $script:Fake.Calls.Add('#register')
    if ($script:Fake.RegisterFails) { return $false }
    $script:Fake.Task = $Task
    if ($script:Fake.RegisterStoresBad) { $script:Fake.Task = 'not the expected task' }
    return $true
}
function Unregister-PDRestoreTask {
    $script:Fake.Calls.Add('#unregister')
    if ($script:Fake.UnregisterFails) { return $false }
    $script:Fake.Task = $null
    return $true
}

# Guard: the fakes only ever touch folders under the test temp root.
function Assert-PDTestPath {
    param([string]$Path)
    if (-not ([string]$Path).StartsWith($script:TempRoot, [System.StringComparison]::OrdinalIgnoreCase)) { throw "SAFETY: test tried to use $Path" }
}

function Initialize-PDSecureWorkFolder {
    Assert-PDTestPath $script:PDWorkFolder
    $script:Fake.Calls.Add('#folder')
    if ($script:Fake.FolderFails) { return $false }
    Remove-PDPathNoFollow -Path $script:PDWorkFolder
    [void][System.IO.Directory]::CreateDirectory($script:PDWorkFolder)
    return $true
}
function Test-PDWorkFolderSecure {
    Assert-PDTestPath $script:PDWorkFolder
    if ($null -ne $script:Fake.FolderSecure) { return [bool]$script:Fake.FolderSecure }
    $item = Get-PDFileSystemInfo -Path $script:PDWorkFolder
    return (($null -ne $item) -and ($item -is [System.IO.DirectoryInfo]) -and (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0))
}
function Test-PDWorkFileSecure { param([string]$Path) Assert-PDTestPath $Path; return (Test-Path -LiteralPath $Path -PathType Leaf) }

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

function New-PDFirstSync {
    param([object]$Skip = 0, [object]$DeviceDone = 1, [object[]]$Users = @())
    return [pscustomobject]@{ EnrollmentId = 'E1'; IsSyncDone = $DeviceDone; SkipUserStatusPage = $Skip; Users = @($Users) }
}
function New-PDFirstSyncUser { param([object]$Done) return [pscustomobject]@{ Sid = 'S-1-12-1-111-222-333-444'; IsSyncDone = $Done } }

function Get-PDWriteCalls {
    return @($script:Fake.Calls | Where-Object { $_ -match '^/(duplicatescheme|changename|setacvalueindex|setdcvalueindex|setactive|delete)\b' -or $_ -like '#*' })
}

function Read-PDTestState {
    $path = Join-Path $script:PDWorkFolder 'state.json'
    return ([System.IO.File]::ReadAllText($path) | ConvertFrom-Json)
}

# Applies with the fakes (in Autopilot account setup) and checks it worked.
function Invoke-PDTestApply {
    param([switch]$Force)
    if ($script:Fake.FirstSync.Count -eq 0 -and -not $Force) { $script:Fake.FirstSync = @(New-PDFirstSync) }
    $code = Invoke-PDEspApply -Force:$Force
    Assert-True ($code -is [int]) "apply returns one int (got $(@($code).Count) item(s))"
    return $code
}

function Assert-PDDeviceRestored {
    param([string]$ExpectedActive, [string]$Why)
    Assert-Equal $ExpectedActive $script:Fake.Active "$Why : active plan"
    Assert-True (-not $script:Fake.Schemes.Contains($script:Temp)) "$Why : temporary plan deleted"
    Assert-True ($null -eq $script:Fake.Task) "$Why : task removed"
    Assert-True (-not (Test-Path -LiteralPath $script:PDWorkFolder)) "$Why : work folder removed"
}

# The invariant: while the task exists (or may exist), its folder, restore script and state stay.
function Assert-PDTaskAndFolderKept {
    param([string]$Why)
    Assert-True (($null -ne $script:Fake.Task) -or $script:Fake.TaskLookupUnknown) "$Why : task kept"
    Assert-True (Test-Path -LiteralPath (Join-Path $script:PDWorkFolder 'Restore-EspKeepAwake.ps1') -PathType Leaf) "$Why : restore script kept"
    Assert-True (Test-Path -LiteralPath (Join-Path $script:PDWorkFolder 'state.json') -PathType Leaf) "$Why : state.json kept"
}

function Invoke-PDGenerator {
    param(
        [Parameter(Mandatory = $true)][hashtable]$FunctionParams,
        [string]$WorkingDirectory = (Join-Path $script:TempRoot 'wd')
    )
    $ErrorActionPreference = 'Continue'
    $outDir = Join-Path $script:TempRoot ('out-' + [guid]::NewGuid().ToString('N'))
    $params = @{} + $FunctionParams
    if (-not $params.ContainsKey('OutputDirectory')) { $params['OutputDirectory'] = $outDir }
    $global:LASTEXITCODE = 0
    $all = @(& $generatorPath -DesiredFunction 'EspKeepAwakePlatformScript' -RepoURL 'github.com/example/none' -RepoNickName 'PowerDeploy-Repo' -RepoBranch 'dev' -TargetWorkingDirectory $WorkingDirectory -FunctionParams $params *>&1)
    $exit = $global:LASTEXITCODE
    $result = $all | Where-Object { $_ -is [hashtable] } | Select-Object -Last 1
    $text = @($all | Where-Object { $_ -isnot [hashtable] } | ForEach-Object { [string]$_ })
    return @{ Exit = $exit; Result = $result; Text = $text; OutDir = $params['OutputDirectory'] }
}

function Get-PDStampBlock {
    param([Parameter(Mandatory = $true)][string]$Content)
    $begin = $Content.IndexOf('#__PD_STAMP_BEGIN__', [System.StringComparison]::Ordinal)
    $end   = $Content.IndexOf('#__PD_STAMP_END__', [System.StringComparison]::Ordinal)
    if (($begin -lt 0) -or ($end -le $begin)) { throw 'stamp markers not found' }
    return $Content.Substring($begin, $end - $begin)
}

$script:Generated = @{}

# ---------------------------------------------------------------------------
# Static checks
# ---------------------------------------------------------------------------

Add-TestCase 'S1' 'template: parses, ASCII, CRLF, markers once, no encoded commands, no lid / critical battery setting' {
    Assert-Equal 0 @($script:TemplateParseErrors).Count 'parse errors'
    $bytes = [System.IO.File]::ReadAllBytes($templatePath)
    Assert-True (-not (($bytes[0] -eq 0xEF) -and ($bytes[1] -eq 0xBB))) 'no BOM in the template'
    Assert-Equal 0 @($bytes | Where-Object { $_ -gt 127 }).Count 'ASCII only'
    $text = [System.IO.File]::ReadAllText($templatePath)
    Assert-True ($text.Contains("`r`n") -and -not ($text -match '(?<!\r)\n')) 'CRLF line endings'
    foreach ($token in @('#__PD_STAMP_HEADER__', '#__PD_STAMP_BEGIN__', '#__PD_STAMP_END__')) {
        Assert-Equal 1 ([regex]::Matches($text, [regex]::Escape($token))).Count "$token exactly once"
    }
    Assert-True ($text -notmatch '(?i)encodedcommand|-enc\b|FromBase64String|ToBase64String') 'no encoded PowerShell anywhere'
    foreach ($forbidden in @('LIDACTION', '5ca83367-6e45-459f-a27b-476b1d01c936', 'BATACTIONCRIT', '637ea02f-bbcb-4015-8e2c-a1c7b9c0b546', 'BATLEVELCRIT', '9a66d8d7-4ff7-4ef9-b5a2-5a326ca2a469')) {
        Assert-True ($text -notmatch [regex]::Escape($forbidden)) "$forbidden is not referenced"
    }
    # Only Invoke-PDPowerCfg runs powercfg; nothing else invokes a native program by variable.
    $invokes = @($script:TemplateAst.FindAll({ param($n) ($n -is [System.Management.Automation.Language.CommandAst]) -and ($n.InvocationOperator -eq [System.Management.Automation.Language.TokenKind]::Ampersand) }, $true))
    Assert-Equal 1 $invokes.Count 'one & invocation'
    Assert-Like '*$script:PDPowerCfgPath*' $invokes[0].Extent.Text 'it runs powercfg by absolute path'
    $fn = $invokes[0].Parent
    while ($fn -and -not ($fn -is [System.Management.Automation.Language.FunctionDefinitionAst])) { $fn = $fn.Parent }
    Assert-Equal 'Invoke-PDPowerCfg' $fn.Name 'inside Invoke-PDPowerCfg'
}

Add-TestCase 'S2' 'constants: verified power setting GUIDs, paths, names' {
    $c = $script:RealConstants
    Assert-Equal 4 @($c.Settings).Count 'four settings'
    $expected = @(
        @('Display off',              '7516b95f-f776-4464-8c53-06167f40cc99', '3c0bc021-c8a8-4e07-a973-6b14cbcb2b7e', $false),
        @('Console lock display off', '7516b95f-f776-4464-8c53-06167f40cc99', '8ec4b3a5-6868-48c2-be75-4f3044be88a7', $true),
        @('Sleep',                    '238c9fa8-0aad-41ed-83f4-97be242c8f20', '29f6c1db-86da-48c5-9fdb-f2b67b1f44da', $false),
        @('Hibernate',                '238c9fa8-0aad-41ed-83f4-97be242c8f20', '9d7815a6-7ee4-497e-8888-515a05f02364', $false)
    )
    for ($i = 0; $i -lt 4; $i++) {
        Assert-Equal $expected[$i][0] $c.Settings[$i].Name "setting $i name"
        Assert-Equal $expected[$i][1] $c.Settings[$i].Subgroup "setting $i subgroup"
        Assert-Equal $expected[$i][2] $c.Settings[$i].Setting "setting $i GUID"
        Assert-Equal $expected[$i][3] $c.Settings[$i].Optional "setting $i optional"
    }
    # Work folder under the native Program Files (standard users cannot create folders there).
    $nativeProgramFiles = $env:ProgramW6432
    if ([string]::IsNullOrWhiteSpace($nativeProgramFiles)) { $nativeProgramFiles = [Environment]::GetFolderPath('ProgramFiles') }
    Assert-Equal ([System.IO.Path]::Combine($nativeProgramFiles, 'PowerDeploy-EspKeepAwake')) $c.WorkFolder 'work folder under Program Files'
    Assert-True ($c.WorkFolder -notlike '*ProgramData*') 'not under ProgramData'
    Assert-True ($c.WorkFolder -notlike '*(x86)*') 'the native Program Files, not (x86)'
    Assert-Equal "$env:SystemRoot\System32\powercfg.exe" $c.PowerCfg 'absolute powercfg path'
    Assert-Equal "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" $c.PowerShell 'Windows PowerShell path'

    Reset-PDTestConstants
    Assert-Equal '9d1f3c5e-7a2b-4e6d-8c0f-1b3a5d7e9f20' $script:PDTempSchemeGuid 'temp GUID'
    Assert-Equal 'PowerDeploy ESP Keep-Awake' $script:PDTempSchemeName 'temp name'
    Assert-Equal '\PowerDeploy\' $script:PDTaskPath 'task path'
    Assert-Equal 'ESP Keep-Awake Restore' $script:PDTaskName 'task name'
    Assert-Equal 'Restore-EspKeepAwake.ps1' $script:PDRestoreScriptName 'restore script name'
    Assert-Equal 'state.json' $script:PDStateFileName 'state file name'

}

Add-TestCase 'S3' 'public voice: no first person in any logged text' {
    $calls = @($script:TemplateAst.FindAll({ param($n) ($n -is [System.Management.Automation.Language.CommandAst]) -and (@('Write-Log', 'Write-Host') -contains $n.GetCommandName()) }, $true))
    Assert-True ($calls.Count -gt 40) 'found the logging calls'
    foreach ($call in $calls) {
        foreach ($s in @($call.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true))) {
            $value = [string]$s.Value
            Assert-True (-not ($value -cmatch '\bI\b')) ("line {0}: first person 'I'" -f $s.Extent.StartLineNumber)
            Assert-True (-not ($value -match '\b(we|our|us)\b')) ("line {0}: first person plural" -f $s.Extent.StartLineNumber)
        }
    }
}

# ---------------------------------------------------------------------------
# Restore script text
# ---------------------------------------------------------------------------

Add-TestCase 'RT1' 'restore script: parses, self-contained, only restore functions, values baked in, no encoded command' {
    $text = $script:RestoreText
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tokens, [ref]$errors)
    Assert-Equal 0 @($errors).Count 'parses'
    Assert-True ($ast.ParamBlock -and @($ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'Force' }).Count -eq 1) 'has a -Force switch'
    Assert-True ($text -notmatch '(?i)encodedcommand|FromBase64String') 'no encoded command'
    Assert-True ($text -notmatch '(?<!\r)\n') 'CRLF'
    Assert-Equal 0 @([System.Text.Encoding]::UTF8.GetBytes($text) | Where-Object { $_ -gt 127 }).Count 'ASCII'
    $defined = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object { $_.Name })
    foreach ($name in $defined) { Assert-True ($script:TemplateFunctionNames -ccontains $name) "$name comes from the template" }
    # Every template function it calls is defined in it.
    $called = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ } | Select-Object -Unique)
    foreach ($name in $called) {
        if ($script:TemplateFunctionNames -ccontains $name) { Assert-True ($defined -ccontains $name) "$name is called but not defined in the restore script" }
    }
    foreach ($applyOnly in @('Invoke-PDEspApply', 'Set-PDKeepAwakeScheme', 'Register-PDRestoreTask', 'New-PDRestoreTaskDefinition', 'Initialize-PDSecureWorkFolder', 'Invoke-PDEspKeepAwakeMain', 'Get-PDRestoreScriptText')) {
        Assert-True ($defined -cnotcontains $applyOnly) "$applyOnly is not in the restore script"
    }
    foreach ($baked in @('9d1f3c5e-7a2b-4e6d-8c0f-1b3a5d7e9f20', '381b4222-f694-41f0-9685-ff5bb260df2e', "'ESP Keep-Awake Restore'", "'\PowerDeploy\'", "'PowerDeploy-EspKeepAwake'", "'state.json'", "`$PDWorkingDirectory = ''", 'Initialize-PDLog -Mode Restore')) {
        Assert-True ($text.Contains($baked)) "$baked is baked in"
    }
    Assert-True ($text.TrimEnd().EndsWith('exit $PDRestoreExitCode')) 'ends with the exit code'
    # It is the shipped code, not a fake.
    Assert-True ($text -notmatch 'Fake') 'no test fake leaked into the restore text'
}

Add-TestCase 'RT2' 'restore script as a file under Windows PowerShell 5.1, not elevated: refuses, exit 1, appends to the daily log' {
    if ($script:IsElevated) { Skip-TestCase 'elevated session: the restore script would act on this device' }
    $path = Join-Path $script:TempRoot 'Restore-EspKeepAwake.ps1'
    [System.IO.File]::WriteAllText($path, $script:RestoreTextWithLog, (New-Object System.Text.UTF8Encoding($true)))
    $logDir = Join-Path $script:RestoreWorkingDirectory 'Logs\Config_Logs'
    $days = @()
    for ($run = 1; $run -le 2; $run++) {
        $days += (Get-Date -Format 'yyyyMMdd')
        $out = @(& $script:WinPS64 -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $path 2>&1 | ForEach-Object { [string]$_ })
        Assert-Equal 1 $LASTEXITCODE ("run $run exit code: " + ($out -join ' | '))
        Assert-True (@($out | Where-Object { $_ -like '*Administrator rights (or SYSTEM) are required*' }).Count -eq 1) ("run $run message: " + ($out -join ' | '))
        Assert-True (@($out | Where-Object { $_ -like '*Log file: *PowerDeploy-EspKeepAwake_Restore._Log_*' }).Count -eq 1) "run $run names its log file"
    }
    $files = @(Get-ChildItem -LiteralPath $logDir -File)
    foreach ($f in $files) { Assert-True ($f.Name -cmatch '^PowerDeploy-EspKeepAwake_Restore\._Log_\d{8}\.log$') "daily restore log name: $($f.Name)" }
    if ($days[0] -eq $days[1]) {
        Assert-Equal 1 $files.Count 'both runs share one file per day'
        Assert-Equal "PowerDeploy-EspKeepAwake_Restore._Log_$($days[0]).log" $files[0].Name 'named for the day'
        $text = [System.IO.File]::ReadAllText($files[0].FullName)
        Assert-Equal 2 ([regex]::Matches($text, 'restore check \| START')).Count 'the second run appended'
    }
}

Add-TestCase 'RT3' 'restore script: the working directory is baked in only as a plain local path' {
    try {
        foreach ($case in @(
            @{ Value = (Join-Path $script:TempRoot 'rt3-wd'); Want = (Join-Path $script:TempRoot 'rt3-wd') },
            @{ Value = "C:\x';Start-Process calc;'"; Want = '' },
            @{ Value = "C:\PowerDeploy`n"; Want = '' },
            @{ Value = '\\server\share\PowerDeploy'; Want = '' },
            @{ Value = 'relative\path'; Want = '' },
            @{ Value = ''; Want = '' }
        )) {
            $script:PDWorkingDirectory = $case.Value
            $text = Get-PDRestoreScriptText
            $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$errors)
            Assert-Equal 0 @($errors).Count "parses for '$($case.Value)'"
            $assign = @($ast.EndBlock.Statements | Where-Object { ($_ -is [System.Management.Automation.Language.AssignmentStatementAst]) -and ($_.Left.Extent.Text -ceq '$PDWorkingDirectory') })
            Assert-Equal 1 $assign.Count 'assigned once at script level'
            Assert-Equal $case.Want $assign[0].Right.Expression.Value "baked value for '$($case.Value)'"
        }
    } finally {
        $script:PDWorkingDirectory = ''
    }
}

# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------

Add-TestCase 'H1' 'Autopilot check: decision matrix, including the real-device evidence' {
    Assert-Equal 'NotEsp' (Get-PDEspSetupState -FirstSync @()).State 'no FirstSync key'
    Assert-Equal 'NotEsp' (Get-PDEspSetupState -FirstSync $null).State 'null'
    # During account setup on a real device: device-level IsSyncDone = 1, SkipUserStatusPage = 0, no user subkey.
    Assert-Equal 'InProgress' (Get-PDEspSetupState -FirstSync @(New-PDFirstSync -Skip 0 -DeviceDone 1)).State 'device-level IsSyncDone = 1 is NOT finished'
    Assert-Equal 'InProgress' (Get-PDEspSetupState -FirstSync @(New-PDFirstSync -Skip 0 -DeviceDone 0)).State 'device phase'
    Assert-Equal 'InProgress' (Get-PDEspSetupState -FirstSync @(New-PDFirstSync -Skip $null -DeviceDone $null)).State 'values absent'
    Assert-Equal 'InProgress' (Get-PDEspSetupState -FirstSync @(New-PDFirstSync -Users @(New-PDFirstSyncUser -Done 0))).State 'user subkey not done'
    # After setup: user subkey IsSyncDone = 1 and SkipUserStatusPage = 0xffffffff (read as -1).
    Assert-Equal 'AccountSetupDone' (Get-PDEspSetupState -FirstSync @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1))).State 'finished'
    Assert-Equal 'AccountSetupDone' (Get-PDEspSetupState -FirstSync @(New-PDFirstSync -Skip 0 -Users @(New-PDFirstSyncUser -Done 1))).State 'user done, skip still 0'
    Assert-Equal 'AccountSetupSkipped' (Get-PDEspSetupState -FirstSync @(New-PDFirstSync -Skip -1)).State 'SkipUserStatusPage 0xffffffff'
    Assert-Equal 'AccountSetupSkipped' (Get-PDEspSetupState -FirstSync @(New-PDFirstSync -Skip 1)).State 'SkipUserStatusPage 1'
    Assert-Equal 'AccountSetupDone' (Get-PDEspSetupState -FirstSync @((New-PDFirstSync), (New-PDFirstSync -Users @(New-PDFirstSyncUser -Done 1)))).State 'any enrollment'
    Assert-True (Test-PDAccountSetupFinished -FirstSync @(New-PDFirstSync -Users @((New-PDFirstSyncUser -Done 0), (New-PDFirstSyncUser -Done 1)))) 'any user'
    Assert-True (-not (Test-PDAccountSetupFinished -FirstSync @(New-PDFirstSync -DeviceDone 1))) 'device level alone is not finished'
    Assert-Equal 0 (ConvertTo-PDInt64OrNull 0) 'int 0'
    Assert-Equal -1 (ConvertTo-PDInt64OrNull ([int]-1)) 'DWORD 0xffffffff'
    Assert-Equal 4294967295 (ConvertTo-PDInt64OrNull ([uint32]4294967295)) 'uint32'
    Assert-True ($null -eq (ConvertTo-PDInt64OrNull 'x')) 'text'
    Assert-True ($null -eq (ConvertTo-PDInt64OrNull $true)) 'bool'
}

Add-TestCase 'H2' 'signed-in user: OOBE temporary account and empty do not count' {
    foreach ($name in @($null, '', '   ', 'defaultuser0', 'defaultUser0', 'DEFAULTUSER1', 'defaultuser', 'defaultuser12', 'WORKGROUP\defaultuser0', 'AzureAD\')) {
        Assert-True (-not (Test-PDRealUserName -UserName $name)) "'$name' is not a real user"
    }
    foreach ($name in @('AzureAD\JaneDoe', 'CONTOSO\jdoe', 'jdoe', 'AzureAD\defaultuser0x', 'AzureAD\xdefaultuser0')) {
        Assert-True (Test-PDRealUserName -UserName $name) "'$name' is a real user"
    }
}

Add-TestCase 'H3' 'powercfg output: GUIDs parsed by pattern, localized text, failures' {
    New-PDFakeDevice -Extra @($script:Custom)
    Assert-Equal $script:Balanced (Get-PDActiveSchemeGuid) 'English'
    $script:Fake.ActivePrefix = 'GUID des Energieschemas:'
    $script:Fake.Active = $script:Custom
    Assert-Equal $script:Custom (Get-PDActiveSchemeGuid) 'German text'
    $list = Get-PDSchemeList
    Assert-Equal 2 @($list).Count 'two plans'
    Assert-True (@($list) -contains $script:Balanced) 'balanced listed'
    $script:Fake.FailOn = @('/getactivescheme', '/list')
    Assert-True ($null -eq (Get-PDActiveSchemeGuid)) 'failed getactivescheme'
    Assert-True ($null -eq (Get-PDSchemeList)) 'failed list'
    Assert-True (Test-PDGuid '381b4222-f694-41f0-9685-ff5bb260df2e') 'GUID'
    foreach ($bad in @('381B4222-F694-41F0-9685-FF5BB260DF2E', '381b4222-f694-41f0-9685-ff5bb260df2e ', "381b4222-f694-41f0-9685-ff5bb260df2e`n", '', $null, 42)) {
        Assert-True (-not (Test-PDGuid $bad)) "'$bad' is not a stored GUID"
    }
}

Add-TestCase 'H4' 'restore target: original, else Balanced, else another plan, never the temporary plan' {
    Reset-PDTestConstants
    Assert-Equal $script:Custom (Resolve-PDRestoreTarget -PreferredGuid $script:Custom -SchemeList @($script:Balanced, $script:Custom, $script:Temp)) 'original'
    Assert-Equal $script:Custom (Resolve-PDRestoreTarget -PreferredGuid $script:Custom.ToUpperInvariant() -SchemeList @($script:Balanced, $script:Custom)) 'case-insensitive'
    Assert-Equal $script:Balanced (Resolve-PDRestoreTarget -PreferredGuid $script:Custom -SchemeList @($script:Balanced, $script:Temp)) 'original gone'
    Assert-Equal $script:Balanced (Resolve-PDRestoreTarget -PreferredGuid $script:Temp -SchemeList @($script:Balanced, $script:Temp)) 'never the temporary plan'
    Assert-Equal $script:Custom (Resolve-PDRestoreTarget -PreferredGuid $null -SchemeList @($script:Temp, $script:Custom)) 'no Balanced'
    Assert-True ($null -eq (Resolve-PDRestoreTarget -PreferredGuid $null -SchemeList @($script:Temp))) 'nothing else'
    Assert-True ($null -eq (Resolve-PDRestoreTarget -PreferredGuid $null -SchemeList $null)) 'no list'
}

Add-TestCase 'H5' 'state.json: round trip, dates in both engines, validation' {
    New-PDFakeDevice
    [void][System.IO.Directory]::CreateDirectory($script:PDWorkFolder)
    $applied = [DateTime]::SpecifyKind([datetime]'2026-12-11T10:20:30', [DateTimeKind]::Utc)
    $state = [pscustomobject]@{ OriginalSchemeGuid = $script:Custom; TempSchemeGuid = $script:Temp; AppliedUtc = $applied; FirstUserSeenUtc = $null; KeepAwakeHours = 8; MaxDays = 30; DeployMode = 'PUBLIC-TESTING'; SourceCommit = 'abc1234.UnstagedChanges' }
    Assert-True (Write-PDEspState -State $state) 'written'
    $raw = [System.IO.File]::ReadAllText((Join-Path $script:PDWorkFolder 'state.json'))
    Assert-True ($raw -match '"AppliedUtc":\s+"2026-12-11T10:20:30Z"') 'ISO 8601 UTC text'
    Assert-True ($raw -match '"FirstUserSeenUtc":\s+null') 'null first-user time'
    foreach ($key in @('OriginalSchemeGuid', 'TempSchemeGuid', 'AppliedUtc', 'FirstUserSeenUtc', 'KeepAwakeHours', 'MaxDays', 'DeployMode', 'SourceCommit')) { Assert-Like "*`"$key`"*" $raw "$key present" }
    $read = Read-PDEspState
    Assert-True ($null -ne $read) 'read back'
    Assert-Equal $script:Custom $read.OriginalSchemeGuid 'original'
    Assert-Equal $applied $read.AppliedUtc 'applied time'
    Assert-Equal ([DateTimeKind]::Utc) $read.AppliedUtc.Kind 'UTC kind'
    Assert-True ($null -eq $read.FirstUserSeenUtc) 'no first user'
    Assert-Equal 8 $read.KeepAwakeHours 'hours'
    $read.FirstUserSeenUtc = $applied.AddHours(1)
    Assert-True (Write-PDEspState -State $read) 'rewritten'
    Assert-Equal $applied.AddHours(1) (Read-PDEspState).FirstUserSeenUtc 'first user time round trip'

    $good = @{ OriginalSchemeGuid = $script:Custom; TempSchemeGuid = $script:Temp; AppliedUtc = '2026-12-11T10:20:30Z'; FirstUserSeenUtc = $null; KeepAwakeHours = 8; MaxDays = 30; DeployMode = 'X'; SourceCommit = 'y' }
    Assert-True ($null -ne (ConvertTo-PDEspState ([pscustomobject]$good))) 'good'
    $bad = @(
        @{ OriginalSchemeGuid = 'nope' }, @{ OriginalSchemeGuid = $script:Temp }, @{ TempSchemeGuid = $script:Custom },
        @{ AppliedUtc = '2026-12-11 10:20:30' }, @{ AppliedUtc = $null }, @{ FirstUserSeenUtc = 'yesterday' },
        @{ KeepAwakeHours = 0 }, @{ KeepAwakeHours = 169 }, @{ KeepAwakeHours = 'eight' }, @{ MaxDays = 0 }, @{ MaxDays = 366 }
    )
    foreach ($change in $bad) {
        $o = @{} + $good
        foreach ($k in $change.Keys) { $o[$k] = $change[$k] }
        Assert-True ($null -eq (ConvertTo-PDEspState ([pscustomobject]$o))) ("rejected: " + (($change.Keys | ForEach-Object { "$_=$($change[$_])" }) -join ','))
    }
    # Forced: missing = $false (older state files); a real boolean is kept; anything else is rejected.
    Assert-Equal $false (ConvertTo-PDEspState ([pscustomobject]$good)).Forced 'Forced missing = false'
    $f = @{} + $good; $f['Forced'] = $true
    Assert-Equal $true (ConvertTo-PDEspState ([pscustomobject]$f)).Forced 'Forced true kept'
    $f['Forced'] = $false
    Assert-Equal $false (ConvertTo-PDEspState ([pscustomobject]$f)).Forced 'Forced false kept'
    foreach ($badForced in @('true', 1, 'yes')) {
        $f['Forced'] = $badForced
        Assert-True ($null -eq (ConvertTo-PDEspState ([pscustomobject]$f))) "Forced = '$badForced' rejected"
    }
    $read.Forced = $true
    Assert-True (Write-PDEspState -State $read) 'written with Forced'
    Assert-True ([System.IO.File]::ReadAllText((Join-Path $script:PDWorkFolder 'state.json')) -match '"Forced":\s+true') 'Forced in the file as a JSON boolean'
    Assert-Equal $true (Read-PDEspState).Forced 'Forced round trip'

    $odd = @{} + $good; $odd['DeployMode'] = "X`r`nY"; $odd['SourceCommit'] = 'a b'
    $c = ConvertTo-PDEspState ([pscustomobject]$odd)
    Assert-Equal 'unknown' $c.DeployMode 'odd mode becomes unknown'
    Assert-Equal 'unknown' $c.SourceCommit 'odd commit becomes unknown'

    [System.IO.File]::WriteAllText((Join-Path $script:PDWorkFolder 'state.json'), '{ not json')
    Assert-True ($null -eq (Read-PDEspState)) 'invalid JSON'
    Remove-Item -LiteralPath (Join-Path $script:PDWorkFolder 'state.json')
    Assert-True ($null -eq (Read-PDEspState)) 'missing'
    Assert-True ($null -ne (ConvertTo-PDUtcDate ([datetime]::Now))) 'local DateTime accepted'
    Assert-Equal ([DateTimeKind]::Utc) (ConvertTo-PDUtcDate ([datetime]::Now)).Kind 'converted to UTC'
}

Add-TestCase 'H6' 'ACL: builder makes exactly SYSTEM + Administrators; checker rejects everything else' {
    Reset-PDTestConstants
    $strict = New-PDStrictDirectorySecurity
    Assert-True (Test-PDStrictFileSystemSecurity -Security $strict -Directory) 'strict accepted'
    $sddl = $strict.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access -bor [System.Security.AccessControl.AccessControlSections]::Owner)
    Assert-Equal 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)' $sddl 'SDDL'

    $fc = [System.Security.AccessControl.FileSystemRights]::FullControl
    $oici = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $np = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $sid = { param($s) New-Object System.Security.Principal.SecurityIdentifier $s }

    $extra = New-PDStrictDirectorySecurity
    $extra.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((& $sid 'S-1-5-32-545'), [System.Security.AccessControl.FileSystemRights]::ReadAndExecute, $oici, $np, $allow)))
    Assert-True (-not (Test-PDStrictFileSystemSecurity -Security $extra -Directory)) 'Users read'

    $authUsers = New-PDStrictDirectorySecurity
    $authUsers.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((& $sid 'S-1-5-11'), [System.Security.AccessControl.FileSystemRights]::Write, $oici, $np, $allow)))
    Assert-True (-not (Test-PDStrictFileSystemSecurity -Security $authUsers -Directory)) 'Authenticated Users write'

    $unprotected = New-PDStrictDirectorySecurity; $unprotected.SetAccessRuleProtection($false, $true)
    Assert-True (-not (Test-PDStrictFileSystemSecurity -Security $unprotected -Directory)) 'not protected'

    $owner = New-PDStrictDirectorySecurity; $owner.SetOwner((& $sid 'S-1-5-32-545'))
    Assert-True (-not (Test-PDStrictFileSystemSecurity -Security $owner -Directory)) 'owner Users'

    $noOi = New-Object System.Security.AccessControl.DirectorySecurity; $noOi.SetAccessRuleProtection($true, $false); $noOi.SetOwner((& $sid 'S-1-5-32-544'))
    foreach ($s in @('S-1-5-18', 'S-1-5-32-544')) { $noOi.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((& $sid $s), $fc, [System.Security.AccessControl.InheritanceFlags]::ContainerInherit, $np, $allow))) }
    Assert-True (-not (Test-PDStrictFileSystemSecurity -Security $noOi -Directory)) 'no ObjectInherit'

    $modify = New-Object System.Security.AccessControl.DirectorySecurity; $modify.SetAccessRuleProtection($true, $false); $modify.SetOwner((& $sid 'S-1-5-32-544'))
    foreach ($s in @('S-1-5-18', 'S-1-5-32-544')) { $modify.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((& $sid $s), [System.Security.AccessControl.FileSystemRights]::Modify, $oici, $np, $allow))) }
    Assert-True (-not (Test-PDStrictFileSystemSecurity -Security $modify -Directory)) 'not FullControl'

    $onlySystem = New-Object System.Security.AccessControl.DirectorySecurity; $onlySystem.SetAccessRuleProtection($true, $false); $onlySystem.SetOwner((& $sid 'S-1-5-18'))
    $onlySystem.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((& $sid 'S-1-5-18'), $fc, $oici, $np, $allow)))
    Assert-True (-not (Test-PDStrictFileSystemSecurity -Security $onlySystem -Directory)) 'Administrators missing'

    $deny = New-PDStrictDirectorySecurity
    $deny.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((& $sid 'S-1-5-18'), [System.Security.AccessControl.FileSystemRights]::Delete, $oici, $np, [System.Security.AccessControl.AccessControlType]::Deny)))
    Assert-True (-not (Test-PDStrictFileSystemSecurity -Security $deny -Directory)) 'deny ACE'

    $file = New-Object System.Security.AccessControl.FileSecurity; $file.SetOwner((& $sid 'S-1-5-18'))
    foreach ($s in @('S-1-5-18', 'S-1-5-32-544')) { $file.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((& $sid $s), $fc, $allow))) }
    Assert-True (Test-PDStrictFileSystemSecurity -Security $file) 'file with the two SIDs'
    $file.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((& $sid 'S-1-1-0'), [System.Security.AccessControl.FileSystemRights]::Read, $allow)))
    Assert-True (-not (Test-PDStrictFileSystemSecurity -Security $file)) 'file with Everyone'
    Assert-True (-not (Test-PDStrictFileSystemSecurity -Security $null -Directory)) 'null'

    # A folder this (non-elevated) test creates under %TEMP% is not strict.
    $plain = Join-Path $script:TempRoot ('plain-' + [guid]::NewGuid().ToString('N'))
    [void][System.IO.Directory]::CreateDirectory($plain)
    Assert-True (-not (Test-PDStrictFileSystemSecurity -Security (Get-PDPathSecurity -Path $plain) -Directory)) 'an ordinary folder is not strict'
}

Add-TestCase 'H7' 'no-follow removal: junctions are deleted as links; their targets survive' {
    Reset-PDTestConstants
    $target = Join-Path $script:TempRoot ('target-' + [guid]::NewGuid().ToString('N'))
    [void][System.IO.Directory]::CreateDirectory((Join-Path $target 'sub'))
    $sentinel = Join-Path $target 'sub\sentinel.txt'
    [System.IO.File]::WriteAllText($sentinel, 'keep me')

    # 1. The path itself is a junction.
    $link = Join-Path $script:TempRoot ('link-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Junction -Path $link -Target $target | Out-Null
    $item = Get-PDFileSystemInfo -Path $link
    Assert-True (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) 'is a reparse point'
    Remove-PDPathNoFollow -Path $link
    Assert-True ($null -eq (Get-PDFileSystemInfo -Path $link)) 'junction gone'
    Assert-True (Test-Path -LiteralPath $sentinel) 'target content kept'

    # 2. A normal folder with junctions, a read-only file and nested folders inside.
    $folder = Join-Path $script:TempRoot ('folder-' + [guid]::NewGuid().ToString('N'))
    [void][System.IO.Directory]::CreateDirectory((Join-Path $folder 'a\b'))
    [System.IO.File]::WriteAllText((Join-Path $folder 'a\b\f.txt'), 'x')
    $ro = Join-Path $folder 'readonly.txt'
    [System.IO.File]::WriteAllText($ro, 'x')
    (Get-Item -LiteralPath $ro).Attributes = 'ReadOnly'
    New-Item -ItemType Junction -Path (Join-Path $folder 'Logs') -Target $target | Out-Null
    New-Item -ItemType Junction -Path (Join-Path $folder 'a\deep') -Target (Join-Path $target 'sub') | Out-Null
    Remove-PDPathNoFollow -Path $folder
    Assert-True (-not (Test-Path -LiteralPath $folder)) 'folder gone'
    Assert-True (Test-Path -LiteralPath $sentinel) 'target content still kept'

    # 3. A dangling junction.
    $gone = Join-Path $script:TempRoot ('gone-' + [guid]::NewGuid().ToString('N'))
    [void][System.IO.Directory]::CreateDirectory($gone)
    $dangling = Join-Path $script:TempRoot ('dangling-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Junction -Path $dangling -Target $gone | Out-Null
    [System.IO.Directory]::Delete($gone)
    Remove-PDPathNoFollow -Path $dangling
    Assert-True ($null -eq (Get-PDFileSystemInfo -Path $dangling)) 'dangling junction gone'

    # 4. A plain file at the path, and nothing at all.
    $f = Join-Path $script:TempRoot ('file-' + [guid]::NewGuid().ToString('N'))
    [System.IO.File]::WriteAllText($f, 'x')
    Remove-PDPathNoFollow -Path $f
    Assert-True (-not (Test-Path -LiteralPath $f)) 'file gone'
    Remove-PDPathNoFollow -Path $f
}

Add-TestCase 'H10' 'work folder removal: link deleted as a link; own folder deleted; a foreign folder is renamed aside unopened' {
    New-PDFakeDevice
    $target = Join-Path $script:TempRoot ('h10-target-' + [guid]::NewGuid().ToString('N'))
    [void][System.IO.Directory]::CreateDirectory($target)
    $sentinel = Join-Path $target 'sentinel.txt'
    [System.IO.File]::WriteAllText($sentinel, 'keep')

    # A junction at the path.
    New-Item -ItemType Junction -Path $script:PDWorkFolder -Target $target | Out-Null
    Remove-PDWorkFolder
    Assert-True ($null -eq (Get-PDFileSystemInfo -Path $script:PDWorkFolder)) 'link gone'
    Assert-True (Test-Path -LiteralPath $sentinel) 'link target untouched'

    # A file at the path.
    [System.IO.File]::WriteAllText($script:PDWorkFolder, 'x')
    Remove-PDWorkFolder
    Assert-True ($null -eq (Get-PDFileSystemInfo -Path $script:PDWorkFolder)) 'file gone'

    # A folder with the strict ACL (faked here): deleted, links inside deleted as links.
    [void][System.IO.Directory]::CreateDirectory($script:PDWorkFolder)
    New-Item -ItemType Junction -Path (Join-Path $script:PDWorkFolder 'Logs') -Target $target | Out-Null
    $script:Fake.FolderSecure = $true
    $script:Fake.Task = 'task'
    $refused = $false
    try { Remove-PDWorkFolder } catch { $refused = $true }
    Assert-True ($refused -and (Test-Path -LiteralPath $script:PDWorkFolder)) 'refused while the task exists'
    $script:Fake.Task = $null
    Remove-PDWorkFolder
    Assert-True ($null -eq (Get-PDFileSystemInfo -Path $script:PDWorkFolder)) 'own folder gone'
    Assert-True (Test-Path -LiteralPath $sentinel) 'target behind an inner link untouched'

    # Any other folder: renamed aside, contents not opened.
    [void][System.IO.Directory]::CreateDirectory($script:PDWorkFolder)
    New-Item -ItemType Junction -Path (Join-Path $script:PDWorkFolder 'Logs') -Target $target | Out-Null
    $script:Fake.FolderSecure = $false
    $script:LogLines = @()
    Remove-PDWorkFolder
    Assert-True ($null -eq (Get-PDFileSystemInfo -Path $script:PDWorkFolder)) 'path free'
    $aside = @(Get-ChildItem -LiteralPath $script:TempRoot -Directory -Force | Where-Object { $_.Name -like ((Split-Path $script:PDWorkFolder -Leaf) + '.untrusted-*') })
    Assert-Equal 1 $aside.Count 'renamed aside'
    Assert-True (Test-Path -LiteralPath (Join-Path $aside[0].FullName 'Logs')) 'its contents kept as they were'
    Assert-True (Test-Path -LiteralPath $sentinel) 'target untouched'
    Assert-True (@($script:LogLines | Where-Object { $_ -like '`[WARNING`]*was not created by this script*renamed*' }).Count -eq 1) 'warning'
    Remove-PDPathNoFollow -Path $aside[0].FullName
}
Add-TestCase 'H8' 'task definition (built, never registered): SYSTEM, startup + every 10 minutes forever, settings, no encoded command' {
    Reset-PDTestConstants
    $task = New-PDRestoreTaskDefinition -StartAt ([datetime]'2026-12-11T12:01:00')
    Assert-True (Test-PDRestoreTaskShape -Task $task) 'shape check accepts it'
    $action = @($task.Actions)[0]
    Assert-Equal "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" $action.Execute 'Windows PowerShell 5.1 by absolute path'
    Assert-Equal ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + (Join-Path $script:PDWorkFolder 'Restore-EspKeepAwake.ps1') + '"') $action.Arguments 'arguments'
    Assert-True ($action.Arguments -notmatch '(?i)-enc|encoded|-command') 'no encoded or inline command'
    $boot = @($task.Triggers | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_TaskBootTrigger' })
    $time = @($task.Triggers | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_TaskTimeTrigger' })
    Assert-Equal 1 $boot.Count 'one startup trigger'
    Assert-Equal 1 $time.Count 'one time trigger'
    Assert-Equal 'PT10M' $time[0].Repetition.Interval 'every 10 minutes'
    Assert-True ([string]::IsNullOrEmpty([string]$time[0].Repetition.Duration)) "no end (Duration empty), got '$($time[0].Repetition.Duration)'"
    Assert-True ([string]$time[0].Repetition.Duration -notlike 'P99999999*') 'not the TimeSpan.MaxValue form'
    # Stored as UTC ("...Z") by New-ScheduledTaskTrigger, so it does not depend on the time zone.
    $start = [datetime]::Parse($time[0].StartBoundary, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal)
    Assert-Equal ([datetime]'2026-12-11T12:01:00').ToUniversalTime() $start 'starts at the given time'
    Assert-Equal 'SYSTEM' $task.Principal.UserId 'SYSTEM'
    Assert-Equal 'ServiceAccount' ([string]$task.Principal.LogonType) 'service account'
    Assert-Equal 'Highest' ([string]$task.Principal.RunLevel) 'highest'
    Assert-Equal $false $task.Settings.DisallowStartIfOnBatteries 'starts on battery'
    Assert-Equal $false $task.Settings.StopIfGoingOnBatteries 'keeps running on battery'
    Assert-Equal $true $task.Settings.StartWhenAvailable 'start when available'
    Assert-Equal 'PT10M' $task.Settings.ExecutionTimeLimit '10-minute limit'
    Assert-Equal 'IgnoreNew' ([string]$task.Settings.MultipleInstances) 'ignore new'

    # The shape check rejects a task that is not this one.
    $other = New-ScheduledTask -Action (New-ScheduledTaskAction -Execute 'cmd.exe') -Trigger (New-ScheduledTaskTrigger -AtStartup) -Principal (New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest)
    Assert-True (-not (Test-PDRestoreTaskShape -Task $other)) 'another action'
    $oneDay = New-ScheduledTask -Action (New-ScheduledTaskAction -Execute $script:PDPowerShellPath -Argument (Get-PDRestoreTaskArguments)) -Trigger @((New-ScheduledTaskTrigger -AtStartup), (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 10) -RepetitionDuration (New-TimeSpan -Days 1))) -Principal (New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest)
    Assert-True (-not (Test-PDRestoreTaskShape -Task $oneDay)) 'repetition that ends'
    Assert-True (-not (Test-PDRestoreTaskShape -Task $null)) 'null'
}

# Runs $Body with the shipped Write-Log in place of the test stub (child scope only).
function Invoke-PDWithRealLog {
    param([Parameter(Mandatory = $true)][scriptblock]$Body)
    & {
        . ([scriptblock]::Create('function Write-Log {' + $script:RealWriteLog.ToString() + '}'))
        & $Body
    } 6>$null
}

Add-TestCase 'L1' 'log (stamped): <working directory>\Logs\Config_Logs; one file per apply run, one daily file appended by restore runs' {
    Reset-PDTestConstants
    $wd = Join-Path $script:TempRoot ('wd-' + [guid]::NewGuid().ToString('N'))
    $script:PDWorkingDirectory = $wd
    $logDir = Join-Path $wd 'Logs\Config_Logs'

    Initialize-PDLog -Mode PlatformScript
    Assert-True $script:PDLogWritable 'writable'
    Assert-True ($script:PDLogPath -cmatch ('^' + [regex]::Escape($logDir) + '\\PowerDeploy-EspKeepAwake_PlatformScript\._Log_\d{8}_\d{6}\.log$')) "platform script log path: $($script:PDLogPath)"
    Assert-True (-not (Test-Path -LiteralPath $logDir)) 'nothing created before the first line'
    Invoke-PDWithRealLog { Write-Log 'apply line' }
    Assert-Like '*`[INFO`] apply line*' ([System.IO.File]::ReadAllText($script:PDLogPath)) 'written; folder created'

    $day = Get-Date -Format 'yyyyMMdd'
    Initialize-PDLog -Mode Restore
    Assert-Equal (Join-Path $logDir "PowerDeploy-EspKeepAwake_Restore._Log_$day.log") $script:PDLogPath 'restore log path (daily)'
    Invoke-PDWithRealLog { Write-Log 'restore run one' }
    Initialize-PDLog -Mode Restore
    Invoke-PDWithRealLog { Write-Log 'restore run two' }
    $text = [System.IO.File]::ReadAllText($script:PDLogPath)
    Assert-True (($text -like '*restore run one*') -and ($text -like '*restore run two*')) 'the second run appended to the same daily file'
    Assert-Equal 2 @(Get-ChildItem -LiteralPath $logDir -File).Count 'one apply file + one daily restore file'

    # A trailing backslash on the working directory gives the same folder.
    $script:PDWorkingDirectory = $wd + '\'
    Initialize-PDLog -Mode Restore
    Assert-Equal (Join-Path $logDir "PowerDeploy-EspKeepAwake_Restore._Log_$day.log") $script:PDLogPath 'trailing backslash'
    Reset-PDTestConstants
}

Add-TestCase 'L2' 'log (unstamped or unusable working directory): no log file, console only' {
    Reset-PDTestConstants
    foreach ($case in @(
        @{ Value = ''; Note = 'no working directory stamped' },
        @{ Value = "C:\PowerDeploy`n"; Note = 'not a plain local path' },
        @{ Value = 'relative\wd'; Note = 'not a plain local path' },
        @{ Value = '\\server\share\wd'; Note = 'not a plain local path' },
        @{ Value = "C:\a'b"; Note = 'not a plain local path' },
        @{ Value = $script:PDWorkFolder; Note = 'inside the keep-awake work folder' },
        @{ Value = (Join-Path $script:PDWorkFolder 'sub'); Note = 'inside the keep-awake work folder' }
    )) {
        $script:PDWorkingDirectory = $case.Value
        Initialize-PDLog -Mode PlatformScript
        Assert-True (-not $script:PDLogWritable) "'$($case.Value)': no log file"
        Assert-Like "*$($case.Note)*" $script:PDLogNote "'$($case.Value)': reason"
        $out = @(& { . ([scriptblock]::Create('function Write-Log {' + $script:RealWriteLog.ToString() + '}')); Write-PDLogTargetLine; Write-Log 'console only' } 6>&1 | ForEach-Object { [string]$_ })
        Assert-True (@($out | Where-Object { $_ -like '*No log file for this run*' }).Count -eq 1) "'$($case.Value)': says so on the console"
        Assert-True (@($out | Where-Object { $_ -like '*console only*' }).Count -ge 1) "'$($case.Value)': console output continues"
    }
    Assert-True (-not (Test-Path -LiteralPath $script:PDWorkFolder)) 'nothing created in the work folder'
    Reset-PDTestConstants
}

Add-TestCase 'L3' 'log: an unwritable log folder or a link in the log path never stops the run; nothing written through the link' {
    Reset-PDTestConstants
    # Config_Logs exists as a FILE, so the folder cannot be created.
    $wd = Join-Path $script:TempRoot ('wd-' + [guid]::NewGuid().ToString('N'))
    [void][System.IO.Directory]::CreateDirectory((Join-Path $wd 'Logs'))
    [System.IO.File]::WriteAllText((Join-Path $wd 'Logs\Config_Logs'), 'not a folder')
    $script:PDWorkingDirectory = $wd
    Initialize-PDLog -Mode PlatformScript
    $out = @(& { . ([scriptblock]::Create('function Write-Log {' + $script:RealWriteLog.ToString() + '}')); Write-Log 'first'; Write-Log 'second' } 6>&1 | ForEach-Object { [string]$_ })
    Assert-True (@($out | Where-Object { $_ -like '*log folder cannot be used*continuing without a log file*' }).Count -eq 1) ("one warning: " + ($out -join ' | '))
    Assert-True (@($out | Where-Object { $_ -like '*second*' }).Count -eq 1) 'console output continues'
    Assert-True (-not $script:PDLogWritable) 'file logging off for the rest of the run'

    # Logs is a junction to another folder: nothing is created or written through it.
    $target = Join-Path $script:TempRoot ('l3-target-' + [guid]::NewGuid().ToString('N'))
    [void][System.IO.Directory]::CreateDirectory($target)
    $wd2 = Join-Path $script:TempRoot ('wd-' + [guid]::NewGuid().ToString('N'))
    [void][System.IO.Directory]::CreateDirectory($wd2)
    New-Item -ItemType Junction -Path (Join-Path $wd2 'Logs') -Target $target | Out-Null
    $script:PDWorkingDirectory = $wd2
    Initialize-PDLog -Mode Restore
    $out = @(& { . ([scriptblock]::Create('function Write-Log {' + $script:RealWriteLog.ToString() + '}')); Write-Log 'through a link?' } 6>&1 | ForEach-Object { [string]$_ })
    Assert-True (@($out | Where-Object { $_ -like '*junction or symbolic link*continuing without a log file*' }).Count -eq 1) ("link warning: " + ($out -join ' | '))
    Assert-Equal 0 @(Get-ChildItem -LiteralPath $target -Force -Recurse).Count 'nothing created in the link target'

    # The run itself is unaffected: an apply with the broken log folder still succeeds.
    New-PDFakeDevice
    $script:PDWorkingDirectory = $wd
    Initialize-PDLog -Mode PlatformScript
    $script:Fake.FirstSync = @(New-PDFirstSync)
    $code = $null
    Invoke-PDWithRealLog { $script:L3Code = Invoke-PDEspApply }
    Assert-Equal 0 $script:L3Code 'apply exit code with an unwritable log folder'
    Assert-Equal $script:Temp $script:Fake.Active 'applied'
    Reset-PDTestConstants
}

Add-TestCase 'L4' 'log: apply and restore with the real log write nothing into the work folder but the restore script and state.json' {
    New-PDFakeDevice -Extra @($script:Custom) -Active $script:Custom
    $wd = Join-Path $script:TempRoot ('wd-' + [guid]::NewGuid().ToString('N'))
    $script:PDWorkingDirectory = $wd
    $script:Fake.FirstSync = @(New-PDFirstSync)
    Initialize-PDLog -Mode PlatformScript
    $applyLog = $script:PDLogPath
    Invoke-PDWithRealLog { $script:L4Code = Invoke-PDEspApply }
    Assert-Equal 0 $script:L4Code 'applied'
    $inWork = @(Get-ChildItem -LiteralPath $script:PDWorkFolder -Force -Recurse | ForEach-Object { $_.FullName.Substring($script:PDWorkFolder.Length + 1) } | Sort-Object)
    Assert-Equal 'Restore-EspKeepAwake.ps1,state.json' ($inWork -join ',') 'work folder holds only the restore script and state.json'
    $applyText = [System.IO.File]::ReadAllText($applyLog)
    Assert-True ($applyText -like '*Keep-awake applied*') 'apply logged to the platform script log'
    $restoreScript = [System.IO.File]::ReadAllText((Join-Path $script:PDWorkFolder 'Restore-EspKeepAwake.ps1'))
    Assert-True ($restoreScript.Contains("`$PDWorkingDirectory = '$wd'")) 'the restore script has the same working directory baked in'

    Initialize-PDLog -Mode Restore
    $restoreLog = $script:PDLogPath
    $script:Fake.UserName = ''
    Invoke-PDWithRealLog { $script:L4Code = Invoke-PDEspRestore }
    Assert-Equal 0 $script:L4Code 'waiting run'
    $inWork = @(Get-ChildItem -LiteralPath $script:PDWorkFolder -Force -Recurse | ForEach-Object { $_.Name } | Sort-Object)
    Assert-Equal 'Restore-EspKeepAwake.ps1,state.json' ($inWork -join ',') 'still only the two files after a restore check'
    Invoke-PDWithRealLog { $script:L4Code = Invoke-PDEspRestore -Force }
    Assert-Equal 0 $script:L4Code 'restored'
    Assert-PDDeviceRestored -ExpectedActive $script:Custom -Why 'restore with the real log'
    $restoreText = [System.IO.File]::ReadAllText($restoreLog)
    Assert-True (($restoreText -like '*Keeping the device awake*') -and ($restoreText -like '*Keep-awake removed*')) 'both restore runs in the daily restore log'
    Assert-True ($restoreText -like '*Removing the work folder*') 'logging continues while the work folder is removed'
    Reset-PDTestConstants
}

# ---------------------------------------------------------------------------
# Apply (fake device)
# ---------------------------------------------------------------------------

Add-TestCase 'A1' 'apply: not an ESP enrollment, account setup finished, or page skipped -> exit 0, nothing touched' {
    $cases = @(
        @{ Why = 'no FirstSync'; FirstSync = @(); Expect = '*not an Autopilot / ESP enrollment*' },
        @{ Why = 'finished'; FirstSync = @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1)); Expect = '*already finished*' },
        @{ Why = 'skipped'; FirstSync = @(New-PDFirstSync -Skip -1); Expect = '*account setup page is not shown*' }
    )
    foreach ($case in $cases) {
        New-PDFakeDevice
        $script:Fake.FirstSync = $case.FirstSync
        $code = Invoke-PDEspApply
        Assert-Equal 0 $code "$($case.Why): exit code"
        Assert-Equal 0 $script:Fake.Calls.Count "$($case.Why): powercfg / folder / task untouched"
        Assert-True (@($script:LogLines | Where-Object { ($_ -like $case.Expect) -and ($_ -like '*Nothing was changed*') }).Count -eq 1) "$($case.Why): clear message"
    }
}

Add-TestCase 'A2' 'apply: in account setup -> temporary plan, eight values, task, state, restore script' {
    New-PDFakeDevice -Extra @($script:Custom) -Active $script:Custom
    $code = Invoke-PDTestApply
    Assert-Equal 0 $code ("exit code; log: " + ($script:LogLines -join ' | '))
    Assert-Equal $script:Temp $script:Fake.Active 'temporary plan active'
    Assert-Equal 'PowerDeploy ESP Keep-Awake' $script:Fake.Schemes[$script:Temp] 'named'
    Assert-True ($script:Fake.Calls -contains "/duplicatescheme $script:Custom $script:Temp") 'copied from the active plan'
    Assert-Equal 8 $script:Fake.Values.Count 'eight values set'
    foreach ($s in $script:PDKeepAwakeSettings) {
        foreach ($sw in @('/setacvalueindex', '/setdcvalueindex')) {
            Assert-Equal '0' $script:Fake.Values["$sw|$script:Temp|$($s.Subgroup)|$($s.Setting)"] "$($s.Name) $sw = 0"
        }
    }
    foreach ($call in $script:Fake.Calls) { Assert-True ($call -notmatch '/(setacvalueindex|setdcvalueindex) (?!9d1f3c5e)') "only the temporary plan is changed: $call" }
    # Order: folder before any plan change; all values before activation; task last.
    $calls = @($script:Fake.Calls)
    $iFolder = [array]::IndexOf($calls, '#folder')
    $iDup = [array]::IndexOf($calls, "/duplicatescheme $script:Custom $script:Temp")
    $iActive = [array]::IndexOf($calls, "/setactive $script:Temp")
    $iRegister = [array]::IndexOf($calls, '#register')
    $lastValue = -1; for ($i = 0; $i -lt $calls.Count; $i++) { if ($calls[$i] -match '^/set(ac|dc)valueindex') { $lastValue = $i } }
    Assert-True (($iFolder -ge 0) -and ($iFolder -lt $iDup)) 'folder secured before the plan is touched'
    Assert-True ($lastValue -lt $iActive) 'values before activation'
    Assert-True ($iActive -lt $iRegister) 'task after activation'
    Assert-True (Test-PDRestoreTaskShape -Task $script:Fake.Task) 'the registered definition is the expected task'

    $state = Read-PDTestState
    Assert-Equal $script:Custom $state.OriginalSchemeGuid 'state original'
    Assert-Equal $script:Temp $state.TempSchemeGuid 'state temp'
    Assert-Equal $script:Fake.Now (ConvertTo-PDUtcDate $state.AppliedUtc) 'state applied time'
    Assert-True ($null -eq $state.FirstUserSeenUtc) 'state first user null'
    Assert-Equal 8 ([int]$state.KeepAwakeHours) 'state hours'
    Assert-Equal 30 ([int]$state.MaxDays) 'state days'
    Assert-Equal 'PUBLIC-TESTING' $state.DeployMode 'state mode'
    Assert-Equal 'abc1234' $state.SourceCommit 'state commit'
    Assert-Equal $false $state.Forced 'state not forced (applied in account setup)'

    $restorePath = Join-Path $script:PDWorkFolder 'Restore-EspKeepAwake.ps1'
    $bytes = [System.IO.File]::ReadAllBytes($restorePath)
    Assert-True (($bytes[0] -eq 0xEF) -and ($bytes[1] -eq 0xBB) -and ($bytes[2] -eq 0xBF)) 'restore script has a BOM'
    $errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($restorePath, [ref]$null, [ref]$errors)
    Assert-Equal 0 @($errors).Count 'restore script parses'
    Assert-True (@($script:LogLines | Where-Object { $_ -like '`[SUCCESS`] Keep-awake applied*' }).Count -eq 1) 'summary line'
}

Add-TestCase 'A3' 'apply: a second run (or a second copy) is harmless' {
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'first'
    $before = $script:Fake.Calls.Count
    $script:LogLines = @()
    Assert-Equal 0 (Invoke-PDTestApply) 'second'
    $new = @($script:Fake.Calls)[$before..($script:Fake.Calls.Count - 1)]
    Assert-True (@($new | Where-Object { $_ -notmatch '^/(getactivescheme|list)$' }).Count -eq 0) ("only reads on the second run: " + ($new -join ', '))
    Assert-True (@($script:LogLines | Where-Object { $_ -like '*already active*' }).Count -eq 1) 'already active'
}

Add-TestCase 'A4' 'apply: console-lock setting failure is a warning only' {
    New-PDFakeDevice
    $script:Fake.FailOn = @('*8ec4b3a5-6868-48c2-be75-4f3044be88a7*')
    Assert-Equal 0 (Invoke-PDTestApply) 'exit code'
    Assert-Equal $script:Temp $script:Fake.Active 'applied'
    Assert-Equal 2 @($script:LogLines | Where-Object { $_ -like '`[WARNING`]*Console lock display off*optional*' }).Count 'two warnings (AC, battery)'
}

Add-TestCase 'A5' 'apply: any other failure rolls back everything and exits 1' {
    $failures = @(
        @{ Why = 'sleep on battery'; FailOn = @('/setdcvalueindex*29f6c1db-86da-48c5-9fdb-f2b67b1f44da*') },
        @{ Why = 'display on AC'; FailOn = @('/setacvalueindex*3c0bc021-c8a8-4e07-a973-6b14cbcb2b7e*') },
        @{ Why = 'hibernate'; FailOn = @('*9d7815a6-7ee4-497e-8888-515a05f02364*') },
        @{ Why = 'duplicate'; FailOn = @('/duplicatescheme*') },
        @{ Why = 'rename'; FailOn = @('/changename*') },
        @{ Why = 'activate'; FailOn = @("/setactive $script:Temp") },
        @{ Why = 'activation not verified'; Stuck = $true },
        @{ Why = 'task registration'; RegisterFails = $true },
        @{ Why = 'work folder'; FolderFails = $true }
    )
    foreach ($case in $failures) {
        New-PDFakeDevice
        if ($case.FailOn) { $script:Fake.FailOn = $case.FailOn }
        if ($case.Stuck) { $script:Fake.StuckActive = $true }
        if ($case.RegisterFails) { $script:Fake.RegisterFails = $true }
        if ($case.FolderFails) { $script:Fake.FolderFails = $true }
        $code = Invoke-PDTestApply
        Assert-Equal 1 $code "$($case.Why): exit code"
        Assert-Equal $script:Balanced $script:Fake.Active "$($case.Why): original plan active"
        Assert-True (-not $script:Fake.Schemes.Contains($script:Temp)) "$($case.Why): temporary plan deleted"
        Assert-True ($null -eq $script:Fake.Task) "$($case.Why): no task"
        Assert-True (-not (Test-Path -LiteralPath $script:PDWorkFolder)) "$($case.Why): no work folder"
        if ($case.FolderFails) { Assert-Equal 0 @($script:Fake.Calls | Where-Object { $_ -match '^/(duplicatescheme|setactive|set.cvalueindex)' }).Count 'no plan change without a secured folder' }
    }
}

Add-TestCase 'A6' 'apply: a leftover active temporary plan is replaced; the original comes from state.json, else Balanced' {
    # With a valid state.json from an earlier run.
    New-PDFakeDevice -Extra @($script:Custom, $script:Temp) -Active $script:Temp
    [void][System.IO.Directory]::CreateDirectory($script:PDWorkFolder)
    $null = Write-PDEspState -State ([pscustomobject]@{ OriginalSchemeGuid = $script:Custom; TempSchemeGuid = $script:Temp; AppliedUtc = $script:Fake.Now.AddDays(-1); FirstUserSeenUtc = $null; KeepAwakeHours = 8; MaxDays = 30; DeployMode = 'X'; SourceCommit = 'y' })
    Assert-Equal 0 (Invoke-PDTestApply) 'exit code'
    Assert-True ($script:Fake.Calls -contains "/setactive $script:Custom") 'switched away from the leftover first'
    Assert-True ($script:Fake.Calls -contains "/delete $script:Temp") 'leftover deleted'
    Assert-True ($script:Fake.Calls -contains "/duplicatescheme $script:Custom $script:Temp") 'copied from the recorded original'
    Assert-Equal $script:Custom (Read-PDTestState).OriginalSchemeGuid 'original kept'
    Assert-Equal $script:Temp $script:Fake.Active 'active again'

    # Without state.json: Balanced.
    New-PDFakeDevice -Extra @($script:Custom, $script:Temp) -Active $script:Temp
    Assert-Equal 0 (Invoke-PDTestApply) 'exit code without state'
    Assert-Equal $script:Balanced (Read-PDTestState).OriginalSchemeGuid 'Balanced'

    # Not active leftover: deleted and rebuilt from the active plan.
    New-PDFakeDevice -Extra @($script:Custom, $script:Temp) -Active $script:Custom
    Assert-Equal 0 (Invoke-PDTestApply) 'exit code, inactive leftover'
    Assert-True ($script:Fake.Calls -contains "/delete $script:Temp") 'inactive leftover deleted'
    Assert-Equal $script:Custom (Read-PDTestState).OriginalSchemeGuid 'original is the active plan'
}

Add-TestCase 'A7' 'apply -Force: skips the Autopilot check' {
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply -Force) 'exit code'
    Assert-Equal $script:Temp $script:Fake.Active 'applied without FirstSync'
}

Add-TestCase 'A8' 'apply: unreadable active plan -> exit 1, nothing changed' {
    New-PDFakeDevice
    $script:Fake.FailOn = @('/getactivescheme')
    Assert-Equal 1 (Invoke-PDTestApply) 'exit code'
    Assert-Equal 0 @(Get-PDWriteCalls).Count 'nothing changed'
}

# ---------------------------------------------------------------------------
# Restore (fake device)
# ---------------------------------------------------------------------------

Add-TestCase 'R1' 'restore: waits while account setup runs; OOBE account does not start the clock' {
    New-PDFakeDevice -Extra @($script:Custom) -Active $script:Custom
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    foreach ($user in @('', 'defaultuser0', 'WORKGROUP\defaultuser1')) {
        $script:Fake.UserName = $user
        $script:Fake.Now = $script:Fake.Now.AddHours(10)
        $code = Invoke-PDEspRestore
        Assert-Equal 0 $code "'$user': exit code"
        Assert-Equal $script:Temp $script:Fake.Active "'$user': still awake"
        Assert-True ($null -eq (Read-PDTestState).FirstUserSeenUtc) "'$user': no first user"
        Assert-True ($null -ne $script:Fake.Task) "'$user': task kept"
    }
    Assert-True (@($script:LogLines | Where-Object { $_ -like '*Keeping the device awake*' }).Count -ge 3) 'logged each decision'
}

Add-TestCase 'R2' 'restore: 8 hours after the first real user -> original plan back, everything removed' {
    New-PDFakeDevice -Extra @($script:Custom) -Active $script:Custom
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $script:Fake.UserName = 'AzureAD\JaneDoe'
    $seen = $script:Fake.Now.AddMinutes(30)
    $script:Fake.Now = $seen
    Assert-Equal 0 (Invoke-PDEspRestore) 'first sight'
    Assert-Equal $seen (ConvertTo-PDUtcDate (Read-PDTestState).FirstUserSeenUtc) 'first user time recorded'
    $script:Fake.UserName = ''
    $script:Fake.Now = $seen.AddHours(7).AddMinutes(59)
    Assert-Equal 0 (Invoke-PDEspRestore) 'before the limit'
    Assert-Equal $script:Temp $script:Fake.Active 'still awake at 7:59'
    Assert-Equal $seen (ConvertTo-PDUtcDate (Read-PDTestState).FirstUserSeenUtc) 'first time not moved'
    $script:Fake.Now = $seen.AddHours(8).AddMinutes(1)
    Assert-Equal 0 (Invoke-PDEspRestore) 'after the limit'
    Assert-PDDeviceRestored -ExpectedActive $script:Custom -Why '8h limit'
    Assert-True (@($script:LogLines | Where-Object { $_ -like '*time limit after sign-in reached*' }).Count -eq 1) 'reason logged'
    # The user name is never logged.
    Assert-True (@($script:LogLines | Where-Object { $_ -like '*JaneDoe*' }).Count -eq 0) 'no user name in the log'
}

Add-TestCase 'R3' 'restore: account setup finished / absolute limit / -Force' {
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $script:Fake.FirstSync = @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1))
    Assert-Equal 0 (Invoke-PDEspRestore) 'finished'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'finished'
    Assert-True (@($script:LogLines | Where-Object { $_ -like '*Restoring: account setup finished*' }).Count -eq 1) 'reason'

    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $script:Fake.Now = $script:Fake.Now.AddDays(29)
    Assert-Equal 0 (Invoke-PDEspRestore) 'day 29'
    Assert-Equal $script:Temp $script:Fake.Active 'still awake on day 29'
    $script:Fake.Now = $script:Fake.Now.AddDays(1).AddMinutes(1)
    Assert-Equal 0 (Invoke-PDEspRestore) 'day 30'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'absolute'
    Assert-True (@($script:LogLines | Where-Object { $_ -like '*absolute limit reached*' }).Count -eq 1) 'reason'

    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    Assert-Equal 0 (Invoke-PDEspRestore -Force) 'forced'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'forced'
}

Add-TestCase 'R4' 'restore: a plan changed by hand is left alone; a deleted original falls back to Balanced' {
    New-PDFakeDevice -Extra @($script:Custom)
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $script:Fake.Active = $script:Custom
    Assert-Equal 0 (Invoke-PDEspRestore) 'exit (not forced: the plan change itself ends keep-awake)'
    Assert-PDDeviceRestored -ExpectedActive $script:Custom -Why 'hand-changed plan kept'
    Assert-True (@($script:LogLines | Where-Object { $_ -like '*Restoring: the temporary plan is no longer the active plan*' }).Count -eq 1) 'reason'
    Assert-True (-not ($script:Fake.Calls -contains "/setactive $script:Balanced")) 'no switch'

    New-PDFakeDevice -Extra @($script:Custom) -Active $script:Custom
    Assert-Equal 0 (Invoke-PDTestApply) 'applied from custom'
    $script:Fake.Schemes.Remove($script:Custom)
    Assert-Equal 0 (Invoke-PDEspRestore -Force) 'exit'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'original gone'
}

Add-TestCase 'R5' 'restore: unverified restore keeps everything for the next run; failed cleanup steps retry' {
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $script:Fake.StuckActive = $true
    Assert-Equal 1 (Invoke-PDEspRestore -Force) 'not verified'
    Assert-Equal $script:Temp $script:Fake.Active 'still temp'
    Assert-True ($script:Fake.Schemes.Contains($script:Temp)) 'temp kept'
    Assert-True ($null -ne $script:Fake.Task) 'task kept'
    Assert-True (Test-Path -LiteralPath (Join-Path $script:PDWorkFolder 'state.json')) 'state kept'
    $script:Fake.StuckActive = $false
    Assert-Equal 0 (Invoke-PDEspRestore -Force) 'next run'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'retry'

    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $script:Fake.FailOn = @("/delete $script:Temp")
    Assert-Equal 1 (Invoke-PDEspRestore -Force) 'delete fails'
    Assert-Equal $script:Balanced $script:Fake.Active 'plan already restored'
    Assert-True ($null -ne $script:Fake.Task) 'task kept for the retry'
    $script:Fake.FailOn = @()
    Assert-Equal 0 (Invoke-PDEspRestore) 'next run (not forced)'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'delete retry'

    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    # Path A: unregister fails twice. Task AND folder (restore script, valid state.json) are both
    # kept each time, so the task never points at a missing folder; the third run cleans up.
    $script:Fake.UnregisterFails = $true
    Assert-Equal 1 (Invoke-PDEspRestore -Force) 'unregister fails (1st)'
    Assert-PDTaskAndFolderKept -Why 'unregister fails (1st)'
    Assert-True ($null -ne (Read-PDEspState)) 'state.json still valid, so the next run takes the normal path'
    Assert-Equal 1 (Invoke-PDEspRestore) 'unregister fails (2nd, not forced)'
    Assert-PDTaskAndFolderKept -Why 'unregister fails (2nd)'
    Assert-True (@($script:LogLines | Where-Object { $_ -like '*Restoring: the temporary plan is no longer the active plan*' }).Count -ge 1) '2nd run took the normal path'
    $script:Fake.UnregisterFails = $false
    Assert-Equal 0 (Invoke-PDEspRestore) '3rd run: unregister works'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'unregister retry'
}

Add-TestCase 'X1' 'invariant, Path B: task lookup Unknown -> nothing removed, non-zero; next run cleans up' {
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $script:Fake.TaskLookupUnknown = $true
    Assert-Equal 1 (Invoke-PDEspRestore -Force) 'lookup unknown'
    Assert-PDTaskAndFolderKept -Why 'lookup unknown'
    Assert-True (-not ($script:Fake.Calls -contains '#unregister')) 'no unregister attempted on an unknown lookup'
    Assert-True (-not (Test-PDDeviceClean)) 'not clean while unknown'
    $script:Fake.TaskLookupUnknown = $false
    Assert-Equal 0 (Invoke-PDEspRestore) 'next run'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'after unknown'
}

Add-TestCase 'X2' 'invariant: Undo with unregister failure keeps the folder (the surviving task can still finish)' {
    New-PDFakeDevice -Extra @($script:Custom) -Active $script:Custom
    $script:Fake.RegisterStoresBad = $true
    $script:Fake.UnregisterFails = $true
    Assert-Equal 1 (Invoke-PDTestApply) 'apply fails at the task shape check'
    Assert-Equal $script:Custom $script:Fake.Active 'original plan back'
    Assert-True (-not $script:Fake.Schemes.Contains($script:Temp)) 'temporary plan deleted'
    Assert-PDTaskAndFolderKept -Why 'undo, unregister fails'
    Assert-Equal $script:Custom (Read-PDTestState).OriginalSchemeGuid 'state.json kept for the surviving task'

    # The surviving task's next run (restore script) finishes the job once unregister works.
    $script:Fake.UnregisterFails = $false
    Assert-Equal 0 (Invoke-PDEspRestore) 'surviving task run'
    Assert-PDDeviceRestored -ExpectedActive $script:Custom -Why 'after undo'
}

Add-TestCase 'X3' 'invariant: best-effort cleanup with unregister failure or unknown lookup keeps the folder' {
    foreach ($how in @('unregister fails', 'lookup unknown')) {
        New-PDFakeDevice
        Assert-Equal 0 (Invoke-PDTestApply) "$how : applied"
        Remove-Item -LiteralPath (Join-Path $script:PDWorkFolder 'state.json')
        if ($how -eq 'unregister fails') { $script:Fake.UnregisterFails = $true } else { $script:Fake.TaskLookupUnknown = $true }
        Assert-Equal 1 (Invoke-PDEspRestore) "$how : exit code"
        Assert-Equal $script:Balanced $script:Fake.Active "$how : plan restored"
        Assert-True ($null -ne $script:Fake.Task) "$how : task kept"
        Assert-True (Test-Path -LiteralPath (Join-Path $script:PDWorkFolder 'Restore-EspKeepAwake.ps1')) "$how : folder and restore script kept"
        $script:Fake.UnregisterFails = $false; $script:Fake.TaskLookupUnknown = $false
        Assert-Equal 0 (Invoke-PDEspRestore) "$how : next run"
        Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why "$how retry"
    }
}

Add-TestCase 'X4' 'invariant: device clean requires the task confirmed absent; -Remove reports it' {
    New-PDFakeDevice
    Assert-True (Test-PDDeviceClean) 'clean'
    $script:Fake.TaskLookupUnknown = $true
    Assert-True (-not (Test-PDDeviceClean)) 'not clean when the lookup is unknown'
    Assert-Equal 1 (Invoke-PDEspKeepAwakeMain -Remove) '-Remove reports not clean'
}

Add-TestCase 'X5' 'invariant: apply with an existing task that cannot be looked up or removed changes nothing' {
    New-PDFakeDevice
    $script:Fake.FirstSync = @(New-PDFirstSync)
    $script:Fake.TaskLookupUnknown = $true
    Assert-Equal 1 (Invoke-PDEspApply) 'lookup unknown'
    Assert-Equal 0 @(Get-PDWriteCalls).Count 'nothing changed (unknown)'

    New-PDFakeDevice
    $script:Fake.FirstSync = @(New-PDFirstSync)
    $script:Fake.Task = 'old task'
    $script:Fake.UnregisterFails = $true
    Assert-Equal 1 (Invoke-PDEspApply) 'old task cannot be removed'
    Assert-Equal 0 @(Get-PDWriteCalls | Where-Object { $_ -ne '#unregister' }).Count 'nothing else changed'

    New-PDFakeDevice
    $script:Fake.FirstSync = @(New-PDFirstSync)
    $script:Fake.Task = 'old task'
    Assert-Equal 0 (Invoke-PDEspApply) 'old task removed, then applied'
    Assert-True (Test-PDRestoreTaskShape -Task $script:Fake.Task) 'new task registered'
}

Add-TestCase 'X6' 'invariant: Remove-PDWorkFolder refuses while the task is present or unknown' {
    foreach ($how in @('present', 'unknown')) {
        New-PDFakeDevice
        [void][System.IO.Directory]::CreateDirectory($script:PDWorkFolder)
        if ($how -eq 'present') { $script:Fake.Task = 'task' } else { $script:Fake.TaskLookupUnknown = $true }
        $threw = $false
        try { Remove-PDWorkFolder } catch { $threw = $true; Assert-Like "*restore task is $how*" $_.Exception.Message "$how : reason" }
        Assert-True $threw "$how : refused"
        Assert-True (Test-Path -LiteralPath $script:PDWorkFolder) "$how : folder kept"
    }
}

Add-TestCase 'X7' 'task lookup: only Task Scheduler not-found is Absent (real read-only lookup of a task that does not exist)' {
    Reset-PDTestConstants
    $script:PDTaskPath = '\PowerDeploy-NoSuchTask-' + [guid]::NewGuid().ToString('N') + '\'
    $script:PDTaskName = 'No Such Task'
    try {
        $record = $null
        try { Get-ScheduledTask -TaskPath $script:PDTaskPath -TaskName $script:PDTaskName -ErrorAction Stop | Out-Null } catch { $record = $_ }
        Assert-True ($null -ne $record) 'a missing task throws'
        Assert-True (Test-PDTaskNotFoundError -ErrorRecord $record) "classified as not found ($($record.FullyQualifiedErrorId), $($record.CategoryInfo.Category))"
        $other = New-Object System.Management.Automation.ErrorRecord((New-Object System.UnauthorizedAccessException 'denied'), 'X', [System.Management.Automation.ErrorCategory]::PermissionDenied, $null)
        Assert-True (-not (Test-PDTaskNotFoundError -ErrorRecord $other)) 'access denied is not "not found"'
        $sameCategory = New-Object System.Management.Automation.ErrorRecord((New-Object System.Exception 'x'), 'SomethingElse', [System.Management.Automation.ErrorCategory]::ObjectNotFound, $null)
        Assert-True (-not (Test-PDTaskNotFoundError -ErrorRecord $sameCategory)) 'another ObjectNotFound error is not proof'
        Assert-True (-not (Test-PDTaskNotFoundError -ErrorRecord $null)) 'null'
        # The shipped lookup (the fake is replaced only inside this child scope).
        $def = @($script:TemplateFunctions | Where-Object { $_.Name -ceq 'Get-PDRestoreTaskLookup' })[0]
        $state = & { . ([scriptblock]::Create($def.Extent.Text)); (Get-PDRestoreTaskLookup).State }
        Assert-Equal 'Absent' $state 'real lookup of a missing task'
    } finally {
        Reset-PDTestConstants
    }
}

Add-TestCase 'R6' 'restore: missing / invalid state.json or an insecure folder -> clean up without it' {
    foreach ($how in @('missing', 'invalid', 'insecure')) {
        New-PDFakeDevice -Extra @($script:Custom) -Active $script:Custom
        Assert-Equal 0 (Invoke-PDTestApply) "$how : applied"
        $statePath = Join-Path $script:PDWorkFolder 'state.json'
        switch ($how) {
            'missing'  { Remove-Item -LiteralPath $statePath }
            'invalid'  { [System.IO.File]::WriteAllText($statePath, '{"OriginalSchemeGuid":"00000000-0000-0000-0000-00000000000x"}') }
            'insecure' { $script:Fake.FolderSecure = $false }
        }
        Assert-Equal 0 (Invoke-PDEspRestore) "$how : exit code"
        Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why $how
        if ($how -eq 'insecure') {
            Assert-True (@($script:LogLines | Where-Object { $_ -like '*renamed to*contents were not opened*' }).Count -eq 1) 'an insecure folder is renamed aside, not deleted'
        }
    }
}

# ---------------------------------------------------------------------------
# Forced mode (-Force outside account setup, for hands-on testing)
# ---------------------------------------------------------------------------

Add-TestCase 'F1' 'forced apply on a provisioned device: recorded, logged, and a restore check keeps it active' {
    New-PDFakeDevice -Extra @($script:Custom) -Active $script:Custom
    # An ordinary, already-provisioned device: account setup finished long ago, a user signed in.
    $script:Fake.FirstSync = @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1))
    $script:Fake.UserName = 'AzureAD\JaneDoe'
    Assert-Equal 0 (Invoke-PDEspApply) 'without -Force: nothing to do'
    Assert-Equal $script:Custom $script:Fake.Active 'not applied without -Force'

    Assert-Equal 0 (Invoke-PDTestApply -Force) 'forced apply'
    Assert-Equal $script:Temp $script:Fake.Active 'applied'
    Assert-Equal $true (Read-PDTestState).Forced 'state records Forced'
    Assert-True (@($script:LogLines | Where-Object { $_ -like '`[WARNING`]*FORCED MODE*account setup record is ignored*' }).Count -eq 1) 'forced mode logged at apply'

    $applied = $script:Fake.Now
    $script:LogLines = @()
    $script:Fake.Now = $applied.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'first restore check'
    Assert-Equal $script:Temp $script:Fake.Active 'still awake although IsSyncDone = 1'
    Assert-True ($null -ne $script:Fake.Task) 'task kept'
    Assert-True (@($script:LogLines | Where-Object { $_ -like '*Forced mode*account setup record is ignored*' }).Count -eq 1) 'forced mode logged on the restore check'
    Assert-True (@($script:LogLines | Where-Object { $_ -like '*Keeping the device awake: forced mode*' }).Count -eq 1) 'decision logged'
    Assert-True (@($script:LogLines | Where-Object { $_ -like '*Restoring*' }).Count -eq 0) 'no restore'
    Assert-Equal $applied.AddMinutes(10) (ConvertTo-PDUtcDate (Read-PDTestState).FirstUserSeenUtc) 'first user seen recorded'

    # Hours later, still within the limit.
    $script:Fake.Now = $applied.AddHours(7)
    Assert-Equal 0 (Invoke-PDEspRestore) 'seven hours'
    Assert-Equal $script:Temp $script:Fake.Active 'still awake at 7 h'
}

Add-TestCase 'F2' 'forced apply: restores after KeepAwakeHours from the first user seen, and on -Remove' {
    New-PDFakeDevice -Extra @($script:Custom) -Active $script:Custom
    $script:Fake.FirstSync = @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1))
    $script:Fake.UserName = 'AzureAD\JaneDoe'
    Assert-Equal 0 (Invoke-PDTestApply -Force) 'forced apply'
    $seen = $script:Fake.Now.AddMinutes(10)
    $script:Fake.Now = $seen
    Assert-Equal 0 (Invoke-PDEspRestore) 'first sight'
    $script:Fake.Now = $seen.AddHours(8).AddMinutes(-1)
    Assert-Equal 0 (Invoke-PDEspRestore) 'just before the limit'
    Assert-Equal $script:Temp $script:Fake.Active 'still awake'
    $script:Fake.Now = $seen.AddHours(8).AddMinutes(1)
    Assert-Equal 0 (Invoke-PDEspRestore) 'after the limit'
    Assert-PDDeviceRestored -ExpectedActive $script:Custom -Why 'forced, hours limit'
    Assert-True (@($script:LogLines | Where-Object { $_ -like '*Restoring: time limit after sign-in reached*' }).Count -eq 1) 'reason'

    # With no user ever seen, the days limit still ends it.
    New-PDFakeDevice
    $script:Fake.FirstSync = @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1))
    Assert-Equal 0 (Invoke-PDTestApply -Force) 'forced apply, no user'
    $script:Fake.Now = $script:Fake.Now.AddDays(30).AddMinutes(1)
    Assert-Equal 0 (Invoke-PDEspRestore) 'days limit'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'forced, days limit'

    # A plan change ends it.
    New-PDFakeDevice -Extra @($script:Custom)
    $script:Fake.FirstSync = @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1))
    Assert-Equal 0 (Invoke-PDTestApply -Force) 'forced apply'
    $script:Fake.Active = $script:Custom
    Assert-Equal 0 (Invoke-PDEspRestore) 'plan changed'
    Assert-PDDeviceRestored -ExpectedActive $script:Custom -Why 'forced, plan changed'

    # -Remove ends it at once.
    New-PDFakeDevice
    $script:Fake.FirstSync = @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1))
    Assert-Equal 0 (Invoke-PDTestApply -Force) 'forced apply'
    Assert-Equal 0 (Invoke-PDEspKeepAwakeMain -Remove) '-Remove'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'forced, -Remove'
}

Add-TestCase 'F3' 'not forced: IsSyncDone still restores (normal apply, and -Force during account setup)' {
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'normal apply'
    Assert-Equal $false (Read-PDTestState).Forced 'not forced'
    $script:Fake.FirstSync = @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1))
    Assert-Equal 0 (Invoke-PDEspRestore) 'restore check'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'normal, account setup finished'
    Assert-True (@($script:LogLines | Where-Object { $_ -like '*Forced mode*' }).Count -eq 0) 'no forced-mode line'

    # -Force on a device that IS in account setup is not forced mode.
    New-PDFakeDevice
    $script:Fake.FirstSync = @(New-PDFirstSync)
    Assert-Equal 0 (Invoke-PDTestApply -Force) '-Force during account setup'
    Assert-Equal $false (Read-PDTestState).Forced 'not recorded as forced'
    Assert-True (@($script:LogLines | Where-Object { $_ -like '*-Force: not needed*' }).Count -eq 1) 'logged'
    $script:Fake.FirstSync = @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1))
    Assert-Equal 0 (Invoke-PDEspRestore) 'restore check'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why '-Force in setup, account setup finished'

    # A state file without the Forced field (older copy) behaves as not forced.
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'apply'
    $statePath = Join-Path $script:PDWorkFolder 'state.json'
    $o = Read-PDTestState
    $legacy = [ordered]@{ OriginalSchemeGuid = $o.OriginalSchemeGuid; TempSchemeGuid = $o.TempSchemeGuid; AppliedUtc = [string]$o.AppliedUtc; FirstUserSeenUtc = $null; KeepAwakeHours = 8; MaxDays = 30; DeployMode = 'X'; SourceCommit = 'y' }
    if ($o.AppliedUtc -is [datetime]) { $legacy.AppliedUtc = ConvertTo-PDIsoUtc -Date $o.AppliedUtc }
    [System.IO.File]::WriteAllText($statePath, ($legacy | ConvertTo-Json))
    $script:Fake.FirstSync = @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1))
    Assert-Equal 0 (Invoke-PDEspRestore) 'legacy state'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'legacy state, account setup finished'
}

# ---------------------------------------------------------------------------
# Power policy and sleep detection (read only, logging; fake registry and System log)
# ---------------------------------------------------------------------------

$script:GuidDisplay = '3c0bc021-c8a8-4e07-a973-6b14cbcb2b7e'
$script:GuidConLock = '8ec4b3a5-6868-48c2-be75-4f3044be88a7'
$script:GuidSleep   = '29f6c1db-86da-48c5-9fdb-f2b67b1f44da'
$script:GuidHiber   = '9d7815a6-7ee4-497e-8888-515a05f02364'
$script:NoneLine    = '[INFO] Power policy: none controls display off, display off while locked, sleep or hibernate.'

function Get-PDLogMatches { param([string]$Pattern) return @($script:LogLines | Where-Object { $_ -like $Pattern }) }
function Get-PDLocalText { param([datetime]$Utc, [switch]$Seconds) return (Format-PDLocalTime -Utc $Utc -NowUtc $script:Fake.Now -Seconds:$Seconds) }

Add-TestCase 'P1' 'power policy at apply: none -> one INFO line; inactivity lock none; recorded in state.json' {
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq $script:NoneLine }).Count ('none line; log: ' + ($script:LogLines -join ' | '))
    Assert-Equal 1 (Get-PDLogMatches '`[INFO`] Inactivity lock: none.').Count 'inactivity lock none'
    Assert-Equal 0 (Get-PDLogMatches '*A power policy*').Count 'no per-setting lines'
    $state = Read-PDTestState
    Assert-Equal 'none' $state.PolicyFingerprint 'fingerprint'
    Assert-Equal $script:Fake.Now (ConvertTo-PDUtcDate $state.LastCheckUtc) 'cursor starts at AppliedUtc'
    Assert-Equal 0 ([int]$state.SleepCount) 'no sleep yet'
    Assert-True ($null -eq $state.FirstSleepUtc) 'no first sleep'
    # The first restore check, nothing changed: no policy line at all.
    $script:LogLines = @()
    $script:Fake.Now = $script:Fake.Now.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'restore check'
    Assert-Equal 0 (Get-PDLogMatches '*olicy*').Count 'silent while unchanged'
}

Add-TestCase 'P2' 'power policy at apply: one WARNING per controlled setting with its value and source; never = INFO; plan policy; apply unaffected' {
    New-PDFakeDevice -Extra @($script:Custom) -Active $script:Custom
    $script:Fake.Policy = New-PDFakePolicy -Values @{
        "$($script:GuidSleep)|AC"   = 900
        "$($script:GuidSleep)|DC"   = 0
        "$($script:GuidDisplay)|DC" = [int]-1
        "$($script:GuidConLock)|AC" = 60
        "$($script:GuidHiber)|AC"   = 'abc'
    } -Mdm @('StandbyTimeoutPluggedIn', 'StandbyTimeoutOnBattery', 'HibernateTimeoutPluggedIn') -ActiveScheme '{381B4222-F694-41F0-9685-FF5BB260DF2E}' -Inactivity 900 -InactivityMdm $true
    Assert-Equal 0 (Invoke-PDTestApply) 'applied although a policy exists'
    Assert-Equal $script:Temp $script:Fake.Active 'temporary plan active'
    $log = $script:LogLines -join ' | '
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq '[WARNING] A power policy controls Sleep (plugged in) = 900 s (source: Intune). It overrides keep-awake for that setting.' }).Count "sleep AC; log: $log"
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq '[INFO] A power policy controls Sleep (on battery) = never (source: Intune). That is the same value keep-awake sets.' }).Count 'sleep DC = never is INFO'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq '[WARNING] A power policy controls Display off (on battery) = 4294967295 s (source: Group Policy or another tool). It overrides keep-awake for that setting.' }).Count 'DWORD read as unsigned; other source'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq '[WARNING] A power policy controls Console lock display off (plugged in) = 60 s (source: Group Policy or another tool). It overrides keep-awake for that setting.' }).Count 'console lock'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq '[WARNING] A power policy controls Hibernate (plugged in) with a value that is not a number (source: Intune). It may override keep-awake for that setting.' }).Count 'not a number'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq '[WARNING] A power policy sets the active power plan = 381b4222-f694-41f0-9685-ff5bb260df2e (source: Group Policy or another tool). It can replace the temporary keep-awake plan.' }).Count 'plan policy'
    Assert-Equal 5 (Get-PDLogMatches '`[WARNING`] A power policy*').Count 'one WARNING per controlled setting (and the plan)'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq '[INFO] Inactivity lock: 900 s (policy, source: Intune).' }).Count 'inactivity lock'
    Assert-Equal 0 @($script:LogLines | Where-Object { $_ -ceq $script:NoneLine }).Count 'no none line'
    $fp = (Read-PDTestState).PolicyFingerprint
    Assert-True ($fp -cmatch '^[A-Za-z0-9=/,.-]+$') "fingerprint shape: $fp"
    Assert-True ($fp.Contains('S2A=900/I') -and $fp.Contains('S0D=4294967295/O') -and $fp.Contains('S3A=x/I') -and $fp.Contains('P=381b4222-f694-41f0-9685-ff5bb260df2e/O')) "fingerprint content: $fp"

    # Inactivity lock without Intune, and a plan value that is not a GUID.
    New-PDFakeDevice
    $script:Fake.Policy = New-PDFakePolicy -Inactivity 600 -ActiveScheme "x`r`ny"
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq '[INFO] Inactivity lock: 600 s (policy).' }).Count 'inactivity, other source'
    Assert-Equal 1 (Get-PDLogMatches '`[WARNING`] A power policy sets the active power plan = a value that is not a plan GUID (source: Group Policy or another tool)*').Count 'plan value not echoed'

    # Unreadable at apply: one WARNING, apply still succeeds.
    New-PDFakeDevice
    $script:Fake.PolicyThrows = $true
    Assert-Equal 0 (Invoke-PDTestApply) 'applied with an unreadable policy'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq '[WARNING] The power policy could not be read (UnauthorizedAccessException); it is not known whether a power policy overrides keep-awake.' }).Count 'unreadable warning'
    Assert-Equal 'unreadable' (Read-PDTestState).PolicyFingerprint 'unreadable recorded'
}

Add-TestCase 'P3' 'power policy between restore checks: one WARNING when it appears, silence while unchanged, one line for each later change' {
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied (no policy)'
    $tick = { $script:LogLines = @(); $script:Fake.Now = $script:Fake.Now.AddMinutes(10); Assert-Equal 0 (Invoke-PDEspRestore) 'restore check'; Assert-Equal $script:Temp $script:Fake.Active 'still awake' }

    & $tick
    Assert-Equal 0 (Get-PDLogMatches '*olicy*').Count 'unchanged: silent'

    $script:Fake.Policy = New-PDFakePolicy -Values @{ "$($script:GuidSleep)|AC" = 900 } -Mdm @('StandbyTimeoutPluggedIn')
    & $tick
    $lines = @(Get-PDLogMatches '*olicy*')
    Assert-Equal 1 $lines.Count ('one line: ' + ($script:LogLines -join ' | '))
    Assert-Equal '[WARNING] Power policy changed: Sleep (plugged in) = 900 s (source: Intune). A policy value other than never overrides keep-awake for that setting.' $lines[0] 'change line'
    Assert-Equal 'S2A=900/I' (Read-PDTestState).PolicyFingerprint 'new fingerprint saved'

    & $tick
    Assert-Equal 0 (Get-PDLogMatches '*olicy*').Count 'unchanged again: silent'
    & $tick
    Assert-Equal 0 (Get-PDLogMatches '*olicy*').Count 'still silent'

    $script:Fake.Policy = New-PDFakePolicy -Values @{ "$($script:GuidSleep)|AC" = 0; "$($script:GuidDisplay)|DC" = 0 } -Mdm @('StandbyTimeoutPluggedIn')
    & $tick
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq '[INFO] Power policy changed: Display off (on battery) = never (source: Group Policy or another tool); Sleep (plugged in) = never (source: Intune). That is the same value keep-awake sets.' }).Count ('changed to never: INFO; log: ' + ($script:LogLines -join ' | '))

    $script:Fake.Policy = New-PDFakePolicy
    & $tick
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq '[INFO] Power policy changed: none controls display off, display off while locked, sleep or hibernate now.' }).Count 'policy gone: INFO'

    $script:Fake.PolicyThrows = $true
    & $tick
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq '[WARNING] Power policy changed: it could not be read (UnauthorizedAccessException).' }).Count 'unreadable once'
    & $tick
    Assert-Equal 0 (Get-PDLogMatches '*olicy*').Count 'still unreadable: silent'
}

Add-TestCase 'P4' 'sleep events between checks: WARNING per sleep, INFO per wake, counter, cursor advance, no double count at the boundary' {
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    $check1 = $t0.AddMinutes(10)
    $cursor1 = $check1.AddSeconds(-5)
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(5) -Reason 'Idle Timeout'
    Add-PDFakeEvent -Id 507 -AtUtc $t0.AddMinutes(7) -Reason 'Input Keyboard'
    Add-PDFakeEvent -Id 42 -AtUtc $cursor1 -Reason 'Hibernate from Sleep - Standby Battery Budget Exceeded'
    Add-PDFakeEvent -Id 1 -AtUtc $cursor1.AddSeconds(2) -Reason 'Unknown' -Provider 'Microsoft-Windows-Power-Troubleshooter'
    # Before the apply: never counted.
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(-3) -Reason 'Lid'

    $script:LogLines = @()
    $script:Fake.Now = $check1
    Assert-Equal 0 (Invoke-PDEspRestore) 'check 1'
    Assert-Equal $script:Temp $script:Fake.Active 'decision unchanged: still awake'
    $log = $script:LogLines -join ' | '
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq "[WARNING] The device went to sleep at $(Get-PDLocalText $t0.AddMinutes(5) -Seconds) (Modern Standby, reason: Idle Timeout) while keep-awake was active." }).Count "506 line; log: $log"
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq "[INFO] The device woke at $(Get-PDLocalText $t0.AddMinutes(7) -Seconds) (Modern Standby ended, reason: Input Keyboard)." }).Count '507 line'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq "[WARNING] The device went to sleep at $(Get-PDLocalText $cursor1 -Seconds) (sleep, reason: Hibernate from Sleep - Standby Battery Budget Exceeded) while keep-awake was active." }).Count '42 at the boundary is counted now'
    Assert-Equal 0 (Get-PDLogMatches '*resumed from sleep*').Count 'an event after the cursor waits for the next check'
    Assert-Equal 0 (Get-PDLogMatches '*reason: Lid*').Count 'an event before the apply is not counted'
    Assert-Equal 1 @($script:Fake.EventQueries | Where-Object { $_ -ceq "Microsoft-Windows-Kernel-Power|$(ConvertTo-PDIsoUtc -Date $t0)" }).Count 'first read starts at AppliedUtc'
    $state = Read-PDTestState
    Assert-Equal 2 ([int]$state.SleepCount) 'two sleeps'
    Assert-Equal $t0.AddMinutes(5) (ConvertTo-PDUtcDate $state.FirstSleepUtc) 'first sleep time'
    Assert-Equal $cursor1 (ConvertTo-PDUtcDate $state.LastCheckUtc) 'cursor = 5 s before the check'

    $script:LogLines = @()
    $script:Fake.EventQueries.Clear()
    $script:Fake.Now = $t0.AddMinutes(20)
    Assert-Equal 0 (Invoke-PDEspRestore) 'check 2'
    Assert-Equal 1 @($script:Fake.EventQueries | Where-Object { $_ -ceq "Microsoft-Windows-Power-Troubleshooter|$(ConvertTo-PDIsoUtc -Date $cursor1)" }).Count 'second read starts at the cursor'
    Assert-Equal 0 (Get-PDLogMatches '*went to sleep*').Count ('nothing counted twice: ' + ($script:LogLines -join ' | '))
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq "[INFO] The device woke at $(Get-PDLocalText $cursor1.AddSeconds(2) -Seconds) (resumed from sleep, reason: Unknown)." }).Count 'Power-Troubleshooter wake'
    $state = Read-PDTestState
    Assert-Equal 2 ([int]$state.SleepCount) 'still two'
    Assert-Equal $t0.AddMinutes(20).AddSeconds(-5) (ConvertTo-PDUtcDate $state.LastCheckUtc) 'cursor advanced'

    # A check with nothing new: no line, state.json not rewritten.
    $before = [System.IO.File]::ReadAllText((Join-Path $script:PDWorkFolder 'state.json'))
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddMinutes(30)
    Assert-Equal 0 (Invoke-PDEspRestore) 'check 3'
    Assert-Equal 0 @($script:LogLines | Where-Object { ($_ -clike '*The device went*') -or ($_ -clike '*The device woke*') }).Count 'nothing new'
    Assert-Equal $before ([System.IO.File]::ReadAllText((Join-Path $script:PDWorkFolder 'state.json'))) 'state.json not rewritten when nothing changed'

    # Sleep after that: counted from the saved cursor (the window simply grows).
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(33) -Reason 'Idle Timeout'
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddMinutes(40)
    Assert-Equal 0 (Invoke-PDEspRestore) 'check 4'
    Assert-Equal 1 (Get-PDLogMatches '`[WARNING`] The device went to sleep at*').Count 'one new sleep'
    Assert-Equal 3 ([int](Read-PDTestState).SleepCount) 'three'
    Assert-Equal $t0.AddMinutes(5) (ConvertTo-PDUtcDate (Read-PDTestState).FirstSleepUtc) 'first sleep kept'
}

Add-TestCase 'P5' 'event read failure: one WARNING, cursor not advanced, restore decision unchanged; the next check reads the period again' {
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(5)
    $script:Fake.EventsThrow = $true
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'exit code unchanged'
    Assert-Equal $script:Temp $script:Fake.Active 'still awake'
    Assert-True ($null -ne $script:Fake.Task) 'task kept'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq '[WARNING] Sleep and wake events could not be read from the System log (InvalidOperationException); the next check reads them again.' }).Count ('warning; log: ' + ($script:LogLines -join ' | '))
    Assert-Equal 1 (Get-PDLogMatches '*Keeping the device awake*').Count 'decision logged as usual'
    $state = Read-PDTestState
    Assert-Equal $t0 (ConvertTo-PDUtcDate $state.LastCheckUtc) 'cursor not advanced'
    Assert-Equal 0 ([int]$state.SleepCount) 'nothing counted'

    $script:Fake.EventsThrow = $false
    $script:Fake.EventQueries.Clear()
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddMinutes(20)
    Assert-Equal 0 (Invoke-PDEspRestore) 'next check'
    Assert-Equal 2 @($script:Fake.EventQueries | Where-Object { $_ -like "*|$(ConvertTo-PDIsoUtc -Date $t0)" }).Count 'both providers read again from the old cursor'
    Assert-Equal 1 (Get-PDLogMatches '`[WARNING`] The device went to sleep at*').Count 'the missed sleep is reported now'
    Assert-Equal 1 ([int](Read-PDTestState).SleepCount) 'counted once'
}

Add-TestCase 'P6' 'summary at restore: 0 and N sleeps, every reason (setup finished, -Force, -Remove, forced mode), after keep-awake is removed; no event or policy read before the restore' {
    # 0 sleeps, account setup finished.
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddMinutes(22)
    $script:Fake.FirstSync = @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1))
    # The event log and the policy registry must not be needed for the restore: a read there would
    # throw. The restore completes; only the summary notes the failed read.
    $script:Fake.PolicyThrows = $true
    Assert-Equal 0 (Invoke-PDEspRestore) 'restored'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'setup finished'
    Assert-Equal 0 (Get-PDLogMatches '*olicy*').Count 'no policy read on the restore path'
    $summary = "[INFO] Keep-awake was active from $(Get-PDLocalText $t0) to $(Get-PDLocalText $t0.AddMinutes(22)) (local time); the device did not sleep."
    $lines = @($script:LogLines)
    $iSummary = [array]::IndexOf($lines, $summary)
    Assert-True ($iSummary -ge 0) ('summary; log: ' + ($lines -join ' | '))
    $iRemoved = -1; for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -like '*Keep-awake removed*') { $iRemoved = $i } }
    Assert-True (($iRemoved -ge 0) -and ($iRemoved -lt $iSummary)) 'the summary comes after keep-awake was removed'
    Assert-Equal ($lines.Count - 1) $iSummary 'the summary is the last line'

    # The event read hangs or fails: the restore is already done when it runs.
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $script:Fake.EventsThrow = $true
    $script:Fake.FirstSync = @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1))
    $script:Fake.Now = $script:Fake.Now.AddMinutes(10)
    $script:LogLines = @()
    Assert-Equal 0 (Invoke-PDEspRestore) 'restored although the event log fails'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'event log fails'
    $iRead = -1; $iRemoved = -1
    for ($i = 0; $i -lt $script:LogLines.Count; $i++) {
        if ($script:LogLines[$i] -like '*could not be read from the System log*') { $iRead = $i }
        if ($script:LogLines[$i] -like '*Keep-awake removed*') { $iRemoved = $i }
    }
    Assert-True (($iRemoved -ge 0) -and ($iRemoved -lt $iRead)) ('the event log is read only after the restore; log: ' + ($script:LogLines -join ' | '))

    # N sleeps, -Force: the final read in that run counts the last one too.
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(5)
    Add-PDFakeEvent -Id 507 -AtUtc $t0.AddMinutes(6) -Reason 'Input Keyboard'
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(14)
    $script:Fake.Now = $t0.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'check'
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddMinutes(16)
    Assert-Equal 0 (Invoke-PDEspRestore -Force) 'forced restore'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why '-Force'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq "[WARNING] Keep-awake was active from $(Get-PDLocalText $t0) to $(Get-PDLocalText $t0.AddMinutes(16)) (local time); the device went to sleep 2 time(s), first at $(Get-PDLocalText $t0.AddMinutes(5) -Seconds)." }).Count ('N summary; log: ' + ($script:LogLines -join ' | '))
    Assert-Equal 1 (Get-PDLogMatches '`[WARNING`] The device went to sleep at*').Count 'the last sleep was read in the final run'
    Assert-Equal 0 (Get-PDLogMatches '*sleep and power policy record could not be saved*').Count 'the final read does not try to save (state.json is gone)'

    # -Remove (platform script) and forced mode (days limit): one summary each.
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $script:LogLines = @()
    Assert-Equal 0 (Invoke-PDEspKeepAwakeMain -Remove) '-Remove'
    Assert-Equal 1 (Get-PDLogMatches '`[INFO`] Keep-awake was active from *the device did not sleep.').Count '-Remove summary'

    New-PDFakeDevice
    $script:Fake.FirstSync = @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1))
    Assert-Equal 0 (Invoke-PDTestApply -Force) 'forced apply'
    $script:LogLines = @()
    $script:Fake.Now = $script:Fake.Now.AddDays(30).AddMinutes(1)
    Assert-Equal 0 (Invoke-PDEspRestore) 'days limit'
    Assert-Equal 1 (Get-PDLogMatches '`[INFO`] Keep-awake was active from ????-??-?? ??:?? to ??:?? (local time); the device did not sleep.').Count ('forced-mode summary with the start date; log: ' + ($script:LogLines -join ' | '))

    # Not restoring: no summary.
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $script:LogLines = @()
    Assert-Equal 0 (Invoke-PDEspRestore) 'waiting'
    Assert-Equal 0 (Get-PDLogMatches '*Keep-awake was active*').Count 'no summary while waiting'
}

Add-TestCase 'P7' 'state.json: the current shape (without the new fields) loads; invalid new fields are ignored, never invalidate the state' {
    New-PDFakeDevice
    [void][System.IO.Directory]::CreateDirectory($script:PDWorkFolder)
    $good = @{ OriginalSchemeGuid = $script:Custom; TempSchemeGuid = $script:Temp; AppliedUtc = '2026-12-11T10:20:30Z'; FirstUserSeenUtc = $null; KeepAwakeHours = 8; MaxDays = 30; DeployMode = 'X'; SourceCommit = 'y'; Forced = $false }
    $applied = ConvertTo-PDUtcDate '2026-12-11T10:20:30Z'
    $s = ConvertTo-PDEspState ([pscustomobject]$good)
    Assert-True ($null -ne $s) 'current shape loads'
    Assert-Equal $applied $s.LastCheckUtc 'LastCheckUtc defaults to AppliedUtc'
    Assert-Equal 0 $s.SleepCount 'SleepCount 0'
    Assert-True ($null -eq $s.FirstSleepUtc) 'FirstSleepUtc null'
    Assert-True ($null -eq $s.PolicyFingerprint) 'PolicyFingerprint null'
    Assert-Equal $false $s.SleepCheckGap 'SleepCheckGap false'

    $valid = @{} + $good
    $valid['LastCheckUtc'] = '2026-12-11T11:00:00Z'; $valid['SleepCount'] = 3; $valid['FirstSleepUtc'] = '2026-12-11T10:40:00Z'; $valid['PolicyFingerprint'] = 'S2A=900/I,P=x/O'; $valid['SleepCheckGap'] = $true
    $s = ConvertTo-PDEspState ([pscustomobject]$valid)
    Assert-Equal (ConvertTo-PDUtcDate '2026-12-11T11:00:00Z') $s.LastCheckUtc 'valid cursor kept'
    Assert-Equal 3 $s.SleepCount 'valid count kept'
    Assert-Equal (ConvertTo-PDUtcDate '2026-12-11T10:40:00Z') $s.FirstSleepUtc 'valid first sleep kept'
    Assert-Equal 'S2A=900/I,P=x/O' $s.PolicyFingerprint 'valid fingerprint kept'
    Assert-Equal $true $s.SleepCheckGap 'valid gap flag kept'
    # A cursor earlier than AppliedUtc is valid (set back after the clock moved backwards).
    $early = @{} + $valid; $early['LastCheckUtc'] = '2026-12-10T00:00:00Z'
    Assert-Equal (ConvertTo-PDUtcDate '2026-12-10T00:00:00Z') (ConvertTo-PDEspState ([pscustomobject]$early)).LastCheckUtc 'an earlier cursor is kept'

    $invalid = @(
        @{ Field = 'LastCheckUtc'; Value = 'yesterday'; Default = $applied }, @{ Field = 'LastCheckUtc'; Value = 5; Default = $applied },
        @{ Field = 'SleepCheckGap'; Value = 'true'; Default = $false }, @{ Field = 'SleepCheckGap'; Value = 1; Default = $false },
        @{ Field = 'SleepCount'; Value = -1; Default = 0 }, @{ Field = 'SleepCount'; Value = 'many'; Default = 0 }, @{ Field = 'SleepCount'; Value = 1.5; Default = 0 },
        @{ Field = 'SleepCount'; Value = $true; Default = 0 }, @{ Field = 'SleepCount'; Value = 2000000; Default = 0 },
        @{ Field = 'FirstSleepUtc'; Value = 'x'; Default = $null }, @{ Field = 'FirstSleepUtc'; Value = 7; Default = $null },
        @{ Field = 'PolicyFingerprint'; Value = "S2A=900/I`r`nForged"; Default = $null }, @{ Field = 'PolicyFingerprint'; Value = 5; Default = $null },
        @{ Field = 'PolicyFingerprint'; Value = ('x' * 700); Default = $null }, @{ Field = 'PolicyFingerprint'; Value = 'has space'; Default = $null },
        @{ Field = 'PolicyFingerprint'; Value = ''; Default = $null }
    )
    foreach ($case in $invalid) {
        $o = @{} + $valid
        $o[$case.Field] = $case.Value
        $s = ConvertTo-PDEspState ([pscustomobject]$o)
        $label = "$($case.Field) = '$($case.Value)'"
        Assert-True ($null -ne $s) "$label : the state stays valid"
        if ($null -eq $case.Default) { Assert-True ($null -eq $s.($case.Field)) "$label : ignored" } else { Assert-Equal $case.Default $s.($case.Field) "$label : ignored" }
        Assert-Equal $script:Custom $s.OriginalSchemeGuid "$label : the rest is intact"
    }

    # A state.json written by the current code (nine fields) on disk: loads, and a restore check
    # logs the full policy picture once (none was recorded), then stays silent.
    $legacy = [ordered]@{ OriginalSchemeGuid = $script:Balanced; TempSchemeGuid = $script:Temp; AppliedUtc = (ConvertTo-PDIsoUtc -Date $script:Fake.Now); FirstUserSeenUtc = $null; KeepAwakeHours = 8; MaxDays = 30; DeployMode = 'X'; SourceCommit = 'y'; Forced = $false }
    New-PDFakeDevice -Extra @($script:Temp) -Active $script:Temp
    $script:Fake.Task = 'task'
    [void][System.IO.Directory]::CreateDirectory($script:PDWorkFolder)
    [System.IO.File]::WriteAllText((Join-Path $script:PDWorkFolder 'state.json'), ($legacy | ConvertTo-Json))
    $read = Read-PDEspState
    Assert-True ($null -ne $read) 'current shape on disk loads'
    $script:Fake.Now = $script:Fake.Now.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'restore check on the current shape'
    Assert-Equal $script:Temp $script:Fake.Active 'still awake'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq $script:NoneLine }).Count 'full picture once'
    $raw = [System.IO.File]::ReadAllText((Join-Path $script:PDWorkFolder 'state.json'))
    Assert-True ($raw -match '"PolicyFingerprint":\s+"none"') 'fingerprint added'
    Assert-True ($raw -match '"SleepCount":\s+0') 'count added'
    $script:LogLines = @()
    $script:Fake.Now = $script:Fake.Now.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'next check'
    Assert-Equal 0 (Get-PDLogMatches '*olicy*').Count 'silent'

    # Round trip of every new field.
    $read = Read-PDEspState
    $read.SleepCount = 4; $read.FirstSleepUtc = $read.AppliedUtc.AddMinutes(3); $read.LastCheckUtc = $read.AppliedUtc.AddMinutes(9); $read.PolicyFingerprint = 'S0A=60/O'; $read.SleepCheckGap = $true
    Assert-True (Write-PDEspState -State $read) 'written'
    $back = Read-PDEspState
    Assert-Equal 4 $back.SleepCount 'count'
    Assert-Equal $read.FirstSleepUtc $back.FirstSleepUtc 'first sleep'
    Assert-Equal $read.LastCheckUtc $back.LastCheckUtc 'cursor'
    Assert-Equal 'S0A=60/O' $back.PolicyFingerprint 'fingerprint'
    Assert-Equal $true $back.SleepCheckGap 'gap flag'
    Assert-True ([System.IO.File]::ReadAllText((Join-Path $script:PDWorkFolder 'state.json')) -match '"SleepCheckGap":\s+true') 'gap flag as a JSON boolean'
}

Add-TestCase 'P8' 'restore on IsSyncDone still happens when the event read, the policy read, or both throw' {
    foreach ($how in @('events', 'policy', 'both')) {
        New-PDFakeDevice -Extra @($script:Custom) -Active $script:Custom
        Assert-Equal 0 (Invoke-PDTestApply) "$how : applied"
        $t0 = $script:Fake.Now
        if ($how -ne 'policy') { $script:Fake.EventsThrow = $true }
        if ($how -ne 'events') { $script:Fake.PolicyThrows = $true }
        $script:Fake.FirstSync = @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1))
        $script:LogLines = @()
        $script:Fake.Now = $t0.AddMinutes(10)
        Assert-Equal 0 (Invoke-PDEspRestore) "$how : exit code"
        Assert-PDDeviceRestored -ExpectedActive $script:Custom -Why "$how throws"
        Assert-Equal 1 (Get-PDLogMatches '*Restoring: account setup finished*').Count "$how : reason"
        Assert-Equal 1 (Get-PDLogMatches '*Keep-awake was active from*').Count "$how : summary"
        if ($how -ne 'policy') {
            Assert-Equal 1 (Get-PDLogMatches "``[WARNING``]*; no sleep was recorded. The System log could not be read in this check, so sleep after $(Get-PDLocalText $t0 -Seconds) is not counted.").Count ("$how : summary does not claim the device did not sleep; log: " + ($script:LogLines -join ' | '))
            Assert-Equal 0 (Get-PDLogMatches '*did not sleep*').Count "$how : no 'did not sleep'"
        }
    }
}

Add-TestCase 'P9' 'state.json cannot be updated: WARNING, decision unchanged; the next check counts the same sleep once' {
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    $statePath = Join-Path $script:PDWorkFolder 'state.json'
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(5)
    (Get-Item -LiteralPath $statePath).Attributes = 'ReadOnly'
    try {
        $script:LogLines = @()
        $script:Fake.Now = $t0.AddMinutes(10)
        Assert-Equal 0 (Invoke-PDEspRestore) 'exit code'
        Assert-Equal $script:Temp $script:Fake.Active 'still awake'
        Assert-Equal 1 (Get-PDLogMatches '`[WARNING`] The sleep count and power policy record could not be saved in state.json*').Count ('warning; log: ' + ($script:LogLines -join ' | '))
        Assert-Equal 0 (Get-PDLogMatches '`[ERROR`]*').Count 'one WARNING only, no ERROR line'
        Assert-Equal 0 ([int](Read-PDTestState).SleepCount) 'nothing saved'
    } finally {
        (Get-Item -LiteralPath $statePath).Attributes = 'Normal'
    }
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddMinutes(20)
    $script:Fake.FirstSync = @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1))
    Assert-Equal 0 (Invoke-PDEspRestore) 'restore'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'after a failed save'
    Assert-Equal 1 (Get-PDLogMatches '*the device went to sleep 1 time(s)*').Count ('counted once; log: ' + ($script:LogLines -join ' | '))
}

Add-TestCase 'P10' 'event conversion: English reasons, other languages, no message, other events ignored, text made safe; local time format' {
    Reset-PDTestConstants
    $at = [DateTime]::SpecifyKind([datetime]'2026-12-11T12:09:51', [DateTimeKind]::Utc)
    $e = ConvertTo-PDPowerEvent -Record (New-PDFakeEvent -Id 506 -AtUtc $at -Reason 'Idle Timeout')
    Assert-Equal 'Sleep' $e.Kind '506 kind'
    Assert-Equal 'Modern Standby' $e.What '506 what'
    Assert-Equal 'Idle Timeout' $e.Reason '506 reason'
    Assert-Equal $at $e.TimeUtc 'time in UTC'
    Assert-Equal ([DateTimeKind]::Utc) $e.TimeUtc.Kind 'UTC kind'
    Assert-Equal 'Hibernate from Sleep - Standby Battery Budget Exceeded' (ConvertTo-PDPowerEvent -Record (New-PDFakeEvent -Id 42 -AtUtc $at -Reason 'Hibernate from Sleep - Standby Battery Budget Exceeded')).Reason '42 reason'
    Assert-Equal 'Wake' (ConvertTo-PDPowerEvent -Record (New-PDFakeEvent -Id 507 -AtUtc $at -Reason 'Power Button')).Kind '507 kind'
    $pt = ConvertTo-PDPowerEvent -Record (New-PDFakeEvent -Id 1 -AtUtc $at -Reason 'Unknown' -Provider 'Microsoft-Windows-Power-Troubleshooter')
    Assert-Equal 'Wake' $pt.Kind 'Power-Troubleshooter kind'
    Assert-Equal 'Unknown' $pt.Reason 'wake source'
    # The real Power-Troubleshooter 1 message (copied from a device, 170 characters): left-to-right
    # marks inside the dates, the wake source at the very end, longer than one log line.
    $lrm = [string][char]0x200E
    $nl = "`r`n"
    $realWake = "The system has returned from a low power state.$nl${nl}Sleep Time: ${lrm}2026${lrm}-${lrm}11${lrm}-${lrm}17T09:30:24.769801900Z${nl}Wake Time: ${lrm}2026${lrm}-${lrm}11${lrm}-${lrm}17T18:02:51.267021900Z$nl${nl}Wake Source: Unknown"
    Assert-Equal 170 $realWake.Length 'real message length'
    Assert-Equal 'Unknown' (ConvertTo-PDPowerEvent -Record (New-PDFakeEvent -Id 1 -AtUtc $at -Provider 'Microsoft-Windows-Power-Troubleshooter' -Message $realWake)).Reason 'real-length message: the whole wake source'
    Assert-Equal 'The system has returned from a low power state. Sleep Time: 2026-11-17T09:30:24.769801900Z Wake Time: 2026-11-17T18:02:51.267021900Z Wake Source: Unknown' (ConvertTo-PDLogText $realWake -MaxLength 0) 'left-to-right marks removed, dates intact'
    $longSource = 'Device -USB Composite Device ' + ('(very long device description) ' * 10) + 'end'
    $longWake = $realWake.Replace('Wake Source: Unknown', "Wake Source: $longSource")
    $reason = (ConvertTo-PDPowerEvent -Record (New-PDFakeEvent -Id 1 -AtUtc $at -Provider 'Microsoft-Windows-Power-Troubleshooter' -Message $longWake)).Reason
    Assert-Equal 160 $reason.Length 'a long wake source is cut to 160 characters'
    Assert-True ($reason.StartsWith('Device -USB Composite Device (very long device description)')) "from the start of the wake source: $reason"
    Assert-True ($reason.EndsWith('...') -and -not $reason.EndsWith('....')) "a cut reason ends with exactly '...': $reason"
    $other = ConvertTo-PDPowerEvent -Record (New-PDFakeEvent -Id 506 -AtUtc $at -Message "Das System wechselt in den modernen Standbymodus.`r`n`r`nGrund: Leerlauftimeout.")
    Assert-Equal 'Das System wechselt in den modernen Standbymodus. Grund: Leerlauftimeout.' $other.Reason 'another language: the trimmed message'
    Assert-Equal 'reason code 12' (ConvertTo-PDPowerEvent -Record (New-PDFakeEvent -Id 506 -AtUtc $at -Message '')).Reason 'no message: reason code from the event data'
    $long = ConvertTo-PDPowerEvent -Record (New-PDFakeEvent -Id 506 -AtUtc $at -Message ("Line one`r`n`tline two $([char]0x200E)" + ('y' * 300)))
    Assert-Equal 160 $long.Reason.Length 'at most 160 characters'
    Assert-True ($long.Reason.EndsWith('...')) 'a cut message ends with ...'
    Assert-True ($long.Reason -notmatch '[\r\n\t]' -and $long.Reason -notmatch [string][char]0x200E) 'no control or format characters'
    Assert-True ($null -eq (ConvertTo-PDPowerEvent -Record (New-PDFakeEvent -Id 41 -AtUtc $at))) 'Kernel-Power 41 ignored'
    Assert-True ($null -eq (ConvertTo-PDPowerEvent -Record (New-PDFakeEvent -Id 1 -AtUtc $at))) 'Kernel-Power 1 ignored'
    Assert-True ($null -eq (ConvertTo-PDPowerEvent -Record (New-PDFakeEvent -Id 506 -AtUtc $at -Provider 'Other'))) 'another provider ignored'
    Assert-True ($null -eq (ConvertTo-PDPowerEvent -Record $null)) 'null'

    $now = [DateTime]::SpecifyKind([datetime]'2026-12-11T12:30:00', [DateTimeKind]::Utc)
    $same = $now.AddMinutes(-20)
    if ($same.ToLocalTime().Date -eq $now.ToLocalTime().Date) {
        Assert-True ((Format-PDLocalTime -Utc $same -NowUtc $now -Seconds) -cmatch '^\d{2}:\d{2}:\d{2}$') 'today: HH:mm:ss'
        Assert-Equal $same.ToLocalTime().ToString('HH:mm', [System.Globalization.CultureInfo]::InvariantCulture) (Format-PDLocalTime -Utc $same -NowUtc $now) 'today: HH:mm local'
    }
    Assert-True ((Format-PDLocalTime -Utc $now.AddDays(-2) -NowUtc $now) -cmatch '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$') 'another day: with the date'
    Assert-Equal 4294967295 (ConvertTo-PDPolicyNumber ([int]-1)) 'DWORD unsigned'
    Assert-Equal 900 (ConvertTo-PDPolicyNumber '900') 'numeric text'
    Assert-True ($null -eq (ConvertTo-PDPolicyNumber ([byte[]]@(1, 2)))) 'binary is not a number'
}

function Get-PDSleepLines { return @($script:LogLines | Where-Object { $_ -clike '`[WARNING`] The device went to sleep at*' }) }
function Get-PDWakeLines { return @($script:LogLines | Where-Object { $_ -clike '`[INFO`] The device woke at*' }) }

Add-TestCase 'P12' 'per-read limit: 265 events over 30 days, read over several checks, each counted exactly once' {
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $script:PDPowerEventMaxRounds = 1
    $t0 = $script:Fake.Now
    $sleepTimes = @()
    for ($i = 0; $i -lt 245; $i++) {
        $at = $t0.AddMinutes(($i + 1) * 170)
        if (($i % 2) -eq 0) { Add-PDFakeEvent -Id 506 -AtUtc $at; $sleepTimes += $at } else { Add-PDFakeEvent -Id 507 -AtUtc $at -Reason 'Input Keyboard' }
    }
    for ($j = 0; $j -lt 20; $j++) { Add-PDFakeEvent -Id 1 -AtUtc $t0.AddMinutes($j * 2000 + 85) -Reason 'Unknown' -Provider 'Microsoft-Windows-Power-Troubleshooter' }
    Assert-Equal 265 $script:Fake.Events.Count 'events'

    $all = @()
    $cursors = @()
    $script:Fake.Now = $t0.AddDays(29).AddHours(20)
    for ($check = 1; $check -le 10; $check++) {
        $script:LogLines = @()
        Assert-Equal 0 (Invoke-PDEspRestore) "check $check"
        Assert-Equal $script:Temp $script:Fake.Active "check $check : still awake"
        $all += @(Get-PDSleepLines) + @(Get-PDWakeLines)
        $more = @(Get-PDLogMatches '*the next check reads the rest*').Count
        if ($more -eq 0) { break }
        # Not caught up: the cursor was saved where reading stopped.
        $cursors += ConvertTo-PDUtcDate (Read-PDTestState).LastCheckUtc
        $script:Fake.Now = $script:Fake.Now.AddMinutes(10)
    }
    Assert-True ($check -ge 3) "several checks were needed ($check)"
    Assert-True ($check -lt 10) 'caught up'
    for ($i = 1; $i -lt $cursors.Count; $i++) { Assert-True ($cursors[$i] -gt $cursors[$i - 1]) "cursor moves forward at check $($i + 1)" }
    Assert-Equal 265 $all.Count 'every event logged'
    Assert-Equal 265 @($all | Select-Object -Unique).Count 'none logged twice'
    $state = Read-PDTestState
    Assert-Equal 123 ([int]$state.SleepCount) 'every sleep counted once'
    Assert-Equal $sleepTimes[0] (ConvertTo-PDUtcDate $state.FirstSleepUtc) 'first sleep'
    Assert-Equal $false $state.SleepCheckGap 'nothing missed'

    $script:LogLines = @()
    $script:Fake.FirstSync = @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1))
    Assert-Equal 0 (Invoke-PDEspRestore) 'restore'
    Assert-Equal 1 (Get-PDLogMatches "``[WARNING``] Keep-awake was active from *; the device went to sleep 123 time(s), first at $(Get-PDLocalText $sleepTimes[0] -Seconds).").Count ('summary; log: ' + ($script:LogLines -join ' | '))
}

Add-TestCase 'P13' 'per-read limit: a burst above the limit within one interval is counted over successive checks, or in one check with repeated reads' {
    foreach ($rounds in @(1, 5)) {
        New-PDFakeDevice
        Assert-Equal 0 (Invoke-PDTestApply) "$rounds : applied"
        $script:PDPowerEventMax = 10
        $script:PDPowerEventMaxRounds = $rounds
        $t0 = $script:Fake.Now
        for ($i = 0; $i -lt 25; $i++) {
            $id = 507; if (($i % 2) -eq 0) { $id = 506 }
            Add-PDFakeEvent -Id $id -AtUtc $t0.AddSeconds(30 + 20 * $i)
        }
        $all = @()
        $checks = 0
        $script:Fake.Now = $t0.AddMinutes(10)
        do {
            $checks++
            $script:LogLines = @()
            Assert-Equal 0 (Invoke-PDEspRestore) "$rounds : check $checks"
            $all += @(Get-PDSleepLines) + @(Get-PDWakeLines)
            $done = (@(Get-PDLogMatches '*the next check reads the rest*').Count -eq 0)
            $script:Fake.Now = $script:Fake.Now.AddMinutes(10)
        } while ((-not $done) -and ($checks -lt 10))
        Assert-True $done "$rounds : caught up"
        if ($rounds -eq 1) { Assert-True ($checks -ge 3) "one read per check: several checks ($checks)" } else { Assert-Equal 1 $checks 'repeated reads: one check' }
        Assert-Equal 25 $all.Count "$rounds : all 25 logged"
        Assert-Equal 25 @($all | Select-Object -Unique).Count "$rounds : none twice"
        Assert-Equal 13 ([int](Read-PDTestState).SleepCount) "$rounds : 13 sleeps"
    }
}

Add-TestCase 'P14' 'per-read limit: more events than the limit within one second still makes progress; the loss is logged and the summary says so' {
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $script:PDPowerEventMax = 5
    $script:PDPowerEventMaxRounds = 1
    $t0 = $script:Fake.Now
    for ($k = 1; $k -le 8; $k++) { Add-PDFakeEvent -Id 506 -AtUtc $t0.AddSeconds(60).AddMilliseconds(10 * $k) }
    $cursors = @()
    $total = 0
    $script:Fake.Now = $t0.AddMinutes(10)
    for ($check = 1; $check -le 6; $check++) {
        $script:LogLines = @()
        Assert-Equal 0 (Invoke-PDEspRestore) "check $check"
        $total += @(Get-PDSleepLines).Count
        if (@(Get-PDLogMatches '*the next check reads the rest*').Count -eq 0) { break }
        $cursors += ConvertTo-PDUtcDate (Read-PDTestState).LastCheckUtc
        $script:Fake.Now = $script:Fake.Now.AddMinutes(10)
    }
    Assert-True ($check -lt 6) "no stall: caught up after $check checks"
    for ($i = 1; $i -lt $cursors.Count; $i++) { Assert-True ($cursors[$i] -gt $cursors[$i - 1]) "cursor moves forward at check $($i + 1)" }
    Assert-Equal $t0.AddSeconds(60) $cursors[0] 'first check: up to the last whole second fully read'
    Assert-Equal $t0.AddSeconds(61) $cursors[1] 'second check: forced one second on'
    Assert-Equal 5 $total 'the events read are counted once; the rest of that second is lost'
    Assert-Equal $true (Read-PDTestState).SleepCheckGap 'the loss is recorded'
    $script:LogLines = @()
    $script:Fake.FirstSync = @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1))
    Assert-Equal 0 (Invoke-PDEspRestore) 'restore'
    Assert-Equal 1 (Get-PDLogMatches '`[WARNING`] Keep-awake was active from *; the device went to sleep 5 time(s), first at *. Part of the period could not be checked (the clock moved backwards, or too many events came at once), so sleep may be missing from this count.').Count ('summary; log: ' + ($script:LogLines -join ' | '))

    # The loss warning itself.
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $script:PDPowerEventMax = 5
    $script:PDPowerEventMaxRounds = 5
    $t0 = $script:Fake.Now
    for ($k = 1; $k -le 8; $k++) { Add-PDFakeEvent -Id 506 -AtUtc $t0.AddSeconds(60).AddMilliseconds(10 * $k) }
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'one check'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq '[WARNING] More than 5 sleep and wake events within one second; some of them are not counted.' }).Count ('loss warning; log: ' + ($script:LogLines -join ' | '))
    Assert-Equal $t0.AddMinutes(10).AddSeconds(-5) (ConvertTo-PDUtcDate (Read-PDTestState).LastCheckUtc) 'caught up in one check'
}

Add-TestCase 'P15' 'clock moved backwards: one WARNING, cursor set back, later sleep counted; the summary does not claim the device did not sleep' {
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(5)
    $script:Fake.Now = $t0.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'check before the jump'
    Assert-Equal 1 ([int](Read-PDTestState).SleepCount) 'one sleep'

    # The clock is set back by an hour.
    $script:Fake.Now = $t0.AddMinutes(-50)
    $reset = $t0.AddMinutes(-50).AddSeconds(-5).AddMinutes(-10)
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(-55)
    $script:LogLines = @()
    Assert-Equal 0 (Invoke-PDEspRestore) 'check after the jump'
    Assert-Equal $script:Temp $script:Fake.Active 'decision unchanged'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq "[WARNING] The clock moved backwards while keep-awake was active (last check: $(Get-PDLocalText $t0.AddMinutes(10).AddSeconds(-5) -Seconds); now: $(Get-PDLocalText $t0.AddMinutes(-50) -Seconds)). Sleep is counted again from $(Get-PDLocalText $reset -Seconds); sleep before that may be missing." }).Count ('clock warning; log: ' + ($script:LogLines -join ' | '))
    Assert-Equal 1 @(Get-PDSleepLines).Count 'a sleep after the jump is counted'
    $state = Read-PDTestState
    Assert-Equal 2 ([int]$state.SleepCount) 'two sleeps'
    Assert-Equal $true $state.SleepCheckGap 'gap recorded'
    Assert-Equal $t0.AddMinutes(-50).AddSeconds(-5) (ConvertTo-PDUtcDate $state.LastCheckUtc) 'cursor earlier than AppliedUtc, saved'

    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(-45)
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddMinutes(-40)
    Assert-Equal 0 (Invoke-PDEspRestore) 'next check'
    Assert-Equal 0 (Get-PDLogMatches '*clock moved backwards*').Count 'warned only once'
    Assert-Equal 1 @(Get-PDSleepLines).Count 'counted'
    $script:LogLines = @()
    $script:Fake.FirstSync = @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1))
    Assert-Equal 0 (Invoke-PDEspRestore) 'restore'
    Assert-Equal 1 (Get-PDLogMatches '`[WARNING`] Keep-awake was active from *; the device went to sleep 3 time(s), first at *. Part of the period could not be checked (the clock moved backwards, or too many events came at once), so sleep may be missing from this count.').Count ('summary; log: ' + ($script:LogLines -join ' | '))

    # No sleep at all, AppliedUtc in the future at the first check: "no sleep was recorded".
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddHours(-2)
    Assert-Equal 0 (Invoke-PDEspRestore) 'first check, clock behind AppliedUtc'
    Assert-Equal 1 (Get-PDLogMatches '`[WARNING`] The clock moved backwards*').Count 'warned'
    Assert-Equal 1 @($script:Fake.EventQueries | Where-Object { $_ -ceq "Microsoft-Windows-Kernel-Power|$(ConvertTo-PDIsoUtc -Date $t0.AddHours(-2).AddSeconds(-5).AddMinutes(-10))" }).Count 'read from 10 minutes before now (AppliedUtc is in the future)'
    Assert-Equal $t0.AddHours(-2).AddSeconds(-5) (ConvertTo-PDUtcDate (Read-PDTestState).LastCheckUtc) 'then read up to now, saved before AppliedUtc'
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddHours(-2).AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'second check'
    Assert-Equal 0 (Get-PDLogMatches '*clock moved backwards*').Count 'not again: the earlier cursor loads'
    $script:LogLines = @()
    $script:Fake.FirstSync = @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1))
    Assert-Equal 0 (Invoke-PDEspRestore) 'restore'
    Assert-Equal 1 (Get-PDLogMatches '`[WARNING`] Keep-awake was active from *; no sleep was recorded. Part of the period could not be checked*').Count ('summary; log: ' + ($script:LogLines -join ' | '))
    Assert-Equal 0 (Get-PDLogMatches '*did not sleep*').Count "no 'did not sleep'"

    # A cursor slightly ahead (under 2 minutes) is not a clock jump.
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddMinutes(-1)
    Assert-Equal 0 (Invoke-PDEspRestore) 'jitter'
    Assert-Equal 0 (Get-PDLogMatches '*clock moved backwards*').Count 'no warning for jitter'
    Assert-Equal $t0 (ConvertTo-PDUtcDate (Read-PDTestState).LastCheckUtc) 'cursor unchanged'
}

Add-TestCase 'P11' 'this device, read only: the shipped event and policy readers run on this engine (Get-WinEvent, registry reads)' {
    Reset-PDTestConstants
    $names = @('Get-PDPowerEventRecords', 'Get-PDPowerPolicySnapshot')
    $defs = @($script:TemplateFunctions | Where-Object { $names -ccontains $_.Name })
    Assert-Equal 2 $defs.Count 'shipped readers found'
    $result = & {
        foreach ($def in $defs) { . ([scriptblock]::Create($def.Extent.Text)) }
        $now = [DateTime]::UtcNow
        $recent = Get-PDPowerEventsSince -AfterUtc $now.AddDays(-14) -UntilUtc $now
        $future = Get-PDPowerEventsSince -AfterUtc $now.AddYears(5) -UntilUtc $now.AddYears(6)
        # The UTC window is honored: same events as a direct query with a local StartTime (the form
        # Get-WinEvent expects), cut at the same UTC instant.
        $after = $now.AddDays(-2)
        $window = Get-PDPowerEventsSince -AfterUtc $after -UntilUtc $now
        $direct = @()
        foreach ($q in @(@{ P = 'Microsoft-Windows-Kernel-Power'; Id = @(506, 507, 42) }, @{ P = 'Microsoft-Windows-Power-Troubleshooter'; Id = @(1) })) {
            $direct += @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = $q.P; Id = $q.Id; StartTime = $after.ToLocalTime().AddHours(-2) } -ErrorAction SilentlyContinue | Where-Object { ($_.TimeCreated.ToUniversalTime() -gt $after) -and ($_.TimeCreated.ToUniversalTime() -le $now) })
        }
        # 14 days through the per-read limit: repeated reads count every event exactly once, the
        # same number as a direct query without a limit.
        $until14 = $now.AddTicks(-($now.Ticks % [TimeSpan]::TicksPerSecond)).AddSeconds(-5)
        $direct14 = 0
        foreach ($q in @(@{ P = 'Microsoft-Windows-Kernel-Power'; Id = @(506, 507, 42) }, @{ P = 'Microsoft-Windows-Power-Troubleshooter'; Id = @(1) })) {
            $direct14 += @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = $q.P; Id = $q.Id; StartTime = $now.AddDays(-14).ToLocalTime().AddHours(-2) } -ErrorAction SilentlyContinue | Where-Object { ($_.TimeCreated.ToUniversalTime() -gt $now.AddDays(-14)) -and ($_.TimeCreated.ToUniversalTime() -le $until14) }).Count
        }
        $script:LogLines = @()
        $st = [pscustomobject]@{ AppliedUtc = $now.AddDays(-14); LastCheckUtc = $null; SleepCount = 0; FirstSleepUtc = $null; SleepCheckGap = $false }
        $check = Invoke-PDSleepCheck -State $st -NowUtc $now -MaxRounds 100
        $logged = @($script:LogLines | Where-Object { ($_ -clike '*The device went to sleep at*') -or ($_ -clike '*The device woke at*') }).Count
        $snapshot = Get-PDPowerPolicySnapshot
        $policy = Get-PDPowerPolicyResult
        [pscustomobject]@{ Recent = $recent; Future = $future; Window = $window; DirectCount = $direct.Count; Direct14 = $direct14; Logged14 = $logged; Check14 = $check; Snapshot = $snapshot; Policy = $policy }
    }
    if ($result.Window.Complete) {
        Assert-Equal $result.DirectCount @($result.Window.Events).Count 'the UTC window matches a direct local-time query'
    }
    Assert-True $result.Check14.Complete '14 days read completely in repeated reads'
    Assert-Equal $result.Direct14 $result.Logged14 'every event of 14 days logged exactly once'
    $events = @($result.Recent.Events)
    for ($i = 0; $i -lt $events.Count; $i++) {
        Assert-True (@('Sleep', 'Wake') -contains $events[$i].Kind) "event $i kind"
        Assert-True (-not [string]::IsNullOrWhiteSpace($events[$i].Reason)) "event $i reason"
        Assert-Equal ([DateTimeKind]::Utc) $events[$i].TimeUtc.Kind "event $i UTC"
        if ($i -gt 0) { Assert-True ($events[$i].TimeUtc -ge $events[$i - 1].TimeUtc) "event $i in order" }
    }
    Write-Host ("      (this device: {0} sleep/wake event(s) in 14 days ({1} in the first capped read), {2} in 2 days; policy fingerprint '{3}')" -f $result.Direct14, $events.Count, $result.DirectCount, $result.Policy.Fingerprint) -ForegroundColor DarkGray
    Assert-Equal 0 @($result.Future.Events).Count 'no events found is not an error'
    Assert-Equal 8 @($result.Snapshot.Settings.Keys).Count 'eight setting values looked up'
    Assert-True $result.Policy.Ok 'the policy registry is readable'
    Assert-True ($result.Policy.Fingerprint -cmatch '^[A-Za-z0-9=/,.-]{1,600}$') 'fingerprint shape'
}

# ---------------------------------------------------------------------------
# Main (fake device)
# ---------------------------------------------------------------------------

Add-TestCase 'M1' 'main: not elevated -> exit 1, nothing touched; out-of-range limits -> exit 1' {
    New-PDFakeDevice
    $script:Fake.Elevated = $false
    $script:Fake.FirstSync = @(New-PDFirstSync)
    $code = Invoke-PDEspKeepAwakeMain
    Assert-Equal 1 $code 'exit code'
    Assert-Equal 0 $script:Fake.Calls.Count 'nothing touched'
    Assert-True (@($script:LogLines | Where-Object { $_ -like '*Administrator rights (or SYSTEM) are required*Nothing was changed*' }).Count -eq 1) 'message'
    $code = Invoke-PDEspKeepAwakeMain -Remove
    Assert-Equal 1 $code '-Remove not elevated'

    foreach ($limits in @(@(0, 30), @(169, 30), @(8, 0), @(8, 366), @('x', 30))) {
        New-PDFakeDevice
        $script:Fake.FirstSync = @(New-PDFirstSync)
        $script:PDKeepAwakeHours = $limits[0]; $script:PDMaxDays = $limits[1]
        Assert-Equal 1 (Invoke-PDEspKeepAwakeMain) "limits $($limits -join '/')"
        Assert-Equal 0 $script:Fake.Calls.Count "limits $($limits -join '/'): nothing touched"
    }
}

Add-TestCase 'M2' 'main: unstamped template runs with the defaults and says so' {
    New-PDFakeDevice
    $script:PDStamped = $false; $script:PDDeployMode = ''; $script:PDSourceCommit = ''
    $script:Fake.FirstSync = @(New-PDFirstSync)
    $code = Invoke-PDEspKeepAwakeMain
    Assert-Equal 0 $code 'exit code'
    Assert-True ($code -is [int]) 'one int'
    Assert-True (@($script:LogLines | Where-Object { $_ -like '*unstamped template*' }).Count -eq 1) 'unstamped line'
    Assert-Equal 'unknown' (Read-PDTestState).DeployMode 'blank mode recorded as unknown'
    Assert-Equal $script:Temp $script:Fake.Active 'applied'
}

Add-TestCase 'M3' 'main -Remove: after apply, and with nothing there -> device clean, exit 0' {
    New-PDFakeDevice -Extra @($script:Custom) -Active $script:Custom
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $code = Invoke-PDEspKeepAwakeMain -Remove
    Assert-Equal 0 $code 'exit code'
    Assert-PDDeviceRestored -ExpectedActive $script:Custom -Why 'remove after apply'

    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDEspKeepAwakeMain -Remove) 'nothing there'
    Assert-Equal 0 @($script:Fake.Calls | Where-Object { $_ -match '^/(setactive|delete)' }).Count 'nothing to change'

    # Leftover without a folder: temp plan active, task present.
    New-PDFakeDevice -Extra @($script:Temp) -Active $script:Temp
    $script:Fake.Task = 'stale'
    Assert-Equal 0 (Invoke-PDEspKeepAwakeMain -Remove) 'leftover'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'leftover remove'

    # Something cannot be cleaned: exit 1.
    New-PDFakeDevice -Extra @($script:Temp) -Active $script:Balanced
    $script:Fake.FailOn = @("/delete $script:Temp")
    Assert-Equal 1 (Invoke-PDEspKeepAwakeMain -Remove) 'not clean'
}

# ---------------------------------------------------------------------------
# Generator
# ---------------------------------------------------------------------------

Add-TestCase 'G1' 'generator: returns the org-registry-shaped hashtable; file name, BOM, size, header, stamps, parse' {
    $run = Invoke-PDGenerator -FunctionParams @{ DeployMode = 'PUBLIC-TESTING' }
    Assert-Equal 0 $run.Exit ("generator exit code: " + ($run.Text -join ' | '))
    Assert-True ($run.Result -is [hashtable]) 'a hashtable comes back'
    Assert-Equal 'PlatformScript,PlatformScriptDeployMode,PlatformScriptGeneratedAt,PlatformScriptSourceCommit' ((@($run.Result.Keys) | Sort-Object) -join ',') 'same keys as OrgRegistryPlatformScript'
    $path = $run.Result.PlatformScript
    Assert-True (Test-Path -LiteralPath $path) 'file exists'
    $script:Generated['Main'] = $run

    $commit = $run.Result.PlatformScriptSourceCommit
    . $helpersPath
    Assert-Equal (Get-PDOrgRegistrySourceCommit -RepoRoot $repoRoot -TemplateRelativePath $templateRel) $commit 'commit from the shared helper with this template'
    $porcelain = @(git -C $repoRoot status --porcelain -- $templateRel 2>$null)
    Assert-Equal ([bool]($porcelain.Count -gt 0)) ($commit -like '*.UnstagedChanges') 'marker follows this template'
    Assert-True ((Split-Path $path -Leaf) -cmatch ('^PowerDeploy-EspKeepAwake_' + [regex]::Escape($commit) + '_\d{8}_\d{6}\.ps1$')) "file name: $(Split-Path $path -Leaf)"
    Assert-Equal 'PUBLIC-TESTING' $run.Result.PlatformScriptDeployMode 'mode returned'
    Assert-True ($run.Result.PlatformScriptGeneratedAt -cmatch '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$') 'generated time'

    $bytes = [System.IO.File]::ReadAllBytes($path)
    Assert-True (($bytes[0] -eq 0xEF) -and ($bytes[1] -eq 0xBB) -and ($bytes[2] -eq 0xBF)) 'UTF-8 BOM'
    Assert-True ($bytes.Length -lt 200KB) "smaller than 200 KB ($($bytes.Length))"
    $content = [System.IO.File]::ReadAllText($path)
    Assert-True ($content.Contains("`r`n") -and -not ($content -match '(?<!\r)\n')) 'CRLF'
    Assert-True ($content -notlike '*#__PD_STAMP_HEADER__*') 'header marker replaced'
    Assert-Equal 1 ([regex]::Matches($content, '#__PD_STAMP_BEGIN__')).Count 'begin marker once'
    Assert-Like '*# Deploy mode   : PUBLIC-TESTING*' $content 'header mode'
    Assert-Like "*# Source commit : $commit*" $content 'header commit'
    Assert-Like "*# Generated     : $($run.Result.PlatformScriptGeneratedAt)*" $content 'header time'
    $errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$errors)
    Assert-Equal 0 @($errors).Count 'parses'

    $values = & ([scriptblock]::Create((Get-PDStampBlock -Content $content) + "`n" + 'return ,@($PDStamped, $PDDeployMode, $PDSourceCommit, $PDKeepAwakeHours, $PDMaxDays, $PDWorkingDirectory)'))
    Assert-Equal $true $values[0] 'stamped'
    Assert-Equal 'PUBLIC-TESTING' $values[1] 'mode'
    Assert-Equal $commit $values[2] 'commit'
    Assert-Equal 8 $values[3] 'hours'
    Assert-Equal 30 $values[4] 'days'
    Assert-Equal (Join-Path $script:TempRoot 'wd') $values[5] 'working directory = -TargetWorkingDirectory'
    Assert-Equal 1 ([regex]::Matches($content, '(?m)^\$PDWorkingDirectory\s*=')).Count 'working directory assigned once'
    # Everything after the stamp block is the template, byte for byte.
    $template = [System.IO.File]::ReadAllText($templatePath)
    $tail = '#__PD_STAMP_END__'
    Assert-Equal $template.Substring($template.IndexOf($tail)) $content.Substring($content.IndexOf($tail)) 'body unchanged'
}

Add-TestCase 'G2' 'generator: refuses bad input, nothing saved' {
    $cases = @(
        @{ Why = 'blank mode'; Params = @{ DeployMode = '' }; Expect = '*DeployMode is missing*' },
        @{ Why = 'mode + LF'; Params = @{ DeployMode = "PRODUCTION`n" }; Expect = '*DeployMode is missing*' },
        @{ Why = 'mode with quote'; Params = @{ DeployMode = "PROD'; exit 0 #" }; Expect = '*DeployMode is missing*' },
        @{ Why = 'hours 0'; Params = @{ DeployMode = 'PUBLIC-TESTING'; KeepAwakeHours = 0 }; Expect = '*KeepAwakeHours must be*' },
        @{ Why = 'days 400'; Params = @{ DeployMode = 'PUBLIC-TESTING'; MaxDays = 400 }; Expect = '*MaxDays must be*' },
        @{ Why = 'unknown parameter'; Params = @{ DeployMode = 'PUBLIC-TESTING'; CustomRepoToken = 'zz' }; Expect = '*Unexpected parameter(s): CustomRepoToken*' }
    )
    foreach ($case in $cases) {
        $run = Invoke-PDGenerator -FunctionParams $case.Params
        Assert-Equal 1 $run.Exit "$($case.Why): exit code"
        Assert-True (@($run.Text | Where-Object { $_ -like $case.Expect }).Count -ge 1) "$($case.Why): reason ($($case.Expect))"
        Assert-True ($null -eq $run.Result) "$($case.Why): nothing returned"
        Assert-True ((-not (Test-Path -LiteralPath $run.OutDir)) -or (@(Get-ChildItem -LiteralPath $run.OutDir).Count -eq 0)) "$($case.Why): no file"
    }
    # The working directory (-TargetWorkingDirectory) is validated like OrgRegistryPlatformScript's.
    foreach ($bad in @("$($script:TempRoot)\wd`n", 'relative\wd', '\\server\share\wd', "C:\a';exit 0;'", 'C:\wd"x', 'C:\wd$(x)')) {
        $run = Invoke-PDGenerator -FunctionParams @{ DeployMode = 'PUBLIC-TESTING' } -WorkingDirectory $bad
        $label = ($bad -replace "`n", '\n')
        Assert-Equal 1 $run.Exit "working directory '$label': exit code"
        Assert-True (@($run.Text | Where-Object { $_ -like '*TargetWorkingDirectory must be a local path*' }).Count -ge 1) "working directory '$label': reason"
        Assert-True ($null -eq $run.Result) "working directory '$label': nothing returned"
        Assert-True ((-not (Test-Path -LiteralPath $run.OutDir)) -or (@(Get-ChildItem -LiteralPath $run.OutDir).Count -eq 0)) "working directory '$label': no file"
    }
    $run = Invoke-PDGenerator -FunctionParams @{ DeployMode = 'PRODUCTION'; KeepAwakeHours = 12; MaxDays = 14 }
    Assert-Equal 0 $run.Exit 'custom limits accepted'
    $content = [System.IO.File]::ReadAllText($run.Result.PlatformScript)
    Assert-True ($content -cmatch '(?m)^\$PDKeepAwakeHours\s*=\s*12\r?$') 'hours stamped'
    Assert-True ($content -cmatch '(?m)^\$PDMaxDays\s*=\s*14\r?$') 'days stamped'
}

Add-TestCase 'G3' 'scripts as files under Windows PowerShell 5.1, not elevated: refuse at the elevation check' {
    if ($script:IsElevated) { Skip-TestCase 'elevated session: these scripts would act on this device' }
    $run = $script:Generated['Main']; if (-not $run) { throw 'G1 did not produce a script' }
    foreach ($case in @(
        @{ Path = $run.Result.PlatformScript; Args = @(); Unstamped = $false },
        @{ Path = $run.Result.PlatformScript; Args = @('-Remove'); Unstamped = $false },
        @{ Path = $run.Result.PlatformScript; Args = @('-Force'); Unstamped = $false },
        @{ Path = $templatePath; Args = @(); Unstamped = $true }
    )) {
        $argList = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $case.Path) + $case.Args
        $out = @(& $script:WinPS64 @argList 2>&1 | ForEach-Object { [string]$_ })
        $label = "$(Split-Path $case.Path -Leaf) $($case.Args -join ' ')"
        Assert-Equal 1 $LASTEXITCODE ("$label exit code: " + ($out -join ' | '))
        Assert-True (@($out | Where-Object { $_ -like '*Administrator rights (or SYSTEM) are required*Nothing was changed*' }).Count -eq 1) "$label message"
        Assert-Equal ([int]$case.Unstamped) @($out | Where-Object { $_ -like '*unstamped template*' }).Count "$label unstamped line"
        if ($case.Unstamped) {
            Assert-True (@($out | Where-Object { $_ -like '*No log file for this run (no working directory stamped)*' }).Count -eq 1) "${label}: no log file, says so"
        } else {
            Assert-True (@($out | Where-Object { $_ -like '*Log file: *\Logs\Config_Logs\PowerDeploy-EspKeepAwake_PlatformScript._Log_*' }).Count -eq 1) "${label}: names its log file"
        }
    }
    # The stamped runs logged under <stamped working directory>\Logs\Config_Logs (one file per run;
    # runs within the same second share a name and append).
    $logs = @(Get-ChildItem -LiteralPath (Join-Path $script:TempRoot 'wd\Logs\Config_Logs') -File -Filter 'PowerDeploy-EspKeepAwake_PlatformScript._Log_*.log')
    Assert-True ($logs.Count -ge 1) 'platform script log files exist'
    foreach ($log in $logs) {
        Assert-True ($log.Name -cmatch '^PowerDeploy-EspKeepAwake_PlatformScript\._Log_\d{8}_\d{6}\.log$') "name: $($log.Name)"
        Assert-Like '*Administrator rights (or SYSTEM) are required*' ([System.IO.File]::ReadAllText($log.FullName)) "content: $($log.Name)"
    }
}

# ---------------------------------------------------------------------------
# Elevated only
# ---------------------------------------------------------------------------

Add-TestCase 'E0' 'work folder (not elevated, under %TEMP%): the real function fails closed and leaves no folder' {
    if ($script:IsElevated) { Skip-TestCase 'elevated session: E1 covers the real function' }
    Reset-PDTestConstants
    $def = @($script:TemplateFunctions | Where-Object { $_.Name -ceq 'Initialize-PDSecureWorkFolder' })[0]
    $script:LogLines = @()
    # Run the shipped function in a child scope so the fake stays in place for the other cases.
    $result = & {
        . ([scriptblock]::Create($def.Extent.Text))
        Initialize-PDSecureWorkFolder
    }
    Assert-Equal $false $result 'not prepared: a non-elevated token cannot make Administrators the owner'
    Assert-True (-not (Test-Path -LiteralPath $script:PDWorkFolder)) 'no folder left behind'
    Assert-True (@($script:LogLines | Where-Object { $_ -like '`[ERROR`] The work folder could not be prepared*' }).Count -ge 1) 'logged'
}

Add-TestCase 'E1' 'work folder (elevated, under %TEMP%): link replaced, ACL exactly SYSTEM + Administrators, files inherit it' {
    if (-not $script:IsElevated) { Skip-TestCase 'not elevated: setting the owner to Administrators needs an elevated session' }
    Reset-PDTestConstants
    $script:Fake = @{ Calls = New-Object System.Collections.Generic.List[string] }
    $target = Join-Path $script:TempRoot ('e1-target-' + [guid]::NewGuid().ToString('N'))
    [void][System.IO.Directory]::CreateDirectory($target)
    $sentinel = Join-Path $target 'sentinel.txt'
    [System.IO.File]::WriteAllText($sentinel, 'keep')
    New-Item -ItemType Junction -Path $script:PDWorkFolder -Target $target | Out-Null

    # The real functions (the fakes above replaced them in this scope).
    foreach ($name in @('Initialize-PDSecureWorkFolder', 'Test-PDWorkFolderSecure', 'Test-PDWorkFileSecure')) {
        $def = @($script:TemplateFunctions | Where-Object { $_.Name -ceq $name })[0]
        . ([scriptblock]::Create($def.Extent.Text))
    }
    try {
        Assert-True (Initialize-PDSecureWorkFolder) 'prepared'
        Assert-True (Test-Path -LiteralPath $sentinel) 'link target untouched'
        $item = Get-PDFileSystemInfo -Path $script:PDWorkFolder
        Assert-True (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) 'a real folder now'
        Assert-True (Test-PDWorkFolderSecure) 'folder ACL strict'
        $file = Join-Path $script:PDWorkFolder 'state.json'
        [System.IO.File]::WriteAllText($file, '{}')
        Assert-True (Test-PDWorkFileSecure -Path $file) 'file inherits the strict ACL'
        $acl = Get-Acl -LiteralPath $script:PDWorkFolder
        Assert-Equal 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)' ($acl.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access -bor [System.Security.AccessControl.AccessControlSections]::Owner)) 'SDDL on disk'
    } finally {
        # Restore the fakes for any later case.
        . ([scriptblock]::Create('function Test-PDWorkFolderSecure { return $true }'))
        Remove-PDPathNoFollow -Path $script:PDWorkFolder
    }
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
        if (([string]$_.Exception.Message) -like 'PDTEST-SKIP:*') {
            $reason = ([string]$_.Exception.Message).Substring('PDTEST-SKIP:'.Length).Trim()
            $script:Skipped += @{ Id = $case.Id; Name = $case.Name; Reason = $reason }
            Write-Host ("SKIP  {0,-6} {1}" -f $case.Id, $case.Name) -ForegroundColor Yellow
            Write-Host ("      SKIPPED (not passed): {0}" -f $reason) -ForegroundColor Yellow
            continue
        }
        $script:Failures += @{ Id = $case.Id; Name = $case.Name; Reason = $_.Exception.Message; Site = $_.InvocationInfo.PositionMessage }
        Write-Host ("FAIL  {0,-6} {1}" -f $case.Id, $case.Name) -ForegroundColor Red
        Write-Host ("      {0}" -f $_.Exception.Message) -ForegroundColor Yellow
    }
}

if (-not $KeepTemp) {
    try { Remove-PDPathNoFollow -Path $script:TempRoot } catch { }
} else {
    Write-Host "Temp kept at $script:TempRoot"
}

Write-Host ""
Write-Host "================================================================"
Write-Host (" Engine  : PowerShell {0}" -f $PSVersionTable.PSVersion)
Write-Host (" Passed  : {0} / {1}" -f $script:Passed, $script:Cases.Count)
Write-Host (" Skipped : {0}{1}" -f $script:Skipped.Count, $(if ($script:Skipped.Count) { ' (' + (($script:Skipped | ForEach-Object { $_.Id }) -join ', ') + ') - NOT passed' } else { '' }))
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
