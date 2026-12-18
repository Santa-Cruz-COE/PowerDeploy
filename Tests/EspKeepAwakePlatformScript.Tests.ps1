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
        RangeThrows   = $false
        LogNewest     = $null
        LogOldest     = $null
        BeforeQuery   = $null
        AfterQuery    = $null
        TempInsecure  = $false
        EspRecords    = New-Object System.Collections.Generic.List[object]
        EspThrows     = $false
        EspHang       = $false
        EspReads      = New-Object System.Collections.Generic.List[string]
        NowQueue      = New-Object System.Collections.Generic.List[datetime]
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
# Fake.NowQueue: times handed out one per call (then Fake.Now stays at the last one), so a case can
# tell apart the start of a restore check and the restore moment.
function Get-PDUtcNow {
    if (($null -ne $script:Fake.NowQueue) -and ($script:Fake.NowQueue.Count -gt 0)) {
        $script:Fake.Now = $script:Fake.NowQueue[0]
        $script:Fake.NowQueue.RemoveAt(0)
    }
    return $script:Fake.Now
}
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

# System log seam: fake records, filtered like the shipped single XPath query (Kernel-Power
# 506/507/42 and Power-Troubleshooter 1, and either EventRecordID > N or SystemTime >= T at
# millisecond precision), in record number order (oldest first), at most $script:PDPowerEventMax.
# Queries are recorded as "rid:<N>" or "utc:<ISO>". Race simulation: Fake.BeforeQuery runs just
# before the query sees the log (a record logged after the range read), Fake.AfterQuery just after
# (a record logged while the result is being returned). Each runs once.
function Get-PDPowerEventRecords {
    param([long]$AfterRecordId = -1, [AllowNull()][object]$AfterUtc = $null)
    if ($null -ne $AfterUtc) { $script:Fake.EventQueries.Add("utc:$(ConvertTo-PDIsoUtc -Date $AfterUtc)") } else { $script:Fake.EventQueries.Add("rid:$AfterRecordId") }
    if ($script:Fake.EventsThrow) { throw (New-Object System.InvalidOperationException 'fake event log failure') }
    if ($null -ne $script:Fake.BeforeQuery) { $hook = $script:Fake.BeforeQuery; $script:Fake.BeforeQuery = $null; & $hook }
    $oldest = 0
    if ($null -ne $script:Fake.LogOldest) { $oldest = [long]$script:Fake.LogOldest }
    $matched = @($script:Fake.Events | Where-Object { ((($_.ProviderName -eq 'Microsoft-Windows-Kernel-Power') -and (@(506, 507, 42) -contains $_.Id)) -or (($_.ProviderName -eq 'Microsoft-Windows-Power-Troubleshooter') -and ($_.Id -eq 1))) -and ($_.RecordId -ge $oldest) })
    if ($null -ne $AfterUtc) {
        $from = ([datetime]$AfterUtc).ToUniversalTime()
        $from = $from.AddTicks(-($from.Ticks % [TimeSpan]::TicksPerMillisecond))
        $matched = @($matched | Where-Object { $_.TimeCreated.ToUniversalTime() -ge $from })
    } else {
        $matched = @($matched | Where-Object { $_.RecordId -gt $AfterRecordId })
    }
    $result = @($matched | Sort-Object -Property RecordId | Select-Object -First $script:PDPowerEventMax)
    if ($null -ne $script:Fake.AfterQuery) { $hook = $script:Fake.AfterQuery; $script:Fake.AfterQuery = $null; & $hook }
    return $result
}
# The log's oldest and newest record numbers: every number handed out so far (other providers'
# records included), unless a case simulates a cleared or overwritten log.
function Get-PDSystemLogRecordRange {
    if ($script:Fake.RangeThrows) { throw (New-Object System.InvalidOperationException 'fake range failure') }
    $newest = [long]$script:FakeRecordId
    if ($null -ne $script:Fake.LogNewest) { $newest = [long]$script:Fake.LogNewest }
    $oldest = 1
    if ($null -ne $script:Fake.LogOldest) { $oldest = [long]$script:Fake.LogOldest }
    return [pscustomobject]@{ Oldest = $oldest; Newest = $newest }
}
# Setup screen seam: fake records shaped like the shipped reader's output (RecordId, TimeCreated,
# Name, Value). EspHang runs the shipped Invoke-PDWithTimeout on a reader that never answers, with
# the (test-shortened) time limit. Reads are recorded by their start time.
function Get-PDEspProgressRecords {
    param([Parameter(Mandatory = $true)][datetime]$SinceUtc, [AllowNull()][string]$Path = $null)
    $script:Fake.EspReads.Add((ConvertTo-PDIsoUtc -Date $SinceUtc))
    if ($script:Fake.EspThrows) { throw (New-Object System.InvalidOperationException 'fake setup screen read failure') }
    if ($script:Fake.EspHang) { return @(Invoke-PDWithTimeout -ScriptBlock { Start-Sleep -Seconds 60 } -TimeoutSeconds $script:PDEspResultTimeoutSeconds) }
    return @($script:Fake.EspRecords.ToArray())
}
$script:FakeEspId = 500
function New-PDFakeEsp {
    param([Parameter(Mandatory = $true)][ValidateSet('Started', 'Success', 'Failed', 'Exiting')][string]$Step, [string]$Category = 'AccountSetupCategory', [object]$AtUtc = $null)
    $script:FakeEspId += 2
    $name = 'CommercialOOBE_ESPProgress_Page_Exiting'
    $message = 'BootstrapStatus: Exiting page normally.'
    switch ($Step) {
        'Started' { $name = 'CommercialOOBE_ESPProgress_Category_Started'; $message = "BootstrapStatus: Starting category $Category..." }
        'Success' { $name = 'CommercialOOBE_ESPProgress_Category_Success'; $message = "BootstrapStatus: Category $Category succeeded." }
        'Failed'  { $name = 'CommercialOOBE_ESPProgress_Category_Failed'; $message = "BootstrapStatus: Category $Category failed." }
    }
    # Logged at AtUtc, else at the fake clock's time (local time, like EventLogRecord.TimeCreated).
    $when = $AtUtc
    if (($null -eq $when) -and ($script:Fake -is [hashtable]) -and ($script:Fake.Now -is [datetime])) { $when = $script:Fake.Now }
    $created = Get-Date
    if ($null -ne $when) { $created = ([DateTime]::SpecifyKind([datetime]$when, [DateTimeKind]::Utc)).ToLocalTime() }
    return [pscustomobject]@{ RecordId = [long]$script:FakeEspId; TimeCreated = $created; Name = $name; Value = ('{"message":"' + $message + '","errorCode":0}') }
}
function Add-PDFakeEsp { param([string[]]$Steps, [object]$AtUtc = $null) foreach ($s in $Steps) { $parts = $s -split ':'; $category = 'AccountSetupCategory'; if ($parts.Count -gt 1) { $category = $parts[1] }; $script:Fake.EspRecords.Add((New-PDFakeEsp -Step $parts[0] -Category $category -AtUtc $AtUtc)) } }
# The device phase as the setup screen logs it (it ends with a Page_Exiting too).
$script:EspDevicePhase = @('Started:DevicePreparationCategory', 'Success:DevicePreparationCategory', 'Started:DeviceSetupCategory', 'Success:DeviceSetupCategory', 'Exiting')
# Other providers write to the System log too: their records take record numbers.
function Add-PDFakeOtherRecords { param([int]$Count = 1) $script:FakeRecordId += $Count }

$script:FakeRecordId = 1000
# A record shaped like Get-WinEvent output: ProviderName, Id, TimeCreated (local), RecordId, Message,
# ToXml(). -Message '' = no message text (the reason code then comes from the event data).
function New-PDFakeEvent {
    param([Parameter(Mandatory = $true)][int]$Id, [Parameter(Mandatory = $true)][datetime]$AtUtc, [string]$Reason = 'Idle Timeout', [string]$Provider = 'Microsoft-Windows-Kernel-Power', [string]$Message = '<english>', [int]$ReasonCode = 12, [long]$RecordId = 0)
    if ($Message -eq '<english>') {
        switch ($Id) {
            506 { $Message = "The system is entering Modern Standby `r`n`r`nReason: $Reason." }
            507 { $Message = "The system is exiting Modern Standby `r`n`r`nReason: $Reason." }
            42  { $Message = "The system is entering sleep.`r`n`r`nSleep Reason: $Reason" }
            1   { $Message = "The system has returned from a low power state.`r`n`r`nSleep Time: $([char]0x200E)2026$([char]0x200E)-12-11T12:00:00Z`r`nWake Time: 2026-12-11T12:05:00Z`r`n`r`nWake Source: $Reason" }
        }
    }
    if ($RecordId -le 0) { $script:FakeRecordId++; $RecordId = $script:FakeRecordId }
    $record = [pscustomobject]@{
        ProviderName = $Provider
        Id           = $Id
        TimeCreated  = ([DateTime]::SpecifyKind($AtUtc, [DateTimeKind]::Utc)).ToLocalTime()
        RecordId     = $RecordId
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
# Fake.TempInsecure: state.json.tmp does not carry the strict ACL.
function Test-PDWorkFileSecure {
    param([string]$Path)
    Assert-PDTestPath $Path
    if ($script:Fake.TempInsecure -and ([string]$Path).EndsWith('.tmp')) { return $false }
    return (Test-Path -LiteralPath $Path -PathType Leaf)
}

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

Add-TestCase 'W1' 'state.json write: atomic through state.json.tmp; a failed write keeps the old state.json; leftover, wrong ACL and links handled' {
    New-PDFakeDevice
    [void][System.IO.Directory]::CreateDirectory($script:PDWorkFolder)
    $statePath = Join-Path $script:PDWorkFolder 'state.json'
    $tempPath = $statePath + '.tmp'
    $names = { @(Get-ChildItem -LiteralPath $script:PDWorkFolder -Force | ForEach-Object { $_.Name } | Sort-Object) -join ',' }
    $state = [pscustomobject]@{ OriginalSchemeGuid = $script:Custom; TempSchemeGuid = $script:Temp; AppliedUtc = $script:Fake.Now; FirstUserSeenUtc = $null; KeepAwakeHours = 8; MaxDays = 30; DeployMode = 'X'; SourceCommit = 'y' }

    # No state.json yet (moved into place), then a replace.
    Assert-True (Write-PDEspState -State $state) 'first write'
    Assert-Equal 'state.json' (& $names) 'only state.json after the first write'
    $state.KeepAwakeHours = 9
    Assert-True (Write-PDEspState -State $state) 'second write'
    Assert-Equal 'state.json' (& $names) 'only state.json after a replace'
    Assert-Equal 9 (Read-PDEspState).KeepAwakeHours 'replaced content'

    # A leftover from an interrupted write (partial JSON, even read-only): never read, overwritten.
    [System.IO.File]::WriteAllText($tempPath, '{ "OriginalSchemeGuid": "trunc')
    (Get-Item -LiteralPath $tempPath).Attributes = 'ReadOnly'
    Assert-Equal 9 (Read-PDEspState).KeepAwakeHours 'Read-PDEspState ignores the leftover'
    $state.KeepAwakeHours = 10
    Assert-True (Write-PDEspState -State $state) 'write over a leftover'
    Assert-Equal 'state.json' (& $names) 'leftover gone'
    Assert-Equal 10 (Read-PDEspState).KeepAwakeHours 'new content'

    # The temp file cannot be written (held open by another process): $false, ERROR, state.json as it was.
    $before = [System.IO.File]::ReadAllText($statePath)
    $lock = [System.IO.File]::Open($tempPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    try {
        $state.KeepAwakeHours = 11
        $script:LogLines = @()
        Assert-Equal $false (Write-PDEspState -State $state) 'temp write fails'
        Assert-Equal $before ([System.IO.File]::ReadAllText($statePath)) 'old state.json intact'
        Assert-Equal 1 (Get-PDLogMatches '`[ERROR`] state.json could not be written (*); the previous state.json is kept.').Count ('error line: ' + ($script:LogLines -join ' | '))
        $script:LogLines = @()
        Assert-Equal $false (Write-PDEspState -State $state -Quiet) 'temp write fails, quiet'
        Assert-Equal 0 @($script:LogLines).Count 'no line with -Quiet'
    } finally {
        $lock.Dispose()
    }
    Assert-Equal 10 (Read-PDEspState).KeepAwakeHours 'still the old state'

    # The temp file does not carry the strict ACL: refused, removed, state.json as it was.
    $script:Fake.TempInsecure = $true
    $script:LogLines = @()
    Assert-Equal $false (Write-PDEspState -State $state) 'temp ACL not strict'
    $script:Fake.TempInsecure = $false
    Assert-Equal $before ([System.IO.File]::ReadAllText($statePath)) 'old state.json intact (ACL)'
    Assert-Equal 'state.json' (& $names) 'the temp file with the wrong ACL is removed'
    Assert-Equal 1 (Get-PDLogMatches '`[ERROR`] state.json could not be written (UnauthorizedAccessException)*').Count 'ACL error line'

    # A junction at state.json.tmp: refused, its target untouched, the junction not followed.
    $target = Join-Path $script:TempRoot ('w1-target-' + [guid]::NewGuid().ToString('N'))
    [void][System.IO.Directory]::CreateDirectory($target)
    $sentinel = Join-Path $target 'sentinel.txt'
    [System.IO.File]::WriteAllText($sentinel, 'keep')
    New-Item -ItemType Junction -Path $tempPath -Target $target | Out-Null
    Assert-Equal $false (Write-PDEspState -State $state) 'link at the temp path'
    Assert-Equal 'keep' ([System.IO.File]::ReadAllText($sentinel)) 'link target untouched'
    Assert-Equal 1 @(Get-ChildItem -LiteralPath $target -Force).Count 'nothing written through the link'
    Assert-Equal $before ([System.IO.File]::ReadAllText($statePath)) 'old state.json intact (link)'
    Remove-PDPathNoFollow -Path $tempPath

    # A junction at state.json: refused (and Read-PDEspState does not follow it either).
    Remove-Item -LiteralPath $statePath
    New-Item -ItemType Junction -Path $statePath -Target $target | Out-Null
    Assert-Equal $false (Write-PDEspState -State $state) 'link at state.json'
    Assert-True ($null -eq (Read-PDEspState)) 'not read through the link'
    Assert-Equal 1 @(Get-ChildItem -LiteralPath $target -Force).Count 'nothing written through the link (state.json)'
    Assert-True (-not (Test-Path -LiteralPath $tempPath)) 'no temp file left'
    Remove-PDPathNoFollow -Path $statePath
    Remove-PDPathNoFollow -Path $target
}

Add-TestCase 'W3' 'state.json missing after a failed replace: the temp file is kept and read as the state; a partial one is ignored' {
    New-PDFakeDevice
    [void][System.IO.Directory]::CreateDirectory($script:PDWorkFolder)
    $statePath = Join-Path $script:PDWorkFolder 'state.json'
    $tempPath = $statePath + '.tmp'
    $state = [pscustomobject]@{ OriginalSchemeGuid = $script:Custom; TempSchemeGuid = $script:Temp; AppliedUtc = $script:Fake.Now; FirstUserSeenUtc = $null; KeepAwakeHours = 7; MaxDays = 30; DeployMode = 'X'; SourceCommit = 'y' }

    # No state.json and the write fails after the temp file was written (ACL check refused here):
    # the temp file is the only copy, so it is kept, and Read-PDEspState falls back to it.
    $script:Fake.TempInsecure = $true
    Assert-Equal $false (Write-PDEspState -State $state -Quiet) 'write fails with no state.json'
    $script:Fake.TempInsecure = $false
    Assert-True (-not (Test-Path -LiteralPath $statePath)) 'no state.json'
    Assert-True (Test-Path -LiteralPath $tempPath) 'temp file kept when state.json is missing'
    $read = Read-PDEspState
    Assert-True ($null -ne $read) 'state read from the temp file'
    Assert-Equal 7 $read.KeepAwakeHours 'temp file content'

    # The next successful write moves it into place.
    $state.KeepAwakeHours = 8
    Assert-True (Write-PDEspState -State $state) 'next write'
    Assert-True (Test-Path -LiteralPath $statePath) 'state.json back'
    Assert-True (-not (Test-Path -LiteralPath $tempPath)) 'no temp file left'
    Assert-Equal 8 (Read-PDEspState).KeepAwakeHours 'state.json content'

    # A partial temp file with no state.json is not a state (best-effort cleanup applies as before).
    Remove-Item -LiteralPath $statePath
    [System.IO.File]::WriteAllText($tempPath, '{ "OriginalSchemeGuid": "trunc')
    Assert-True ($null -eq (Read-PDEspState)) 'partial temp file ignored'
    Remove-Item -LiteralPath $tempPath
}

Add-TestCase 'W2' 'a leftover state.json.tmp never stops a restore check, -Force, -Remove or the cleanup without state.json; the work folder is still removed' {
    foreach ($how in @('check then force', 'remove', 'no state.json')) {
        New-PDFakeDevice
        Assert-Equal 0 (Invoke-PDTestApply) "$how : applied"
        $tempPath = Join-Path $script:PDWorkFolder 'state.json.tmp'
        [System.IO.File]::WriteAllText($tempPath, '{ partial')
        switch ($how) {
            'check then force' {
                Add-PDFakeEvent -Id 506 -AtUtc $script:Fake.Now.AddMinutes(5)
                $script:Fake.Now = $script:Fake.Now.AddMinutes(10)
                Assert-Equal 0 (Invoke-PDEspRestore) "$how : restore check reads state.json, not the leftover"
                Assert-Equal $script:Temp $script:Fake.Active "$how : still awake"
                Assert-Equal 1 ([int](Read-PDTestState).SleepCount) "$how : state saved over the leftover"
                Assert-True (-not (Test-Path -LiteralPath $tempPath)) "$how : leftover replaced"
                [System.IO.File]::WriteAllText($tempPath, '{ partial again')
                Assert-Equal 0 (Invoke-PDEspRestore -Force) "$how : -Force"
            }
            'remove' { Assert-Equal 0 (Invoke-PDEspKeepAwakeMain -Remove) "$how : -Remove" }
            'no state.json' {
                Remove-Item -LiteralPath (Join-Path $script:PDWorkFolder 'state.json')
                Assert-Equal 0 (Invoke-PDEspRestore) "$how : cleanup without state.json"
            }
        }
        Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why "$how with a leftover state.json.tmp"
    }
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
    Assert-Equal $script:Fake.Now (ConvertTo-PDUtcDate $state.LastCheckUtc) 'LastCheckUtc starts at AppliedUtc'
    Assert-Equal ([long]$script:FakeRecordId) ([long]$state.LastRecordId) 'the record cursor starts at the newest System log record'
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

Add-TestCase 'P4' 'sleep events between checks (record numbers): WARNING per sleep, INFO per wake, counter, cursor, each event exactly once' {
    New-PDFakeDevice
    # In the log before the apply: never counted.
    Add-PDFakeEvent -Id 506 -AtUtc $script:Fake.Now.AddMinutes(-3) -Reason 'Lid'
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    $applyId = [long]$script:FakeRecordId
    Assert-Equal $applyId ([long](Read-PDTestState).LastRecordId) 'apply records the newest System log record'
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(5) -Reason 'Idle Timeout'
    Add-PDFakeOtherRecords 3
    Add-PDFakeEvent -Id 507 -AtUtc $t0.AddMinutes(7) -Reason 'Input Keyboard'
    Add-PDFakeEvent -Id 42 -AtUtc $t0.AddMinutes(8) -Reason 'Hibernate from Sleep - Standby Battery Budget Exceeded'
    $cursor1 = [long]$script:FakeRecordId

    $script:LogLines = @()
    $script:Fake.Now = $t0.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'check 1'
    Assert-Equal $script:Temp $script:Fake.Active 'decision unchanged: still awake'
    $log = $script:LogLines -join ' | '
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq "[WARNING] The device went to sleep at $(Get-PDLocalText $t0.AddMinutes(5) -Seconds) (Modern Standby, reason: Idle Timeout) while keep-awake was active." }).Count "506 line; log: $log"
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq "[INFO] The device woke at $(Get-PDLocalText $t0.AddMinutes(7) -Seconds) (Modern Standby ended, reason: Input Keyboard)." }).Count '507 line'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq "[WARNING] The device went to sleep at $(Get-PDLocalText $t0.AddMinutes(8) -Seconds) (sleep, reason: Hibernate from Sleep - Standby Battery Budget Exceeded) while keep-awake was active." }).Count '42 line'
    Assert-Equal 0 (Get-PDLogMatches '*reason: Lid*').Count 'a record from before the apply is not counted'
    Assert-Equal 1 @($script:Fake.EventQueries | Where-Object { $_ -ceq "rid:$applyId" }).Count 'the first read starts after the apply record'
    $state = Read-PDTestState
    Assert-Equal 2 ([int]$state.SleepCount) 'two sleeps'
    Assert-Equal $t0.AddMinutes(5) (ConvertTo-PDUtcDate $state.FirstSleepUtc) 'first sleep time'
    Assert-Equal $cursor1 ([long]$state.LastRecordId) 'cursor = newest record read'
    Assert-Equal $t0.AddMinutes(10).AddSeconds(-5) (ConvertTo-PDUtcDate $state.LastCheckUtc) 'time of the last complete read'

    # A wake and a sleep stamped EARLIER than the last check (the clock moved backwards): counted by
    # record number, once.
    Add-PDFakeEvent -Id 1 -AtUtc $t0.AddMinutes(12) -Reason 'Unknown' -Provider 'Microsoft-Windows-Power-Troubleshooter'
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(-30) -Reason 'Idle Timeout'
    $script:LogLines = @()
    $script:Fake.EventQueries.Clear()
    $script:Fake.Now = $t0.AddMinutes(20)
    Assert-Equal 0 (Invoke-PDEspRestore) 'check 2'
    Assert-Equal 1 @($script:Fake.EventQueries | Where-Object { $_ -ceq "rid:$cursor1" }).Count 'second read starts at the cursor'
    Assert-Equal 1 @(Get-PDLogMatches '`[WARNING`] The device went to sleep at*').Count ('only the new sleep: ' + ($script:LogLines -join ' | '))
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq "[INFO] The device woke at $(Get-PDLocalText $t0.AddMinutes(12) -Seconds) (resumed from sleep, reason: Unknown)." }).Count 'Power-Troubleshooter wake'
    Assert-Equal 3 ([int](Read-PDTestState).SleepCount) 'three'
    Assert-Equal 0 (Get-PDLogMatches '*clock*').Count 'no clock warning'

    # No new record at all: no line, state.json not rewritten.
    $before = [System.IO.File]::ReadAllText((Join-Path $script:PDWorkFolder 'state.json'))
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddMinutes(25)
    Assert-Equal 0 (Invoke-PDEspRestore) 'check 3a'
    Assert-Equal $before ([System.IO.File]::ReadAllText((Join-Path $script:PDWorkFolder 'state.json'))) 'state.json not rewritten when the log did not change'
    # Only other records: nothing logged, but the cursor moved and is saved (it never lags behind).
    Add-PDFakeOtherRecords 5
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddMinutes(30)
    Assert-Equal 0 (Invoke-PDEspRestore) 'check 3b'
    Assert-Equal 0 @($script:LogLines | Where-Object { ($_ -clike '*The device went*') -or ($_ -clike '*The device woke*') }).Count 'nothing new'
    Assert-Equal ([long]$script:FakeRecordId) ([long](Read-PDTestState).LastRecordId) 'the moved cursor is saved'

    # An event in the first millisecond of a second is counted.
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(33).AddTicks(6531) -Reason 'Idle Timeout'
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddMinutes(40)
    Assert-Equal 0 (Invoke-PDEspRestore) 'check 4'
    Assert-Equal 1 (Get-PDLogMatches '`[WARNING`] The device went to sleep at*').Count 'counted'
    Assert-Equal 4 ([int](Read-PDTestState).SleepCount) 'four'
    Assert-Equal $t0.AddMinutes(5) (ConvertTo-PDUtcDate (Read-PDTestState).FirstSleepUtc) 'first sleep kept'
}

Add-TestCase 'P5' 'event read failure: one WARNING, cursor not advanced, restore decision unchanged; the next check reads the same records again' {
    foreach ($how in @('events', 'range')) {
        New-PDFakeDevice
        Assert-Equal 0 (Invoke-PDTestApply) "$how : applied"
        $t0 = $script:Fake.Now
        $applyId = [long]$script:FakeRecordId
        Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(5)
        if ($how -eq 'events') { $script:Fake.EventsThrow = $true } else { $script:Fake.RangeThrows = $true }
        $script:LogLines = @()
        $script:Fake.Now = $t0.AddMinutes(10)
        Assert-Equal 0 (Invoke-PDEspRestore) "$how : exit code unchanged"
        Assert-Equal $script:Temp $script:Fake.Active "$how : still awake"
        Assert-True ($null -ne $script:Fake.Task) "$how : task kept"
        Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq '[WARNING] Sleep and wake events could not be read from the System log (InvalidOperationException); the next check reads them again.' }).Count ("$how : warning; log: " + ($script:LogLines -join ' | '))
        Assert-Equal 1 (Get-PDLogMatches '*Keeping the device awake*').Count "$how : decision logged as usual"
        $state = Read-PDTestState
        Assert-Equal $applyId ([long]$state.LastRecordId) "$how : cursor not advanced"
        Assert-Equal 0 ([int]$state.SleepCount) "$how : nothing counted"
        Assert-Equal $false $state.SleepCheckGap "$how : a failed read is no gap (it is read again)"

        $script:Fake.EventsThrow = $false
        $script:Fake.RangeThrows = $false
        $script:Fake.EventQueries.Clear()
        $script:LogLines = @()
        $script:Fake.Now = $t0.AddMinutes(20)
        Assert-Equal 0 (Invoke-PDEspRestore) "$how : next check"
        Assert-Equal 1 @($script:Fake.EventQueries | Where-Object { $_ -ceq "rid:$applyId" }).Count "$how : read again from the old cursor (one query for both providers)"
        Assert-Equal 1 (Get-PDLogMatches '`[WARNING`] The device went to sleep at*').Count "$how : the missed sleep is reported now"
        Assert-Equal 1 ([int](Read-PDTestState).SleepCount) "$how : counted once"
    }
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
    $script:Fake.Now = $t0.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'check'
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(14)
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
    Assert-True ($null -eq $s.LastRecordId) 'LastRecordId absent'

    $valid = @{} + $good
    $valid['LastCheckUtc'] = '2026-12-11T11:00:00Z'; $valid['SleepCount'] = 3; $valid['FirstSleepUtc'] = '2026-12-11T10:40:00Z'; $valid['PolicyFingerprint'] = 'S2A=900/I,P=x/O'; $valid['SleepCheckGap'] = $true; $valid['LastRecordId'] = 262664
    $s = ConvertTo-PDEspState ([pscustomobject]$valid)
    Assert-Equal (ConvertTo-PDUtcDate '2026-12-11T11:00:00Z') $s.LastCheckUtc 'valid cursor kept'
    Assert-Equal 3 $s.SleepCount 'valid count kept'
    Assert-Equal (ConvertTo-PDUtcDate '2026-12-11T10:40:00Z') $s.FirstSleepUtc 'valid first sleep kept'
    Assert-Equal 'S2A=900/I,P=x/O' $s.PolicyFingerprint 'valid fingerprint kept'
    Assert-Equal $true $s.SleepCheckGap 'valid gap flag kept'
    Assert-Equal 262664 $s.LastRecordId 'valid record cursor kept'
    foreach ($big in @([long]5000000000, [decimal]5000000000, [double]5000000000, '5000000000', 0)) {
        $b = @{} + $valid; $b['LastRecordId'] = $big
        Assert-Equal ([long]$big) (ConvertTo-PDEspState ([pscustomobject]$b)).LastRecordId "record cursor $big ($($big.GetType().Name)) kept"
    }
    $h = @{} + $valid
    $h['LastRecordId'] = 5000000000
    $json = ConvertTo-PDEspState (([pscustomobject]$h | ConvertTo-Json) | ConvertFrom-Json)
    Assert-Equal 5000000000 $json.LastRecordId 'record cursor above Int32 through JSON on this engine'
    # A cursor earlier than AppliedUtc is valid (set back after the clock moved backwards).
    $early = @{} + $valid; $early['LastCheckUtc'] = '2026-12-10T00:00:00Z'
    Assert-Equal (ConvertTo-PDUtcDate '2026-12-10T00:00:00Z') (ConvertTo-PDEspState ([pscustomobject]$early)).LastCheckUtc 'an earlier cursor is kept'

    $invalid = @(
        @{ Field = 'LastCheckUtc'; Value = 'yesterday'; Default = $applied }, @{ Field = 'LastCheckUtc'; Value = 5; Default = $applied },
        @{ Field = 'SleepCheckGap'; Value = 'true'; Default = $false }, @{ Field = 'SleepCheckGap'; Value = 1; Default = $false },
        @{ Field = 'LastRecordId'; Value = -1; Default = $null }, @{ Field = 'LastRecordId'; Value = 'x'; Default = $null }, @{ Field = 'LastRecordId'; Value = 1.5; Default = $null },
        @{ Field = 'LastRecordId'; Value = $true; Default = $null }, @{ Field = 'LastRecordId'; Value = [decimal]-3; Default = $null },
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
    $read.SleepCount = 4; $read.FirstSleepUtc = $read.AppliedUtc.AddMinutes(3); $read.LastCheckUtc = $read.AppliedUtc.AddMinutes(9); $read.PolicyFingerprint = 'S0A=60/O'; $read.SleepCheckGap = $true; $read.LastRecordId = [long]5000000123
    Assert-True (Write-PDEspState -State $read) 'written'
    $back = Read-PDEspState
    Assert-Equal 4 $back.SleepCount 'count'
    Assert-Equal $read.FirstSleepUtc $back.FirstSleepUtc 'first sleep'
    Assert-Equal $read.LastCheckUtc $back.LastCheckUtc 'cursor'
    Assert-Equal 'S0A=60/O' $back.PolicyFingerprint 'fingerprint'
    Assert-Equal $true $back.SleepCheckGap 'gap flag'
    Assert-Equal 5000000123 $back.LastRecordId 'record cursor round trip'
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

Add-TestCase 'P12' 'record cursor, per-read limit: 265 events over 30 days, two providers interleaved (one capped), read over several checks, each counted exactly once' {
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $script:PDPowerEventMaxRounds = 1
    $t0 = $script:Fake.Now
    $plan = @()
    for ($i = 0; $i -lt 245; $i++) {
        $id = 507; if (($i % 2) -eq 0) { $id = 506 }
        $plan += [pscustomobject]@{ At = $t0.AddMinutes(($i + 1) * 170); Id = $id; Provider = 'Microsoft-Windows-Kernel-Power' }
    }
    for ($j = 0; $j -lt 20; $j++) { $plan += [pscustomobject]@{ At = $t0.AddMinutes($j * 2000 + 85); Id = 1; Provider = 'Microsoft-Windows-Power-Troubleshooter' } }
    # Written to the log in time order, so the two providers' record numbers interleave.
    $sleepTimes = @()
    foreach ($p in @($plan | Sort-Object -Property At)) {
        Add-PDFakeEvent -Id $p.Id -AtUtc $p.At -Provider $p.Provider
        if ($p.Id -eq 506) { $sleepTimes += $p.At }
        Add-PDFakeOtherRecords 2
    }
    Assert-Equal 265 $script:Fake.Events.Count 'events'

    $all = @()
    $cursors = @()
    $script:Fake.Now = $t0.AddDays(29).AddHours(20)
    for ($check = 1; $check -le 10; $check++) {
        $script:LogLines = @()
        Assert-Equal 0 (Invoke-PDEspRestore) "check $check"
        Assert-Equal $script:Temp $script:Fake.Active "check $check : still awake"
        $all += @(Get-PDSleepLines) + @(Get-PDWakeLines)
        $cursors += [long](Read-PDTestState).LastRecordId
        if (@(Get-PDLogMatches '*the next check reads the rest*').Count -eq 0) { break }
        $script:Fake.Now = $script:Fake.Now.AddMinutes(10)
    }
    Assert-Equal 3 $check 'three checks of one read each (245 Kernel-Power events, limit 100)'
    for ($i = 1; $i -lt $cursors.Count; $i++) { Assert-True ($cursors[$i] -gt $cursors[$i - 1]) "cursor moves forward at check $($i + 1)" }
    Assert-Equal 265 $all.Count 'every event logged'
    Assert-Equal 265 @($all | Select-Object -Unique).Count 'none logged twice'
    $state = Read-PDTestState
    Assert-Equal 123 ([int]$state.SleepCount) 'every sleep counted once'
    Assert-Equal $sleepTimes[0] (ConvertTo-PDUtcDate $state.FirstSleepUtc) 'first sleep'
    Assert-Equal $false $state.SleepCheckGap 'nothing missed: the limit loses nothing'

    $script:LogLines = @()
    $script:Fake.FirstSync = @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1))
    Assert-Equal 0 (Invoke-PDEspRestore) 'restore'
    Assert-Equal 1 (Get-PDLogMatches "``[WARNING``] Keep-awake was active from *; the device went to sleep 123 time(s), first at $(Get-PDLocalText $sleepTimes[0] -Seconds).").Count ('summary; log: ' + ($script:LogLines -join ' | '))
}

Add-TestCase 'P13' 'record cursor, per-read limit: a burst above the limit (and a limit of 2 with both providers) is counted over successive checks or repeated reads, exactly once' {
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
        if ($rounds -eq 1) { Assert-Equal 3 $checks 'one read per check: 10 + 10 + 5' } else { Assert-Equal 1 $checks 'repeated reads: one check' }
        Assert-Equal 25 $all.Count "$rounds : all 25 logged"
        Assert-Equal 25 @($all | Select-Object -Unique).Count "$rounds : none twice"
        Assert-Equal 13 ([int](Read-PDTestState).SleepCount) "$rounds : 13 sleeps"
    }

    # Limit 2, both providers interleaved; the Kernel-Power read fills the limit, the
    # Power-Troubleshooter one does not: its records above the cursor are counted only in a later read.
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $script:PDPowerEventMax = 2
    $script:PDPowerEventMaxRounds = 1
    $t0 = $script:Fake.Now
    $kp = 'Microsoft-Windows-Kernel-Power'; $pt = 'Microsoft-Windows-Power-Troubleshooter'
    $sequence = @(@(506, $kp), @(1, $pt), @(507, $kp), @(1, $pt), @(506, $kp), @(507, $kp), @(1, $pt), @(42, $kp), @(1, $pt))
    for ($i = 0; $i -lt $sequence.Count; $i++) { Add-PDFakeEvent -Id $sequence[$i][0] -AtUtc $t0.AddMinutes(1 + $i) -Provider $sequence[$i][1] -Reason "r$i" }
    $all = @()
    $script:Fake.Now = $t0.AddMinutes(20)
    for ($check = 1; $check -le 20; $check++) {
        $script:LogLines = @()
        Assert-Equal 0 (Invoke-PDEspRestore) "limit 2: check $check"
        $all += @(Get-PDSleepLines) + @(Get-PDWakeLines)
        if (@(Get-PDLogMatches '*the next check reads the rest*').Count -eq 0) { break }
        $script:Fake.Now = $script:Fake.Now.AddMinutes(10)
    }
    Assert-Equal 9 $all.Count ('limit 2: every event once; lines: ' + ($all -join ' | '))
    for ($i = 0; $i -lt $sequence.Count; $i++) { Assert-Equal 1 @($all | Where-Object { $_ -clike "*reason: r$i)*" }).Count "limit 2: event $i exactly once" }
    Assert-Equal 3 ([int](Read-PDTestState).SleepCount) 'limit 2: three sleeps'
}

Add-TestCase 'P14' 'record cursor: a counted event passed again by a clock set back, and records out of time order with the limit, are each counted once, with no warning' {
    # The clock was an hour ahead, a sleep was counted, then the clock was set back an hour and
    # keep-awake ran on past that sleep's time again.
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(5)
    $script:Fake.Now = $t0.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'check before the jump'
    $sleepLines = 0
    $script:LogLines = @()
    for ($m = -40; $m -le 60; $m += 10) {
        Add-PDFakeOtherRecords 4
        $script:Fake.Now = $t0.AddMinutes($m)
        Assert-Equal 0 (Invoke-PDEspRestore) "check at t0$m min"
    }
    Assert-Equal 0 @(Get-PDSleepLines).Count 'the sleep is not counted again'
    Assert-Equal 0 (Get-PDLogMatches '*clock*').Count 'no clock warning'
    Assert-Equal 1 ([int](Read-PDTestState).SleepCount) 'one sleep'
    $script:LogLines = @()
    $script:Fake.FirstSync = @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1))
    $script:Fake.Now = $t0.AddMinutes(70)
    Assert-Equal 0 (Invoke-PDEspRestore) 'restore'
    Assert-Equal 1 (Get-PDLogMatches '`[WARNING`] Keep-awake was active from *; the device went to sleep 1 time(s), first at *.').Count ('summary; log: ' + ($script:LogLines -join ' | '))
    Assert-Equal 0 (Get-PDLogMatches '*may be missing*').Count 'no gap clause'

    # Records written later with an earlier time (clock set back), with a limit of 3.
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    $script:PDPowerEventMax = 3
    $script:PDPowerEventMaxRounds = 5
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddSeconds(100)
    Add-PDFakeEvent -Id 507 -AtUtc $t0.AddSeconds(200)
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddSeconds(300)
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddSeconds(150)
    Add-PDFakeEvent -Id 507 -AtUtc $t0.AddSeconds(400)
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'check'
    Assert-Equal 3 @(Get-PDSleepLines).Count 'all three sleeps'
    Assert-Equal 2 @(Get-PDWakeLines).Count 'both wakes'
    $state = Read-PDTestState
    Assert-Equal 3 ([int]$state.SleepCount) 'counted once each'
    Assert-Equal $false $state.SleepCheckGap 'no gap'
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddMinutes(20)
    Assert-Equal 0 (Invoke-PDEspRestore) 'next check'
    Assert-Equal 0 @(Get-PDSleepLines).Count 'nothing again'
}

Add-TestCase 'P15' 'record cursor: cleared log, overwritten records, a state without LastRecordId, and an apply that could not read the record number' {
    $kp = 'Microsoft-Windows-Kernel-Power'

    # Cleared: the newest record number is below the cursor. WARNING, gap, new start by time.
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(5)
    $script:Fake.Now = $t0.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'check before the clear'
    $script:Fake.Events.Clear()
    $script:Fake.Events.Add((New-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(9) -RecordId 2))
    $script:Fake.Events.Add((New-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(14) -RecordId 4))
    $script:Fake.LogOldest = 1
    $script:Fake.LogNewest = 6
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddMinutes(20)
    Assert-Equal 0 (Invoke-PDEspRestore) 'check after the clear'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq "[WARNING] The System log was cleared since the last check; sleep logged before it was cleared may be missing. Counting starts again from $(Get-PDLocalText $t0.AddMinutes(10).AddSeconds(-5) -Seconds)." }).Count ('cleared warning; log: ' + ($script:LogLines -join ' | '))
    Assert-Equal 1 @(Get-PDSleepLines).Count 'only the sleep after the last check time'
    $state = Read-PDTestState
    Assert-Equal 2 ([int]$state.SleepCount) 'two'
    Assert-Equal $true $state.SleepCheckGap 'gap'
    Assert-Equal 6 ([long]$state.LastRecordId) 'record numbers from then on'
    $script:Fake.Events.Add((New-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(25) -RecordId 7))
    $script:Fake.LogNewest = 7
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddMinutes(30)
    Assert-Equal 0 (Invoke-PDEspRestore) 'next check'
    Assert-Equal 1 @(Get-PDSleepLines).Count 'counted by record number again'
    Assert-Equal 0 (Get-PDLogMatches '*cleared*').Count 'warned once'
    $script:LogLines = @()
    $script:Fake.FirstSync = @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1))
    Assert-Equal 0 (Invoke-PDEspRestore) 'restore'
    Assert-Equal 1 (Get-PDLogMatches '`[WARNING`] Keep-awake was active from *; the device went to sleep 3 time(s), first at *. Part of the period could not be checked (the System log was cleared or overwritten before it was read, or the clock was behind the time of the last check), so sleep may be missing from this count.').Count ('summary; log: ' + ($script:LogLines -join ' | '))

    # Overwritten: the oldest record number is above cursor + 1.
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    $applyId = [long]$script:FakeRecordId
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(2)
    Add-PDFakeOtherRecords 60
    $script:Fake.LogOldest = $applyId + 50
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(8)
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'check'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq "[WARNING] System log records $($applyId + 1) to $($applyId + 49) were overwritten before they were read; sleep in that period may be missing." }).Count ('overwritten warning; log: ' + ($script:LogLines -join ' | '))
    Assert-Equal 1 @(Get-PDSleepLines).Count 'the sleep still in the log is counted'
    Assert-Equal $true (Read-PDTestState).SleepCheckGap 'gap'

    # A state.json without LastRecordId (written by an earlier version): one read by time from
    # LastCheckUtc, then record numbers. An event in the first millisecond after LastCheckUtc counts.
    New-PDFakeDevice -Extra @($script:Temp) -Active $script:Temp
    $script:Fake.Task = 'task'
    [void][System.IO.Directory]::CreateDirectory($script:PDWorkFolder)
    $t0 = $script:Fake.Now
    $last = $t0.AddMinutes(10).AddSeconds(-5)
    $old = [ordered]@{ OriginalSchemeGuid = $script:Balanced; TempSchemeGuid = $script:Temp; AppliedUtc = (ConvertTo-PDIsoUtc -Date $t0); FirstUserSeenUtc = $null; KeepAwakeHours = 8; MaxDays = 30; DeployMode = 'X'; SourceCommit = 'y'; Forced = $false; LastCheckUtc = (ConvertTo-PDIsoUtc -Date $last); SleepCount = 1; FirstSleepUtc = (ConvertTo-PDIsoUtc -Date $t0.AddMinutes(3)); PolicyFingerprint = 'none'; SleepCheckGap = $false }
    [System.IO.File]::WriteAllText((Join-Path $script:PDWorkFolder 'state.json'), ($old | ConvertTo-Json))
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(3)
    Add-PDFakeEvent -Id 506 -AtUtc $last
    Add-PDFakeEvent -Id 506 -AtUtc $last.AddTicks(6531)
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(15)
    $script:LogLines = @()
    $script:Fake.EventQueries.Clear()
    $script:Fake.Now = $t0.AddMinutes(20)
    Assert-Equal 0 (Invoke-PDEspRestore) 'old state'
    Assert-Equal 1 @($script:Fake.EventQueries | Where-Object { $_ -ceq "utc:$(ConvertTo-PDIsoUtc -Date $last)" }).Count ('one read by time from LastCheckUtc: ' + ($script:Fake.EventQueries -join ', '))
    Assert-Equal 0 @($script:Fake.EventQueries | Where-Object { $_ -like 'rid:*' }).Count 'no record number read yet'
    Assert-Equal 2 @(Get-PDSleepLines).Count ('the first-millisecond event and the later one: ' + ($script:LogLines -join ' | '))
    $state = Read-PDTestState
    Assert-Equal 3 ([int]$state.SleepCount) 'old count kept, two added'
    Assert-Equal ([long]$script:FakeRecordId) ([long]$state.LastRecordId) 'record number saved'
    Assert-Equal $false $state.SleepCheckGap 'no gap'
    $cursor = [long]$state.LastRecordId
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(25)
    $script:LogLines = @()
    $script:Fake.EventQueries.Clear()
    $script:Fake.Now = $t0.AddMinutes(30)
    Assert-Equal 0 (Invoke-PDEspRestore) 'next check'
    Assert-Equal 1 @($script:Fake.EventQueries | Where-Object { $_ -ceq "rid:$cursor" }).Count 'record numbers from then on'
    Assert-Equal 1 @(Get-PDSleepLines).Count 'counted'

    # A state without any of the new fields (83ef964): starts by time from AppliedUtc.
    New-PDFakeDevice -Extra @($script:Temp) -Active $script:Temp
    $script:Fake.Task = 'task'
    [void][System.IO.Directory]::CreateDirectory($script:PDWorkFolder)
    $t0 = $script:Fake.Now
    $older = [ordered]@{ OriginalSchemeGuid = $script:Balanced; TempSchemeGuid = $script:Temp; AppliedUtc = (ConvertTo-PDIsoUtc -Date $t0); FirstUserSeenUtc = $null; KeepAwakeHours = 8; MaxDays = 30; DeployMode = 'X'; SourceCommit = 'y' }
    [System.IO.File]::WriteAllText((Join-Path $script:PDWorkFolder 'state.json'), ($older | ConvertTo-Json))
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(-1)
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(4)
    $script:LogLines = @()
    $script:Fake.EventQueries.Clear()
    $script:Fake.Now = $t0.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) '83ef964 state'
    Assert-Equal 1 @($script:Fake.EventQueries | Where-Object { $_ -ceq "utc:$(ConvertTo-PDIsoUtc -Date $t0)" }).Count 'by time from AppliedUtc'
    Assert-Equal 1 @(Get-PDSleepLines).Count 'only the sleep after the apply'

    # The apply could not read the newest record number: absent, then a start by time from AppliedUtc.
    New-PDFakeDevice
    $script:Fake.RangeThrows = $true
    Assert-Equal 0 (Invoke-PDTestApply) 'applied although the record number could not be read'
    Assert-True ($null -eq (Read-PDTestState).LastRecordId) 'LastRecordId absent'
    $script:Fake.RangeThrows = $false
    $t0 = $script:Fake.Now
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(-2)
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(6)
    $script:LogLines = @()
    $script:Fake.EventQueries.Clear()
    $script:Fake.Now = $t0.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'first check'
    Assert-Equal 1 @($script:Fake.EventQueries | Where-Object { $_ -ceq "utc:$(ConvertTo-PDIsoUtc -Date $t0)" }).Count 'by time from AppliedUtc'
    Assert-Equal 1 @(Get-PDSleepLines).Count 'the sleep after the apply'
    Assert-Equal ([long]$script:FakeRecordId) ([long](Read-PDTestState).LastRecordId) 'record number saved'
}

Add-TestCase 'P16' 'race: a record logged after the range read, or while the query runs, is counted exactly once (now or at the next check), capped or not' {
    $kp = 'Microsoft-Windows-Kernel-Power'; $pt = 'Microsoft-Windows-Power-Troubleshooter'
    # A: not capped. One sleep and one wake logged before the query sees the log (counted now), one of
    # each logged while it returns (counted by the next check).
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    $script:Fake.BeforeQuery = { Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(4) -Reason 'before'; Add-PDFakeEvent -Id 1 -AtUtc $t0.AddMinutes(4) -Provider 'Microsoft-Windows-Power-Troubleshooter' -Reason 'before' }
    $script:Fake.AfterQuery = { Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(9) -Reason 'during'; Add-PDFakeEvent -Id 1 -AtUtc $t0.AddMinutes(9) -Provider 'Microsoft-Windows-Power-Troubleshooter' -Reason 'during' }
    $all = @()
    foreach ($m in @(10, 20, 30)) {
        $script:LogLines = @()
        $script:Fake.Now = $t0.AddMinutes($m)
        Assert-Equal 0 (Invoke-PDEspRestore) "A: check at +$m"
        $all += @(Get-PDSleepLines) + @(Get-PDWakeLines)
        if ($m -eq 10) {
            Assert-Equal 1 @(Get-PDSleepLines | Where-Object { $_ -like '*reason: before)*' }).Count 'A: logged before the query: counted now'
            Assert-Equal 0 @(Get-PDSleepLines | Where-Object { $_ -like '*reason: during)*' }).Count 'A: logged while the query ran: not yet'
        }
    }
    Assert-Equal 4 $all.Count ('A: four events, each once: ' + ($all -join ' | '))
    Assert-Equal 4 @($all | Select-Object -Unique).Count 'A: none twice'
    Assert-Equal 2 ([int](Read-PDTestState).SleepCount) 'A: two sleeps'

    # C: capped (limit 2, one read per check). Three wakes are in the log; a sleep is logged while the
    # first query runs, with a number above them. Then the same with the sleep logged before the query.
    foreach ($when in @('during', 'before')) {
        New-PDFakeDevice
        Assert-Equal 0 (Invoke-PDTestApply) "C $when : applied"
        $script:PDPowerEventMax = 2
        $script:PDPowerEventMaxRounds = 1
        $t0 = $script:Fake.Now
        $hook = { Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(5) -Reason 'race' }
        if ($when -eq 'before') { Add-PDFakeEvent -Id 1 -AtUtc $t0.AddMinutes(1) -Provider $pt -Reason 'w1'; $script:Fake.BeforeQuery = $hook } else { $script:Fake.AfterQuery = $hook; Add-PDFakeEvent -Id 1 -AtUtc $t0.AddMinutes(1) -Provider $pt -Reason 'w1' }
        Add-PDFakeEvent -Id 1 -AtUtc $t0.AddMinutes(2) -Provider $pt -Reason 'w2'
        Add-PDFakeEvent -Id 1 -AtUtc $t0.AddMinutes(3) -Provider $pt -Reason 'w3'
        $all = @()
        $script:Fake.Now = $t0.AddMinutes(10)
        for ($check = 1; $check -le 10; $check++) {
            $script:LogLines = @()
            Assert-Equal 0 (Invoke-PDEspRestore) "C $when : check $check"
            $all += @(Get-PDSleepLines) + @(Get-PDWakeLines)
            if (@(Get-PDLogMatches '*the next check reads the rest*').Count -eq 0) { break }
            $script:Fake.Now = $script:Fake.Now.AddMinutes(10)
        }
        Assert-Equal 4 $all.Count ("C $when : three wakes and the sleep: " + ($all -join ' | '))
        Assert-Equal 4 @($all | Select-Object -Unique).Count "C $when : none twice"
        Assert-Equal 1 @($all | Where-Object { $_ -like '*reason: race)*' }).Count "C $when : the raced sleep counted once"
        Assert-Equal 1 ([int](Read-PDTestState).SleepCount) "C $when : one sleep"
    }
}

Add-TestCase 'P17' 'cleared log refilled past the cursor, cleared log whose new start fails, a start time in the future, and a small wrapping log' {
    # Cleared and refilled past the cursor before the next check: seen because the oldest record
    # number went down.
    New-PDFakeDevice
    $script:Fake.LogOldest = 900
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    Assert-Equal 900 ([long](Read-PDTestState).LastOldestRecordId) 'oldest record number recorded at apply'
    $t0 = $script:Fake.Now
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(5)
    $script:Fake.Now = $t0.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'check before the clear'
    $cursor = [long](Read-PDTestState).LastRecordId
    $script:Fake.Events.Clear()
    $script:Fake.LogOldest = 1
    $script:Fake.LogNewest = $cursor + 50
    $script:Fake.Events.Add((New-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(8) -RecordId ($cursor + 10)))
    $script:Fake.Events.Add((New-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(15) -RecordId ($cursor + 20)))
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddMinutes(20)
    Assert-Equal 0 (Invoke-PDEspRestore) 'check after the clear'
    Assert-Equal 1 (Get-PDLogMatches '`[WARNING`] The System log was cleared since the last check*').Count ('cleared seen although the newest number is above the cursor; log: ' + ($script:LogLines -join ' | '))
    Assert-Equal 1 @(Get-PDSleepLines).Count 'only the sleep after the last check time'
    $state = Read-PDTestState
    Assert-Equal 2 ([int]$state.SleepCount) 'two'
    Assert-Equal $true $state.SleepCheckGap 'gap'
    Assert-Equal 1 ([long]$state.LastOldestRecordId) 'new oldest recorded'
    Assert-Equal ($cursor + 50) ([long]$state.LastRecordId) 'record numbers from then on'

    # Cleared, and the new start by time fails: warned once, LastRecordId cleared so the next check
    # starts by time again (no second warning, no pre-clear cursor saved back).
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    $script:Fake.Now = $t0.AddMinutes(10)
    Add-PDFakeOtherRecords 3
    Assert-Equal 0 (Invoke-PDEspRestore) 'check before the clear'
    $script:Fake.Events.Clear()
    $script:Fake.LogNewest = 5
    $script:Fake.EventsThrow = $true
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddMinutes(20)
    Assert-Equal 0 (Invoke-PDEspRestore) 'check after the clear, read fails'
    Assert-Equal 1 (Get-PDLogMatches '*System log was cleared*').Count 'cleared warning'
    Assert-Equal 1 (Get-PDLogMatches '*could not be read from the System log*').Count 'read failure warning'
    $state = Read-PDTestState
    Assert-True ($null -eq $state.LastRecordId) 'LastRecordId cleared: a new start by time is pending'
    Assert-Equal $true $state.SleepCheckGap 'gap saved'
    $script:Fake.EventsThrow = $false
    $script:Fake.Events.Add((New-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(25) -RecordId 4))
    $script:LogLines = @()
    $script:Fake.EventQueries.Clear()
    $script:Fake.Now = $t0.AddMinutes(30)
    Assert-Equal 0 (Invoke-PDEspRestore) 'next check'
    Assert-Equal 0 (Get-PDLogMatches '*System log was cleared*').Count 'not warned again'
    Assert-Equal 1 @($script:Fake.EventQueries | Where-Object { $_ -ceq "utc:$(ConvertTo-PDIsoUtc -Date $t0.AddMinutes(10).AddSeconds(-5))" }).Count ('new start by time from the last complete check: ' + ($script:Fake.EventQueries -join ', '))
    Assert-Equal 1 @(Get-PDSleepLines).Count 'the sleep after the clear is counted'
    Assert-Equal 5 ([long](Read-PDTestState).LastRecordId) 'record numbers again'

    # A start time in the future (state without a record number, clock moved backwards): one WARNING,
    # gap, start 10 minutes before now.
    New-PDFakeDevice -Extra @($script:Temp) -Active $script:Temp
    $script:Fake.Task = 'task'
    [void][System.IO.Directory]::CreateDirectory($script:PDWorkFolder)
    $t0 = $script:Fake.Now
    $old = [ordered]@{ OriginalSchemeGuid = $script:Balanced; TempSchemeGuid = $script:Temp; AppliedUtc = (ConvertTo-PDIsoUtc -Date $t0.AddHours(2)); FirstUserSeenUtc = $null; KeepAwakeHours = 8; MaxDays = 30; DeployMode = 'X'; SourceCommit = 'y'; Forced = $false; LastCheckUtc = (ConvertTo-PDIsoUtc -Date $t0.AddHours(2)) }
    [System.IO.File]::WriteAllText((Join-Path $script:PDWorkFolder 'state.json'), ($old | ConvertTo-Json))
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(-20)
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(-5)
    $script:LogLines = @()
    $script:Fake.EventQueries.Clear()
    Assert-Equal 0 (Invoke-PDEspRestore) 'check'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq "[WARNING] The clock is behind the time of the last check; sleep is counted from $(Get-PDLocalText $t0.AddMinutes(-10) -Seconds), and sleep before that may be missing." }).Count ('clock warning; log: ' + ($script:LogLines -join ' | '))
    Assert-Equal 1 @($script:Fake.EventQueries | Where-Object { $_ -ceq "utc:$(ConvertTo-PDIsoUtc -Date $t0.AddMinutes(-10))" }).Count 'started 10 minutes before now'
    Assert-Equal 1 @(Get-PDSleepLines).Count 'the sleep in those 10 minutes'
    Assert-Equal $true (Read-PDTestState).SleepCheckGap 'gap'
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'next check'
    Assert-Equal 0 (Get-PDLogMatches '*clock is behind*').Count 'record numbers from then on: no second warning'

    # A small log that wraps between quiet checks: the saved cursor follows it, no false warning.
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    $warnings = 0
    for ($c = 1; $c -le 6; $c++) {
        Add-PDFakeOtherRecords 400
        $script:Fake.LogOldest = [long]$script:FakeRecordId - 1499
        $script:LogLines = @()
        $script:Fake.Now = $t0.AddMinutes(10 * $c)
        Assert-Equal 0 (Invoke-PDEspRestore) "quiet check $c"
        $warnings += (Get-PDLogMatches '`[WARNING`]*').Count
        Assert-Equal ([long]$script:FakeRecordId) ([long](Read-PDTestState).LastRecordId) "quiet check $c : cursor saved"
    }
    Assert-Equal 0 $warnings 'no overwritten warning'
    Assert-Equal $false (Read-PDTestState).SleepCheckGap 'no gap'
}

function Set-PDFakeSetupDone { $script:Fake.FirstSync = @(New-PDFirstSync -Skip -1 -Users @(New-PDFirstSyncUser -Done 1)) }
# The failure warning for a failure logged at FailedUtc (3-day hold, 30-day limit).
function Get-PDFailedWarning { param([datetime]$FailedUtc) return "[WARNING] Account setup failed on the setup screen; keep-awake stays on so that Try again runs with the device awake. It ends when account setup succeeds or the setup screen is left, 3 day(s) after the latest failure ($(ConvertTo-PDIsoUtc -Date $FailedUtc.AddHours(72)) at the latest; each new failure on the setup screen starts the 3 day(s) again, also when the screen shows the same failure again), 30 day(s) after keep-awake was applied, or if the power plan is changed. Until then the device does not sleep, on battery either." }
function Get-PDFailedWarnings { return @($script:LogLines | Where-Object { $_ -clike '`[WARNING`] Account setup failed on the setup screen; keep-awake stays on*' }) }

Add-TestCase 'U1' 'setup screen: account setup failed -> stays awake, WARNING once per failure; Try again -> stays awake; then success -> restore' {
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    Set-PDFakeSetupDone
    Add-PDFakeEsp ($script:EspDevicePhase + @('Started', 'Failed'))
    $tick = { param($m) $script:LogLines = @(); $script:Fake.Now = $t0.AddMinutes($m); Assert-Equal 0 (Invoke-PDEspRestore) "check at +$m" }

    & $tick 10
    Assert-Equal $script:Temp $script:Fake.Active 'failed: still awake although IsSyncDone = 1'
    Assert-True ($null -ne $script:Fake.Task) 'task kept'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq (Get-PDFailedWarning -FailedUtc $t0) }).Count ('one warning; log: ' + ($script:LogLines -join ' | '))
    Assert-Equal 1 (Get-PDLogMatches '*Keeping the device awake: account setup failed on the setup screen (Try again or Reset);*').Count 'decision line'
    Assert-Equal 1 @($script:Fake.EspReads | Where-Object { $_ -ceq (ConvertTo-PDIsoUtc -Date $t0.AddMinutes(-30)) }).Count 'read from AppliedUtc minus 30 minutes'
    $failedId = [long](Read-PDTestState).AccountSetupFailedRecordId
    Assert-Equal ([long]$script:FakeEspId) $failedId 'the reported failure is recorded'

    & $tick 20
    Assert-Equal $script:Temp $script:Fake.Active 'still awake'
    Assert-Equal 0 @(Get-PDFailedWarnings).Count 'not warned again for the same failure'

    # The screen reloads (device phase again), then Try again: running again.
    Add-PDFakeEsp @('Started:DevicePreparationCategory', 'Success:DevicePreparationCategory', 'Started:DeviceSetupCategory', 'Success:DeviceSetupCategory', 'Started')
    & $tick 30
    Assert-Equal $script:Temp $script:Fake.Active 'Try again running: still awake'
    Assert-Equal 1 (Get-PDLogMatches '*Keeping the device awake: account setup is running again on the setup screen (Try again);*').Count 'running again'

    # It fails again: a new failure, one new warning.
    Add-PDFakeEsp @('Failed')
    & $tick 40
    Assert-Equal 1 @(Get-PDFailedWarnings).Count 'a new failure is reported once'
    & $tick 50
    Assert-Equal 0 @(Get-PDFailedWarnings).Count 'once'

    # Try again succeeds: restored.
    Add-PDFakeEsp @('Started', 'Success', 'Exiting')
    & $tick 60
    Assert-Equal 1 (Get-PDLogMatches '`[INFO`] Restoring: account setup finished.').Count ('restored; log: ' + ($script:LogLines -join ' | '))
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'success after Try again'
}

Add-TestCase 'U2' 'setup screen: success restores; a Page_Exiting after a failure (Continue anyway) restores; the device phase Page_Exiting does not count' {
    foreach ($case in @(
        @{ Why = 'success'; Steps = ($script:EspDevicePhase + @('Started', 'Success', 'Exiting')); Restored = $true; Reason = 'Restoring: account setup finished.' },
        @{ Why = 'success without Page_Exiting'; Steps = @('Started', 'Success'); Restored = $true; Reason = 'Restoring: account setup finished.' },
        @{ Why = 'exited after failure'; Steps = ($script:EspDevicePhase + @('Started', 'Failed', 'Exiting')); Restored = $true; Reason = 'Restoring: account setup finished (the setup screen was left after a failure).' },
        @{ Why = 'device-phase Page_Exiting before the failure'; Steps = ($script:EspDevicePhase + @('Started', 'Failed')); Restored = $false },
        @{ Why = 'device phase only (setup screen still in account setup)'; Steps = ($script:EspDevicePhase + @('Started')); Restored = $false },
        @{ Why = 'a device-phase failure is not an account setup failure'; Steps = @('Started:DeviceSetupCategory', 'Failed:DeviceSetupCategory'); Restored = $true; Reason = 'Restoring: account setup finished.' }
    )) {
        New-PDFakeDevice
        Assert-Equal 0 (Invoke-PDTestApply) "$($case.Why) : applied"
        Set-PDFakeSetupDone
        Add-PDFakeEsp $case.Steps
        $script:LogLines = @()
        $script:Fake.Now = $script:Fake.Now.AddMinutes(10)
        Assert-Equal 0 (Invoke-PDEspRestore) "$($case.Why) : exit code"
        if ($case.Restored) {
            Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why $case.Why
            Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq "[INFO] $($case.Reason)" }).Count ("$($case.Why) : reason; log: " + ($script:LogLines -join ' | '))
        } else {
            Assert-Equal $script:Temp $script:Fake.Active "$($case.Why) : still awake"
        }
    }
}

Add-TestCase 'U3' 'setup screen unreadable: no events, a read error, or a read that hangs past the time limit -> restore as before (logged), within the bound' {
    foreach ($how in @('none', 'throws', 'hangs')) {
        New-PDFakeDevice
        Assert-Equal 0 (Invoke-PDTestApply) "$how : applied"
        Set-PDFakeSetupDone
        if ($how -eq 'throws') { $script:Fake.EspThrows = $true }
        if ($how -eq 'hangs') { $script:Fake.EspHang = $true; $script:PDEspResultTimeoutSeconds = 2 }
        $script:LogLines = @()
        $script:Fake.Now = $script:Fake.Now.AddMinutes(10)
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        Assert-Equal 0 (Invoke-PDEspRestore) "$how : exit code"
        $watch.Stop()
        Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why "$how : restored"
        Assert-Equal 1 (Get-PDLogMatches '`[INFO`] Restoring: account setup finished.').Count "$how : reason"
        switch ($how) {
            'none'   { Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq '[INFO] The setup screen result was not found in the Shell-Core log; restoring because the account setup record says finished.' }).Count 'none: logged' }
            'throws' { Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq '[WARNING] The setup screen result could not be read (InvalidOperationException); restoring because the account setup record says finished.' }).Count ('throws: logged; log: ' + ($script:LogLines -join ' | ')) }
            'hangs'  {
                Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq '[WARNING] The setup screen result could not be read (no result within 2 second(s)); restoring because the account setup record says finished.' }).Count ('hangs: logged; log: ' + ($script:LogLines -join ' | '))
                Assert-True ($watch.Elapsed.TotalSeconds -lt 15) "hangs: the restore check finished within the bound ($([int]$watch.Elapsed.TotalSeconds) s)"
                Assert-True ($watch.Elapsed.TotalSeconds -ge 1.5) "hangs: it did wait for the limit ($($watch.Elapsed.TotalSeconds) s)"
            }
        }
    }
}

Add-TestCase 'U4' 'during a held failure the days limit and a plan change still restore without reading the setup screen; it is never read while not finished, or in forced mode' {
    # Days: a failure is recorded first (one read), then the days limit ends it without a read.
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    Set-PDFakeSetupDone
    Add-PDFakeEsp @('Started', 'Failed')
    $script:Fake.Now = $t0.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'failure recorded'
    Assert-Equal $script:Temp $script:Fake.Active 'held'
    Assert-Equal 1 $script:Fake.EspReads.Count 'one read'
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddDays(30).AddMinutes(1)
    Assert-Equal 0 (Invoke-PDEspRestore) 'days limit'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'days limit during a failure'
    Assert-Equal 1 (Get-PDLogMatches '*Restoring: absolute limit reached*').Count 'days reason'
    Assert-Equal 1 $script:Fake.EspReads.Count 'not read again (days)'

    # Plan changed.
    New-PDFakeDevice -Extra @($script:Custom)
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    Set-PDFakeSetupDone
    Add-PDFakeEsp @('Started', 'Failed')
    $script:Fake.Now = $t0.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'failure recorded'
    $script:Fake.Active = $script:Custom
    $script:Fake.Now = $t0.AddMinutes(20)
    Assert-Equal 0 (Invoke-PDEspRestore) 'plan changed'
    Assert-PDDeviceRestored -ExpectedActive $script:Custom -Why 'plan changed during a failure'
    Assert-Equal 1 $script:Fake.EspReads.Count 'not read again (plan)'

    # Not finished (IsSyncDone not set): never read.
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $script:Fake.Now = $script:Fake.Now.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'in progress'
    Assert-Equal 0 $script:Fake.EspReads.Count 'not read while the record says not finished'

    # Forced mode: IsSyncDone ignored, the setup screen never read; the hours limit applies as before.
    New-PDFakeDevice
    Set-PDFakeSetupDone
    Assert-Equal 0 (Invoke-PDTestApply -Force) 'forced apply'
    $t0 = $script:Fake.Now
    $script:Fake.EspThrows = $true
    $script:Fake.UserName = 'AzureAD\JaneDoe'
    $script:Fake.Now = $t0.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'forced check'
    Assert-Equal $script:Temp $script:Fake.Active 'forced: still awake'
    $script:Fake.Now = $t0.AddMinutes(10).AddHours(8).AddMinutes(1)
    Assert-Equal 0 (Invoke-PDEspRestore) 'forced: hours limit'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'forced, hours limit'
    Assert-Equal 0 $script:Fake.EspReads.Count 'forced: never read'
}

Add-TestCase 'U5' 'summary: the period ends at the restore moment (not at the start of the check); sleep before it counts, sleep after it is only noted' {
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(5)
    Add-PDFakeEvent -Id 507 -AtUtc $t0.AddMinutes(6) -Reason 'Input Keyboard'
    # Between the start of the check (t0 + 10 min) and the restore moment (t0 + 11.5 min): counted.
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(11)
    # After the restore moment, before the final read (like the 2-second standby on the error screen).
    Add-PDFakeEvent -Id 506 -AtUtc $t0.AddMinutes(12)
    Set-PDFakeSetupDone
    Add-PDFakeEsp @('Started', 'Success')
    $start = $t0.AddMinutes(10)
    $ended = $t0.AddMinutes(11).AddSeconds(30)
    $script:Fake.NowQueue.Add($start)
    $script:Fake.NowQueue.Add($ended)
    $script:LogLines = @()
    Assert-Equal 0 (Invoke-PDEspRestore) 'restore'
    Assert-Equal 0 $script:Fake.NowQueue.Count 'both times used: the check start and the restore moment'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'restored'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq "[INFO] The device went to sleep at $(Get-PDLocalText $t0.AddMinutes(12) -Seconds) (Modern Standby, reason: Idle Timeout), after keep-awake ended." }).Count ('noted; log: ' + ($script:LogLines -join ' | '))
    Assert-Equal 2 (Get-PDLogMatches '`[WARNING`] The device went to sleep at*while keep-awake was active.').Count 'the two sleeps before the restore moment count'
    Assert-True ((Get-PDLocalText $ended) -cne (Get-PDLocalText $start)) 'the test times differ in the summary format'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq "[WARNING] Keep-awake was active from $(Get-PDLocalText $t0) to $(Get-PDLocalText $ended) (local time); the device went to sleep 2 time(s), first at $(Get-PDLocalText $t0.AddMinutes(5) -Seconds)." }).Count ('summary ends at the restore moment; log: ' + ($script:LogLines -join ' | '))
}

Add-TestCase 'U6' 'setup screen classification (pure): order, categories, Try again, Continue anyway' {
    Reset-PDTestConstants
    $script:Fake = @{ EspRecords = New-Object System.Collections.Generic.List[object] }
    $classify = { param([string[]]$Steps) $script:Fake.EspRecords.Clear(); Add-PDFakeEsp $Steps; (Get-PDEspSetupClassification -Records $script:Fake.EspRecords.ToArray()).Result }
    Assert-Equal 'None' (& $classify @()) 'nothing'
    Assert-Equal 'None' (& $classify $script:EspDevicePhase) 'device phase only'
    Assert-Equal 'InProgress' (& $classify ($script:EspDevicePhase + @('Started'))) 'account setup started'
    Assert-Equal 'Succeeded' (& $classify ($script:EspDevicePhase + @('Started', 'Success', 'Exiting'))) 'success'
    Assert-Equal 'Failed' (& $classify ($script:EspDevicePhase + @('Started', 'Failed'))) 'failed'
    Assert-Equal 'Failed' (& $classify ($script:EspDevicePhase + @('Started', 'Failed', 'Started:DevicePreparationCategory', 'Success:DevicePreparationCategory', 'Started', 'Failed'))) 'failed, reloaded, failed'
    Assert-Equal 'InProgress' (& $classify @('Started', 'Failed', 'Started')) 'Try again'
    Assert-Equal 'Succeeded' (& $classify @('Started', 'Failed', 'Started', 'Success')) 'Try again succeeded'
    Assert-Equal 'ExitedAfterFailure' (& $classify @('Started', 'Failed', 'Exiting')) 'Continue anyway'
    $script:Fake.EspRecords.Clear()
    Add-PDFakeEsp @('Started', 'Failed', 'Started', 'Success')
    $shuffled = @($script:Fake.EspRecords[3], $script:Fake.EspRecords[0], $script:Fake.EspRecords[2], $script:Fake.EspRecords[1])
    $result = Get-PDEspSetupClassification -Records $shuffled
    Assert-Equal 'Succeeded' $result.Result 'newest-first input is read in record number order'
    $result = Get-PDEspSetupClassification -Records @($script:Fake.EspRecords[0], $script:Fake.EspRecords[1])
    Assert-Equal 'Failed' $result.Result 'failed'
    Assert-Equal ([long]$script:Fake.EspRecords[1].RecordId) $result.FailedRecordId 'failed record number'
    Assert-Equal 'None' (Get-PDEspSetupClassification -Records $null).Result 'null'
    Assert-Equal 'None' (Get-PDEspSetupClassification -Records @([pscustomobject]@{ RecordId = 'x'; Name = 'CommercialOOBE_ESPProgress_Category_Failed'; Value = 'Category AccountSetupCategory failed.' })).Result 'no record number: ignored'
}

Add-TestCase 'U7' 'time limit (shipped Invoke-PDWithTimeout): output returned, errors thrown, a hang stopped at the limit' {
    Assert-Equal 'a,b' ((@(Invoke-PDWithTimeout -ScriptBlock { param($x, $y) $x; $y } -ArgumentList @('a', 'b') -TimeoutSeconds 20)) -join ',') 'output and arguments'
    $threw = $null
    try { $null = Invoke-PDWithTimeout -ScriptBlock { throw (New-Object System.IO.IOException 'inner') } -TimeoutSeconds 20 } catch { $threw = $_.Exception }
    Assert-True ($null -ne $threw) 'an error inside is thrown'
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $timedOut = $false
    try { $null = Invoke-PDWithTimeout -ScriptBlock { Start-Sleep -Seconds 60; 'late' } -TimeoutSeconds 1 } catch { $timedOut = ($_.Exception -is [System.TimeoutException]) -or ($_.Exception.InnerException -is [System.TimeoutException]) }
    $watch.Stop()
    Assert-True $timedOut 'TimeoutException'
    Assert-True ($watch.Elapsed.TotalSeconds -lt 10) "returned at the limit, not after the hang ($($watch.Elapsed.TotalSeconds) s)"
}
function Get-PDHeldLine { param([datetime]$HoldEnd) return "*; held until $(ConvertTo-PDIsoUtc -Date $HoldEnd) at the latest;*" }

Add-TestCase 'V1' 'hold after a failed account setup: the hours limit after sign-in passes -> still awake (the read shows Failed); failure + 3 days -> restore' {
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    $script:Fake.UserName = 'AzureAD\JaneDoe'
    $script:Fake.Now = $t0.AddMinutes(5)
    Assert-Equal 0 (Invoke-PDEspRestore) 'first sign-in seen'
    Set-PDFakeSetupDone
    $failed = $t0.AddMinutes(20)
    Add-PDFakeEsp @('Started') -AtUtc $t0.AddMinutes(1)
    Add-PDFakeEsp @('Failed') -AtUtc $failed
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddMinutes(30)
    Assert-Equal 0 (Invoke-PDEspRestore) 'failure'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq (Get-PDFailedWarning -FailedUtc $failed) }).Count ('warning with the hold end; log: ' + ($script:LogLines -join ' | '))
    $state = Read-PDTestState
    Assert-Equal $failed (ConvertTo-PDUtcDate $state.AccountSetupFailedUtc) 'failure time recorded'

    # Next morning: well past 8 hours after the first sign-in.
    $reads = $script:Fake.EspReads.Count
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddHours(16)
    Assert-Equal 0 (Invoke-PDEspRestore) 'hours limit passed'
    Assert-Equal $script:Temp $script:Fake.Active 'still held'
    Assert-Equal ($reads + 1) $script:Fake.EspReads.Count 'the setup screen was read to learn the current result'
    Assert-Equal 1 (Get-PDLogMatches (Get-PDHeldLine -HoldEnd $failed.AddHours(72))).Count ('decision line names the hold end; log: ' + ($script:LogLines -join ' | '))
    Assert-Equal 0 @(Get-PDFailedWarnings).Count 'not warned again'

    # Just before and after failure + 3 days.
    $script:Fake.Now = $failed.AddHours(72).AddMinutes(-1)
    Assert-Equal 0 (Invoke-PDEspRestore) 'just before the end of the hold'
    Assert-Equal $script:Temp $script:Fake.Active 'still held at 71:59'
    $script:LogLines = @()
    $script:Fake.Now = $failed.AddHours(72).AddMinutes(1)
    Assert-Equal 0 (Invoke-PDEspRestore) 'hold over'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'failure + 3 days'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq '[INFO] Restoring: the hold after a failed account setup ended (3 day(s) after the failure).' }).Count ('reason; log: ' + ($script:LogLines -join ' | '))
}

Add-TestCase 'V2' 'hold: Try again during the hold keeps it past the hours limit; a second failure moves the 3 days; success then restores' {
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    $script:Fake.UserName = 'AzureAD\JaneDoe'
    $script:Fake.Now = $t0.AddMinutes(5)
    Assert-Equal 0 (Invoke-PDEspRestore) 'first sign-in seen'
    Set-PDFakeSetupDone
    $first = $t0.AddMinutes(20)
    Add-PDFakeEsp @('Started') -AtUtc $t0.AddMinutes(1)
    Add-PDFakeEsp @('Failed') -AtUtc $first
    $script:Fake.Now = $t0.AddMinutes(30)
    Assert-Equal 0 (Invoke-PDEspRestore) 'first failure'

    # Try again, still running at the hours limit.
    Add-PDFakeEsp @('Started') -AtUtc $t0.AddHours(9)
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddHours(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'Try again running past the hours limit'
    Assert-Equal $script:Temp $script:Fake.Active 'held while Try again runs'
    Assert-Equal 1 (Get-PDLogMatches "*Keeping the device awake: account setup is running again on the setup screen (Try again); held until $(ConvertTo-PDIsoUtc -Date $first.AddHours(72)) at the latest;*").Count ('running again; log: ' + ($script:LogLines -join ' | '))

    # It fails again: the 3 days start again from this failure.
    $second = $t0.AddHours(11)
    Add-PDFakeEsp @('Failed') -AtUtc $second
    $script:LogLines = @()
    $script:Fake.Now = $t0.AddHours(12)
    Assert-Equal 0 (Invoke-PDEspRestore) 'second failure'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq (Get-PDFailedWarning -FailedUtc $second) }).Count ('new warning; log: ' + ($script:LogLines -join ' | '))
    Assert-Equal $second (ConvertTo-PDUtcDate (Read-PDTestState).AccountSetupFailedUtc) 'hold start moved'
    $script:Fake.Now = $first.AddHours(72).AddMinutes(1)
    Assert-Equal 0 (Invoke-PDEspRestore) '3 days after the FIRST failure'
    Assert-Equal $script:Temp $script:Fake.Active 'still held: 3 days count from the second failure'

    # Try again succeeds.
    Add-PDFakeEsp @('Started', 'Success') -AtUtc $first.AddHours(73)
    $script:LogLines = @()
    $script:Fake.Now = $first.AddHours(74)
    Assert-Equal 0 (Invoke-PDEspRestore) 'success'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'success during the hold'
    Assert-Equal 1 (Get-PDLogMatches '`[INFO`] Restoring: account setup finished.').Count 'success reason'
}

Add-TestCase 'V3' 'hold: at the hours limit with a recorded failure, no result, a read error or a timeout restores as before (time limit)' {
    foreach ($how in @('none', 'throws', 'hangs')) {
        New-PDFakeDevice
        Assert-Equal 0 (Invoke-PDTestApply) "$how : applied"
        $t0 = $script:Fake.Now
        $script:Fake.UserName = 'AzureAD\JaneDoe'
        $script:Fake.Now = $t0.AddMinutes(5)
        Assert-Equal 0 (Invoke-PDEspRestore) "$how : first sign-in seen"
        Set-PDFakeSetupDone
        Add-PDFakeEsp @('Started', 'Failed') -AtUtc $t0.AddMinutes(20)
        $script:Fake.Now = $t0.AddMinutes(30)
        Assert-Equal 0 (Invoke-PDEspRestore) "$how : failure recorded"
        switch ($how) {
            'none'   { $script:Fake.EspRecords.Clear() }
            'throws' { $script:Fake.EspThrows = $true }
            'hangs'  { $script:Fake.EspHang = $true; $script:PDEspResultTimeoutSeconds = 2 }
        }
        $script:LogLines = @()
        $script:Fake.Now = $t0.AddHours(9)
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        Assert-Equal 0 (Invoke-PDEspRestore) "$how : hours limit"
        $watch.Stop()
        Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why "$how : fallback"
        Assert-Equal 1 (Get-PDLogMatches '`[INFO`] Restoring: time limit after sign-in reached (8 hour(s)).').Count ("$how : reason; log: " + ($script:LogLines -join ' | '))
        $expected = switch ($how) {
            'none'   { '[INFO] The setup screen result was not found in the Shell-Core log; restoring because the time limit after sign-in is reached.' }
            'throws' { '[WARNING] The setup screen result could not be read (InvalidOperationException); restoring because the time limit after sign-in is reached.' }
            'hangs'  { '[WARNING] The setup screen result could not be read (no result within 2 second(s)); restoring because the time limit after sign-in is reached.' }
        }
        Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq $expected }).Count "$how : logged"
        if ($how -eq 'hangs') { Assert-True ($watch.Elapsed.TotalSeconds -lt 15) "hangs: within the bound ($([int]$watch.Elapsed.TotalSeconds) s)" }
    }
}

Add-TestCase 'V4' 'hold: a state without the failure time (older version) loads and behaves as before; an invalid failure time is ignored' {
    # A 7d0f597-shape state: AccountSetupFailedRecordId only. No hold: the hours limit restores
    # without reading the setup screen.
    New-PDFakeDevice -Extra @($script:Temp) -Active $script:Temp
    $script:Fake.Task = 'task'
    [void][System.IO.Directory]::CreateDirectory($script:PDWorkFolder)
    $t0 = $script:Fake.Now
    $old = [ordered]@{ OriginalSchemeGuid = $script:Balanced; TempSchemeGuid = $script:Temp; AppliedUtc = (ConvertTo-PDIsoUtc -Date $t0); FirstUserSeenUtc = (ConvertTo-PDIsoUtc -Date $t0.AddMinutes(5)); KeepAwakeHours = 8; MaxDays = 30; DeployMode = 'X'; SourceCommit = 'y'; Forced = $false; AccountSetupFailedRecordId = 1356 }
    [System.IO.File]::WriteAllText((Join-Path $script:PDWorkFolder 'state.json'), ($old | ConvertTo-Json))
    $loaded = Read-PDEspState
    Assert-True ($null -ne $loaded) 'loads'
    Assert-True ($null -eq $loaded.AccountSetupFailedUtc) 'no failure time'
    $script:Fake.UserName = 'AzureAD\JaneDoe'
    $script:Fake.Now = $t0.AddHours(9)
    Assert-Equal 0 (Invoke-PDEspRestore) 'hours limit'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'older state, hours limit'
    Assert-Equal 0 $script:Fake.EspReads.Count 'not read: no recorded failure'

    Reset-PDTestConstants
    $good = @{ OriginalSchemeGuid = $script:Custom; TempSchemeGuid = $script:Temp; AppliedUtc = '2026-12-11T10:20:30Z'; FirstUserSeenUtc = $null; KeepAwakeHours = 8; MaxDays = 30; DeployMode = 'X'; SourceCommit = 'y'; Forced = $false }
    foreach ($bad in @('x', 5, $true, '2026-12-11 10:20:30')) {
        $o = @{} + $good; $o['AccountSetupFailedUtc'] = $bad
        $s = ConvertTo-PDEspState ([pscustomobject]$o)
        Assert-True ($null -ne $s) "AccountSetupFailedUtc = '$bad' : the state stays valid"
        Assert-True ($null -eq $s.AccountSetupFailedUtc) "AccountSetupFailedUtc = '$bad' : ignored (no hold)"
    }
    $o = @{} + $good; $o['AccountSetupFailedUtc'] = '2026-12-11T11:00:00Z'; $o['AccountSetupFailedRecordId'] = 77
    $s = ConvertTo-PDEspState ([pscustomobject]$o)
    Assert-Equal (ConvertTo-PDUtcDate '2026-12-11T11:00:00Z') $s.AccountSetupFailedUtc 'valid failure time kept'
    Assert-Equal 77 $s.AccountSetupFailedRecordId 'valid failure record kept'
}

# Sets the recorded failure time in state.json (as an edited file or a clock set back would leave it).
function Set-PDTestFailureTime { param([datetime]$Utc) $s = Read-PDEspState; $s.AccountSetupFailedUtc = $Utc; Assert-True (Write-PDEspState -State $s) 'failure time written' }

Add-TestCase 'V5' 'hold: a failure time later than now is capped to now (one WARNING, saved; 3 days from now); year 9999 never overflows; -Force, plan change and days still restore cleanly' {
    # A recorded failure time two days in the future.
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    Set-PDFakeSetupDone
    Add-PDFakeEsp @('Started', 'Failed') -AtUtc $t0.AddMinutes(5)
    $script:Fake.Now = $t0.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'failure recorded'
    Set-PDTestFailureTime -Utc $t0.AddDays(2)
    $now = $t0.AddMinutes(20)
    $script:LogLines = @()
    $script:Fake.Now = $now
    Assert-Equal 0 (Invoke-PDEspRestore) 'future failure time'
    Assert-Equal $script:Temp $script:Fake.Active 'held'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq "[WARNING] The recorded time of the setup screen failure ($(ConvertTo-PDIsoUtc -Date $t0.AddDays(2))) is later than now ($(ConvertTo-PDIsoUtc -Date $now)); the clock was probably set back. The hold counts from now: 3 day(s), until $(ConvertTo-PDIsoUtc -Date $now.AddHours(72)) at the latest." }).Count ('capped warning; log: ' + ($script:LogLines -join ' | '))
    Assert-Equal $now (ConvertTo-PDUtcDate (Read-PDTestState).AccountSetupFailedUtc) 'capped time saved'
    Assert-Equal 1 (Get-PDLogMatches (Get-PDHeldLine -HoldEnd $now.AddHours(72))).Count 'held 3 days from now'
    $script:LogLines = @()
    $script:Fake.Now = $now.AddMinutes(10)
    Assert-Equal 0 (Invoke-PDEspRestore) 'next check'
    Assert-Equal 0 (Get-PDLogMatches '*is later than now*').Count 'warned once'
    $script:Fake.Now = $now.AddHours(72).AddMinutes(-1)
    Assert-Equal 0 (Invoke-PDEspRestore) 'just before'
    Assert-Equal $script:Temp $script:Fake.Active 'still held'
    $script:LogLines = @()
    $script:Fake.Now = $now.AddHours(72).AddMinutes(1)
    Assert-Equal 0 (Invoke-PDEspRestore) 'hold over'
    Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'capped hold over'
    Assert-Equal 1 (Get-PDLogMatches '`[INFO`] Restoring: the hold after a failed account setup ended (3 day(s) after the failure).').Count 'hold reason'

    # Year 9999 (the largest time state.json can hold): no overflow anywhere.
    $max = [DateTime]::SpecifyKind([datetime]'9999-12-31T23:59:59', [DateTimeKind]::Utc)
    foreach ($how in @('check', '-Force', 'plan changed', 'days')) {
        New-PDFakeDevice -Extra @($script:Custom)
        Assert-Equal 0 (Invoke-PDTestApply) "$how : applied"
        $t0 = $script:Fake.Now
        Set-PDFakeSetupDone
        Add-PDFakeEsp @('Started', 'Failed') -AtUtc $t0.AddMinutes(5)
        $script:Fake.Now = $t0.AddMinutes(10)
        Assert-Equal 0 (Invoke-PDEspRestore) "$how : failure recorded"
        Set-PDTestFailureTime -Utc $max
        Assert-Equal $max (Read-PDEspState).AccountSetupFailedUtc "$how : year 9999 stored and read back"
        $errorsBefore = $Error.Count
        $script:LogLines = @()
        $script:Fake.Now = $t0.AddMinutes(20)
        switch ($how) {
            'check' {
                Assert-Equal 0 (Invoke-PDEspRestore) 'check: exit code'
                Assert-Equal $script:Temp $script:Fake.Active 'check: held'
                Assert-Equal 1 (Get-PDLogMatches '`[WARNING`] The recorded time of the setup screen failure (9999-12-31T23:59:59Z) is later than now*').Count 'check: capped'
                Assert-Equal $t0.AddMinutes(20) (ConvertTo-PDUtcDate (Read-PDTestState).AccountSetupFailedUtc) 'check: capped time saved'
            }
            '-Force' {
                Assert-Equal 0 (Invoke-PDEspRestore -Force) '-Force: exit code'
                Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why '-Force with year 9999'
                Assert-Equal 0 (Get-PDLogMatches '*is later than now*').Count '-Force: the hold time is not looked at'
            }
            'plan changed' {
                $script:Fake.Active = $script:Custom
                Assert-Equal 0 (Invoke-PDEspRestore) 'plan changed: exit code'
                Assert-PDDeviceRestored -ExpectedActive $script:Custom -Why 'plan changed with year 9999'
                Assert-Equal 0 (Get-PDLogMatches '*is later than now*').Count 'plan changed: the hold time is not looked at'
            }
            'days' {
                $script:Fake.Now = $t0.AddDays(30).AddMinutes(1)
                Assert-Equal 0 (Invoke-PDEspRestore) 'days: exit code'
                Assert-PDDeviceRestored -ExpectedActive $script:Balanced -Why 'days limit with year 9999'
                Assert-Equal 1 (Get-PDLogMatches '*Restoring: absolute limit reached*').Count 'days: reason'
            }
        }
        Assert-Equal $errorsBefore $Error.Count "$how : no error record"
        Assert-Equal 0 (Get-PDLogMatches '`[ERROR`]*').Count "$how : no ERROR line"
    }

    # A NEW failure event logged with a time later than now: capped too, 3 days from now.
    New-PDFakeDevice
    Assert-Equal 0 (Invoke-PDTestApply) 'applied'
    $t0 = $script:Fake.Now
    Set-PDFakeSetupDone
    Add-PDFakeEsp @('Started') -AtUtc $t0.AddMinutes(1)
    Add-PDFakeEsp @('Failed') -AtUtc $t0.AddHours(5)
    $now = $t0.AddMinutes(10)
    $script:LogLines = @()
    $script:Fake.Now = $now
    Assert-Equal 0 (Invoke-PDEspRestore) 'failure logged in the future'
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq "[WARNING] The setup screen failure is logged with a time later than now ($(ConvertTo-PDIsoUtc -Date $t0.AddHours(5))); the clock was probably set back. The hold counts from now." }).Count ('capped new failure; log: ' + ($script:LogLines -join ' | '))
    Assert-Equal 1 @($script:LogLines | Where-Object { $_ -ceq (Get-PDFailedWarning -FailedUtc $now) }).Count 'failure warning: 3 days from now'
    Assert-Equal $now (ConvertTo-PDUtcDate (Read-PDTestState).AccountSetupFailedUtc) 'saved as now'
}
Add-TestCase 'U8' 'this device, read only: the shipped setup screen reader runs against the live Shell-Core log; the field mapping works on real EventLogRecord objects' {
    Reset-PDTestConstants
    $def = @($script:TemplateFunctions | Where-Object { $_.Name -ceq 'Get-PDEspProgressRecords' })[0]
    $result = & {
        . ([scriptblock]::Create($def.Extent.Text))
        $records = @(Get-PDEspProgressRecords -SinceUtc ([DateTime]::UtcNow.AddDays(-400)))
        $classification = Get-PDEspSetupClassification -Records $records
        [pscustomobject]@{ Records = $records; Classification = $classification }
    }
    foreach ($r in @($result.Records)) {
        Assert-True ($null -ne (ConvertTo-PDInt64OrNull $r.RecordId)) 'record number'
        Assert-True ($r.TimeCreated -is [datetime]) 'time'
        Assert-Like 'CommercialOOBE_ESPProgress_*' $r.Name 'step name'
    }
    Assert-True (@('None', 'Succeeded', 'Failed', 'InProgress', 'ExitedAfterFailure') -contains $result.Classification.Result) "well-formed result: $($result.Classification.Result)"
    Write-Host ("      (this device: {0} setup screen event(s) in the live log; result {1})" -f @($result.Records).Count, $result.Classification.Result) -ForegroundColor DarkGray

    # Mapping on a real EventLogRecord (a Kernel-Power sleep event of this device, read only).
    $real = @(Get-WinEvent -LogName System -FilterXPath "*[System[Provider[@Name='Microsoft-Windows-Kernel-Power'] and (EventID=506 or EventID=507)]]" -MaxEvents 1 -ErrorAction SilentlyContinue)
    if ($real.Count -eq 1) {
        $mapped = ConvertTo-PDEspProgressRecord -Record $real[0]
        Assert-Equal ([long]$real[0].RecordId) ([long]$mapped.RecordId) 'real record: record number'
        Assert-Equal $real[0].TimeCreated $mapped.TimeCreated 'real record: time'
        Assert-Equal ([string]$real[0].Properties[0].Value) $mapped.Name 'real record: Properties[0]'
        Assert-Equal ([string]$real[0].Properties[1].Value) $mapped.Value 'real record: Properties[1]'
    } else {
        Write-Host '      (no Kernel-Power 506/507 event on this device: real-record mapping not checked)' -ForegroundColor Yellow
    }

    # Mapping and classification on objects shaped like the setup screen's EventLogRecord.
    $at = [DateTime]::SpecifyKind([datetime]'2026-12-17T00:37:11', [DateTimeKind]::Utc)
    $shaped = @(
        [pscustomobject]@{ RecordId = [long]1034; TimeCreated = $at.AddMinutes(-25).ToLocalTime(); Properties = @([pscustomobject]@{ Value = 'CommercialOOBE_ESPProgress_Category_Started' }, [pscustomobject]@{ Value = '{"message":"BootstrapStatus: Starting category AccountSetupCategory...","errorCode":0}' }) },
        [pscustomobject]@{ RecordId = [long]1134; TimeCreated = $at.ToLocalTime(); Properties = @([pscustomobject]@{ Value = 'CommercialOOBE_ESPProgress_Category_Failed' }, [pscustomobject]@{ Value = '{"message":"BootstrapStatus: Category AccountSetupCategory failed.","errorCode":0}' }) },
        [pscustomobject]@{ RecordId = [long]1135; TimeCreated = $at.ToLocalTime(); Properties = @([pscustomobject]@{ Value = 'only one value' }) }
    )
    $mapped = @($shaped | ForEach-Object { ConvertTo-PDEspProgressRecord -Record $_ } | Where-Object { $null -ne $_ })
    Assert-Equal 2 $mapped.Count 'a record without both values is dropped'
    $c = Get-PDEspSetupClassification -Records $mapped
    Assert-Equal 'Failed' $c.Result 'failed'
    Assert-Equal 1134 $c.FailedRecordId 'failed record number'
    Assert-Equal $at $c.FailedUtc 'failure time in UTC'
    Assert-True ($null -eq (ConvertTo-PDEspProgressRecord -Record $null)) 'null'
}

Add-TestCase 'P11' 'this device, read only: the shipped readers run on this engine; record-number counting (one query for both providers) with limits 2, 3 and 100 matches a direct uncapped query' {
    Reset-PDTestConstants
    $names = @('Get-PDPowerEventRecords', 'Get-PDPowerPolicySnapshot', 'Get-PDSystemLogRecordRange')
    $defs = @($script:TemplateFunctions | Where-Object { $names -ccontains $_.Name })
    Assert-Equal 3 $defs.Count 'shipped readers found'
    $result = & {
        foreach ($def in $defs) { . ([scriptblock]::Create($def.Extent.Text)) }
        $now = [DateTime]::UtcNow
        $range = Get-PDSystemLogRecordRange
        $directBetween = {
            param([long]$After, [long]$UpTo)
            $n = 0
            foreach ($q in @(@{ P = 'Microsoft-Windows-Kernel-Power'; Ids = 'EventID=506 or EventID=507 or EventID=42' }, @{ P = 'Microsoft-Windows-Power-Troubleshooter'; Ids = 'EventID=1' })) {
                $n += @(Get-WinEvent -LogName System -FilterXPath "*[System[Provider[@Name='$($q.P)'] and ($($q.Ids)) and EventRecordID>$After]]" -ErrorAction SilentlyContinue | Where-Object { $_.RecordId -le $UpTo }).Count
            }
            $n
        }
        $runs = @()
        foreach ($case in @(@{ Max = 2; After = [Math]::Max([long]$range.Oldest - 1, [long]$range.Newest - 6000) }, @{ Max = 3; After = [Math]::Max([long]$range.Oldest - 1, [long]$range.Newest - 12000) }, @{ Max = 100; After = [long]$range.Oldest - 1 })) {
            $script:PDPowerEventMax = $case.Max
            $st = [pscustomobject]@{ AppliedUtc = $now.AddDays(-60); LastCheckUtc = $now.AddDays(-60); LastRecordId = $case.After; LastOldestRecordId = $range.Oldest; SleepCount = 0; FirstSleepUtc = $null; SleepCheckGap = $false }
            $script:LogLines = @()
            $check = Invoke-PDSleepCheck -State $st -NowUtc $now -MaxRounds 100000
            $logged = @($script:LogLines | Where-Object { ($_ -clike '*The device went to sleep at*') -or ($_ -clike '*The device woke at*') })
            $runs += [pscustomobject]@{ Max = $case.Max; After = $case.After; Check = $check; Logged = $logged.Count; Unique = @($logged | Select-Object -Unique).Count; Direct = (& $directBetween $case.After $st.LastRecordId); Warnings = @($script:LogLines | Where-Object { $_ -clike '`[WARNING`] System log records*' -or $_ -clike '*was cleared*' }).Count }
        }
        # By time (no record number yet), two days back.
        $script:PDPowerEventMax = 100
        $st = [pscustomobject]@{ AppliedUtc = $now.AddDays(-2); LastCheckUtc = $now.AddDays(-2); LastRecordId = $null; LastOldestRecordId = $null; SleepCount = 0; FirstSleepUtc = $null; SleepCheckGap = $false }
        $script:LogLines = @()
        $timeCheck = Invoke-PDSleepCheck -State $st -NowUtc $now -MaxRounds 100000
        $timeLogged = @($script:LogLines | Where-Object { ($_ -clike '*The device went to sleep at*') -or ($_ -clike '*The device woke at*') }).Count
        $timeDirect = 0
        foreach ($q in @(@{ P = 'Microsoft-Windows-Kernel-Power'; Ids = @(506, 507, 42) }, @{ P = 'Microsoft-Windows-Power-Troubleshooter'; Ids = @(1) })) {
            $timeDirect += @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = $q.P; Id = $q.Ids; StartTime = $now.AddDays(-2).ToLocalTime().AddHours(-2) } -ErrorAction SilentlyContinue | Where-Object { ($_.TimeCreated.ToUniversalTime() -gt $now.AddDays(-2)) -and ($_.RecordId -le $st.LastRecordId) }).Count
        }
        $snapshot = Get-PDPowerPolicySnapshot
        $policy = Get-PDPowerPolicyResult
        [pscustomobject]@{ Range = $range; Runs = $runs; TimeCheck = $timeCheck; TimeLogged = $timeLogged; TimeDirect = $timeDirect; TimeCursor = $st.LastRecordId; Snapshot = $snapshot; Policy = $policy }
    }
    Assert-True (($null -ne $result.Range.Newest) -and ($result.Range.Newest -ge $result.Range.Oldest)) 'oldest and newest record numbers read'
    foreach ($run in $result.Runs) {
        Assert-True $run.Check.ReadOk "limit $($run.Max): read"
        Assert-True $run.Check.Complete "limit $($run.Max): read to the end"
        Assert-Equal $run.Direct $run.Logged "limit $($run.Max): every event after record $($run.After) logged (direct query: $($run.Direct))"
        Assert-Equal $run.Logged $run.Unique "limit $($run.Max): none twice"
        Assert-Equal 0 $run.Warnings "limit $($run.Max): no cleared/overwritten warning"
        Write-Host ("      (this device: limit {0}: {1} sleep/wake event(s) after record {2})" -f $run.Max, $run.Logged, $run.After) -ForegroundColor DarkGray
    }
    Assert-True $result.TimeCheck.Complete 'by time: read to the end'
    Assert-Equal $result.TimeDirect $result.TimeLogged 'by time: same events as a direct query'
    Assert-True ($result.TimeCursor -ge $result.Range.Newest) 'by time: record number saved'
    Write-Host ("      (this device: {0} event(s) in 2 days by time; System log records {1} to {2}; policy fingerprint '{3}')" -f $result.TimeLogged, $result.Range.Oldest, $result.Range.Newest, $result.Policy.Fingerprint) -ForegroundColor DarkGray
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
        $st = [pscustomobject]@{ OriginalSchemeGuid = $script:Custom; TempSchemeGuid = $script:Temp; AppliedUtc = [DateTime]::UtcNow; FirstUserSeenUtc = $null; KeepAwakeHours = 8; MaxDays = 30; DeployMode = 'X'; SourceCommit = 'y' }
        Assert-True (Write-PDEspState -State $st) 'atomic write in the strict folder (the temp file passed the real ACL check)'
        Assert-True (Test-PDWorkFileSecure -Path $file) 'state.json still strict after the replace'
        Assert-True (-not (Test-Path -LiteralPath ($file + '.tmp'))) 'no temp file left'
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
