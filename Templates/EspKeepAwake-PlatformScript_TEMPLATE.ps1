#__PD_STAMP_HEADER__

<#

.SYNOPSIS
    Intune Platform Script: keeps a device awake while Windows Autopilot account setup runs, then
    puts the original power plan back. Self-contained (no Git, no network, no secrets).

.DESCRIPTION
    Why this exists: during the Enrollment Status Page (ESP) account setup phase, Windows uses the
    normal power plan. After an inactivity lock the display turns off and a Modern Standby device
    goes to sleep, the network drops, and app installs that need the network (PowerDeploy's Git
    pull among them) fail or stall for hours. The device setup phase runs in OOBE, which keeps the
    device awake; only account setup is exposed.

    What it does (apply, the default):
      1. Requires administrator rights (SYSTEM qualifies). Not elevated: exit 1, nothing changed.
      2. Autopilot check (skipped with -Force). Reads
         HKLM\SOFTWARE\Microsoft\Enrollments\<id>\FirstSync for every enrollment. Nothing is
         changed (exit 0) when no FirstSync key exists (not an ESP enrollment), when any
         FirstSync\<user SID> subkey has IsSyncDone = 1 (account setup already finished), or when
         SkipUserStatusPage is non-zero (account setup page not shown, or already finished).
         The device-level IsSyncDone value is NOT read as "finished".
      3. Already active (temporary plan active, state file and restore task present): exit 0.
         A second copy of this script on the same device is harmless.
      4. Records the active power plan (GUID parsed from powercfg /getactivescheme, never from
         localized text).
      5. Creates the work folder C:\Program Files\PowerDeploy-EspKeepAwake (the native 64-bit
         Program Files, where standard users cannot create folders) and locks it to SYSTEM and
         Administrators BEFORE anything is written into it. SYSTEM runs the restore script
         from this folder, so a folder other accounts could write to would let them run code as
         SYSTEM. For the same reason the folder is only ever removed after the restore task is
         confirmed gone. Whatever is at that path first: a link (junction or symbolic link) is deleted as
         a link, never followed; a folder this script created earlier (strict ACL) is deleted; any
         other folder is renamed aside untouched (deleting the contents of a folder other accounts
         control, as SYSTEM, can be raced into deleting files elsewhere). The new folder is
         created with the ACL in the same call and read back; anything else fails the run.
         Then writes Restore-EspKeepAwake.ps1 and state.json and checks their ACLs.
      6. Copies the recorded plan to a temporary plan "PowerDeploy ESP Keep-Awake" and sets, on AC
         and battery: display off = never, console lock display off = never, sleep = never,
         hibernate = never. The lid close action and critical battery action are not touched.
         Activates the temporary plan and reads it back.
      7. Registers the scheduled task \PowerDeploy\ESP Keep-Awake Restore (SYSTEM; at startup and
         every 10 minutes) that runs the restore script.
      Any failure in 5-7 undoes what this run did and exits 1 (Intune retries a failed platform
      script).

    The restore script (every 10 minutes and at startup) puts the original plan back and removes
    itself, the temporary plan, the task and the work folder when any of these is true:
      - account setup finished (a FirstSync\<user SID> subkey has IsSyncDone = 1), and the setup
        screen did not report a failure. Windows writes IsSyncDone = 1 also when account setup
        FAILED and the setup screen offers Try again / Reset, so the restore check then reads the
        setup screen's own result (Microsoft-Windows-Shell-Core/Operational, event 62407, the latest
        AccountSetupCategory outcome from 30 minutes before keep-awake was applied). Failed:
        keep-awake HOLDS (one WARNING per failure), so Try again runs with the device awake, also
        when a technician comes back the next day. The hold ends when account setup succeeds (or the
        screen is left after the failure), 3 days after the latest failure (any new failure event
        starts the 3 days again: Try again failing again, or the screen showing the same failure
        again; a failure time later than now counts as now), by the days limit, a plan change or
        -Remove; the hours limit
        after the first sign-in does not end it. While held, the device does not sleep, on battery
        either (the critical battery action is unchanged). Running again (Try again): stays on. That
        read runs in a separate PowerShell instance with a 30-second limit; no result, a read error
        or the time limit restores as before (logged);
      - the configured number of hours (stamped; default 8) passed since a real user was first
        seen signed in (OOBE's temporary defaultuser0 account does not count);
      - the configured number of days (stamped; default 30) passed since keep-awake was applied
        (pre-provisioned devices can wait on a shelf before the user first signs in).
      - the temporary plan is no longer the active plan (changed by hand or by other software):
        keep-awake has no effect any more, and the plan that is active is left alone.

    Parameters (for an administrator running the script by hand; Intune passes none):
      -Remove  Restore the original plan and clean up now.
      -Force   Apply even when the device is not in Autopilot account setup (for testing).
               Recorded as Forced in state.json: the restore task then ignores the "account setup
               finished" record and ends keep-awake after the hours limit from the first signed-in
               user (usually already signed in, so about that many hours), the days limit, a plan
               change, or -Remove.

    Run contexts:
      - Intune Platform Script, as SYSTEM (the normal case).
      - A local administrator, from an elevated Windows PowerShell 5.1 prompt:
            powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\<this file> [-Force | -Remove]

    Intune settings (Devices > Scripts and remediations > Platform scripts):
      - Run this script using the logged on credentials: No   (runs as SYSTEM)
      - Enforce script signature check:                 No
      - Run script in 64-bit PowerShell host:            Yes
      - Assign to device groups or user groups. Device groups run it in the device setup phase;
        user groups run it when the user signs in, early in account setup. It runs as SYSTEM
        either way.

    Log: PowerDeploy's own log folder, <working directory>\Logs\Config_Logs (the working directory
    is stamped by the generator, for example C:\ProgramData\PowerDeploy--<MODE>), like the other
    PowerDeploy endpoint scripts:
      - this script (apply or -Remove): one file per run,
        PowerDeploy-EspKeepAwake_PlatformScript._Log_<yyyyMMdd_HHmmss>.log
      - the restore task (every 10 minutes): one file per day, appended to,
        PowerDeploy-EspKeepAwake_Restore._Log_<yyyyMMdd>.log
    The folder is created if missing. A log that cannot be written (or a log path that runs through
    a junction or symbolic link) never stops the script: output continues on the console only.
    Unstamped (no working directory): console only. Nothing but the restore script and state.json
    (written through state.json.tmp, which replaces it in one step)
    is ever written into the work folder in Program Files.

    What the log shows besides the decisions (read only; these checks never change what keep-awake
    does, never fail a run and never delay a restore):
      - Power policy. An Intune or Group Policy power policy does not switch plans: it overrides
        single settings of the active (temporary) plan. Apply logs, for display off, display off
        while locked, sleep and hibernate (plugged in and on battery), either "Power policy: none
        controls ..." or one WARNING per setting a policy controls, with its value and source
        (Intune, or Group Policy or another tool); a policy value of never is logged as INFO. A
        policy that selects the active power plan is a WARNING too. Apply also logs the inactivity
        lock ("Interactive logon: Machine inactivity limit"). Read from
        HKLM\SOFTWARE\Policies\Microsoft\Power\PowerSettings (ACSettingIndex / DCSettingIndex,
        ActivePowerScheme), HKLM\SOFTWARE\Microsoft\PolicyManager\current\device (Intune) and
        HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System (InactivityTimeoutSecs).
        Restore checks log "Power policy changed: ..." only when the picture differs from the
        last check (INFO when no policy is left or every value is never, else WARNING).
      - Sleep. Each restore check that keeps the device awake reads the System log since the last
        check: Kernel-Power 506 (entering Modern Standby) and 42 (entering sleep) are logged as
        WARNING "The device went to sleep at <time> (...) while keep-awake was active.";
        Kernel-Power 507 and Power-Troubleshooter 1 (woke) as INFO. The task does not run while the
        device sleeps; the first run after it wakes reports the events. Events are counted by System
        log record number, not by time, so an event still in the log is counted once even when the
        clock changes; more events than one check reads are read by the next check. What cannot be
        seen is reported as a gap (WARNING): a cleared System log, records overwritten before they
        were read, or a start time in the future when counting has to start by time (a state.json
        without a record number, or after a cleared log).
        When keep-awake has been removed (the event log is read only after that, so it can never
        delay a restore), one summary line: "Keep-awake was active from <time> to <time> (local
        time); the device did not sleep." or "...; the device went to sleep <n> time(s), first at
        <time>.", or "no sleep was recorded" plus the reason when part of the period could not be
        checked. The period ends when the restore starts: sleep after that moment is not counted
        (INFO "...after keep-awake ended.").
      state.json keeps LastRecordId, LastOldestRecordId, LastCheckUtc, SleepCount, FirstSleepUtc,
      PolicyFingerprint and SleepCheckGap for these checks only, and AccountSetupFailedRecordId /
      AccountSetupFailedUtc (the latest setup screen failure: reported once, and the start of the
      hold); a missing or invalid value there is ignored (no hold).

    Exit codes: 0 = applied, already active, nothing to do, or (with -Remove) the device is clean;
    1 = not elevated, or anything failed (whatever this run changed was undone).

    This file is a TEMPLATE. Other_Tools\Generate_Install-Command.ps1 (function
    EspKeepAwakePlatformScript) fills in the stamp regions. Run unstamped, it uses the default
    limits. Windows PowerShell 5.1 is the target; this file is ASCII.

#>

[CmdletBinding()]
param(
    [switch]$Remove,
    [switch]$Force
)

# ---------------------------------------------------------------------------
# Stamped values (replaced by the generator; the unstamped defaults are usable)
# ---------------------------------------------------------------------------
#__PD_STAMP_BEGIN__
$PDStamped          = $false
$PDDeployMode       = ''
$PDSourceCommit     = ''
$PDWorkingDirectory = ''
$PDKeepAwakeHours   = 8
$PDMaxDays          = 30
#__PD_STAMP_END__

###############
## Functions ##
###############

# Every fixed value, in one function so the restore script gets exactly the same values.
function Initialize-PDEspConstants {
    # The work folder lives under the native (64-bit) Program Files, where standard users cannot
    # create folders or files (C:\ProgramData lets any user create folders). ProgramW6432 is the
    # native path even in a 32-bit host; then the known folder; then the system drive.
    $programFiles = $env:ProgramW6432
    if ([string]::IsNullOrWhiteSpace($programFiles) -or ($programFiles -notmatch '^[A-Za-z]:\\')) { $programFiles = [Environment]::GetFolderPath('ProgramFiles') }
    if ([string]::IsNullOrWhiteSpace($programFiles) -or ($programFiles -notmatch '^[A-Za-z]:\\')) {
        $systemDrive = $env:SystemDrive
        if ([string]::IsNullOrWhiteSpace($systemDrive) -or ($systemDrive -notmatch '^[A-Za-z]:\z')) { $systemDrive = 'C:' }
        $programFiles = "$systemDrive\Program Files"
    }

    $script:PDTempSchemeGuid    = '9d1f3c5e-7a2b-4e6d-8c0f-1b3a5d7e9f20'
    $script:PDTempSchemeName    = 'PowerDeploy ESP Keep-Awake'
    $script:PDTempSchemeDesc    = 'Temporary plan from PowerDeploy: keeps the device awake during Windows Autopilot account setup. Removed automatically.'
    $script:PDBalancedGuid      = '381b4222-f694-41f0-9685-ff5bb260df2e'
    $script:PDGuidPattern       = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
    $script:PDWorkFolder        = Join-Path $programFiles 'PowerDeploy-EspKeepAwake'
    $script:PDRestoreScriptName = 'Restore-EspKeepAwake.ps1'
    $script:PDStateFileName     = 'state.json'
    $script:PDTaskPath          = '\PowerDeploy\'
    $script:PDTaskName          = 'ESP Keep-Awake Restore'
    $script:PDPowerCfgPath      = Join-Path $env:SystemRoot 'System32\powercfg.exe'
    $script:PDPowerShellPath    = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    # Same check the generator applies to the working directory it stamps (\z, not $: .NET's $ also
    # matches before a final newline).
    $script:PDWorkingDirectoryPattern = '^[A-Za-z]:\\[A-Za-z0-9 ._\\()-]*\z'
    $script:PDSidSystem         = 'S-1-5-18'
    $script:PDSidAdmins         = 'S-1-5-32-544'

    # Power settings set to 0 (never) on AC and DC. GUIDs, not aliases (checked with powercfg /aliases
    # and /aliasesh). VIDEOCONLOCK is a hidden setting that may be missing: a failure there is a warning.
    # PolicyAc / PolicyDc: the Policy CSP Power names (Intune) that set the same setting; used only to
    # name the source of a policy in the log. Console lock display off has no Policy CSP / ADMX setting.
    $script:PDKeepAwakeSettings = @(
        [pscustomobject]@{ Name = 'Display off';              Subgroup = '7516b95f-f776-4464-8c53-06167f40cc99'; Setting = '3c0bc021-c8a8-4e07-a973-6b14cbcb2b7e'; Optional = $false; PolicyAc = 'DisplayOffTimeoutPluggedIn'; PolicyDc = 'DisplayOffTimeoutOnBattery' }
        [pscustomobject]@{ Name = 'Console lock display off'; Subgroup = '7516b95f-f776-4464-8c53-06167f40cc99'; Setting = '8ec4b3a5-6868-48c2-be75-4f3044be88a7'; Optional = $true;  PolicyAc = '';                           PolicyDc = '' }
        [pscustomobject]@{ Name = 'Sleep';                    Subgroup = '238c9fa8-0aad-41ed-83f4-97be242c8f20'; Setting = '29f6c1db-86da-48c5-9fdb-f2b67b1f44da'; Optional = $false; PolicyAc = 'StandbyTimeoutPluggedIn';    PolicyDc = 'StandbyTimeoutOnBattery' }
        [pscustomobject]@{ Name = 'Hibernate';                Subgroup = '238c9fa8-0aad-41ed-83f4-97be242c8f20'; Setting = '9d7815a6-7ee4-497e-8888-515a05f02364'; Optional = $false; PolicyAc = 'HibernateTimeoutPluggedIn';  PolicyDc = 'HibernateTimeoutOnBattery' }
    )

    # Power policy (read only, for the log). Group Policy (Power.admx) and Intune (Policy CSP Power and
    # ADMX_Power, both ADMX-backed with Power.admx) put a timeout at
    # HKLM\<PDPowerPolicyKey>\<setting GUID>, values ACSettingIndex / DCSettingIndex (seconds), and the
    # "Select an active power plan" / "Specify a custom active power plan" policies at
    # HKLM\<PDPowerPolicyKey>, value ActivePowerScheme. Intune also records
    # HKLM\<PDPolicyManagerKey>\<area>\<policy>_ProviderSet = 1 for a policy it sets.
    $script:PDPowerPolicyKey          = 'SOFTWARE\Policies\Microsoft\Power\PowerSettings'
    $script:PDPolicyManagerKey        = 'SOFTWARE\Microsoft\PolicyManager\current\device'
    $script:PDActiveSchemePolicies    = @('InboxActiveSchemeOverride_2', 'CustomActiveSchemeOverride_2')
    # "Interactive logon: Machine inactivity limit" (Intune: LocalPoliciesSecurityOptions /
    # InteractiveLogon_MachineInactivityLimit), in seconds; 0 or absent = no inactivity lock.
    $script:PDInactivityKey           = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $script:PDPolicyFingerprintPattern = '^[A-Za-z0-9=/,.-]{1,600}\z'

    # Sleep detection (read only, for the log): one read (a single query for both event sources)
    # returns at most PDPowerEventMax events; a restore check repeats the read up to
    # PDPowerEventMaxRounds times to catch up, the final read after keep-awake was removed up to
    # PDPowerEventMaxRoundsFinal times.
    $script:PDPowerEventMax            = 100
    $script:PDPowerEventMaxRounds      = 5
    $script:PDPowerEventMaxRoundsFinal = 20

    # Setup screen result (read only when the account setup record says finished): wait at most this
    # many seconds, read events from this many minutes before AppliedUtc, at most this many events.
    $script:PDEspResultTimeoutSeconds   = 30
    $script:PDEspProgressMarginMinutes  = 30
    $script:PDEspProgressMax            = 50
    # After a FAILED account setup, keep-awake holds (so Try again runs with the device awake) until
    # account setup succeeds, at most this many hours after the latest failure. The hours-after-sign-in
    # limit does not apply while the hold lasts; the days limit and a plan change still end it.
    $script:PDFailedHoldHours           = 72
}

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

# PowerDeploy's own log folder, like the other endpoint scripts (Templates\OrgRegistry-PlatformScript
# _TEMPLATE.ps1): <working directory>\Logs\Config_Logs. -Mode PlatformScript (apply / -Remove): one
# file per run. -Mode Restore (the task, every 10 minutes): one file per day, appended to. No usable
# working directory (unstamped, or not a plain local path): no log file, console only. A log inside
# the Program Files work folder is refused: only the restore script and state.json go there.
function Initialize-PDLog {
    param([ValidateSet('PlatformScript', 'Restore')][string]$Mode = 'PlatformScript')
    $script:PDLogPath = $null
    $script:PDLogWritable = $false
    $script:PDLogNote = 'no working directory stamped'

    $workingDirectory = [string]$script:PDWorkingDirectory
    if ([string]::IsNullOrWhiteSpace($workingDirectory)) { return }
    if ($workingDirectory -cnotmatch $script:PDWorkingDirectoryPattern) {
        $script:PDLogNote = 'the stamped working directory is not a plain local path'
        return
    }
    $root = Join-Path $workingDirectory.TrimEnd('\') 'Logs\Config_Logs'
    $work = $script:PDWorkFolder.TrimEnd('\') + '\'
    if (($root + '\').StartsWith($work, [System.StringComparison]::OrdinalIgnoreCase)) {
        $script:PDLogNote = 'the stamped working directory is inside the keep-awake work folder'
        return
    }

    if ($Mode -eq 'Restore') {
        $name = "PowerDeploy-EspKeepAwake_Restore._Log_$(Get-Date -Format 'yyyyMMdd').log"
    } else {
        $name = "PowerDeploy-EspKeepAwake_PlatformScript._Log_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"
    }
    $script:PDLogPath = Join-Path $root $name
    $script:PDLogWritable = $true
    $script:PDLogNote = ''
}

# True when the working directory, Logs, Config_Logs or the log file itself is a junction or symbolic
# link. SYSTEM writes this log (every 10 minutes for the restore task); a link planted in that path
# could send the write somewhere else, so logging stops instead.
function Test-PDLogPathHasLink {
    $workingDirectory = ([string]$script:PDWorkingDirectory).TrimEnd('\')
    $logs = Join-Path $workingDirectory 'Logs'
    $configLogs = Join-Path $logs 'Config_Logs'
    foreach ($path in @($workingDirectory, $logs, $configLogs, $script:PDLogPath)) {
        $item = Get-PDFileSystemInfo -Path $path
        if (($null -ne $item) -and (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) { return $true }
    }
    return $false
}

# Says where this run logs, or why there is no log file.
function Write-PDLogTargetLine {
    if ($script:PDLogWritable) {
        Write-Log "Log file: $($script:PDLogPath)"
    } else {
        Write-Log "No log file for this run ($($script:PDLogNote)); console output only." 'WARNING'
    }
}

# Same shape as the other PowerDeploy endpoint scripts. A log file that cannot be written never stops
# the script: the console output continues.
function Write-Log {
    param(
        [string]$Message,
        [string]$Level = 'INFO'
    )
    $timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $logEntry = "[$timestamp] [$Level] $Message"

    switch ($Level) {
        'ERROR'   { Write-Host $logEntry -ForegroundColor Red }
        'WARNING' { Write-Host $logEntry -ForegroundColor Yellow }
        'SUCCESS' { Write-Host $logEntry -ForegroundColor Green }
        default   { Write-Host $logEntry }
    }

    if (-not $script:PDLogWritable) { return }

    try {
        if (Test-PDLogPathHasLink) { throw (New-Object System.InvalidOperationException 'a junction or symbolic link is in the log path') }
        $logDir = Split-Path $script:PDLogPath -Parent
        if (-not (Test-Path -LiteralPath $logDir -PathType Container)) {
            New-Item -ItemType Directory -Path $logDir -Force -ErrorAction Stop | Out-Null
            if (-not (Test-Path -LiteralPath $logDir -PathType Container)) { throw (New-Object System.IO.IOException 'the log folder could not be created') }
            if (Test-PDLogPathHasLink) { throw (New-Object System.InvalidOperationException 'a junction or symbolic link is in the log path') }
        }
    } catch {
        $script:PDLogWritable = $false
        Write-Host "[$timestamp] [WARNING] The log folder cannot be used ($($_.Exception.Message)); continuing without a log file." -ForegroundColor Yellow
        return
    }

    # Resilient log write: retry an atomic append so a transient AV/EDR file lock (Defender,
    # CrowdStrike, etc.) cannot throw. Encoding::Default (system ANSI) matches the other PowerDeploy
    # endpoint logs.
    for ($logAttempt = 1; $logAttempt -le 5; $logAttempt++) {
        try {
            [System.IO.File]::AppendAllText($script:PDLogPath, $logEntry + [Environment]::NewLine, [System.Text.Encoding]::Default)
            break
        } catch {
            if ($logAttempt -eq 5) {
                $script:PDLogWritable = $false
                Write-Host "[$timestamp] [WARNING] The log file could not be written; continuing without a log file." -ForegroundColor Yellow
                break
            }
            Start-Sleep -Milliseconds 40
        }
    }
}

# ---------------------------------------------------------------------------
# Small helpers (side-effect free)
# ---------------------------------------------------------------------------

function Test-PDIsElevated {
    try {
        return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Get-PDUtcNow {
    return [DateTime]::UtcNow
}

function Test-PDGuid {
    param([AllowNull()][object]$Value)
    if ($Value -isnot [string]) { return $false }
    return ($Value -cmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z')
}

function ConvertTo-PDInt64OrNull {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    if (($Value -is [int]) -or ($Value -is [long]) -or ($Value -is [uint32]) -or ($Value -is [int16]) -or ($Value -is [uint16]) -or ($Value -is [byte])) { return [int64]$Value }
    if (($Value -is [string]) -and ($Value -match '^\s*-?\d{1,18}\s*\z')) { return [int64]$Value.Trim() }
    return $null
}

# A System log record number from state.json: a whole number >= 0, else $null. JSON numbers arrive as
# Int32/Int64, or Decimal/Double for large ones in Windows PowerShell 5.1.
function ConvertTo-PDRecordNumberOrNull {
    param([AllowNull()][object]$Value)
    if ((($Value -is [decimal]) -or ($Value -is [double])) -and ($Value -ge 0) -and ($Value -le 9e15) -and ($Value -eq [Math]::Floor($Value))) { $Value = [int64]$Value }
    $number = ConvertTo-PDInt64OrNull $Value
    if (($null -ne $number) -and ($number -ge 0)) { return $number }
    return $null
}

function ConvertTo-PDIsoUtc {
    param([Parameter(Mandatory = $true)][datetime]$Date)
    return $Date.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
}

# Accepts the ISO 8601 UTC text this script writes, or a DateTime (PowerShell 7's ConvertFrom-Json
# turns such text into a DateTime by itself). Anything else is $null.
function ConvertTo-PDUtcDate {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) {
        if ($Value.Kind -eq [DateTimeKind]::Local) { return $Value.ToUniversalTime() }
        return [DateTime]::SpecifyKind($Value, [DateTimeKind]::Utc)
    }
    if ($Value -isnot [string]) { return $null }
    $parsed = [DateTime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    $formats = [string[]]@("yyyy-MM-dd'T'HH:mm:ss'Z'", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'")
    if ([DateTime]::TryParseExact($Value, $formats, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) { return $parsed }
    return $null
}

# A real signed-in user: not empty, and not OOBE's temporary account (defaultuser0, defaultuser1...).
function Test-PDRealUserName {
    param([AllowNull()][string]$UserName)
    if ([string]::IsNullOrWhiteSpace($UserName)) { return $false }
    $leaf = @($UserName.Trim() -split '\\')[-1]
    if ([string]::IsNullOrWhiteSpace($leaf)) { return $false }
    return (-not ($leaf -match '^defaultuser\d*\z'))
}

# ---------------------------------------------------------------------------
# Seams: the only places that read or change the device (tests replace these)
# ---------------------------------------------------------------------------

# Runs powercfg.exe by absolute path. Returns { ExitCode; Output }.
function Invoke-PDPowerCfg {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)
    $ErrorActionPreference = 'Continue'
    $output = @()
    $code = 1
    try {
        $global:LASTEXITCODE = 1
        $output = @(& $script:PDPowerCfgPath @Arguments 2>&1 | ForEach-Object { [string]$_ })
        $code = $LASTEXITCODE
    } catch {
        $output = @("powercfg could not be run ($($_.Exception.GetType().Name))")
        $code = 1
    }
    if ($code -isnot [int]) { $code = 1 }
    return [pscustomobject]@{ ExitCode = $code; Output = $output }
}

# Every Enrollments\<id>\FirstSync key: { EnrollmentId; IsSyncDone; SkipUserStatusPage; Users = { Sid; IsSyncDone } }.
# 64-bit registry view explicitly. Values are $null when absent or not a number.
function Get-PDFirstSyncInfo {
    $result = @()
    $base = $null
    $enrollments = $null
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
        $enrollments = $base.OpenSubKey('SOFTWARE\Microsoft\Enrollments', $false)
        if ($null -eq $enrollments) { return }
        foreach ($id in $enrollments.GetSubKeyNames()) {
            $firstSync = $null
            try {
                $firstSync = $enrollments.OpenSubKey("$id\FirstSync", $false)
                if ($null -eq $firstSync) { continue }
                $users = @()
                foreach ($sub in $firstSync.GetSubKeyNames()) {
                    if ($sub -notmatch '^S-1-\d+(-\d+)+\z') { continue }
                    $userKey = $null
                    try {
                        $userKey = $firstSync.OpenSubKey($sub, $false)
                        if ($null -eq $userKey) { continue }
                        $users += [pscustomobject]@{ Sid = $sub; IsSyncDone = (ConvertTo-PDInt64OrNull $userKey.GetValue('IsSyncDone', $null)) }
                    } finally {
                        if ($userKey) { $userKey.Dispose() }
                    }
                }
                $result += [pscustomobject]@{
                    EnrollmentId       = $id
                    IsSyncDone         = (ConvertTo-PDInt64OrNull $firstSync.GetValue('IsSyncDone', $null))
                    SkipUserStatusPage = (ConvertTo-PDInt64OrNull $firstSync.GetValue('SkipUserStatusPage', $null))
                    Users              = $users
                }
            } catch {
                Write-Log "An enrollment record could not be read ($($_.Exception.GetType().Name)); skipped." 'WARNING'
            } finally {
                if ($firstSync) { $firstSync.Dispose() }
            }
        }
    } catch {
        Write-Log "The enrollment records could not be read ($($_.Exception.GetType().Name))." 'WARNING'
    } finally {
        if ($enrollments) { $enrollments.Dispose() }
        if ($base) { $base.Dispose() }
    }
    return $result
}

function Get-PDInteractiveUserName {
    try {
        $computer = Get-CimInstance -ClassName Win32_ComputerSystem -OperationTimeoutSec 60 -ErrorAction Stop
        return [string]$computer.UserName
    } catch {
        return ''
    }
}

# Power policy registry values, raw (READ ONLY; 64-bit registry view). Absent = $null.
#   Settings          : hashtable "<setting GUID>|AC" / "|DC" -> ACSettingIndex / DCSettingIndex
#   ActiveScheme      : ActivePowerScheme
#   MdmPolicies       : Policy CSP names (Power, ADMX_Power) with <name>_ProviderSet = 1 (set by Intune)
#   InactivitySeconds : InactivityTimeoutSecs;  InactivityMdm: set by Intune
# Throws when the registry cannot be read (the caller logs it; nothing else depends on it).
function Get-PDPowerPolicySnapshot {
    $base = $null
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
        $settings = @{}
        foreach ($setting in $script:PDKeepAwakeSettings) {
            $key = $null
            try {
                $key = $base.OpenSubKey("$($script:PDPowerPolicyKey)\$($setting.Setting)", $false)
                foreach ($side in @('AC', 'DC')) {
                    $raw = $null
                    if ($null -ne $key) { $raw = $key.GetValue("$($side)SettingIndex", $null) }
                    $settings["$($setting.Setting)|$side"] = $raw
                }
            } finally {
                if ($key) { $key.Dispose() }
            }
        }

        $activeScheme = $null
        $key = $null
        try {
            $key = $base.OpenSubKey($script:PDPowerPolicyKey, $false)
            if ($null -ne $key) { $activeScheme = $key.GetValue('ActivePowerScheme', $null) }
        } finally {
            if ($key) { $key.Dispose() }
        }

        $mdm = @()
        $areas = @(
            @{ Area = 'Power'; Names = @($script:PDKeepAwakeSettings | ForEach-Object { $_.PolicyAc; $_.PolicyDc } | Where-Object { $_ }) },
            @{ Area = 'ADMX_Power'; Names = @($script:PDActiveSchemePolicies) }
        )
        foreach ($area in $areas) {
            $key = $null
            try {
                $key = $base.OpenSubKey("$($script:PDPolicyManagerKey)\$($area.Area)", $false)
                if ($null -eq $key) { continue }
                foreach ($name in $area.Names) {
                    if ((ConvertTo-PDInt64OrNull $key.GetValue("$($name)_ProviderSet", $null)) -eq 1) { $mdm += $name }
                }
            } finally {
                if ($key) { $key.Dispose() }
            }
        }

        $inactivity = $null
        $key = $null
        try {
            $key = $base.OpenSubKey($script:PDInactivityKey, $false)
            if ($null -ne $key) { $inactivity = $key.GetValue('InactivityTimeoutSecs', $null) }
        } finally {
            if ($key) { $key.Dispose() }
        }
        $inactivityMdm = $false
        $key = $null
        try {
            $key = $base.OpenSubKey("$($script:PDPolicyManagerKey)\LocalPoliciesSecurityOptions", $false)
            if ($null -ne $key) { $inactivityMdm = ((ConvertTo-PDInt64OrNull $key.GetValue('InteractiveLogon_MachineInactivityLimit_ProviderSet', $null)) -eq 1) }
        } finally {
            if ($key) { $key.Dispose() }
        }

        return [pscustomobject]@{
            Settings          = $settings
            ActiveScheme      = $activeScheme
            MdmPolicies       = $mdm
            InactivitySeconds = $inactivity
            InactivityMdm     = $inactivityMdm
        }
    } finally {
        if ($base) { $base.Dispose() }
    }
}

# The sleep and wake events of both providers, in ONE query (READ ONLY): Kernel-Power 506 / 507 / 42
# and Power-Troubleshooter 1. One query, so a record logged while it runs is either returned or has
# a higher record number than every record it saw: two separate queries could let a record of one
# provider slip in between them and fall behind the cursor. Oldest first (record number order), at
# most $script:PDPowerEventMax records:
#   -AfterRecordId N : EventRecordID greater than N (the normal read; record numbers do not depend on
#                      the clock);
#   -AfterUtc T      : logged at or after T, to the millisecond (only to find the starting record
#                      when no record number is known yet; the caller keeps only events after T).
# None found: empty. Any other failure throws (the caller logs it and retries on the next check).
# An XPath filter, not -FilterHashtable: its StartTime key is read as LOCAL time whatever its
# DateTimeKind, to the whole second (checked on Windows PowerShell 5.1 and PowerShell 7), and it has
# no record number key.
function Get-PDPowerEventRecords {
    param(
        [long]$AfterRecordId = -1,
        [AllowNull()][object]$AfterUtc = $null
    )
    if ($null -ne $AfterUtc) {
        $from = ([DateTime]::SpecifyKind([datetime]$AfterUtc, [DateTimeKind]::Utc)).ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
        $condition = "TimeCreated[@SystemTime>='$from']"
    } elseif ($AfterRecordId -ge 0) {
        $condition = "EventRecordID>$AfterRecordId"
    } else {
        throw (New-Object System.ArgumentException 'AfterRecordId or AfterUtc')
    }
    $events = "((Provider[@Name='Microsoft-Windows-Kernel-Power'] and (EventID=506 or EventID=507 or EventID=42)) or (Provider[@Name='Microsoft-Windows-Power-Troubleshooter'] and (EventID=1)))"
    $xpath = "*[System[$events and $condition]]"
    try {
        return @(Get-WinEvent -LogName 'System' -FilterXPath $xpath -MaxEvents $script:PDPowerEventMax -Oldest -ErrorAction Stop)
    } catch {
        if ([string]$_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return @() }
        throw
    }
}
# The record numbers of the oldest and newest record in the System log (READ ONLY): { Oldest; Newest },
# both $null when the log is empty. Throws when the log cannot be read.
function Get-PDSystemLogRecordRange {
    $range = [pscustomobject]@{ Oldest = $null; Newest = $null }
    foreach ($oldestFirst in @($false, $true)) {
        $records = @()
        try {
            $records = @(Get-WinEvent -LogName 'System' -MaxEvents 1 -Oldest:$oldestFirst -ErrorAction Stop)
        } catch {
            if (-not ([string]$_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*')) { throw }
        }
        if ($records.Count -eq 0) { continue }
        $number = ConvertTo-PDInt64OrNull $records[0].RecordId
        if ($oldestFirst) { $range.Oldest = $number } else { $range.Newest = $number }
    }
    return $range
}

# True only for the error Get-ScheduledTask gives when the task does not exist (checked on Windows
# PowerShell 5.1 and PowerShell 7: CimJobException, category ObjectNotFound, error id
# "CmdletizationQuery_NotFound,Get-ScheduledTask"). Anything else is not proof that the task is gone.
# Only trustworthy when elevated: Task Scheduler gives this same error for an existing task the caller
# cannot read, so an unelevated caller would see "absent". Every entry point checks Test-PDIsElevated
# first (administrators and SYSTEM can read this task); that check must stay in front of this one.
function Test-PDTaskNotFoundError {
    param([AllowNull()][object]$ErrorRecord)
    if ($ErrorRecord -isnot [System.Management.Automation.ErrorRecord]) { return $false }
    if ($ErrorRecord.CategoryInfo.Category -ne [System.Management.Automation.ErrorCategory]::ObjectNotFound) { return $false }
    return ([string]$ErrorRecord.FullyQualifiedErrorId -like 'CmdletizationQuery_NotFound*')
}

# The restore task, tri-state: { State = Present | Absent | Unknown; Task }. Absent ONLY when Task
# Scheduler says it does not exist; any other failure is Unknown, never "gone".
function Get-PDRestoreTaskLookup {
    try {
        $task = Get-ScheduledTask -TaskPath $script:PDTaskPath -TaskName $script:PDTaskName -ErrorAction Stop
        if ($null -eq $task) { return [pscustomobject]@{ State = 'Unknown'; Task = $null } }
        return [pscustomobject]@{ State = 'Present'; Task = $task }
    } catch {
        if (Test-PDTaskNotFoundError -ErrorRecord $_) { return [pscustomobject]@{ State = 'Absent'; Task = $null } }
        Write-Log "The restore task could not be looked up ($($_.Exception.GetType().Name)); treated as possibly present." 'WARNING'
        return [pscustomobject]@{ State = 'Unknown'; Task = $null }
    }
}

function Get-PDRestoreTaskState {
    return [string](Get-PDRestoreTaskLookup).State
}

# The registered task object, or $null (absent or unknown). Only for reading its definition; never
# use $null from here as proof that the task is gone (use Get-PDRestoreTaskState).
function Get-PDRestoreTask {
    $lookup = Get-PDRestoreTaskLookup
    if ($lookup.State -eq 'Present') { return $lookup.Task }
    return $null
}

function Register-PDRestoreTask {
    param([Parameter(Mandatory = $true)][object]$Task)
    try {
        $null = Register-ScheduledTask -TaskPath $script:PDTaskPath -TaskName $script:PDTaskName -InputObject $Task -Force -ErrorAction Stop
        return $true
    } catch {
        Write-Log "The restore task could not be registered ($($_.Exception.GetType().Name)): $($_.Exception.Message)" 'ERROR'
        return $false
    }
}

function Unregister-PDRestoreTask {
    try {
        Unregister-ScheduledTask -TaskPath $script:PDTaskPath -TaskName $script:PDTaskName -Confirm:$false -ErrorAction Stop
        return $true
    } catch {
        Write-Log "The restore task could not be removed ($($_.Exception.GetType().Name)): $($_.Exception.Message)" 'ERROR'
        return $false
    }
}

# Removes the restore task and CONFIRMS it is gone. $true only when the task is confirmed absent;
# then, and only then, may the work folder (with the restore script SYSTEM runs) be removed.
function Remove-PDRestoreTaskConfirmed {
    $state = Get-PDRestoreTaskState
    if ($state -eq 'Absent') { return $true }
    if ($state -ne 'Present') {
        Write-Log "The restore task could not be looked up, so it may still exist. The work folder is kept (SYSTEM + Administrators only); the next run retries." 'ERROR'
        return $false
    }
    if (-not (Unregister-PDRestoreTask)) {
        Write-Log "The work folder is kept (SYSTEM + Administrators only) while the restore task exists; the next run retries." 'ERROR'
        return $false
    }
    if ((Get-PDRestoreTaskState) -ne 'Absent') {
        Write-Log "The restore task is still there (or could not be checked) after it was removed. The work folder is kept (SYSTEM + Administrators only). If the task still exists, its next run retries; if it is gone, nothing runs from the folder, and running the script with -Remove (or applying it again) removes it." 'ERROR'
        return $false
    }
    Write-Log "Removed the restore task."
    return $true
}

# ---------------------------------------------------------------------------
# Autopilot / ESP state
# ---------------------------------------------------------------------------

function Test-PDAccountSetupFinished {
    param([AllowNull()][object[]]$FirstSync)
    foreach ($entry in @($FirstSync)) {
        if ($null -eq $entry) { continue }
        foreach ($user in @($entry.Users)) {
            if (($null -ne $user) -and ($user.IsSyncDone -eq 1)) { return $true }
        }
    }
    return $false
}

# State: NotEsp | AccountSetupDone | AccountSetupSkipped | InProgress, with a log-ready reason.
function Get-PDEspSetupState {
    param([AllowNull()][object[]]$FirstSync)
    $entries = @(@($FirstSync) | Where-Object { $null -ne $_ })
    if ($entries.Count -eq 0) {
        return [pscustomobject]@{ State = 'NotEsp'; Reason = 'No Enrollment Status Page record (Enrollments\<id>\FirstSync) exists: this is not an Autopilot / ESP enrollment.' }
    }
    if (Test-PDAccountSetupFinished -FirstSync $entries) {
        return [pscustomobject]@{ State = 'AccountSetupDone'; Reason = 'Account setup has already finished (a FirstSync user record has IsSyncDone = 1).' }
    }
    foreach ($entry in $entries) {
        if (($null -ne $entry.SkipUserStatusPage) -and ($entry.SkipUserStatusPage -ne 0)) {
            return [pscustomobject]@{ State = 'AccountSetupSkipped'; Reason = 'The account setup page is not shown on this device or has already finished (SkipUserStatusPage is not 0).' }
        }
    }
    return [pscustomobject]@{ State = 'InProgress'; Reason = "Autopilot account setup has not finished yet ($($entries.Count) ESP enrollment record(s), no finished user record)." }
}

# ---------------------------------------------------------------------------
# Power plans
# ---------------------------------------------------------------------------

function Get-PDActiveSchemeGuid {
    $r = Invoke-PDPowerCfg -Arguments @('/getactivescheme')
    if ($r.ExitCode -ne 0) { return $null }
    $found = [regex]::Match((@($r.Output) -join "`n"), $script:PDGuidPattern)
    if (-not $found.Success) { return $null }
    return $found.Value.ToLowerInvariant()
}

# Every plan GUID in powercfg /list, lower case. $null when powercfg fails.
function Get-PDSchemeList {
    $r = Invoke-PDPowerCfg -Arguments @('/list')
    if ($r.ExitCode -ne 0) { return $null }
    $guids = @()
    foreach ($found in [regex]::Matches((@($r.Output) -join "`n"), $script:PDGuidPattern)) {
        $guid = $found.Value.ToLowerInvariant()
        if ($guids -notcontains $guid) { $guids += $guid }
    }
    return ,$guids
}

# The plan to go back to: the preferred one if it still exists, else Balanced, else any other plan.
function Resolve-PDRestoreTarget {
    param([AllowNull()][string]$PreferredGuid, [AllowNull()][object[]]$SchemeList)
    $list = @(@($SchemeList) | Where-Object { $null -ne $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
    $temp = $script:PDTempSchemeGuid
    if (-not [string]::IsNullOrWhiteSpace($PreferredGuid)) {
        $preferred = $PreferredGuid.ToLowerInvariant()
        if (($preferred -ne $temp) -and ($list -contains $preferred)) { return $preferred }
    }
    if ($list -contains $script:PDBalancedGuid) { return $script:PDBalancedGuid }
    foreach ($guid in $list) { if ($guid -ne $temp) { return $guid } }
    return $null
}

function Set-PDActiveSchemeVerified {
    param([Parameter(Mandatory = $true)][string]$Guid)
    $r = Invoke-PDPowerCfg -Arguments @('/setactive', $Guid)
    if ($r.ExitCode -ne 0) {
        Write-Log "powercfg /setactive $Guid failed (exit code $($r.ExitCode))." 'ERROR'
        return $false
    }
    $now = Get-PDActiveSchemeGuid
    if ($now -ne $Guid) {
        Write-Log "After powercfg /setactive $Guid the active plan is '$now'." 'ERROR'
        return $false
    }
    return $true
}

# Builds and activates the temporary plan from $OriginalGuid. $true only when it is active.
function Set-PDKeepAwakeScheme {
    param(
        [Parameter(Mandatory = $true)][string]$OriginalGuid,
        [Parameter(Mandatory = $true)][string]$ActiveGuid,
        [AllowNull()][object[]]$SchemeList
    )
    $temp = $script:PDTempSchemeGuid

    if (@($SchemeList) -contains $temp) {
        if ($ActiveGuid -eq $temp) {
            Write-Log "Switching to plan $OriginalGuid so the leftover temporary plan can be replaced."
            if (-not (Set-PDActiveSchemeVerified -Guid $OriginalGuid)) { return $false }
        }
        $r = Invoke-PDPowerCfg -Arguments @('/delete', $temp)
        if ($r.ExitCode -ne 0) {
            Write-Log "The leftover temporary plan could not be deleted (powercfg /delete, exit code $($r.ExitCode))." 'ERROR'
            return $false
        }
        Write-Log "Deleted a leftover temporary plan from an earlier run."
    }

    $r = Invoke-PDPowerCfg -Arguments @('/duplicatescheme', $OriginalGuid, $temp)
    if ($r.ExitCode -ne 0) {
        Write-Log "The plan $OriginalGuid could not be copied (powercfg /duplicatescheme, exit code $($r.ExitCode))." 'ERROR'
        return $false
    }
    $after = Get-PDSchemeList
    if (@($after) -notcontains $temp) {
        Write-Log "The temporary plan is not listed after powercfg /duplicatescheme." 'ERROR'
        return $false
    }

    $r = Invoke-PDPowerCfg -Arguments @('/changename', $temp, $script:PDTempSchemeName, $script:PDTempSchemeDesc)
    if ($r.ExitCode -ne 0) {
        Write-Log "The temporary plan could not be named (powercfg /changename, exit code $($r.ExitCode))." 'ERROR'
        return $false
    }
    Write-Log "Created the temporary plan '$($script:PDTempSchemeName)' ($temp) from $OriginalGuid."

    foreach ($setting in $script:PDKeepAwakeSettings) {
        $settingOk = $true
        foreach ($switch in @('/setacvalueindex', '/setdcvalueindex')) {
            $power = 'AC'
            if ($switch -eq '/setdcvalueindex') { $power = 'battery' }
            $r = Invoke-PDPowerCfg -Arguments @($switch, $temp, $setting.Subgroup, $setting.Setting, '0')
            if ($r.ExitCode -ne 0) {
                if ($setting.Optional) {
                    $settingOk = $false
                    Write-Log "   $($setting.Name) ($power): could not be set (exit code $($r.ExitCode)); this setting is optional and may not exist on this device." 'WARNING'
                    continue
                }
                Write-Log "   $($setting.Name) ($power): could not be set (powercfg $switch, exit code $($r.ExitCode))." 'ERROR'
                return $false
            }
        }
        if ($settingOk) { Write-Log "   $($setting.Name): never (AC and battery)" }
    }

    if (-not (Set-PDActiveSchemeVerified -Guid $temp)) { return $false }
    Write-Log "The temporary plan is active." 'SUCCESS'
    return $true
}

# ---------------------------------------------------------------------------
# Work folder: no-follow removal and the SYSTEM + Administrators ACL
# ---------------------------------------------------------------------------

# The item at Path without following a link at that path ($null when nothing is there).
function Get-PDFileSystemInfo {
    param([Parameter(Mandatory = $true)][string]$Path)
    try {
        $dir = New-Object System.IO.DirectoryInfo -ArgumentList $Path
        if ($dir.Exists) { return $dir }
        $file = New-Object System.IO.FileInfo -ArgumentList $Path
        if ($file.Exists) { return $file }
    } catch { }
    return $null
}

# Deletes Path. A junction or symbolic link (at Path or anywhere inside it) is deleted as a link:
# its target and the target's contents are never touched. Throws on failure.
function Remove-PDPathNoFollow {
    param([Parameter(Mandatory = $true)][string]$Path)
    $item = Get-PDFileSystemInfo -Path $Path
    if ($null -eq $item) { return }
    $isDirectory = (($item.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0)
    $isLink = (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)

    if ($isLink) {
        if ($isDirectory) { [System.IO.Directory]::Delete($item.FullName, $false) } else { [System.IO.File]::Delete($item.FullName) }
        return
    }
    if ($isDirectory) {
        foreach ($child in @($item.GetFileSystemInfos())) { Remove-PDPathNoFollow -Path $child.FullName }
        $item.Attributes = [System.IO.FileAttributes]::Directory
        [System.IO.Directory]::Delete($item.FullName, $false)
        return
    }
    if (($item.Attributes -band [System.IO.FileAttributes]::ReadOnly) -ne 0) { $item.Attributes = [System.IO.FileAttributes]::Normal }
    [System.IO.File]::Delete($item.FullName)
}

# Protected (no inheritance), SYSTEM and Administrators only, FullControl, applies to the folder,
# subfolders and files. Owner Administrators. Built from SIDs, never names.
function New-PDStrictDirectorySecurity {
    $security = New-Object System.Security.AccessControl.DirectorySecurity
    $security.SetAccessRuleProtection($true, $false)
    $security.SetOwner((New-Object System.Security.Principal.SecurityIdentifier $script:PDSidAdmins))
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    foreach ($sid in @($script:PDSidSystem, $script:PDSidAdmins)) {
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier $sid),
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            $inherit,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        $security.AddAccessRule($rule)
    }
    return $security
}

# True only for exactly the ACL above: owner SYSTEM or Administrators, Allow FullControl for those
# two SIDs and nothing else. -Directory also requires protection, explicit ACEs and
# ContainerInherit + ObjectInherit. A file must carry the same two SIDs (inherited is fine).
function Test-PDStrictFileSystemSecurity {
    param([AllowNull()][object]$Security, [switch]$Directory)
    if ($null -eq $Security) { return $false }
    try {
        $allowed = @($script:PDSidSystem, $script:PDSidAdmins)
        $owner = $Security.GetOwner([System.Security.Principal.SecurityIdentifier])
        if (($null -eq $owner) -or ($allowed -notcontains $owner.Value)) { return $false }
        if ($Directory -and (-not $Security.AreAccessRulesProtected)) { return $false }

        $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
        $hasSystem = $false
        $hasAdmins = $false
        $count = 0
        foreach ($rule in $Security.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            $count++
            $sid = $rule.IdentityReference.Value
            if ($allowed -cnotcontains $sid) { return $false }
            if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { return $false }
            if ($rule.FileSystemRights -ne [System.Security.AccessControl.FileSystemRights]::FullControl) { return $false }
            if ($Directory) {
                if ($rule.IsInherited) { return $false }
                if ($rule.InheritanceFlags -ne $inherit) { return $false }
                if ($rule.PropagationFlags -ne [System.Security.AccessControl.PropagationFlags]::None) { return $false }
            }
            if ($sid -ceq $script:PDSidSystem) { $hasSystem = $true }
            if ($sid -ceq $script:PDSidAdmins) { $hasAdmins = $true }
        }
        return ($hasSystem -and $hasAdmins -and ($count -eq 2))
    } catch {
        return $false
    }
}

function Get-PDPathSecurity {
    param([Parameter(Mandatory = $true)][string]$Path)
    try {
        return (Get-Acl -LiteralPath $Path -ErrorAction Stop)
    } catch {
        return $null
    }
}

function Test-PDWorkFolderSecure {
    $item = Get-PDFileSystemInfo -Path $script:PDWorkFolder
    if ($null -eq $item) { return $false }
    if ($item -isnot [System.IO.DirectoryInfo]) { return $false }
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
    return (Test-PDStrictFileSystemSecurity -Security (Get-PDPathSecurity -Path $script:PDWorkFolder) -Directory)
}

# Removes whatever is at the work folder path, safely for SYSTEM:
#   - a link (junction or symbolic link): the link itself is deleted, never its target;
#   - a file: deleted (for a link or hard link, only that name goes);
#   - a folder with the strict ACL (created by this script; nobody else can change what is inside):
#     deleted with its contents, links inside deleted as links;
#   - any other folder: renamed aside to a random name and NOT opened. Deleting the contents of a
#     folder other accounts can change, as SYSTEM, is open to a race in which a subfolder is swapped
#     for a link between the check and the delete, which would delete files elsewhere.
# Refuses (throws) while the restore task is not confirmed absent: a task left pointing at a missing
# folder would run whatever someone later puts at that path, as SYSTEM. Throws on failure.
function Remove-PDWorkFolder {
    $folder = $script:PDWorkFolder
    $item = Get-PDFileSystemInfo -Path $folder
    if ($null -eq $item) { return }
    $taskState = Get-PDRestoreTaskState
    if ($taskState -ne 'Absent') { throw "The work folder is not removed while the restore task is $($taskState.ToLowerInvariant())." }
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        if ($item -is [System.IO.DirectoryInfo]) { [System.IO.Directory]::Delete($folder, $false) } else { [System.IO.File]::Delete($folder) }
        return
    }
    if ($item -isnot [System.IO.DirectoryInfo]) {
        if (($item.Attributes -band [System.IO.FileAttributes]::ReadOnly) -ne 0) { $item.Attributes = [System.IO.FileAttributes]::Normal }
        [System.IO.File]::Delete($folder)
        return
    }
    if (Test-PDWorkFolderSecure) {
        Remove-PDPathNoFollow -Path $folder
        return
    }
    $aside = $folder + '.untrusted-' + [guid]::NewGuid().ToString('N')
    [System.IO.Directory]::Move($folder, $aside)
    Write-Log "$folder was not created by this script (its ACL is not SYSTEM + Administrators only). It was renamed to $aside; its contents were not opened or changed." 'WARNING'
}

function Test-PDWorkFileSecure {
    param([Parameter(Mandatory = $true)][string]$Path)
    $item = Get-PDFileSystemInfo -Path $Path
    if ($null -eq $item) { return $false }
    if ($item -isnot [System.IO.FileInfo]) { return $false }
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
    return (Test-PDStrictFileSystemSecurity -Security (Get-PDPathSecurity -Path $Path))
}

# Creates the work folder with the strict ACL in the same call (no moment where it is open), then
# checks that this run really created it: a folder or link another account slipped in at that
# path is caught by the owner, link and empty checks. Applies the ACL again and reads it back.
function Initialize-PDSecureWorkFolder {
    $folder = $script:PDWorkFolder
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        try {
            $existing = Get-PDFileSystemInfo -Path $folder
            if ($null -ne $existing) {
                if (($existing.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                    Write-Log "A link (junction or symbolic link) exists at $folder. Deleting the link itself; its target is not touched." 'WARNING'
                } else {
                    Write-Log "$folder already exists. Removing it before it is created again."
                }
                Remove-PDWorkFolder
            }

            $directory = New-Object System.IO.DirectoryInfo -ArgumentList $folder
            if ($PSVersionTable.PSEdition -eq 'Core') {
                [System.IO.FileSystemAclExtensions]::Create($directory, (New-PDStrictDirectorySecurity))
            } else {
                $directory.Create((New-PDStrictDirectorySecurity))
            }

            $created = Get-PDFileSystemInfo -Path $folder
            if (($null -eq $created) -or ($created -isnot [System.IO.DirectoryInfo])) { throw "the folder is missing after it was created" }
            if (($created.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { Write-Log "A link replaced the folder while it was being created." 'WARNING'; continue }
            if (@($created.GetFileSystemInfos()).Count -ne 0) { Write-Log "The new folder is not empty: another process created it first." 'WARNING'; continue }
            $owner = $null
            $current = Get-PDPathSecurity -Path $folder
            if ($current) { $owner = $current.GetOwner([System.Security.Principal.SecurityIdentifier]) }
            if (($null -eq $owner) -or (@($script:PDSidSystem, $script:PDSidAdmins) -notcontains $owner.Value)) { Write-Log "The new folder is owned by another account: another process created it first." 'WARNING'; continue }

            if ($PSVersionTable.PSEdition -eq 'Core') {
                [System.IO.FileSystemAclExtensions]::SetAccessControl($created, (New-PDStrictDirectorySecurity))
            } else {
                $created.SetAccessControl((New-PDStrictDirectorySecurity))
            }

            if (-not (Test-PDWorkFolderSecure)) {
                Write-Log "The folder ACL is not exactly SYSTEM + Administrators after it was set." 'ERROR'
                return $false
            }
            Write-Log "Work folder created and locked to SYSTEM + Administrators: $folder"
            return $true
        } catch {
            Write-Log "The work folder could not be prepared ($($_.Exception.GetType().Name)): $($_.Exception.Message)" 'ERROR'
        }
    }
    return $false
}

# ---------------------------------------------------------------------------
# state.json
# ---------------------------------------------------------------------------

function Get-PDStatePath {
    return (Join-Path $script:PDWorkFolder $script:PDStateFileName)
}

# Validates a state object; $null when anything is wrong.
function ConvertTo-PDEspState {
    param([AllowNull()][object]$Object)
    if ($null -eq $Object) { return $null }
    try {
        $original = ([string]$Object.OriginalSchemeGuid).ToLowerInvariant()
        $temp = ([string]$Object.TempSchemeGuid).ToLowerInvariant()
        if (-not (Test-PDGuid $original)) { return $null }
        if ($temp -cne $script:PDTempSchemeGuid) { return $null }
        if ($original -eq $temp) { return $null }

        $applied = ConvertTo-PDUtcDate $Object.AppliedUtc
        if ($null -eq $applied) { return $null }
        $seen = $null
        if ($null -ne $Object.FirstUserSeenUtc) {
            $seen = ConvertTo-PDUtcDate $Object.FirstUserSeenUtc
            if ($null -eq $seen) { return $null }
        }

        $hours = ConvertTo-PDInt64OrNull $Object.KeepAwakeHours
        $days = ConvertTo-PDInt64OrNull $Object.MaxDays
        if (($null -eq $hours) -or ($hours -lt 1) -or ($hours -gt 168)) { return $null }
        if (($null -eq $days) -or ($days -lt 1) -or ($days -gt 365)) { return $null }

        $mode = [string]$Object.DeployMode
        if ($mode -cnotmatch '^[A-Za-z0-9][A-Za-z0-9-]{0,63}\z') { $mode = 'unknown' }
        $commit = [string]$Object.SourceCommit
        if ($commit -cnotmatch '^[A-Za-z0-9._-]{1,80}\z') { $commit = 'unknown' }

        # Missing (state written before this field existed) = $false. Present: must be a real boolean.
        $forced = $false
        if ($null -ne $Object.Forced) {
            if ($Object.Forced -isnot [bool]) { return $null }
            $forced = [bool]$Object.Forced
        }

        # Logging-only fields (sleep detection, power policy). Missing (state written before they
        # existed) or invalid = the default. They never make the state invalid: an invalid state ends
        # keep-awake through the best-effort cleanup. The times may be earlier than AppliedUtc (the
        # clock can move backwards during setup; see Invoke-PDSleepCheck).
        $lastCheck = $applied
        $sleepCount = 0
        $firstSleep = $null
        $fingerprint = $null
        $gap = $false
        $recordId = $null
        $oldestId = $null
        $failedId = $null
        $failedUtc = $null
        try {
            $value = ConvertTo-PDUtcDate $Object.LastCheckUtc
            if ($null -ne $value) { $lastCheck = $value }
            $value = ConvertTo-PDInt64OrNull $Object.SleepCount
            if (($null -ne $value) -and ($value -ge 0) -and ($value -le 1000000)) { $sleepCount = [int]$value }
            $value = ConvertTo-PDUtcDate $Object.FirstSleepUtc
            if ($null -ne $value) { $firstSleep = $value }
            $value = $Object.PolicyFingerprint
            if (($value -is [string]) -and ($value -cmatch $script:PDPolicyFingerprintPattern)) { $fingerprint = $value }
            if ($Object.SleepCheckGap -is [bool]) { $gap = [bool]$Object.SleepCheckGap }
            # JSON numbers: Int32/Int64, or Decimal/Double for large ones in Windows PowerShell 5.1.
            $recordId = ConvertTo-PDRecordNumberOrNull $Object.LastRecordId
            $oldestId = ConvertTo-PDRecordNumberOrNull $Object.LastOldestRecordId
            $failedId = ConvertTo-PDRecordNumberOrNull $Object.AccountSetupFailedRecordId
            $failedUtc = ConvertTo-PDUtcDate $Object.AccountSetupFailedUtc
        } catch { }

        return [pscustomobject]@{
            OriginalSchemeGuid = $original
            TempSchemeGuid     = $temp
            AppliedUtc         = $applied
            FirstUserSeenUtc   = $seen
            KeepAwakeHours     = [int]$hours
            MaxDays            = [int]$days
            DeployMode         = $mode
            SourceCommit       = $commit
            Forced             = $forced
            LastCheckUtc       = $lastCheck
            SleepCount         = $sleepCount
            FirstSleepUtc      = $firstSleep
            PolicyFingerprint  = $fingerprint
            SleepCheckGap      = $gap
            LastRecordId       = $recordId
            LastOldestRecordId = $oldestId
            AccountSetupFailedRecordId = $failedId
            AccountSetupFailedUtc = $failedUtc
        }
    } catch {
        return $null
    }
}

function Read-PDEspState {
    $path = Get-PDStatePath
    $item = Get-PDFileSystemInfo -Path $path
    if ($null -eq $item) {
        # No state.json, but a complete state.json.tmp: the rare case where a replace removed
        # state.json and could not move the new file into place (ReplaceFile error 1176). Write-PDEspState
        # keeps the temp file then, so it is the only copy of the state; a partial leftover fails to
        # parse and is ignored as before. Never through a link.
        $temp = Get-PDFileSystemInfo -Path ($path + '.tmp')
        if (($null -eq $temp) -or ($temp -isnot [System.IO.FileInfo]) -or (($temp.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) { return $null }
        try {
            $tempObject = [System.IO.File]::ReadAllText($path + '.tmp') | ConvertFrom-Json -ErrorAction Stop
        } catch {
            return $null
        }
        return (ConvertTo-PDEspState -Object $tempObject)
    }
    if ($item -isnot [System.IO.FileInfo]) { return $null }
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $null }
    try {
        $raw = [System.IO.File]::ReadAllText($path)
        $object = $raw | ConvertFrom-Json -ErrorAction Stop
    } catch {
        return $null
    }
    return (ConvertTo-PDEspState -Object $object)
}

# Writes state.json atomically, so a power loss during the write cannot leave a broken file (a
# broken state.json ends keep-awake through the best-effort cleanup): the JSON goes to state.json.tmp
# in the same work folder (fixed name; a leftover from an interrupted write is overwritten, and
# Read-PDEspState reads it only when state.json is missing), is flushed to disk, its ACL is checked
# (inherited from the work folder: SYSTEM + Administrators only), and it then replaces state.json in
# one step ([IO.File]::Replace, or [IO.File]::Move when there is no state.json yet). Replace keeps
# state.json's own ACL (set and checked at apply); the temp file's checked ACL is what a first write
# (Move) gives state.json. A link (junction or
# symbolic link) or a folder at either path is refused, never followed. Any failure: $false, and
# state.json is left as it was. -Quiet: no ERROR line on failure (the logging-only sleep and policy
# fields log one WARNING instead).
function Write-PDEspState {
    param([Parameter(Mandatory = $true)][object]$State, [switch]$Quiet)
    $tempPath = $null
    $tempWritten = $false
    try {
        if (-not (Test-Path -LiteralPath $script:PDWorkFolder -PathType Container)) { return $false }
        $seen = $null
        if ($null -ne $State.FirstUserSeenUtc) { $seen = ConvertTo-PDIsoUtc -Date $State.FirstUserSeenUtc }
        $lastCheck = $State.LastCheckUtc
        if ($null -eq $lastCheck) { $lastCheck = $State.AppliedUtc }
        $firstSleep = $null
        if ($null -ne $State.FirstSleepUtc) { $firstSleep = ConvertTo-PDIsoUtc -Date $State.FirstSleepUtc }
        $fingerprint = $null
        if ($null -ne $State.PolicyFingerprint) { $fingerprint = [string]$State.PolicyFingerprint }
        $recordId = $null
        if ($null -ne $State.LastRecordId) { $recordId = [int64]$State.LastRecordId }
        $oldestId = $null
        if ($null -ne $State.LastOldestRecordId) { $oldestId = [int64]$State.LastOldestRecordId }
        $failedId = $null
        if ($null -ne $State.AccountSetupFailedRecordId) { $failedId = [int64]$State.AccountSetupFailedRecordId }
        $failedUtc = $null
        if ($null -ne $State.AccountSetupFailedUtc) { $failedUtc = ConvertTo-PDIsoUtc -Date $State.AccountSetupFailedUtc }
        $ordered = [ordered]@{
            OriginalSchemeGuid = [string]$State.OriginalSchemeGuid
            TempSchemeGuid     = [string]$State.TempSchemeGuid
            AppliedUtc         = (ConvertTo-PDIsoUtc -Date $State.AppliedUtc)
            FirstUserSeenUtc   = $seen
            KeepAwakeHours     = [int]$State.KeepAwakeHours
            MaxDays            = [int]$State.MaxDays
            DeployMode         = [string]$State.DeployMode
            SourceCommit       = [string]$State.SourceCommit
            Forced             = [bool]$State.Forced
            # Logging only (see Invoke-PDEspDiagnostics).
            LastCheckUtc       = (ConvertTo-PDIsoUtc -Date $lastCheck)
            SleepCount         = [int]$State.SleepCount
            FirstSleepUtc      = $firstSleep
            PolicyFingerprint  = $fingerprint
            SleepCheckGap      = ($State.SleepCheckGap -eq $true)
            LastRecordId       = $recordId
            LastOldestRecordId = $oldestId
            # The latest setup screen failure: reported once, and the start of the hold (see Invoke-PDEspRestore).
            AccountSetupFailedRecordId = $failedId
            AccountSetupFailedUtc = $failedUtc
        }
        $json = $ordered | ConvertTo-Json
        $path = Get-PDStatePath
        $tempPath = $path + '.tmp'
        foreach ($candidate in @($path, $tempPath)) {
            $item = Get-PDFileSystemInfo -Path $candidate
            if ($null -eq $item) { continue }
            if ((($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) -or ($item -isnot [System.IO.FileInfo])) {
                throw (New-Object System.InvalidOperationException "a link or folder is at $candidate")
            }
        }

        $leftover = Get-PDFileSystemInfo -Path $tempPath
        if (($null -ne $leftover) -and (($leftover.Attributes -band [System.IO.FileAttributes]::ReadOnly) -ne 0)) { $leftover.Attributes = [System.IO.FileAttributes]::Normal }
        $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($json)
        $stream = New-Object System.IO.FileStream($tempPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        $tempWritten = $true
        try {
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush($true)
        } finally {
            $stream.Dispose()
        }
        if (-not (Test-PDWorkFileSecure -Path $tempPath)) { throw (New-Object System.UnauthorizedAccessException 'state.json.tmp does not carry the SYSTEM + Administrators ACL only') }

        # Replace can meet a short lock (antivirus scanning state.json): a few quick retries.
        for ($attempt = 1; $attempt -le 3; $attempt++) {
            try {
                if ($null -ne (Get-PDFileSystemInfo -Path $path)) {
                    # No backup file: [NullString]::Value, because PowerShell passes $null to a .NET
                    # string parameter as "" (an invalid path).
                    [System.IO.File]::Replace($tempPath, $path, [NullString]::Value)
                } else {
                    [System.IO.File]::Move($tempPath, $path)
                }
                break
            } catch {
                if ($attempt -eq 3) { throw }
                Start-Sleep -Milliseconds 50
            }
        }
        $tempWritten = $false
        return $true
    } catch {
        if (-not $Quiet) { Write-Log "state.json could not be written ($($_.Exception.GetType().Name)); the previous state.json is kept." 'ERROR' }
        # A temp file this call wrote (possibly with a wrong ACL) does not stay behind; never through a link.
        # Except when state.json is gone (a replace that removed it but could not move the new file in):
        # the temp file is then the only copy of the state and Read-PDEspState falls back to it.
        $stateStillThere = $false
        try { $stateStillThere = ($null -ne (Get-PDFileSystemInfo -Path (Get-PDStatePath))) } catch { $stateStillThere = $true }
        if ($tempWritten -and $tempPath -and $stateStillThere) {
            try {
                $leftover = Get-PDFileSystemInfo -Path $tempPath
                if (($null -ne $leftover) -and ($leftover -is [System.IO.FileInfo]) -and (($leftover.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0)) {
                    if (($leftover.Attributes -band [System.IO.FileAttributes]::ReadOnly) -ne 0) { $leftover.Attributes = [System.IO.FileAttributes]::Normal }
                    [System.IO.File]::Delete($tempPath)
                }
            } catch { }
        }
        return $false
    }
}

# ---------------------------------------------------------------------------
# Power policy and sleep detection (READ ONLY, for the log)
# ---------------------------------------------------------------------------
# A power policy (Intune or Group Policy) does not switch plans: it overrides single setting values
# on top of the active (temporary) plan, so the active plan alone does not show whether keep-awake
# works. These checks only write log lines and logging-only fields in state.json. They never change
# what keep-awake does, never fail a run, and never delay or block a restore.

# Event and registry text made safe for one log line: format characters (such as the left-to-right
# marks inside event message dates) removed, control characters (line breaks, tabs) turned into
# spaces, whitespace collapsed, and at most MaxLength characters (cut text ends with "..."; 0 = no
# limit).
function ConvertTo-PDLogText {
    param([AllowNull()][object]$Text, [int]$MaxLength = 160)
    if ($null -eq $Text) { return '' }
    $clean = ((([string]$Text) -replace '\p{Cf}', '') -replace '\p{Cc}', ' ') -replace '\s+', ' '
    $clean = $clean.Trim()
    if (($MaxLength -gt 3) -and ($clean.Length -gt $MaxLength)) { $clean = $clean.Substring(0, $MaxLength - 3).TrimEnd() + '...' }
    return $clean
}

# A UTC time as local time for the log: HH:mm (or HH:mm:ss), with the date when it is not today.
function Format-PDLocalTime {
    param([Parameter(Mandatory = $true)][datetime]$Utc, [Parameter(Mandatory = $true)][datetime]$NowUtc, [switch]$Seconds)
    $local = ([DateTime]::SpecifyKind($Utc, [DateTimeKind]::Utc)).ToLocalTime()
    $today = ([DateTime]::SpecifyKind($NowUtc, [DateTimeKind]::Utc)).ToLocalTime().Date
    $format = 'HH:mm'
    if ($Seconds) { $format = 'HH:mm:ss' }
    if ($local.Date -ne $today) { $format = 'yyyy-MM-dd ' + $format }
    return $local.ToString($format, [System.Globalization.CultureInfo]::InvariantCulture)
}

# A registry policy value as a number of seconds; a DWORD above 0x7FFFFFFF is read as unsigned.
# $null when it is not a number.
function ConvertTo-PDPolicyNumber {
    param([AllowNull()][object]$Value)
    $number = ConvertTo-PDInt64OrNull $Value
    if (($null -ne $number) -and ($Value -is [int]) -and ($number -lt 0)) { $number += 4294967296 }
    return $number
}

# One finding per policy value present: { Key; Label; Value (seconds, plan GUID, or $null when not
# usable); Source = Intune | Other }. Pure: reads only the snapshot.
function Get-PDPowerPolicyFindings {
    param([Parameter(Mandatory = $true)][object]$Snapshot)
    $findings = @()
    $mdm = @($Snapshot.MdmPolicies)
    $settings = @($script:PDKeepAwakeSettings)
    for ($i = 0; $i -lt $settings.Count; $i++) {
        $setting = $settings[$i]
        foreach ($side in @('AC', 'DC')) {
            $raw = $null
            if ($null -ne $Snapshot.Settings) { $raw = $Snapshot.Settings["$($setting.Setting)|$side"] }
            if ($null -eq $raw) { continue }
            $policyName = $setting.PolicyAc
            $power = 'plugged in'
            if ($side -eq 'DC') { $policyName = $setting.PolicyDc; $power = 'on battery' }
            $source = 'Other'
            if ((-not [string]::IsNullOrEmpty($policyName)) -and ($mdm -ccontains $policyName)) { $source = 'Intune' }
            $findings += [pscustomobject]@{ Key = "S$i$($side.Substring(0, 1))"; Label = "$($setting.Name) ($power)"; Value = (ConvertTo-PDPolicyNumber $raw); Source = $source }
        }
    }
    if ($null -ne $Snapshot.ActiveScheme) {
        $plan = ([string]$Snapshot.ActiveScheme).Trim().Trim('{', '}').ToLowerInvariant()
        if (-not (Test-PDGuid $plan)) { $plan = $null }
        $source = 'Other'
        foreach ($name in $script:PDActiveSchemePolicies) { if ($mdm -ccontains $name) { $source = 'Intune' } }
        $findings += [pscustomobject]@{ Key = 'P'; Label = 'Active power plan'; Value = $plan; Source = $source }
    }
    return $findings
}

# Compact, comparable form of the findings for state.json: 'none', or "<key>=<value>/<I|O>,...".
function Get-PDPowerPolicyFingerprint {
    param([AllowNull()][object[]]$Findings)
    $parts = @()
    foreach ($finding in @($Findings | Where-Object { $null -ne $_ })) {
        $value = 'x'
        if ($null -ne $finding.Value) { $value = [string]$finding.Value }
        $parts += "$($finding.Key)=$value/$(([string]$finding.Source).Substring(0, 1))"
    }
    if ($parts.Count -eq 0) { return 'none' }
    return ($parts -join ',')
}

# The policy picture now. Never throws: { Ok; Error; Snapshot; Findings; Fingerprint ('unreadable'
# when the registry could not be read) }.
function Get-PDPowerPolicyResult {
    try {
        $snapshot = Get-PDPowerPolicySnapshot
        if ($null -eq $snapshot) { throw (New-Object System.InvalidOperationException 'no power policy snapshot') }
        $findings = @(Get-PDPowerPolicyFindings -Snapshot $snapshot)
        return [pscustomobject]@{ Ok = $true; Error = ''; Snapshot = $snapshot; Findings = $findings; Fingerprint = (Get-PDPowerPolicyFingerprint -Findings $findings) }
    } catch {
        return [pscustomobject]@{ Ok = $false; Error = $_.Exception.GetType().Name; Snapshot = $null; Findings = @(); Fingerprint = 'unreadable' }
    }
}

function Get-PDPowerPolicySourceText {
    param([AllowNull()][string]$Source)
    if ($Source -eq 'Intune') { return 'Intune' }
    return 'Group Policy or another tool'
}

# One finding, short: "Sleep (plugged in) = 900 s (source: Intune)".
function Format-PDPowerPolicyFinding {
    param([Parameter(Mandatory = $true)][object]$Finding)
    $source = Get-PDPowerPolicySourceText $Finding.Source
    if ($Finding.Key -eq 'P') {
        $plan = 'a value that is not a plan GUID'
        if ($null -ne $Finding.Value) { $plan = [string]$Finding.Value }
        return "active power plan = $plan (source: $source)"
    }
    if ($null -eq $Finding.Value) { return "$($Finding.Label) = a value that is not a number (source: $source)" }
    if ($Finding.Value -eq 0) { return "$($Finding.Label) = never (source: $source)" }
    return "$($Finding.Label) = $($Finding.Value) s (source: $source)"
}

# The full picture (apply, and the first restore check of a state without a recorded picture).
function Write-PDPowerPolicyReport {
    param([Parameter(Mandatory = $true)][object]$Result)
    if (-not $Result.Ok) {
        Write-Log "The power policy could not be read ($($Result.Error)); it is not known whether a power policy overrides keep-awake." 'WARNING'
        return
    }
    $findings = @($Result.Findings)
    if ($findings.Count -eq 0) {
        Write-Log "Power policy: none controls display off, display off while locked, sleep or hibernate."
        return
    }
    foreach ($finding in $findings) {
        $source = Get-PDPowerPolicySourceText $finding.Source
        if ($finding.Key -eq 'P') {
            Write-Log "A power policy sets the $(Format-PDPowerPolicyFinding -Finding $finding). It can replace the temporary keep-awake plan." 'WARNING'
        } elseif ($null -eq $finding.Value) {
            Write-Log "A power policy controls $($finding.Label) with a value that is not a number (source: $source). It may override keep-awake for that setting." 'WARNING'
        } elseif ($finding.Value -eq 0) {
            Write-Log "A power policy controls $(Format-PDPowerPolicyFinding -Finding $finding). That is the same value keep-awake sets."
        } else {
            Write-Log "A power policy controls $(Format-PDPowerPolicyFinding -Finding $finding). It overrides keep-awake for that setting." 'WARNING'
        }
    }
}

# Apply only: the inactivity lock (after it, the console lock display timeout applies).
function Write-PDInactivityLockLine {
    param([Parameter(Mandatory = $true)][object]$Result)
    if (-not $Result.Ok) { return }
    $raw = $Result.Snapshot.InactivitySeconds
    $source = 'policy'
    if ($Result.Snapshot.InactivityMdm) { $source = 'policy, source: Intune' }
    if ($null -eq $raw) { Write-Log "Inactivity lock: none."; return }
    $seconds = ConvertTo-PDPolicyNumber $raw
    if ($null -eq $seconds) { Write-Log "Inactivity lock: set to a value that is not a number ($source)."; return }
    if ($seconds -eq 0) { Write-Log "Inactivity lock: none."; return }
    Write-Log "Inactivity lock: $seconds s ($source)."
}

# Restore checks: one line when the picture differs from the one recorded in state.json:
# { Text; Level }. INFO when no policy is left or every policy value is never (harmless); WARNING
# for anything that can override keep-awake, or when the policy cannot be read.
function Format-PDPowerPolicyChange {
    param([Parameter(Mandatory = $true)][object]$Result)
    if (-not $Result.Ok) { return [pscustomobject]@{ Text = "Power policy changed: it could not be read ($($Result.Error))."; Level = 'WARNING' } }
    $findings = @($Result.Findings)
    if ($findings.Count -eq 0) { return [pscustomobject]@{ Text = "Power policy changed: none controls display off, display off while locked, sleep or hibernate now."; Level = 'INFO' } }
    $parts = @($findings | ForEach-Object { Format-PDPowerPolicyFinding -Finding $_ })
    $harmful = @($findings | Where-Object { ($_.Key -eq 'P') -or ($null -eq $_.Value) -or ($_.Value -ne 0) })
    if ($harmful.Count -eq 0) {
        return [pscustomobject]@{ Text = ("Power policy changed: " + ($parts -join '; ') + ". That is the same value keep-awake sets."); Level = 'INFO' }
    }
    return [pscustomobject]@{ Text = ("Power policy changed: " + ($parts -join '; ') + ". A policy value other than never overrides keep-awake for that setting."); Level = 'WARNING' }
}

# One System log record as { TimeUtc; RecordId; Kind = Sleep | Wake; What; Reason }, or $null when
# it is not one of the four events. Reason: the text after "Reason:" / "Wake Source:" in the event
# message (English Windows); else the trimmed message (other languages); else the numeric reason
# code from the event data.
function ConvertTo-PDPowerEvent {
    param([AllowNull()][object]$Record)
    if ($null -eq $Record) { return $null }
    $provider = [string]$Record.ProviderName
    $id = ConvertTo-PDInt64OrNull $Record.Id
    $kind = $null
    $what = $null
    if ($provider -eq 'Microsoft-Windows-Kernel-Power') {
        switch ($id) {
            506 { $kind = 'Sleep'; $what = 'Modern Standby' }
            42  { $kind = 'Sleep'; $what = 'sleep' }
            507 { $kind = 'Wake';  $what = 'Modern Standby ended' }
        }
    } elseif (($provider -eq 'Microsoft-Windows-Power-Troubleshooter') -and ($id -eq 1)) {
        $kind = 'Wake'; $what = 'resumed from sleep'
    }
    if ($null -eq $kind) { return $null }
    $time = ConvertTo-PDUtcDate $Record.TimeCreated
    if ($null -eq $time) { return $null }

    # The reason is taken from the WHOLE message, then shortened (a message can be longer than one
    # log line, with the reason at its end).
    $message = ''
    try { $message = ConvertTo-PDLogText $Record.Message -MaxLength 0 } catch { $message = '' }
    $reason = ''
    $found = [regex]::Match($message, '(?i)\b(?:Reason|Wake Source):\s*(.+?)\s*\.?\s*\z')
    if ($found.Success) {
        $reason = ConvertTo-PDLogText $found.Groups[1].Value
    } elseif ($message) {
        $reason = ConvertTo-PDLogText $message
    } else {
        try {
            $xml = [xml]$Record.ToXml()
            $code = @($xml.Event.EventData.Data | Where-Object { $_.Name -eq 'Reason' })
            if ($code.Count -gt 0) { $reason = 'reason code ' + (ConvertTo-PDLogText $code[0].InnerText) }
        } catch { }
    }
    if (-not $reason) { $reason = 'unknown' }

    $recordId = ConvertTo-PDInt64OrNull $Record.RecordId
    if ($null -eq $recordId) { $recordId = 0 }
    return [pscustomobject]@{ TimeUtc = $time; RecordId = $recordId; Kind = $kind; What = $what; Reason = $reason }
}

# One read of sleep and wake events: { Events; ReadUpTo; Complete }. Throws when the System log
# cannot be read.
#   -AfterRecordId N : records with a record number above N.
#   -AfterUtc T      : records logged after T (to the tick), to find where to start when no record
#                      number is known yet.
# NewestId: the newest System log record number read BEFORE this query. Both providers come from one
# query (Get-PDPowerEventRecords), at most $script:PDPowerEventMax records, oldest first:
#   - fewer than the limit: everything was read (Complete). ReadUpTo is the highest of AfterRecordId,
#     NewestId and the highest record number read: every matching record up to NewestId existed
#     before the query started, so it was returned.
#   - the limit was reached: ReadUpTo is the last record number read; the next read continues after it.
function Get-PDPowerEventsAfter {
    param(
        [long]$AfterRecordId = -1,
        [AllowNull()][object]$AfterUtc = $null,
        [long]$NewestId = 0
    )
    if ($null -ne $AfterUtc) {
        $batch = @(Get-PDPowerEventRecords -AfterUtc $AfterUtc)
    } else {
        $batch = @(Get-PDPowerEventRecords -AfterRecordId $AfterRecordId)
    }
    $converted = @()
    $last = $null
    foreach ($record in $batch) {
        $number = ConvertTo-PDInt64OrNull $record.RecordId
        if ($null -eq $number) { continue }
        if (($null -eq $last) -or ($number -gt $last)) { $last = $number }
        $powerEvent = ConvertTo-PDPowerEvent -Record $record
        if ($null -eq $powerEvent) { continue }
        if (($null -ne $AfterUtc) -and ($powerEvent.TimeUtc -le [datetime]$AfterUtc)) { continue }
        $converted += $powerEvent
    }
    $complete = ($batch.Count -lt $script:PDPowerEventMax)
    if ($complete) {
        $readUpTo = [Math]::Max($AfterRecordId, $NewestId)
        if (($null -ne $last) -and ($last -gt $readUpTo)) { $readUpTo = $last }
    } elseif ($null -ne $last) {
        $readUpTo = $last
    } else {
        throw (New-Object System.InvalidOperationException 'the records read carry no record number')
    }
    $events = @($converted | Where-Object { ($_.RecordId -gt $AfterRecordId) -and ($_.RecordId -le $readUpTo) })
    return [pscustomobject]@{
        Events   = @($events | Sort-Object -Property RecordId)
        ReadUpTo = $readUpTo
        Complete = $complete
    }
}

# Logs the sleep and wake events since the last check and counts sleep in the state (in memory).
# Returns { ReadOk; Complete; Changed }.
# The cursor is the System log record number (LastRecordId). Record numbers only grow, whatever the
# clock does, so an event that is still in the log is counted once. What it cannot see is reported:
#   - No record number yet (a state.json from before LastRecordId, or the apply could not read it):
#     one read by time from LastCheckUtc (else AppliedUtc) finds the starting record; record
#     numbers from then on. A start time more than 2 minutes in the future (the clock moved
#     backwards) is replaced by 10 minutes before now: one WARNING, SleepCheckGap.
#   - The System log was cleared (its newest record number is below the cursor, or its oldest below
#     the oldest seen at the last check, LastOldestRecordId): one WARNING, SleepCheckGap, and a new
#     start by time from LastCheckUtc. If that read fails, LastRecordId is cleared so the next check
#     starts by time again (without a second warning).
#   - Records were overwritten before they were read (the oldest record number is above cursor + 1):
#     one WARNING, SleepCheckGap, and reading goes on from the oldest record.
#   - A read that reaches the per-read limit is repeated (at most MaxRounds, each moving the cursor
#     forward); anything left is read by the next check. The limit itself loses nothing.
# state.json is rewritten when something was logged, the read stopped early, a new start was made,
# or the cursor moved (one small write per check while records are logged), so the saved cursor
# never lags behind and a log that wraps is not mistaken for lost records.
# The restore task does not run while the device sleeps, but the events persist in the System log,
# so the first run after the device wakes reports them.
function Invoke-PDSleepCheck {
    param(
        [Parameter(Mandatory = $true)][object]$State,
        [Parameter(Mandatory = $true)][datetime]$NowUtc,
        [int]$MaxRounds = $script:PDPowerEventMaxRounds,
        [AllowNull()][object]$CutoffUtc = $null
    )
    if ($MaxRounds -lt 1) { $MaxRounds = 1 }
    $changed = $false
    $saved = $State.LastRecordId
    $cursor = $saved
    $anchorUtc = $null

    try {
        $range = Get-PDSystemLogRecordRange
    } catch {
        Write-Log "Sleep and wake events could not be read from the System log ($($_.Exception.GetType().Name)); the next check reads them again." 'WARNING'
        return [pscustomobject]@{ ReadOk = $false; Complete = $false; Changed = $false }
    }
    $newest = 0
    if ($null -ne $range.Newest) { $newest = [long]$range.Newest }
    $startUtc = $State.LastCheckUtc
    if ($null -eq $startUtc) { $startUtc = $State.AppliedUtc }
    $seenOldest = $State.LastOldestRecordId

    if ($null -eq $cursor) {
        $anchorUtc = $startUtc
    } elseif (($null -eq $range.Newest) -or ($range.Newest -lt $cursor) -or (($null -ne $seenOldest) -and ($null -ne $range.Oldest) -and ($range.Oldest -lt $seenOldest))) {
        Write-Log "The System log was cleared since the last check; sleep logged before it was cleared may be missing. Counting starts again from $(Format-PDLocalTime -Utc $startUtc -NowUtc $NowUtc -Seconds)." 'WARNING'
        $State.SleepCheckGap = $true
        $anchorUtc = $startUtc
        $changed = $true
    } elseif (($null -ne $range.Oldest) -and ($range.Oldest -gt ($cursor + 1))) {
        Write-Log "System log records $($cursor + 1) to $($range.Oldest - 1) were overwritten before they were read; sleep in that period may be missing." 'WARNING'
        $State.SleepCheckGap = $true
        $cursor = [long]$range.Oldest - 1
        $changed = $true
    }
    if ([string]$range.Oldest -ne [string]$seenOldest) {
        $State.LastOldestRecordId = $range.Oldest
        $changed = $true
    }

    # A start time in the future: the clock moved backwards since it was recorded.
    if (($null -ne $anchorUtc) -and ($anchorUtc -gt $NowUtc.AddMinutes(2))) {
        $anchorUtc = $NowUtc.AddTicks(-($NowUtc.Ticks % [TimeSpan]::TicksPerSecond)).AddMinutes(-10)
        Write-Log "The clock is behind the time of the last check; sleep is counted from $(Format-PDLocalTime -Utc $anchorUtc -NowUtc $NowUtc -Seconds), and sleep before that may be missing." 'WARNING'
        $State.SleepCheckGap = $true
        $changed = $true
    }

    $complete = $false
    for ($round = 1; ($round -le $MaxRounds) -and (-not $complete); $round++) {
        try {
            if ($null -ne $anchorUtc) {
                $read = Get-PDPowerEventsAfter -AfterUtc $anchorUtc -NewestId $newest
            } else {
                $read = Get-PDPowerEventsAfter -AfterRecordId $cursor -NewestId $newest
                # A read that stopped at the limit always moves the cursor forward; anything else
                # would repeat the same read.
                if ((-not $read.Complete) -and ($read.ReadUpTo -le $cursor)) { throw (New-Object System.InvalidOperationException 'the record cursor did not move forward') }
            }
        } catch {
            Write-Log "Sleep and wake events could not be read from the System log ($($_.Exception.GetType().Name)); the next check reads them again." 'WARNING'
            if ($null -ne $anchorUtc) {
                # A new start by time is still pending: the next check starts by time again.
                if ($null -ne $State.LastRecordId) { $State.LastRecordId = $null; $changed = $true }
            } else {
                if ([string]$cursor -ne [string]$saved) { $changed = $true }
                $State.LastRecordId = $cursor
            }
            return [pscustomobject]@{ ReadOk = $false; Complete = $false; Changed = $changed }
        }
        if ($null -ne $anchorUtc) { $changed = $true }
        $anchorUtc = $null
        foreach ($powerEvent in @($read.Events)) {
            $changed = $true
            $at = Format-PDLocalTime -Utc $powerEvent.TimeUtc -NowUtc $NowUtc -Seconds
            # The final read after keep-awake ended: events after that moment are not keep-awake's.
            if (($null -ne $CutoffUtc) -and ($powerEvent.TimeUtc -gt [datetime]$CutoffUtc)) {
                if ($powerEvent.Kind -eq 'Sleep') { Write-Log "The device went to sleep at $at ($($powerEvent.What), reason: $($powerEvent.Reason)), after keep-awake ended." }
                continue
            }
            if ($powerEvent.Kind -eq 'Sleep') {
                $State.SleepCount = [int]$State.SleepCount + 1
                if ($null -eq $State.FirstSleepUtc) { $State.FirstSleepUtc = $powerEvent.TimeUtc }
                Write-Log "The device went to sleep at $at ($($powerEvent.What), reason: $($powerEvent.Reason)) while keep-awake was active." 'WARNING'
            } else {
                Write-Log "The device woke at $at ($($powerEvent.What), reason: $($powerEvent.Reason))."
            }
        }
        $cursor = [long]$read.ReadUpTo
        $State.LastRecordId = $cursor
        $complete = [bool]$read.Complete
    }
    if ($complete) {
        # The time of the last complete read: where a new start by time begins after a cleared log.
        $State.LastCheckUtc = $NowUtc.AddTicks(-($NowUtc.Ticks % [TimeSpan]::TicksPerSecond)).AddSeconds(-5)
    } else {
        $changed = $true
        Write-Log "More sleep and wake events than one check reads: counted up to System log record $cursor; the next check reads the rest."
    }
    if ([string]$cursor -ne [string]$saved) { $changed = $true }
    return [pscustomobject]@{ ReadOk = $true; Complete = $complete; Changed = $changed }
}

# Restore checks that keep the device awake (never on the restore path, which must not wait on the
# event log): power policy changes and sleep since the last check. state.json is written when
# something new was logged, the cursor stopped early, or the cursor or oldest record number moved
# (nearly every check while the System log grows); a failed write means the next check reads the
# same period again. -SleepOnly -NoSave: the final read after keep-awake was removed. Never throws;
# returns { SleepReadOk; SleepComplete }.
function Invoke-PDEspDiagnostics {
    param(
        [Parameter(Mandatory = $true)][object]$State,
        [Parameter(Mandatory = $true)][datetime]$NowUtc,
        [switch]$SleepOnly,
        [switch]$NoSave,
        [int]$MaxRounds = $script:PDPowerEventMaxRounds,
        [AllowNull()][object]$CutoffUtc = $null
    )
    $sleepReadOk = $false
    $sleepComplete = $false
    $changed = $false
    if (-not $SleepOnly) {
        try {
            $policy = Get-PDPowerPolicyResult
            if ([string]$policy.Fingerprint -cne [string]$State.PolicyFingerprint) {
                if ($null -eq $State.PolicyFingerprint) {
                    $null = Write-PDPowerPolicyReport -Result $policy
                } else {
                    $change = Format-PDPowerPolicyChange -Result $policy
                    Write-Log $change.Text $change.Level
                }
                $State.PolicyFingerprint = [string]$policy.Fingerprint
                $changed = $true
            }
        } catch {
            Write-Log "The power policy check failed ($($_.Exception.GetType().Name))." 'WARNING'
        }
    }
    try {
        $sleep = Invoke-PDSleepCheck -State $State -NowUtc $NowUtc -MaxRounds $MaxRounds -CutoffUtc $CutoffUtc
        $sleepReadOk = [bool]$sleep.ReadOk
        $sleepComplete = [bool]$sleep.Complete
        if ($sleep.Changed) { $changed = $true }
    } catch {
        Write-Log "The sleep check failed ($($_.Exception.GetType().Name))." 'WARNING'
    }
    if ($changed -and (-not $NoSave)) {
        $saved = $false
        try { $saved = [bool](Write-PDEspState -State $State -Quiet) } catch { $saved = $false }
        if (-not $saved) {
            Write-Log "The sleep count and power policy record could not be saved in state.json; the next check reads the same period again." 'WARNING'
        }
    }
    return [pscustomobject]@{ SleepReadOk = $sleepReadOk; SleepComplete = $sleepComplete }
}

# When keep-awake has been removed (every reason): one line for the whole keep-awake period. It says
# "no sleep was recorded" instead of "the device did not sleep" whenever part of the period could not
# be checked (read failure, events left unread, System log cleared or overwritten).
function Write-PDKeepAwakeSummary {
    param(
        [Parameter(Mandatory = $true)][object]$State,
        [Parameter(Mandatory = $true)][datetime]$NowUtc,
        [bool]$SleepReadOk = $true,
        [bool]$SleepComplete = $true,
        [AllowNull()][object]$EndUtc = $null
    )
    $end = $NowUtc
    if ($null -ne $EndUtc) { $end = [datetime]$EndUtc }
    $gap = ($State.SleepCheckGap -eq $true)
    $uncertain = ((-not $SleepReadOk) -or (-not $SleepComplete) -or $gap)
    $text = "Keep-awake was active from $(Format-PDLocalTime -Utc $State.AppliedUtc -NowUtc $NowUtc) to $(Format-PDLocalTime -Utc $end -NowUtc $NowUtc) (local time); "
    $level = 'INFO'
    $count = [int]$State.SleepCount
    if ($count -le 0) {
        if ($uncertain) { $text += 'no sleep was recorded.' } else { $text += 'the device did not sleep.' }
    } else {
        $text += "the device went to sleep $count time(s)"
        if ($null -ne $State.FirstSleepUtc) { $text += ", first at $(Format-PDLocalTime -Utc $State.FirstSleepUtc -NowUtc $NowUtc -Seconds)" }
        $text += '.'
    }
    $cursor = $State.LastCheckUtc
    if ($null -eq $cursor) { $cursor = $State.AppliedUtc }
    if (-not $SleepReadOk) {
        $text += " The System log could not be read in this check, so sleep after $(Format-PDLocalTime -Utc $cursor -NowUtc $NowUtc -Seconds) is not counted."
    } elseif (-not $SleepComplete) {
        $text += " Not all sleep and wake events could be read in this check, so sleep after $(Format-PDLocalTime -Utc $cursor -NowUtc $NowUtc -Seconds) is not counted."
    }
    if ($gap) { $text += ' Part of the period could not be checked (the System log was cleared or overwritten before it was read, or the clock was behind the time of the last check), so sleep may be missing from this count.' }
    if (($count -gt 0) -or $uncertain) { $level = 'WARNING' }
    Write-Log $text $level
}

# ---------------------------------------------------------------------------
# Setup screen result (Enrollment Status Page), read with a time limit
# ---------------------------------------------------------------------------
# Windows sets the user's FirstSync IsSyncDone = 1 when account setup ends, also when it FAILED and
# the setup screen shows Try again / Reset. Restoring then would let Try again run without
# keep-awake. The setup screen logs its progress in Microsoft-Windows-Shell-Core/Operational, event
# 62407, with two EventData values: the step name (for example
# CommercialOOBE_ESPProgress_Category_Failed) and a JSON text naming the category ("Category
# AccountSetupCategory failed."). Only AccountSetupCategory outcomes count, and a Page_Exiting only
# after an AccountSetupCategory failure (the device phase also ends with a Page_Exiting).

# Runs ScriptBlock in a separate PowerShell instance and waits at most TimeoutSeconds. Returns its
# output; throws its error, or a TimeoutException. On a timeout the instance is asked to stop and is
# NOT waited for: the script's logic and any restore go on at once. A read stuck inside Windows
# cannot be interrupted, though: its thread keeps running until Windows returns, and the
# powershell.exe process stays alive until then even after the script has finished (measured: a
# 120-second native wait kept the process for about 120 seconds). If the restore failed and the
# task remains, the task's 10-minute run limit applies to that process; once the task is removed
# there is no known upper bound, which is harmless (the stuck read only reads).
function Invoke-PDWithTimeout {
    param(
        [Parameter(Mandatory = $true)][scriptblock]$ScriptBlock,
        [object[]]$ArgumentList = @(),
        [Parameter(Mandatory = $true)][int]$TimeoutSeconds
    )
    $instance = [PowerShell]::Create()
    $finished = $false
    try {
        [void]$instance.AddScript($ScriptBlock.ToString())
        foreach ($argument in $ArgumentList) { [void]$instance.AddArgument($argument) }
        $handle = $instance.BeginInvoke()
        if (-not $handle.AsyncWaitHandle.WaitOne([TimeSpan]::FromSeconds($TimeoutSeconds))) {
            try { [void]$instance.BeginStop($null, $null) } catch { }
            throw (New-Object System.TimeoutException "no result within $TimeoutSeconds second(s)")
        }
        $finished = $true
        $output = $instance.EndInvoke($handle)
        if ($instance.Streams.Error.Count -gt 0) { throw $instance.Streams.Error[0].Exception }
        return @($output)
    } finally {
        if ($finished) { $instance.Dispose() }
    }
}

# The setup screen's progress events since SinceUtc (READ ONLY), newest first, at most
# $script:PDEspProgressMax: { RecordId; TimeCreated; Name; Value }. -Path reads a saved .evtx file
# instead of the live log (for checks against logs collected from devices). None found: empty.
# Bounded by $script:PDEspResultTimeoutSeconds (Invoke-PDWithTimeout); throws on failure or timeout.
function Get-PDEspProgressRecords {
    param([Parameter(Mandatory = $true)][datetime]$SinceUtc, [AllowNull()][string]$Path = $null)
    $from = ([DateTime]::SpecifyKind($SinceUtc, [DateTimeKind]::Utc)).ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
    $steps = @('Category_Started', 'Category_Success', 'Category_Failed', 'Page_Exiting') | ForEach-Object { "Data='CommercialOOBE_ESPProgress_$_'" }
    $xpath = "*[System[Provider[@Name='Microsoft-Windows-Shell-Core'] and EventID=62407 and TimeCreated[@SystemTime>='$from']] and EventData[$($steps -join ' or ')]]"
    # The separate instance runs: its parameters, this file's own field mapping
    # (ConvertTo-PDEspProgressRecord), then the read.
    $mapper = 'function ConvertTo-PDEspProgressRecord {' + (Get-Command -Name 'ConvertTo-PDEspProgressRecord' -CommandType Function).ScriptBlock.ToString() + '}'
    $read = {
        $ErrorActionPreference = 'Stop'
        $records = @()
        try {
            if ($Path) {
                $records = @(Get-WinEvent -Path $Path -FilterXPath $XPath -MaxEvents $Max -ErrorAction Stop)
            } else {
                $records = @(Get-WinEvent -LogName 'Microsoft-Windows-Shell-Core/Operational' -FilterXPath $XPath -MaxEvents $Max -ErrorAction Stop)
            }
        } catch {
            if (-not ([string]$_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*')) { throw }
        }
        foreach ($record in $records) {
            $mapped = ConvertTo-PDEspProgressRecord -Record $record
            if ($null -ne $mapped) { $mapped }
        }
    }
    $reader = [scriptblock]::Create('param($XPath, $Path, $Max)' + "`r`n" + $mapper + "`r`n" + $read.ToString())
    return @(Invoke-PDWithTimeout -ScriptBlock $reader -ArgumentList @($xpath, $Path, $script:PDEspProgressMax) -TimeoutSeconds $script:PDEspResultTimeoutSeconds)
}

# One setup screen event (an EventLogRecord: Properties[0] = step name, Properties[1] = JSON text)
# as { RecordId; TimeCreated; Name; Value }, or $null when it does not have both values.
function ConvertTo-PDEspProgressRecord {
    param([AllowNull()][object]$Record)
    if ($null -eq $Record) { return $null }
    $properties = @($Record.Properties)
    if ($properties.Count -lt 2) { return $null }
    return [pscustomobject]@{ RecordId = $Record.RecordId; TimeCreated = $Record.TimeCreated; Name = [string]$properties[0].Value; Value = [string]$properties[1].Value }
}

# Pure: the latest account setup outcome in the records (any order; read in record number order).
# { Result = Succeeded | Failed | InProgress | ExitedAfterFailure | None; FailedRecordId; FailedUtc
# (the latest failure) }.
function Get-PDEspSetupClassification {
    param([AllowNull()][object[]]$Records)
    $result = 'None'
    $failedId = $null
    $failedUtc = $null
    $ordered = @(@($Records) | Where-Object { ($null -ne $_) -and ($null -ne (ConvertTo-PDInt64OrNull $_.RecordId)) } | Sort-Object -Property { ConvertTo-PDInt64OrNull $_.RecordId })
    foreach ($record in $ordered) {
        $isAccount = ([string]$record.Value -match '(?i)\bcategory AccountSetupCategory\b')
        switch -CaseSensitive ([string]$record.Name) {
            'CommercialOOBE_ESPProgress_Category_Started' { if ($isAccount) { $result = 'InProgress' } }
            'CommercialOOBE_ESPProgress_Category_Success' { if ($isAccount) { $result = 'Succeeded' } }
            'CommercialOOBE_ESPProgress_Category_Failed'  { if ($isAccount) { $result = 'Failed'; $failedId = ConvertTo-PDInt64OrNull $record.RecordId; $failedUtc = ConvertTo-PDUtcDate $record.TimeCreated } }
            'CommercialOOBE_ESPProgress_Page_Exiting'     { if ($result -eq 'Failed') { $result = 'ExitedAfterFailure' } }
        }
    }
    return [pscustomobject]@{ Result = $result; FailedRecordId = $failedId; FailedUtc = $failedUtc }
}

# The start of the hold after a failed account setup: the failure time, but never later than now. A
# failure time in the future (the clock was set back after the failure, or an edited state.json)
# would otherwise hold until the days limit. { Utc; Capped (more than 2 minutes in the future: the
# caller logs it and saves the capped time) }. Pure; cannot overflow (no date arithmetic on the
# failure time).
function Get-PDHoldStart {
    param([Parameter(Mandatory = $true)][datetime]$FailedUtc, [Parameter(Mandatory = $true)][datetime]$NowUtc)
    if ($FailedUtc -le $NowUtc) { return [pscustomobject]@{ Utc = $FailedUtc; Capped = $false } }
    return [pscustomobject]@{ Utc = $NowUtc; Capped = ($FailedUtc -gt $NowUtc.AddMinutes(2)) }
}

# The setup screen result for this keep-awake period: events since AppliedUtc minus
# $script:PDEspProgressMarginMinutes. Never throws: { Result (as above, or Unreadable); FailedRecordId;
# Error }. Unreadable covers a read error and the time limit.
function Get-PDEspSetupResult {
    param([Parameter(Mandatory = $true)][object]$State, [AllowNull()][string]$Path = $null)
    try {
        $records = @(Get-PDEspProgressRecords -SinceUtc ([datetime]$State.AppliedUtc).AddMinutes(-$script:PDEspProgressMarginMinutes) -Path $Path)
        $classification = Get-PDEspSetupClassification -Records $records
        return [pscustomobject]@{ Result = $classification.Result; FailedRecordId = $classification.FailedRecordId; FailedUtc = $classification.FailedUtc; Error = '' }
    } catch {
        $exception = $_.Exception
        while ($null -ne $exception.InnerException) { $exception = $exception.InnerException }
        if (($exception -is [System.Management.Automation.ActionPreferenceStopException]) -and ($null -ne $exception.ErrorRecord)) { $exception = $exception.ErrorRecord.Exception }
        $errorText = $exception.GetType().Name
        if ($exception -is [System.TimeoutException]) { $errorText = "no result within $($script:PDEspResultTimeoutSeconds) second(s)" }
        return [pscustomobject]@{ Result = 'Unreadable'; FailedRecordId = $null; FailedUtc = $null; Error = $errorText }
    }
}

# ---------------------------------------------------------------------------
# Restore (shared by the restore script, -Remove and rollback)
# ---------------------------------------------------------------------------

# Nothing of keep-awake is left: no temporary plan, the task CONFIRMED absent, no work folder.
function Test-PDDeviceClean {
    $list = Get-PDSchemeList
    if ($null -eq $list) { return $false }
    if (@($list) -contains $script:PDTempSchemeGuid) { return $false }
    if ((Get-PDRestoreTaskState) -ne 'Absent') { return $false }
    if ($null -ne (Get-PDFileSystemInfo -Path $script:PDWorkFolder)) { return $false }
    return $true
}

# Without a usable state.json: temporary plan active -> Balanced (or another plan); delete the
# temporary plan; remove the task and the work folder. Returns 0 when the device ends clean.
function Invoke-PDEspBestEffortCleanup {
    $temp = $script:PDTempSchemeGuid
    $active = Get-PDActiveSchemeGuid
    $list = Get-PDSchemeList

    if ($active -eq $temp) {
        $target = Resolve-PDRestoreTarget -PreferredGuid $script:PDBalancedGuid -SchemeList $list
        if ($target -and (Set-PDActiveSchemeVerified -Guid $target)) {
            Write-Log "The temporary plan was active; switched to $target."
            $active = $target
        } else {
            Write-Log "The temporary plan is active and no other plan could be activated." 'ERROR'
        }
    }
    if ((@($list) -contains $temp) -and ($active -ne $temp)) {
        $r = Invoke-PDPowerCfg -Arguments @('/delete', $temp)
        if ($r.ExitCode -eq 0) { Write-Log "Deleted the temporary plan." } else { Write-Log "The temporary plan could not be deleted (exit code $($r.ExitCode))." 'ERROR' }
    }
    # The folder goes only once the task is confirmed gone; otherwise it stays (strict ACL) and the
    # task, if it still exists, retries this cleanup.
    if (Remove-PDRestoreTaskConfirmed) {
        try {
            if ($null -ne (Get-PDFileSystemInfo -Path $script:PDWorkFolder)) {
                Remove-PDWorkFolder
                Write-Log "Removed the work folder."
            }
        } catch {
            Write-Log "The work folder could not be removed ($($_.Exception.GetType().Name)): $($_.Exception.Message)" 'ERROR'
        }
    }

    if (Test-PDDeviceClean) { return 0 }
    return 1
}

# After the plan is back: delete the temporary plan, then the task (confirmed gone), then the work
# folder with state.json in it. Stops at the first failure with everything after it kept, so the
# task (still registered, state.json still valid) retries on its next run.
function Remove-PDEspArtifacts {
    $temp = $script:PDTempSchemeGuid
    $list = Get-PDSchemeList
    if ($null -eq $list) {
        Write-Log "The plan list could not be read (powercfg /list). Everything is kept; the next run retries." 'ERROR'
        return 1
    }
    if (@($list) -contains $temp) {
        $r = Invoke-PDPowerCfg -Arguments @('/delete', $temp)
        if ($r.ExitCode -ne 0) {
            Write-Log "The temporary plan could not be deleted (exit code $($r.ExitCode)). The task is kept; the next run retries." 'ERROR'
            return 1
        }
        Write-Log "Deleted the temporary plan."
    }

    # Task first (state.json and the folder stay until it is confirmed gone).
    if (-not (Remove-PDRestoreTaskConfirmed)) { return 1 }

    Write-Log "Removing the work folder (state.json and the restore script with it)."
    try {
        Remove-PDWorkFolder
    } catch {
        Write-Log "The work folder could not be removed ($($_.Exception.GetType().Name)): $($_.Exception.Message)" 'ERROR'
        return 1
    }
    Write-Log "Keep-awake removed: power plan restored, temporary plan, task and work folder deleted." 'SUCCESS'
    return 0
}

# Puts the recorded plan back (unless someone changed the active plan by hand), then cleans up.
function Restore-PDEspPowerPlan {
    param([Parameter(Mandatory = $true)][object]$State)
    $temp = $script:PDTempSchemeGuid
    $active = Get-PDActiveSchemeGuid
    if (-not $active) {
        Write-Log "The active plan could not be read (powercfg /getactivescheme). Everything is kept; the next run retries." 'ERROR'
        return 1
    }
    if ($active -ne $temp) {
        Write-Log "The active plan ($active) is not the temporary plan: it was changed since keep-awake was applied, and is left as it is."
    } else {
        $list = Get-PDSchemeList
        $target = Resolve-PDRestoreTarget -PreferredGuid $State.OriginalSchemeGuid -SchemeList $list
        if (-not $target) {
            Write-Log "No plan to restore was found (powercfg /list). Everything is kept; the next run retries." 'ERROR'
            return 1
        }
        if ($target -ne $State.OriginalSchemeGuid) {
            Write-Log "The original plan $($State.OriginalSchemeGuid) no longer exists; restoring $target instead." 'WARNING'
        }
        if (-not (Set-PDActiveSchemeVerified -Guid $target)) {
            Write-Log "The plan could not be restored. Everything is kept; the next run retries." 'ERROR'
            return 1
        }
        Write-Log "Restored the power plan $target." 'SUCCESS'
    }
    return (Remove-PDEspArtifacts)
}

# One restore check. -Force restores now. Returns the exit code.
function Invoke-PDEspRestore {
    param([switch]$Force)

    if (-not (Test-PDWorkFolderSecure)) {
        Write-Log "The work folder is missing or its ACL is not SYSTEM + Administrators only; state.json is not trusted. Cleaning up without it." 'WARNING'
        return (Invoke-PDEspBestEffortCleanup)
    }
    $state = Read-PDEspState
    if ($null -eq $state) {
        Write-Log "state.json is missing or not valid. Cleaning up without it." 'WARNING'
        return (Invoke-PDEspBestEffortCleanup)
    }

    $now = Get-PDUtcNow

    # The decision below reads the plan, the account setup record, the signed-in user and the clock.
    # Only when nothing else has ended keep-awake and the account setup record says finished, or a
    # recorded setup screen failure is holding keep-awake past a limit, does it also read the setup
    # screen result, in a separate instance with a time limit ($script:PDEspResultTimeoutSeconds): a
    # failure or timeout there falls back to restoring. The plan check and the days limit come first
    # and never read it. The logging-only power policy and System log reads run after the decision:
    # while keeping the device awake, before "Keeping the device awake"; when restoring, only once
    # keep-awake has been removed, so they can never delay or block a restore.
    $reason = $null
    if ($Force) { $reason = 'restore requested (-Force)' }

    # Not the temporary plan any more (changed by hand or by other software, or an earlier run
    # restored it and a cleanup step failed): keep-awake has no effect, so finish the cleanup.
    if (-not $reason) {
        $activeNow = Get-PDActiveSchemeGuid
        if ($activeNow -and ($activeNow -ne $script:PDTempSchemeGuid)) { $reason = 'the temporary plan is no longer the active plan' }
    }

    # Forced (applied with -Force on a device that was not in account setup, for testing): such a
    # device has usually finished account setup long ago, so that record is ignored. Only -Force, a
    # plan change, the hours limit after the first user is seen, or the days limit end it.
    if ($state.Forced) {
        Write-Log "Forced mode (applied with -Force outside Autopilot account setup): the account setup record is ignored; keep-awake ends $($state.KeepAwakeHours) hour(s) after the first signed-in user is seen, after $($state.MaxDays) day(s), or with -Remove."
    }
    $setupFinished = $false
    if ((-not $state.Forced) -and (-not $reason)) { $setupFinished = Test-PDAccountSetupFinished -FirstSync @(Get-PDFirstSyncInfo) }

    # A setup screen failure recorded by an earlier check holds keep-awake (see below): the hours limit
    # after the first sign-in does not end it while the hold lasts.
    $holdHours = [int]$script:PDFailedHoldHours
    $holdText = "$holdHours hour(s)"
    if (($holdHours % 24) -eq 0) { $holdText = "$($holdHours / 24) day(s)" }
    # Only when nothing has ended keep-awake yet (-Force and a changed plan never get here).
    $failureRecorded = $false
    if ((-not $state.Forced) -and (-not $reason) -and ($null -ne $state.AccountSetupFailedUtc)) {
        $failureRecorded = $true
        $start = Get-PDHoldStart -FailedUtc ([datetime]$state.AccountSetupFailedUtc) -NowUtc $now
        if ($start.Capped) {
            Write-Log "The recorded time of the setup screen failure ($(ConvertTo-PDIsoUtc -Date $state.AccountSetupFailedUtc)) is later than now ($(ConvertTo-PDIsoUtc -Date $now)); the clock was probably set back. The hold counts from now: $holdText, until $(ConvertTo-PDIsoUtc -Date $start.Utc.AddHours($holdHours)) at the latest." 'WARNING'
            $state.AccountSetupFailedUtc = $start.Utc
            $null = Write-PDEspState -State $state -Quiet
        }
    }
    $hoursReached = $false
    $holdEnded = $false

    $userText = 'no signed-in user'
    if (-not $reason) {
        $userName = Get-PDInteractiveUserName
        if (Test-PDRealUserName -UserName $userName) {
            $userText = 'a user is signed in'
            if ($null -eq $state.FirstUserSeenUtc) {
                $state.FirstUserSeenUtc = $now
                if (Write-PDEspState -State $state) {
                    Write-Log "First signed-in user seen. Keep-awake ends at the latest $($state.KeepAwakeHours) hour(s) from now ($(ConvertTo-PDIsoUtc -Date $now.AddHours($state.KeepAwakeHours)))."
                } else {
                    Write-Log "First signed-in user seen, but state.json could not be updated; the next run tries again." 'WARNING'
                }
            }
        } elseif (-not [string]::IsNullOrWhiteSpace($userName)) {
            $userText = "only the temporary OOBE account is signed in"
        }
        if (($null -ne $state.FirstUserSeenUtc) -and ($now -gt $state.FirstUserSeenUtc.AddHours($state.KeepAwakeHours))) {
            if ($failureRecorded) { $hoursReached = $true } else { $reason = "time limit after sign-in reached ($($state.KeepAwakeHours) hour(s))" }
        }
    }

    if ((-not $reason) -and ($now -gt $state.AppliedUtc.AddDays($state.MaxDays))) {
        $reason = "absolute limit reached ($($state.MaxDays) day(s) since keep-awake was applied)"
    }
    # The hold time is only looked at when nothing above ended keep-awake.
    if ((-not $reason) -and $failureRecorded) {
        $holdEnded = ($now -gt (Get-PDHoldStart -FailedUtc ([datetime]$state.AccountSetupFailedUtc) -NowUtc $now).Utc.AddHours($holdHours))
    }

    # The account setup record says finished. Windows also writes that when account setup FAILED and
    # the setup screen offers Try again / Reset: then keep-awake HOLDS, so Try again runs with the
    # device awake (also hours or a day later, when a technician comes back). The hold ends when
    # account setup succeeds or the setup screen is left after the failure, $script:PDFailedHoldHours
    # after the LATEST failure (any new failure event starts it again: Try again failing again, or the
    # screen showing the same failure again; a failure time later than now counts as now), by the days limit, a
    # plan change, or -Force / -Remove. While it lasts the hours limit after the first sign-in does not
    # apply. Without a recorded failure everything is as before.
    $setupText = 'account setup has not finished'
    if ($state.Forced) { $setupText = 'forced mode' }
    if ((-not $reason) -and ($setupFinished -or $hoursReached -or $holdEnded)) {
        # What restores when the setup screen result cannot be used (as before this read existed).
        $fallbackReason = 'account setup finished'
        $fallbackText = 'the account setup record says finished'
        if ($hoursReached) {
            $fallbackReason = "time limit after sign-in reached ($($state.KeepAwakeHours) hour(s))"
            $fallbackText = 'the time limit after sign-in is reached'
        } elseif ($holdEnded) {
            $fallbackReason = "the hold after a failed account setup ended ($holdText after the failure)"
            $fallbackText = "the hold after the failure ($holdText) is over"
        }
        $held = $false
        $esp = Get-PDEspSetupResult -State $state
        switch ($esp.Result) {
            'Succeeded' {
                $reason = 'account setup finished'
            }
            'ExitedAfterFailure' {
                $reason = 'account setup finished (the setup screen was left after a failure)'
            }
            'Failed' {
                $held = $true
                $setupText = 'account setup failed on the setup screen (Try again or Reset)'
                if ([string]$esp.FailedRecordId -ne [string]$state.AccountSetupFailedRecordId) {
                    # Any new failure event starts the hold again: Try again failing again, and also
                    # the setup screen showing the same failure again (it logs a new event).
                    $failedUtc = $esp.FailedUtc
                    if ($null -eq $failedUtc) { $failedUtc = $now }
                    $start = Get-PDHoldStart -FailedUtc ([datetime]$failedUtc) -NowUtc $now
                    if ($start.Capped) {
                        Write-Log "The setup screen failure is logged with a time later than now ($(ConvertTo-PDIsoUtc -Date $failedUtc)); the clock was probably set back. The hold counts from now." 'WARNING'
                    }
                    $state.AccountSetupFailedRecordId = $esp.FailedRecordId
                    $state.AccountSetupFailedUtc = $start.Utc
                    Write-Log "Account setup failed on the setup screen; keep-awake stays on so that Try again runs with the device awake. It ends when account setup succeeds or the setup screen is left, $holdText after the latest failure ($(ConvertTo-PDIsoUtc -Date $start.Utc.AddHours($holdHours)) at the latest; each new failure on the setup screen starts the $holdText again, also when the screen shows the same failure again), $($state.MaxDays) day(s) after keep-awake was applied, or if the power plan is changed. Until then the device does not sleep, on battery either." 'WARNING'
                    $null = Write-PDEspState -State $state -Quiet
                }
            }
            'InProgress' {
                $held = ($null -ne $state.AccountSetupFailedUtc)
                $setupText = 'account setup is running again on the setup screen (Try again)'
            }
            'None' {
                Write-Log "The setup screen result was not found in the Shell-Core log; restoring because $fallbackText."
                $reason = $fallbackReason
            }
            default {
                Write-Log "The setup screen result could not be read ($($esp.Error)); restoring because $fallbackText." 'WARNING'
                $reason = $fallbackReason
            }
        }
        if ($held -and ($null -ne $state.AccountSetupFailedUtc)) {
            $holdEnd = (Get-PDHoldStart -FailedUtc ([datetime]$state.AccountSetupFailedUtc) -NowUtc $now).Utc.AddHours($holdHours)
            if ($now -gt $holdEnd) {
                $reason = "the hold after a failed account setup ended ($holdText after the failure)"
            } else {
                $setupText += "; held until $(ConvertTo-PDIsoUtc -Date $holdEnd) at the latest"
            }
        } elseif ((-not $reason) -and $hoursReached) {
            # Running again without a recorded failure cannot happen here ($hoursReached needs one);
            # kept as a guard: the hours limit applies.
            $reason = "time limit after sign-in reached ($($state.KeepAwakeHours) hour(s))"
        }
    }

    if (-not $reason) {
        $seenText = 'not yet'
        if ($null -ne $state.FirstUserSeenUtc) { $seenText = ConvertTo-PDIsoUtc -Date $state.FirstUserSeenUtc }
        # Read only, for the log (never throws; its state.json fields are logging only).
        try { $null = Invoke-PDEspDiagnostics -State $state -NowUtc $now } catch { }
        Write-Log "Keeping the device awake: $setupText; $userText; first user seen: $seenText; applied: $(ConvertTo-PDIsoUtc -Date $state.AppliedUtc). Nothing changed."
        return 0
    }

    Write-Log "Restoring: $reason."
    # The moment keep-awake ends: the final read counts only sleep up to here.
    $endedUtc = Get-PDUtcNow
    $code = Restore-PDEspPowerPlan -State $state
    if ($code -ne 0) { return $code }
    # Keep-awake is removed (plan back, task and work folder gone). Only now the final read of the
    # System log (to the end of the period, not saved: state.json is gone) and the summary line; the
    # state is still in memory. Never throws.
    try {
        $final = Invoke-PDEspDiagnostics -State $state -NowUtc $now -SleepOnly -NoSave -MaxRounds $script:PDPowerEventMaxRoundsFinal -CutoffUtc $endedUtc
        $null = Write-PDKeepAwakeSummary -State $state -NowUtc $now -SleepReadOk ([bool]$final.SleepReadOk) -SleepComplete ([bool]$final.SleepComplete) -EndUtc $endedUtc
    } catch { }
    return $code
}

# Entry point of Restore-EspKeepAwake.ps1.
function Invoke-PDEspRestoreRun {
    param([switch]$Force)
    Write-Log "===== ESP keep-awake restore check | START ====="
    Write-PDLogTargetLine
    if (-not (Test-PDIsElevated)) {
        Write-Log "Administrator rights (or SYSTEM) are required. Nothing was changed." 'ERROR'
        return 1
    }
    $code = Invoke-PDEspRestore -Force:$Force
    Write-Log "===== ESP keep-awake restore check | END | exit code $code ====="
    return $code
}

# ---------------------------------------------------------------------------
# Restore script and scheduled task
# ---------------------------------------------------------------------------

# The functions copied into Restore-EspKeepAwake.ps1. They are this file's own functions, so the
# platform script and the restore script share one source.
function Get-PDRestoreFunctionNames {
    return @(
        'Initialize-PDEspConstants', 'Initialize-PDLog', 'Test-PDLogPathHasLink', 'Write-PDLogTargetLine', 'Write-Log',
        'Test-PDIsElevated', 'Get-PDUtcNow', 'Test-PDGuid',
        'ConvertTo-PDInt64OrNull', 'ConvertTo-PDRecordNumberOrNull', 'ConvertTo-PDIsoUtc', 'ConvertTo-PDUtcDate', 'Test-PDRealUserName',
        'Invoke-PDPowerCfg', 'Get-PDFirstSyncInfo', 'Get-PDInteractiveUserName', 'Test-PDTaskNotFoundError',
        'Get-PDRestoreTaskLookup', 'Get-PDRestoreTaskState', 'Get-PDRestoreTask', 'Unregister-PDRestoreTask',
        'Remove-PDRestoreTaskConfirmed', 'Test-PDAccountSetupFinished', 'Get-PDActiveSchemeGuid',
        'Get-PDSchemeList', 'Resolve-PDRestoreTarget', 'Set-PDActiveSchemeVerified',
        'Get-PDFileSystemInfo', 'Remove-PDPathNoFollow', 'Test-PDStrictFileSystemSecurity',
        'Get-PDPathSecurity', 'Test-PDWorkFolderSecure', 'Test-PDWorkFileSecure', 'Remove-PDWorkFolder', 'Get-PDStatePath', 'ConvertTo-PDEspState',
        'Read-PDEspState', 'Write-PDEspState', 'Test-PDDeviceClean', 'Invoke-PDEspBestEffortCleanup',
        'Remove-PDEspArtifacts', 'Restore-PDEspPowerPlan', 'Invoke-PDEspRestore', 'Invoke-PDEspRestoreRun',
        'Get-PDPowerPolicySnapshot', 'Get-PDPowerEventRecords', 'ConvertTo-PDLogText', 'Format-PDLocalTime',
        'ConvertTo-PDPolicyNumber', 'Get-PDPowerPolicyFindings', 'Get-PDPowerPolicyFingerprint',
        'Get-PDPowerPolicyResult', 'Get-PDPowerPolicySourceText', 'Format-PDPowerPolicyFinding',
        'Write-PDPowerPolicyReport', 'Format-PDPowerPolicyChange', 'ConvertTo-PDPowerEvent',
        'Get-PDSystemLogRecordRange', 'Get-PDPowerEventsAfter', 'Invoke-PDSleepCheck', 'Invoke-PDEspDiagnostics',
        'Write-PDKeepAwakeSummary', 'Invoke-PDWithTimeout', 'Get-PDEspProgressRecords', 'ConvertTo-PDEspProgressRecord', 'Get-PDEspSetupClassification',
        'Get-PDEspSetupResult', 'Get-PDHoldStart'
    )
}

function Get-PDRestoreScriptText {
    $nl = "`r`n"
    # The same working directory as this script, for the same log folder. Only a plain local path is
    # baked in (anything else means console only), as an escaped single-quoted literal.
    $workingDirectory = [string]$script:PDWorkingDirectory
    if ($workingDirectory -cnotmatch $script:PDWorkingDirectoryPattern) { $workingDirectory = '' }
    $workingDirectoryLiteral = "'" + [System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($workingDirectory) + "'"
    $lines = @(
        '# Restore-EspKeepAwake.ps1 - written by the PowerDeploy ESP keep-awake Intune Platform Script.'
        '# Run every 10 minutes and at startup by the scheduled task \PowerDeploy\ESP Keep-Awake Restore (SYSTEM).'
        '# Puts the original power plan back after Autopilot account setup, then removes itself. Do not edit.'
        '# -Force restores now.'
        ''
        'param([switch]$Force)'
        ''
        'Set-StrictMode -Off'
        '$ErrorActionPreference = ''Continue'''
        ''
        '# PowerDeploy working directory: the log goes to <it>\Logs\Config_Logs (one file per day).'
        ('$PDWorkingDirectory = ' + $workingDirectoryLiteral)
        ''
    )
    foreach ($name in (Get-PDRestoreFunctionNames)) {
        $command = Get-Command -Name $name -CommandType Function -ErrorAction Stop
        $lines += ("function $name {" + $command.ScriptBlock.ToString() + "}")
        $lines += ''
    }
    $lines += 'Initialize-PDEspConstants'
    $lines += 'Initialize-PDLog -Mode Restore'
    $lines += '$PDRestoreExitCode = Invoke-PDEspRestoreRun -Force:$Force'
    $lines += 'exit $PDRestoreExitCode'
    $text = ($lines -join $nl) + $nl
    # One line-ending style whatever the source used.
    return ($text -replace "`r?`n", $nl)
}

function Get-PDRestoreTaskArguments {
    $scriptPath = Join-Path $script:PDWorkFolder $script:PDRestoreScriptName
    return ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $scriptPath + '"')
}

# The task definition (not registered). The repeating trigger has NO RepetitionDuration: on
# Windows 10/11 that is "indefinitely". [TimeSpan]::MaxValue would become P99999999DT23H59M59S,
# which Register-ScheduledTask rejects on some builds, so it is never used.
function New-PDRestoreTaskDefinition {
    param([datetime]$StartAt = (Get-Date).AddMinutes(1))
    $action = New-ScheduledTaskAction -Execute $script:PDPowerShellPath -Argument (Get-PDRestoreTaskArguments)
    $atStartup = New-ScheduledTaskTrigger -AtStartup
    $repeating = New-ScheduledTaskTrigger -Once -At $StartAt -RepetitionInterval (New-TimeSpan -Minutes 10)
    if (-not [string]::IsNullOrEmpty([string]$repeating.Repetition.Duration)) { $repeating.Repetition.Duration = $null }
    if (([string]$repeating.Repetition.Interval -cne 'PT10M') -or (-not [string]::IsNullOrEmpty([string]$repeating.Repetition.Duration))) {
        throw "The repeating trigger could not be built as every 10 minutes with no end."
    }
    $principal = New-ScheduledTaskPrincipal -UserId $script:PDSidSystem -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -MultipleInstances IgnoreNew
    return (New-ScheduledTask -Action $action -Principal $principal -Trigger @($atStartup, $repeating) -Settings $settings -Description 'PowerDeploy: puts the original power plan back after Windows Autopilot account setup, then removes itself.')
}

# The task (built or registered) runs the restore script as SYSTEM at startup and every 10 minutes.
function Test-PDRestoreTaskShape {
    param([AllowNull()][object]$Task)
    if ($null -eq $Task) { return $false }
    $actions = @($Task.Actions)
    if ($actions.Count -ne 1) { return $false }
    if ([string]$actions[0].Execute -ne $script:PDPowerShellPath) { return $false }
    if ([string]$actions[0].Arguments -cne (Get-PDRestoreTaskArguments)) { return $false }

    $hasStartup = $false
    $hasRepeat = $false
    foreach ($trigger in @($Task.Triggers)) {
        $class = [string]$trigger.CimClass.CimClassName
        if ($class -eq 'MSFT_TaskBootTrigger') { $hasStartup = $true }
        if (($class -eq 'MSFT_TaskTimeTrigger') -and ([string]$trigger.Repetition.Interval -ceq 'PT10M') -and [string]::IsNullOrEmpty([string]$trigger.Repetition.Duration)) { $hasRepeat = $true }
    }
    if (-not ($hasStartup -and $hasRepeat)) { return $false }

    $userId = [string]$Task.Principal.UserId
    if (@('SYSTEM', 'S-1-5-18', 'NT AUTHORITY\SYSTEM') -notcontains $userId) { return $false }
    if ([string]$Task.Principal.RunLevel -ne 'Highest') { return $false }
    return $true
}

# ---------------------------------------------------------------------------
# Apply, remove, rollback
# ---------------------------------------------------------------------------

# Undoes this run: original plan active again, temporary plan deleted, task removed, folder removed.
function Undo-PDEspApply {
    param([AllowNull()][string]$OriginalGuid)
    Write-Log "Undoing the changes made by this run." 'WARNING'
    $temp = $script:PDTempSchemeGuid
    $active = Get-PDActiveSchemeGuid
    $list = Get-PDSchemeList
    if ($active -eq $temp) {
        $target = Resolve-PDRestoreTarget -PreferredGuid $OriginalGuid -SchemeList $list
        if ($target -and (Set-PDActiveSchemeVerified -Guid $target)) {
            Write-Log "   Plan $target is active again."
            $active = $target
        } else {
            Write-Log "   The original plan could not be activated again." 'ERROR'
        }
    }
    if ((@($list) -contains $temp) -and ($active -ne $temp)) {
        $r = Invoke-PDPowerCfg -Arguments @('/delete', $temp)
        if ($r.ExitCode -eq 0) { Write-Log "   Deleted the temporary plan." } else { Write-Log "   The temporary plan could not be deleted (exit code $($r.ExitCode))." 'ERROR' }
    }
    # The folder (restore script and state.json) stays unless the task is confirmed gone: a task
    # that survives the undo can then still run the restore script and finish the job.
    if (Remove-PDRestoreTaskConfirmed) {
        try {
            if ($null -ne (Get-PDFileSystemInfo -Path $script:PDWorkFolder)) {
                Remove-PDWorkFolder
                Write-Log "   Removed the work folder."
            }
        } catch {
            Write-Log "   The work folder could not be removed ($($_.Exception.GetType().Name)): $($_.Exception.Message)" 'ERROR'
        }
    }
}

function Invoke-PDEspApply {
    param([switch]$Force)

    $temp = $script:PDTempSchemeGuid

    Write-Log "---------------------------------"
    Write-Log "STEP 1: Autopilot account setup check"
    Write-Log "---------------------------------"
    $setup = Get-PDEspSetupState -FirstSync @(Get-PDFirstSyncInfo)
    $forced = $false
    if ($Force) {
        if ($setup.State -eq 'InProgress') {
            Write-Log "-Force: not needed, the device is in Autopilot account setup. $($setup.Reason)"
        } else {
            $forced = $true
            Write-Log "-Force: applying although the device is not in Autopilot account setup ($($setup.Reason)). FORCED MODE: the account setup record is ignored; keep-awake ends $($script:PDKeepAwakeHours) hour(s) after the first signed-in user is seen, after $($script:PDMaxDays) day(s), or with -Remove." 'WARNING'
        }
    } else {
        if ($setup.State -ne 'InProgress') {
            Write-Log "$($setup.Reason) Nothing was changed." 'SUCCESS'
            return 0
        }
        Write-Log $setup.Reason
    }

    Write-Log "---------------------------------"
    Write-Log "STEP 2: Current power plan"
    Write-Log "---------------------------------"
    $active = Get-PDActiveSchemeGuid
    if (-not $active) {
        Write-Log "The active plan could not be read (powercfg /getactivescheme). Nothing was changed." 'ERROR'
        return 1
    }
    Write-Log "Active plan: $active"

    # Read only, for the log: a power policy overrides single settings of whatever plan is active.
    $policyFingerprint = 'unreadable'
    try {
        $policy = Get-PDPowerPolicyResult
        $policyFingerprint = [string]$policy.Fingerprint
        $null = Write-PDPowerPolicyReport -Result $policy
        $null = Write-PDInactivityLockLine -Result $policy
    } catch {
        Write-Log "The power policy check failed ($($_.Exception.GetType().Name))." 'WARNING'
    }

    $taskState = Get-PDRestoreTaskState
    if (($active -eq $temp) -and ($null -ne (Get-PDFileSystemInfo -Path (Get-PDStatePath))) -and ($taskState -eq 'Present')) {
        Write-Log "Keep-awake is already active on this device (temporary plan active, state file and restore task present). Nothing was changed." 'SUCCESS'
        return 0
    }

    # The work folder is rebuilt below, and it is never removed while a restore task may exist.
    if ($taskState -eq 'Unknown') {
        Write-Log "The restore task could not be looked up. Nothing was changed; the next run retries." 'ERROR'
        return 1
    }
    if ($taskState -eq 'Present') {
        Write-Log "A restore task from an earlier run exists; removing it before the work folder is rebuilt."
        if (-not (Remove-PDRestoreTaskConfirmed)) {
            Write-Log "Nothing else was changed." 'ERROR'
            return 1
        }
    }

    $list = Get-PDSchemeList
    if ($null -eq $list) {
        Write-Log "The plan list could not be read (powercfg /list). Nothing was changed." 'ERROR'
        return 1
    }

    if ($active -eq $temp) {
        $preferred = $null
        if (Test-PDWorkFolderSecure) {
            $previous = Read-PDEspState
            if ($null -ne $previous) { $preferred = $previous.OriginalSchemeGuid }
        }
        $original = Resolve-PDRestoreTarget -PreferredGuid $preferred -SchemeList $list
        if (-not $original) {
            Write-Log "The temporary plan is active and no other plan exists to restore later. Nothing was changed." 'ERROR'
            return 1
        }
        Write-Log "The temporary plan is already active from an earlier, incomplete run. Plan to restore later: $original" 'WARNING'
    } else {
        $original = $active
    }

    $appliedUtc = Get-PDUtcNow
    # Read only, for the log: the newest System log record now; sleep counting starts after it.
    # Unreadable: left absent, and the first restore check starts by time from AppliedUtc.
    $lastRecordId = $null
    $lastOldestRecordId = $null
    try {
        $range = Get-PDSystemLogRecordRange
        $lastRecordId = 0
        if ($null -ne $range.Newest) { $lastRecordId = [long]$range.Newest }
        if ($null -ne $range.Oldest) { $lastOldestRecordId = [long]$range.Oldest }
    } catch {
        $lastRecordId = $null
        $lastOldestRecordId = $null
    }
    $state = [pscustomobject]@{
        OriginalSchemeGuid = $original
        TempSchemeGuid     = $temp
        AppliedUtc         = $appliedUtc
        FirstUserSeenUtc   = $null
        KeepAwakeHours     = [int]$script:PDKeepAwakeHours
        MaxDays            = [int]$script:PDMaxDays
        DeployMode         = $script:PDDeployModeSafe
        SourceCommit       = $script:PDSourceCommitSafe
        Forced             = $forced
        LastCheckUtc       = $appliedUtc
        SleepCount         = 0
        FirstSleepUtc      = $null
        PolicyFingerprint  = $policyFingerprint
        SleepCheckGap      = $false
        LastRecordId       = $lastRecordId
        LastOldestRecordId = $lastOldestRecordId
    }

    try {
        Write-Log "---------------------------------"
        Write-Log "STEP 3: Work folder (SYSTEM + Administrators only), restore script, state.json"
        Write-Log "---------------------------------"
        if (-not (Initialize-PDSecureWorkFolder)) { throw "The work folder could not be created and locked to SYSTEM + Administrators." }

        $restoreText = Get-PDRestoreScriptText
        $parseErrors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseInput($restoreText, [ref]$null, [ref]$parseErrors)
        if (@($parseErrors).Count -gt 0) { throw "The restore script text does not parse ($(@($parseErrors).Count) error(s))." }
        $restorePath = Join-Path $script:PDWorkFolder $script:PDRestoreScriptName
        [System.IO.File]::WriteAllText($restorePath, $restoreText, (New-Object System.Text.UTF8Encoding($true)))
        if (-not (Write-PDEspState -State $state)) { throw "state.json could not be written." }
        foreach ($file in @($restorePath, (Get-PDStatePath))) {
            if (-not (Test-PDWorkFileSecure -Path $file)) { throw "$file does not carry the SYSTEM + Administrators ACL only." }
        }
        Write-Log "Wrote $($script:PDRestoreScriptName) and $($script:PDStateFileName) (ACL checked)."

        Write-Log "---------------------------------"
        Write-Log "STEP 4: Temporary power plan"
        Write-Log "---------------------------------"
        if (-not (Set-PDKeepAwakeScheme -OriginalGuid $original -ActiveGuid $active -SchemeList $list)) { throw "The temporary plan could not be set up." }

        Write-Log "---------------------------------"
        Write-Log "STEP 5: Restore task"
        Write-Log "---------------------------------"
        $definition = New-PDRestoreTaskDefinition -StartAt ((Get-Date).AddMinutes(1))
        if (-not (Register-PDRestoreTask -Task $definition)) { throw "The restore task could not be registered." }
        if (-not (Test-PDRestoreTaskShape -Task (Get-PDRestoreTask))) { throw "The registered restore task is missing or not as expected." }
        Write-Log "Registered the task $($script:PDTaskPath)$($script:PDTaskName) (SYSTEM; at startup and every 10 minutes)."
    } catch {
        Write-Log "Keep-awake could not be applied: $($_.Exception.Message)" 'ERROR'
        Undo-PDEspApply -OriginalGuid $original
        Write-Log "SCRIPT END | Not applied; the changes of this run were undone." 'ERROR'
        return 1
    }

    Write-Log "Keep-awake applied. Display, sleep and hibernate timeouts are off (AC and battery) until account setup finishes, $($state.KeepAwakeHours) hour(s) after the first user sign-in, or $($state.MaxDays) day(s) at most; then plan $original is restored." 'SUCCESS'
    return 0
}

function Invoke-PDEspRemove {
    Write-Log "-Remove: restoring the original plan and cleaning up now."
    $restorePath = Join-Path $script:PDWorkFolder $script:PDRestoreScriptName
    if ((Test-PDWorkFolderSecure) -and ($null -ne (Get-PDFileSystemInfo -Path $restorePath))) {
        $null = Invoke-PDEspRestore -Force
    } else {
        Write-Log "No correctly secured keep-awake folder with a restore script was found. Cleaning up without it."
        $null = Invoke-PDEspBestEffortCleanup
    }
    if (Test-PDDeviceClean) {
        Write-Log "SCRIPT END | Clean: no temporary plan, restore task or work folder is left." 'SUCCESS'
        return 0
    }
    Write-Log "SCRIPT END | Something is left (temporary plan, restore task or work folder). See the lines above." 'ERROR'
    return 1
}

function Invoke-PDEspKeepAwakeMain {
    param([switch]$Remove, [switch]$Force)

    $script:PDDeployModeSafe = [string]$script:PDDeployMode
    if ($script:PDDeployModeSafe -cnotmatch '^[A-Za-z0-9][A-Za-z0-9-]{0,63}\z') { $script:PDDeployModeSafe = 'unknown' }
    $script:PDSourceCommitSafe = [string]$script:PDSourceCommit
    if ($script:PDSourceCommitSafe -cnotmatch '^[A-Za-z0-9._-]{1,80}\z') { $script:PDSourceCommitSafe = 'unknown' }

    $isSystem = $false
    try { $isSystem = [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem } catch { $isSystem = $false }
    $context = 'an administrator account'
    if ($isSystem) { $context = 'SYSTEM' }
    $mode = 'apply'
    if ($Remove) { $mode = 'remove' } elseif ($Force) { $mode = 'apply (-Force)' }

    Write-Log ""
    Write-Log "===== PowerDeploy ESP keep-awake | START | $mode ====="
    Write-Log "Deploy mode: $($script:PDDeployModeSafe) | Source commit: $($script:PDSourceCommitSafe) | Run as: $context | 64-bit process: $([Environment]::Is64BitProcess)"
    Write-PDLogTargetLine

    if ($script:PDStamped -ne $true) {
        Write-Log "This is the unstamped template: running with the default limits." 'WARNING'
    }

    $hours = ConvertTo-PDInt64OrNull $script:PDKeepAwakeHours
    $days = ConvertTo-PDInt64OrNull $script:PDMaxDays
    if (($null -eq $hours) -or ($hours -lt 1) -or ($hours -gt 168) -or ($null -eq $days) -or ($days -lt 1) -or ($days -gt 365)) {
        Write-Log "SCRIPT END | The stamped limits are out of range (hours 1-168, days 1-365). Nothing was changed." 'ERROR'
        return 1
    }
    $script:PDKeepAwakeHours = [int]$hours
    $script:PDMaxDays = [int]$days
    Write-Log "Limits: $($script:PDKeepAwakeHours) hour(s) after the first user sign-in, $($script:PDMaxDays) day(s) at most."

    if (-not (Test-PDIsElevated)) {
        Write-Log "SCRIPT END | Administrator rights (or SYSTEM) are required. Run from an elevated Windows PowerShell. Nothing was changed." 'ERROR'
        return 1
    }

    if ($Remove) { return (Invoke-PDEspRemove) }

    $code = Invoke-PDEspApply -Force:$Force
    Write-Log "===== PowerDeploy ESP keep-awake | END | exit code $code ====="
    return $code
}

##########
## Main ##
##########

Initialize-PDEspConstants
Initialize-PDLog -Mode PlatformScript
$PDExitCode = Invoke-PDEspKeepAwakeMain -Remove:$Remove -Force:$Force
# Fail-safe: only a single integer is a valid result.
if ($PDExitCode -isnot [int]) { $PDExitCode = 1 }
Exit $PDExitCode
