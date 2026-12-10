<#

.SYNOPSIS
    Offline tests for Installers\General_WinGet_Installer.ps1: one WinGet source chosen by AppID shape
    (winget for dotted IDs, msstore for Microsoft Store product IDs), AppID checked against a strict pattern,
    no Version for Store IDs, and the "winget list" detection running through Invoke-PDWinGetProcess.

.DESCRIPTION
    Same dependency-free harness as Tests\TestWinGet.Tests.ps1 and Tests\DetectionWinGetList.Tests.ps1.

    Whole-script cases copy the installer and the real Invoke-PDWinGetProcess.ps1 into a temp "Installers"
    folder next to a stand-in Install-WinGet.ps1 that returns the path of a .cmd stand-in for winget.exe. The
    stand-in records every call's arguments and "installs" by writing a marker file that its "list" then
    reports. WinGet-Detect cases load the function from the installer through the AST. Nothing here runs the
    real WinGet.

        powershell -NoProfile -ExecutionPolicy Bypass -File Tests\WinGetInstallerSource.Tests.ps1
        pwsh       -NoProfile -ExecutionPolicy Bypass -File Tests\WinGetInstallerSource.Tests.ps1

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

function Assert-NotLike {
    param([string]$Pattern, [object]$Actual, [string]$Message)
    if (([string]$Actual) -like $Pattern) { throw "Expected '$Pattern' NOT to match '$Actual'. $Message" }
}

# ---------------------------------------------------------------------------
# Code under test
# ---------------------------------------------------------------------------

$repoRoot = Split-Path $PSScriptRoot -Parent
$script:InstallerPath = Join-Path $repoRoot 'Installers\General_WinGet_Installer.ps1'
$script:HelperPath    = Join-Path $repoRoot 'Installers\Invoke-PDWinGetProcess.ps1'
$script:TemplatePath  = Join-Path $repoRoot 'Templates\Detection-Script-Application_TEMPLATE.ps1'
foreach ($required in @($script:InstallerPath, $script:HelperPath, $script:TemplatePath)) {
    if (-not (Test-Path -LiteralPath $required)) { Write-Host "FATAL: $required not found"; exit 2 }
}

function Get-FunctionAst {
    param([string]$Path, [string]$Name)
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$parseErrors)
    $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }, $true)
    if (-not $fn) { throw "Function $Name not found in $Path" }
    return $fn
}

$script:InstallerText = [System.IO.File]::ReadAllText($script:InstallerPath)
$script:DetectText    = (Get-FunctionAst -Path $script:InstallerPath -Name 'WinGet-Detect').Extent.Text

# Engine running these tests; whole-script cases run the installer with the same engine
$script:EngineExe = (Get-Process -Id $PID).Path

$script:TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('PowerDeploy-WinGetInstallerSourceTests-' + [guid]::NewGuid().ToString('N'))
$script:StandInDir = Join-Path $script:TempRoot "Win Get's stand-ins"
New-Item -ItemType Directory -Path $script:StandInDir -Force | Out-Null

Write-Host "================================================================"
Write-Host " WinGet installer source tests"
Write-Host " Engine  : PowerShell $($PSVersionTable.PSVersion)"
Write-Host " Temp    : $script:TempRoot"
Write-Host "================================================================"
Write-Host ""

# ---------------------------------------------------------------------------
# Stand-ins
# ---------------------------------------------------------------------------

function New-StandIn {
    param([string]$Dir, [string]$Name, [string]$Text)
    $path = Join-Path $Dir $Name
    [System.IO.File]::WriteAllText($path, $Text, [System.Text.Encoding]::ASCII)
    return $path
}

$script:ArgsFile   = Join-Path $script:TempRoot 'args.txt'
$script:MarkerFile = Join-Path $script:TempRoot 'installed.txt'
$script:InstallCalledFile = Join-Path $script:TempRoot 'install-winget-called.txt'

# winget.exe stand-in: records each call; "install" writes the marker; "list" finds the package once the marker exists
$script:WinGetCmd = New-StandIn $script:StandInDir 'winget.cmd' (@"
@echo off
echo %*>> "$script:ArgsFile"
if "%1"=="install" (
  echo installed> "$script:MarkerFile"
  echo Successfully installed
  exit /b 0
)
if "%1"=="show" (
  echo Found Test App [%3]
  exit /b 0
)
if "%1"=="list" (
  if exist "$script:MarkerFile" (
    echo Name     Id    Version Source
    echo Test App %3 12.1.0
    exit /b 0
  )
  echo No installed package found matching input criteria.
  exit /b -1978335212
)
exit /b 0
"@)

# "winget list" stand-ins for the WinGet-Detect cases
$script:ListFoundCmd = New-StandIn $script:StandInDir 'list-found.cmd' (@"
@echo off
echo %*> "$script:ArgsFile"
echo Name      Id                  Version Source
echo ---------------------------------------------
echo Flameshot Flameshot.Flameshot 12.1.0  winget
exit /b 0
"@)

$script:ListNotFoundCmd = New-StandIn $script:StandInDir 'list-notfound.cmd' (@"
@echo off
echo %*> "$script:ArgsFile"
echo No installed package found matching input criteria.
exit /b -1978335212
"@)

$script:ListHangCmd = New-StandIn $script:StandInDir 'list-hang.cmd' (@"
@echo off
echo %*> "$script:ArgsFile"
ping -n 120 127.0.0.1 > nul
exit /b 0
"@)

# A repo copy: Installers\ with the installer, the real helper (unless -NoHelper) and an Install-WinGet stand-in
function New-RepoCopy {
    param([string]$Name, [switch]$NoHelper)
    $root = Join-Path $script:TempRoot $Name
    $inst = Join-Path $root 'Installers'
    New-Item -ItemType Directory -Path $inst -Force | Out-Null
    Copy-Item -LiteralPath $script:InstallerPath -Destination (Join-Path $inst 'General_WinGet_Installer.ps1')
    if (-not $NoHelper) { Copy-Item -LiteralPath $script:HelperPath -Destination (Join-Path $inst 'Invoke-PDWinGetProcess.ps1') }
    $null = New-StandIn $inst 'Install-WinGet.ps1' (@"
param([string]`$WorkingDirectory, [Boolean]`$ReturnWinGetPath = `$False)
Set-Content -LiteralPath '$($script:InstallCalledFile.Replace("'", "''"))' -Value 'called'
Write-Output 'some earlier output'
Return '$($script:WinGetCmd.Replace("'", "''"))'
"@)
    return $root
}

$script:Repo         = New-RepoCopy 'repo'
$script:RepoNoHelper = New-RepoCopy 'repo-no-helper' -NoHelper

function Reset-Recordings {
    foreach ($f in @($script:ArgsFile, $script:MarkerFile, $script:InstallCalledFile)) {
        if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force }
    }
}

# Runs the installer copy in a child process. Returns exit code, console output and the winget calls seen.
function Invoke-Installer {
    param([string]$AppID, [string]$Version, [string]$RepoRoot = $script:Repo)
    Reset-Recordings
    $script = Join-Path $RepoRoot 'Installers\General_WinGet_Installer.ps1'
    $work = Join-Path $RepoRoot 'work'
    $argList = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $script, '-AppName', 'Test App', '-AppID', $AppID, '-WorkingDirectory', $work)
    if ($Version) { $argList += @('-Version', $Version) }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $out = & $script:EngineExe @argList 2>&1 | Out-String
    $code = $LASTEXITCODE
    $calls = @()
    if (Test-Path -LiteralPath $script:ArgsFile) { $calls = @(Get-Content -LiteralPath $script:ArgsFile | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
    return [pscustomobject]@{
        ExitCode      = $code
        Output        = $out
        Calls         = $calls
        InstallCalled = (Test-Path -LiteralPath $script:InstallCalledFile)
        ElapsedSec    = $sw.Elapsed.TotalSeconds
    }
}

# Runs WinGet-Detect (loaded through the AST) with the real helper in a fresh scope
function Invoke-Detect {
    param([string]$ID, [string]$WinGetPath, [string]$Source = 'winget', [int]$TimeoutSec = 300, [object]$Version = $null)
    Reset-Recordings
    $state = @{ Log = New-Object System.Collections.Generic.List[string] }
    $sb = {
        param($detectText, $helperPath, $state, $id, $wingetPath, $source, $timeoutSec, $versionValue)
        function Write-Log { param([string]$Message, [string]$Level = 'INFO') $state.Log.Add("[$Level] $Message") }
        . $helperPath
        $WinGet = $wingetPath
        $WinGetSource = $source
        $WinGetListTimeoutSec = $timeoutSec
        $Version = $versionValue
        . ([scriptblock]::Create($detectText))
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $out = @(WinGet-Detect $id)
        return @{ Output = $out; ElapsedSec = $sw.Elapsed.TotalSeconds }
    }
    $r = & $sb $script:DetectText $script:HelperPath $state $ID $WinGetPath $Source $TimeoutSec $Version
    $wingetArgs = $null
    if (Test-Path -LiteralPath $script:ArgsFile) { $wingetArgs = (Get-Content -LiteralPath $script:ArgsFile -Raw).Trim() }
    return [pscustomobject]@{
        Output     = $r.Output
        ElapsedSec = $r.ElapsedSec
        Log        = ($state.Log -join "`n")
        WinGetArgs = $wingetArgs
    }
}

# ---------------------------------------------------------------------------
# Cases: file shape
# ---------------------------------------------------------------------------

Add-TestCase 'S01' 'No literal "--source winget" and no direct "& $winget list" left in the installer' {
    Assert-True ($script:InstallerText -notmatch '--source winget') 'no hard-coded winget source'
    Assert-True ($script:InstallerText -notmatch '(?i)&\s*\$winget\s+list') 'no direct winget list call'
    Assert-Equal 5 ([regex]::Matches($script:InstallerText, '--source \$WinGetSource').Count) 'two show calls, two install strings and the list call use $WinGetSource'
    $call = [regex]::Match($script:DetectText, '(?m)^.*Invoke-PDWinGetProcess\s.*$').Value
    Assert-Equal '    $List = Invoke-PDWinGetProcess -WinGetPath $WinGet -Arguments "list --id $ID --exact --disable-interactivity --accept-source-agreements --source $WinGetSource" -TimeoutSec $WinGetListTimeoutSec' $call.TrimEnd() 'list call in WinGet-Detect'
}

Add-TestCase 'S02' 'Script-level settings, helper dot-sourced at script scope, helper defined once, pattern matches the template' {
    Assert-Equal 1 ([regex]::Matches($script:InstallerText, '(?m)^\$WinGetListTimeoutSec = 300\r?$').Count) 'list limit 300, set once'
    Assert-Like "*`$InvokePDWinGetProcessScript = Join-Path `$PSScriptRoot 'Invoke-PDWinGetProcess.ps1'*" $script:InstallerText 'helper path built from the script folder'
    Assert-True ($script:InstallerText -match '(?s)\.\s+\$InvokePDWinGetProcessScript\s*\}\s*catch\s*\{[^}]*"ERROR"[^}]*Exit 1') 'a missing helper logs an ERROR and exits 1'
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:InstallerPath, [ref]$null, [ref]$null)
    $dot = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.InvocationOperator -eq 'Dot' -and $n.Extent.Text -like '*InvokePDWinGetProcessScript*' }, $true)
    Assert-True ($null -ne $dot) 'dot-source found'
    $p = $dot.Parent
    while ($p -and -not ($p -is [System.Management.Automation.Language.FunctionDefinitionAst])) { $p = $p.Parent }
    Assert-True ($null -eq $p) 'dot-source is not inside a function'
    Assert-True ($script:InstallerText -notmatch '(?mi)^\s*function Invoke-PDWinGetProcess\b') 'installer carries no copy of the helper'
    $definers = @(Get-ChildItem -LiteralPath (Join-Path $repoRoot 'Installers'), (Join-Path $repoRoot 'Templates') -Filter '*.ps1' -File |
        Where-Object { [System.IO.File]::ReadAllText($_.FullName) -match '(?mi)^\s*function Invoke-PDWinGetProcess\b' })
    Assert-Equal 1 $definers.Count 'helper defined once in Installers+Templates'
    $templatePattern = [regex]::Match([System.IO.File]::ReadAllText($script:TemplatePath), "(?m)^\`$WinGetAppIdPattern = '([^']+)'\r?$").Groups[1].Value
    $installerPattern = [regex]::Match($script:InstallerText, "(?m)^\`$WinGetAppIdPattern = '([^']+)'\r?$").Groups[1].Value
    Assert-True ($installerPattern -ne '') 'installer defines $WinGetAppIdPattern'
    Assert-Equal $templatePattern $installerPattern 'same AppID pattern as the detection template'
}

Add-TestCase 'S03' 'Every WinGet-Detect call passes $AppID or (inside WinGet-WaitForInstall) $ID, which callers set to $AppID' {
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:InstallerPath, [ref]$null, [ref]$null)
    $calls = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'WinGet-Detect' }, $true))
    Assert-True ($calls.Count -ge 5) "calls found ($($calls.Count))"
    foreach ($c in $calls) {
        $arg = $c.CommandElements[1].Extent.Text
        Assert-True ($arg -eq '$AppID' -or $arg -eq '$ID') "WinGet-Detect argument '$arg'"
    }
    $waits = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'WinGet-WaitForInstall' }, $true))
    foreach ($w in $waits) { Assert-Like '*-ID $AppID*' $w.Extent.Text 'WinGet-WaitForInstall gets $AppID' }
}

# ---------------------------------------------------------------------------
# Cases: whole script with stand-ins
# ---------------------------------------------------------------------------

Add-TestCase 'I01' 'Dotted ID: list, show and install all use --source winget; installs and exits 0' {
    $r = Invoke-Installer -AppID 'Flameshot.Flameshot'
    Assert-Equal 0 $r.ExitCode "exit code (output: $($r.Output))"
    Assert-Like '*WinGet source: winget*' $r.Output 'source logged'
    Assert-Equal 'show --id Flameshot.Flameshot --exact --disable-interactivity --accept-source-agreements --source winget' $r.Calls[0] 'show'
    Assert-Equal 'list --id Flameshot.Flameshot --exact --disable-interactivity --accept-source-agreements --source winget' $r.Calls[1] 'pre-install list'
    Assert-Equal 'install --id Flameshot.Flameshot -e --silent --accept-package-agreements --accept-source-agreements --disable-interactivity --source winget --verbose-logs' $r.Calls[2] 'install'
    Assert-Equal 'list --id Flameshot.Flameshot --exact --disable-interactivity --accept-source-agreements --source winget' $r.Calls[-1] 'post-install list'
    foreach ($c in $r.Calls) { Assert-NotLike '*msstore*' $c 'no msstore call' }
}

Add-TestCase 'I02' 'Dotless Microsoft Store ID: list, show and install all use --source msstore; installs and exits 0' {
    $r = Invoke-Installer -AppID '9WZDNCRFJ3PZ'
    Assert-Equal 0 $r.ExitCode "exit code (output: $($r.Output))"
    Assert-Like '*WinGet source: msstore*' $r.Output 'source logged'
    Assert-Equal 'show --id 9WZDNCRFJ3PZ --exact --disable-interactivity --accept-source-agreements --source msstore' $r.Calls[0] 'show'
    Assert-Equal 'list --id 9WZDNCRFJ3PZ --exact --disable-interactivity --accept-source-agreements --source msstore' $r.Calls[1] 'pre-install list'
    Assert-Equal 'install --id 9WZDNCRFJ3PZ -e --silent --accept-package-agreements --accept-source-agreements --disable-interactivity --source msstore --verbose-logs' $r.Calls[2] 'install'
    foreach ($c in $r.Calls) { Assert-Like '*--source msstore*' $c 'every call uses msstore' }
}

Add-TestCase 'I03' 'Dotted ID with Version: show and install carry the version and --source winget' {
    $r = Invoke-Installer -AppID 'Flameshot.Flameshot' -Version '12.1.0'
    Assert-Equal 0 $r.ExitCode "exit code (output: $($r.Output))"
    Assert-Equal 'show --id Flameshot.Flameshot --version 12.1.0 --exact --disable-interactivity --accept-source-agreements --source winget' $r.Calls[0] 'show'
    Assert-Equal 'install --id Flameshot.Flameshot --version 12.1.0 -e --silent --accept-package-agreements --accept-source-agreements --disable-interactivity --source winget --verbose-logs' $r.Calls[2] 'install'
}

Add-TestCase 'I04' 'Dotless ID with Version: ERROR and exit 1 before Install-WinGet, show or install' {
    $r = Invoke-Installer -AppID '9PMMSR1CGPWG' -Version '1.0.0'
    Assert-Equal 1 $r.ExitCode "exit code (output: $($r.Output))"
    Assert-Like '*`[ERROR`]*Version 1.0.0 was requested for Microsoft Store product ID 9PMMSR1CGPWG*cannot be pinned to a version*' $r.Output 'ERROR logged'
    Assert-Equal 0 $r.Calls.Count 'no winget call'
    Assert-True (-not $r.InstallCalled) 'Install-WinGet not run'
}

Add-TestCase 'I05' 'Invalid AppID: ERROR and exit 1 before Install-WinGet or any winget call' {
    foreach ($id in @('Foo Bar', 'Foo.Bar;calc', 'Foo&Bar')) {
        $r = Invoke-Installer -AppID $id
        Assert-Equal 1 $r.ExitCode "exit code for '$id' (output: $($r.Output))"
        Assert-Like '*`[ERROR`]*is not a valid WinGet package ID*' $r.Output "ERROR logged for '$id'"
        Assert-Equal 0 $r.Calls.Count "no winget call for '$id'"
        Assert-True (-not $r.InstallCalled) "Install-WinGet not run for '$id'"
    }
}

Add-TestCase 'I06' 'Invoke-PDWinGetProcess.ps1 missing: ERROR and exit 1 before Install-WinGet or any winget call' {
    $r = Invoke-Installer -AppID 'Flameshot.Flameshot' -RepoRoot $script:RepoNoHelper
    Assert-Equal 1 $r.ExitCode "exit code (output: $($r.Output))"
    Assert-Like '*`[ERROR`] SCRIPT: General_WinGet_Installer.ps1 | END | Could not load *Invoke-PDWinGetProcess.ps1*' $r.Output 'ERROR logged'
    Assert-Equal 0 $r.Calls.Count 'no winget call'
    Assert-True (-not $r.InstallCalled) 'Install-WinGet not run'
}

# ---------------------------------------------------------------------------
# Cases: WinGet-Detect with the real helper
# ---------------------------------------------------------------------------

Add-TestCase 'D01' 'WinGet-Detect: found -> $true; stand-in receives the guarded arguments; output logged by the helper' {
    $r = Invoke-Detect -ID 'Flameshot.Flameshot' -WinGetPath $script:ListFoundCmd
    Assert-Equal 1 $r.Output.Count 'one return value'
    Assert-Equal $true $r.Output[0] 'detected'
    Assert-Equal 'list --id Flameshot.Flameshot --exact --disable-interactivity --accept-source-agreements --source winget' $r.WinGetArgs 'arguments seen by winget'
    Assert-Like '*WINGET: Flameshot Flameshot.Flameshot 12.1.0*' $r.Log 'helper logged the output'
}

Add-TestCase 'D02' 'WinGet-Detect: not found -> $false' {
    $r = Invoke-Detect -ID 'Flameshot.Flameshot' -WinGetPath $script:ListNotFoundCmd
    Assert-Equal 1 $r.Output.Count 'one return value'
    Assert-Equal $false $r.Output[0] 'not detected'
    Assert-Like '*Installation not detected of Flameshot.Flameshot*' $r.Log 'logged'
}

Add-TestCase 'D03' 'WinGet-Detect: msstore source is passed through' {
    $r = Invoke-Detect -ID '9WZDNCRFJ3PZ' -WinGetPath $script:ListNotFoundCmd -Source 'msstore'
    Assert-Equal 'list --id 9WZDNCRFJ3PZ --exact --disable-interactivity --accept-source-agreements --source msstore' $r.WinGetArgs 'arguments seen by winget'
}

Add-TestCase 'D04' 'WinGet-Detect: version matching kept (found + other version -> $false; same version -> $true)' {
    $r = Invoke-Detect -ID 'Flameshot.Flameshot' -WinGetPath $script:ListFoundCmd -Version '13.0.0'
    Assert-Equal $false $r.Output[0] 'other version not detected'
    $r = Invoke-Detect -ID 'Flameshot.Flameshot' -WinGetPath $script:ListFoundCmd -Version '12.1.0'
    Assert-Equal $true $r.Output[0] 'same version detected'
}

Add-TestCase 'D05' 'WinGet-Detect: a hung list is stopped at the time limit -> $false with a WARNING' {
    $r = Invoke-Detect -ID 'Flameshot.Flameshot' -WinGetPath $script:ListHangCmd -TimeoutSec 3
    Assert-Equal 1 $r.Output.Count 'one return value'
    Assert-Equal $false $r.Output[0] 'not detected'
    Assert-True ($r.ElapsedSec -lt 30) "stopped near the limit ($([int]$r.ElapsedSec)s)"
    Assert-Like '*`[WARNING`]*winget list timed out after 3s. Treating Flameshot.Flameshot as not detected.*' $r.Log 'timeout warning'
}

function New-ListStandIn {
    param([string]$Name, [string]$Line)
    New-StandIn $script:StandInDir $Name (@"
@echo off
echo %*> "$script:ArgsFile"
echo Name Id Version Source
echo $Line
exit /b 0
"@)
}

Add-TestCase 'D06' 'WinGet-Detect: ID with "+" (Microsoft.VCRedist.2015+.x64) is matched literally -> $true' {
    $cmd = New-ListStandIn 'list-vcredist.cmd' 'VC++ 2015-2022 Microsoft.VCRedist.2015+.x64 14.38 winget'
    $r = Invoke-Detect -ID 'Microsoft.VCRedist.2015+.x64' -WinGetPath $cmd
    Assert-Equal $true $r.Output[0] 'detected'
}

Add-TestCase 'D07' 'WinGet-Detect: ID Notepad++.Notepad++ does not throw and is detected' {
    $cmd = New-ListStandIn 'list-npp.cmd' 'Notepad++ Notepad++.Notepad++ 8.6 winget'
    $r = Invoke-Detect -ID 'Notepad++.Notepad++' -WinGetPath $cmd
    Assert-Equal 1 $r.Output.Count 'one return value'
    Assert-Equal $true $r.Output[0] 'detected'
}

Add-TestCase 'D08' 'WinGet-Detect: "." in the ID is literal (Foo.Bar vs FooXBar -> $false)' {
    $cmd = New-ListStandIn 'list-fooxbar.cmd' 'Foo FooXBar 1.0 winget'
    $r = Invoke-Detect -ID 'Foo.Bar' -WinGetPath $cmd
    Assert-Equal $false $r.Output[0] 'not detected'
}

Add-TestCase 'D09' 'WinGet-Detect: version with regex characters is matched literally' {
    $cmd = New-ListStandIn 'list-ver-plus.cmd' 'Foo Foo.Bar 1.2+3 winget'
    $r = Invoke-Detect -ID 'Foo.Bar' -WinGetPath $cmd -Version '1.2+3'
    Assert-Equal $true $r.Output[0] 'literal version detected'
    $cmd = New-ListStandIn 'list-ver-x.cmd' 'Foo Foo.Bar 1x2y3 winget'
    $r = Invoke-Detect -ID 'Foo.Bar' -WinGetPath $cmd -Version '1.2.3'
    Assert-Equal $false $r.Output[0] '"." is not a wildcard'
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
    }
}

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
