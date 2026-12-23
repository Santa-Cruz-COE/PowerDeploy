<#

.SYNOPSIS
    Offline tests for WinGet detection in Templates\Detection-Script-Application_TEMPLATE.ps1: the
    "winget list" call runs through Invoke-PDWinGetProcess (time limit, stdin closed, one source chosen by ID shape),
    and AppID is checked against a strict pattern before it reaches the child command line.

.DESCRIPTION
    Same dependency-free harness as Tests\TestWinGet.Tests.ps1.

    Detect--WinGetApplicationInstalled is loaded from the template through the AST. Install-WinGet.ps1 is
    replaced by a stand-in script that returns a WinGet path. Behaviour cases either stub
    Invoke-PDWinGetProcess (result logic) or load the real helper from Installers\Invoke-PDWinGetProcess.ps1
    and point it at small .cmd stand-ins for winget.exe. Nothing here runs the real WinGet.

        powershell -NoProfile -ExecutionPolicy Bypass -File Tests\DetectionWinGetList.Tests.ps1
        pwsh       -NoProfile -ExecutionPolicy Bypass -File Tests\DetectionWinGetList.Tests.ps1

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
$script:TemplatePath = Join-Path $repoRoot 'Templates\Detection-Script-Application_TEMPLATE.ps1'
$script:HelperPath   = Join-Path $repoRoot 'Installers\Invoke-PDWinGetProcess.ps1'
$script:CatalogPath  = Join-Path $repoRoot 'Templates\ApplicationData_TEMPLATE.json'
foreach ($required in @($script:TemplatePath, $script:HelperPath, $script:CatalogPath)) {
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

$script:TemplateText = [System.IO.File]::ReadAllText($script:TemplatePath)
$script:DetectText   = (Get-FunctionAst -Path $script:TemplatePath -Name 'Detect--WinGetApplicationInstalled').Extent.Text

# The production pattern, read from the template so the tests check the real value
$patternMatch = [regex]::Match($script:TemplateText, "(?m)^\`$WinGetAppIdPattern = '([^']+)'\r?$")
if (-not $patternMatch.Success) { Write-Host 'FATAL: $WinGetAppIdPattern not found at script scope in the template'; exit 2 }
$script:AppIdPattern = $patternMatch.Groups[1].Value

$script:TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('PowerDeploy-DetectionWinGetListTests-' + [guid]::NewGuid().ToString('N'))
$script:StandInDir = Join-Path $script:TempRoot "Win Get's stand-ins"
New-Item -ItemType Directory -Path $script:StandInDir -Force | Out-Null

Write-Host "================================================================"
Write-Host " Detection WinGet list tests"
Write-Host " Engine  : PowerShell $($PSVersionTable.PSVersion)"
Write-Host " Pattern : $script:AppIdPattern"
Write-Host " Temp    : $script:TempRoot"
Write-Host "================================================================"
Write-Host ""

# ---------------------------------------------------------------------------
# Stand-ins
# ---------------------------------------------------------------------------

function New-StandIn {
    param([string]$Name, [string]$Text)
    $path = Join-Path $script:StandInDir $Name
    [System.IO.File]::WriteAllText($path, $Text, [System.Text.Encoding]::ASCII)
    return $path
}

$script:ArgsFile = Join-Path $script:TempRoot 'args.txt'

# Install-WinGet.ps1 stand-in: prints a line (as the real script logs), then returns the path in WinGetPathFile
$script:WinGetPathFile = Join-Path $script:TempRoot 'winget-path.txt'
$script:InstallCalledFile = Join-Path $script:TempRoot 'install-called.txt'
$script:InstallStandIn = New-StandIn 'Install-WinGet.ps1' (@"
param([string]`$WorkingDirectory, [Boolean]`$ReturnWinGetPath = `$False)
Set-Content -LiteralPath '$($script:InstallCalledFile.Replace("'", "''"))' -Value 'called'
Write-Output 'some earlier output'
Return (Get-Content -LiteralPath '$($script:WinGetPathFile.Replace("'", "''"))' -Raw).Trim()
"@)

# A "winget list" that finds the package (ID in a different case, as WinGet may print it)
$script:ListFoundCmd = New-StandIn 'list-found.cmd' (@"
@echo off
echo %*> "$script:ArgsFile"
echo Name      Id                  Version Source
echo ---------------------------------------------
echo Flameshot flameshot.flameshot 12.1.0  winget
exit /b 0
"@)

# WinGet's "no installed package found" (0x8A150014)
$script:ListNotFoundCmd = New-StandIn 'list-notfound.cmd' (@"
@echo off
echo %*> "$script:ArgsFile"
echo No installed package found matching input criteria.
exit /b -1978335212
"@)

# Waits on a prompt: with stdin closed it reads end-of-input and goes on
$script:ListPromptCmd = New-StandIn 'list-prompt.cmd' (@"
@echo off
echo %*> "$script:ArgsFile"
set /p answer=Do you agree to all the source agreements terms? [Y] Yes  [N] No:
echo Flameshot Flameshot.Flameshot 12.1.0 winget
exit /b 0
"@)

# Never finishes on its own
$script:ListHangCmd = New-StandIn 'list-hang.cmd' (@"
@echo off
echo %*> "$script:ArgsFile"
ping -n 120 127.0.0.1 > nul
exit /b 0
"@)

function Reset-Recordings {
    foreach ($f in @($script:ArgsFile, $script:InstallCalledFile)) {
        if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force }
    }
}

# Runs Detect--WinGetApplicationInstalled in a fresh scope.
#   -Stub     : a pscustomobject the stubbed Invoke-PDWinGetProcess returns (result-logic cases)
#   -RealHelper / -WinGetPath : load the real helper and point Install-WinGet's stand-in at WinGetPath
#   -NoHelper : define no Invoke-PDWinGetProcess (helper file missing)
function Invoke-Detect {
    param(
        [string]$AppID,
        [object]$Stub,
        [switch]$RealHelper,
        [switch]$NoHelper,
        [string]$WinGetPath = 'C:\Fake Path\winget.exe',
        [int]$TimeoutSec = 300
    )
    Reset-Recordings
    [System.IO.File]::WriteAllText($script:WinGetPathFile, $WinGetPath)
    $state = @{ Log = New-Object System.Collections.Generic.List[string]; Calls = New-Object System.Collections.Generic.List[object] }

    $sb = {
        param($detectText, $helperPath, $state, $appIdValue, $stub, $realHelper, $noHelper, $installStandIn, $pattern, $timeoutSec)
        function Write-Log { param([string]$Message, [string]$Level = 'INFO') $state.Log.Add("[$Level] $Message") }
        if ($realHelper) {
            . $helperPath
        } elseif (-not $noHelper) {
            function Invoke-PDWinGetProcess {
                param([string]$WinGetPath, [string]$Arguments, [int]$TimeoutSec)
                $state.Calls.Add([pscustomobject]@{ WinGetPath = $WinGetPath; Arguments = $Arguments; TimeoutSec = $TimeoutSec })
                return $stub
            }
        }
        $AppID = $appIdValue
        $ThisFileName = 'Detection-Script-Application_TEMPLATE.ps1'
        $WorkingDirectory = 'C:\Fake Working Dir'
        $InstallWinGetScript = $installStandIn
        $InvokePDWinGetProcessScript = 'C:\Fake\Installers\Invoke-PDWinGetProcess.ps1'
        $InvokePDWinGetProcessLoadError = 'file not found'
        $WinGetAppIdPattern = $pattern
        $WinGetListTimeoutSec = $timeoutSec
        . ([scriptblock]::Create($detectText))
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $out = @(Detect--WinGetApplicationInstalled)
        return @{ Output = $out; ElapsedSec = $sw.Elapsed.TotalSeconds }
    }
    $r = & $sb $script:DetectText $script:HelperPath $state $AppID $Stub ([bool]$RealHelper) ([bool]$NoHelper) $script:InstallStandIn $script:AppIdPattern $TimeoutSec
    $wingetArgs = $null
    if (Test-Path -LiteralPath $script:ArgsFile) { $wingetArgs = (Get-Content -LiteralPath $script:ArgsFile -Raw).Trim() }
    return [pscustomobject]@{
        Output        = $r.Output
        ElapsedSec    = $r.ElapsedSec
        Log           = ($state.Log -join "`n")
        Calls         = $state.Calls.ToArray()
        InstallCalled = (Test-Path -LiteralPath $script:InstallCalledFile)
        WinGetArgs    = $wingetArgs
    }
}

function New-Result {
    param([object]$ExitCode, [bool]$TimedOut = $false, [string]$Output = '')
    return [pscustomobject]@{ ExitCode = $ExitCode; TimedOut = $TimedOut; Output = $Output; Lines = @($Output -split "`n"); ElapsedSec = 1.0 }
}

# ---------------------------------------------------------------------------
# Cases: file shape
# ---------------------------------------------------------------------------

Add-TestCase 'D01' 'No direct "& $Winget list" left; the list call goes through Invoke-PDWinGetProcess with all guard flags' {
    Assert-True ($script:TemplateText -notmatch '(?i)&\s*\$winget\s+list') 'no direct winget list call in the template'
    $call = [regex]::Match($script:DetectText, '(?m)^.*Invoke-PDWinGetProcess\s.*$').Value
    Assert-True ($call -ne '') 'Invoke-PDWinGetProcess is called in Detect--WinGetApplicationInstalled'
    foreach ($flag in @('list --id $AppID', '--exact', '--source $ListSource', '--accept-source-agreements', '--disable-interactivity')) {
        Assert-Like "*$flag*" $call "call carries '$flag'"
    }
    Assert-Like '*-WinGetPath $WinGet *' $call 'WinGet path from Install-WinGet'
    Assert-Like '*-TimeoutSec $WinGetListTimeoutSec*' $call 'time limit from the script-level setting'
}

Add-TestCase 'D02' 'Script-level settings: $WinGetListTimeoutSec = 300 once; helper path built like $InstallWinGetScript and dot-sourced' {
    Assert-Equal 1 ([regex]::Matches($script:TemplateText, '(?m)^\$WinGetListTimeoutSec = ').Count) 'one setting'
    Assert-True ($script:TemplateText -match '(?m)^\$WinGetListTimeoutSec = 300\r?$') '300'
    Assert-Like "*`$InvokePDWinGetProcessScript = Join-Path (Split-Path -Path `$PSScriptRoot -Parent) 'Installers\Invoke-PDWinGetProcess.ps1'*" $script:TemplateText 'helper path built from the repo root'
    Assert-True ($script:TemplateText -match '(?m)^\s*\.\s+\$InvokePDWinGetProcessScript\s*$') 'template dot-sources the helper'
    Assert-True ($script:TemplateText -notmatch '(?mi)^\s*function Invoke-PDWinGetProcess\b') 'template carries no copy of the helper'
    # Loaded at script scope (not inside a function), so it is defined when Detect--WinGetApplicationInstalled runs
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:TemplatePath, [ref]$null, [ref]$null)
    $dot = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.InvocationOperator -eq 'Dot' -and $n.Extent.Text -like '*InvokePDWinGetProcessScript*' }, $true)
    Assert-True ($null -ne $dot) 'dot-source found'
    $fnParent = $dot.Parent
    while ($fnParent -and -not ($fnParent -is [System.Management.Automation.Language.FunctionDefinitionAst])) { $fnParent = $fnParent.Parent }
    Assert-True ($null -eq $fnParent) 'dot-source is not inside a function'
}

# ---------------------------------------------------------------------------
# Cases: AppID pattern
# ---------------------------------------------------------------------------

Add-TestCase 'V01' 'Pattern accepts real WinGet IDs, including every ID in Templates\ApplicationData_TEMPLATE.json' {
    $ids = @('Flameshot.Flameshot', 'Microsoft.VisualStudioCode', 'Google.Chrome', 'Notepad++.Notepad++', 'Romanitho.Winget-AutoUpdate', 'Zoom.Zoom.EXE', 'Microsoft.DotNet.DesktopRuntime.8', 'Python.Python.3_12')
    $catalog = Get-Content -LiteralPath $script:CatalogPath -Raw | ConvertFrom-Json
    $catalogIds = @($catalog.Applications | ForEach-Object { $_.WinGetID } | Where-Object { $_ })
    Assert-True ($catalogIds.Count -ge 5) "catalog IDs read ($($catalogIds.Count))"
    foreach ($id in ($ids + $catalogIds)) {
        Assert-True ($id -match $script:AppIdPattern) "accepts '$id'"
    }
}

Add-TestCase 'V02' 'Pattern rejects anything that could change the child command line' {
    $bad = @('Foo.Bar; calc', 'Foo"Bar', '$(x)', "Foo'Bar", 'Foo Bar', 'Foo`Bar', 'Foo|Bar', 'Foo&Bar', '-Foo', '.Foo', '', "Foo.Bar`n", "Foo.Bar`r`ncalc", 'Foo(Bar)', 'Foo{Bar}', 'Foo>Bar')
    foreach ($id in $bad) {
        Assert-True ($id -notmatch $script:AppIdPattern) ("rejects '{0}'" -f ($id -replace "`r", '\r' -replace "`n", '\n'))
    }
}

Add-TestCase 'V03' 'Invalid AppID: ERROR logged, not detected, neither Install-WinGet nor WinGet runs' {
    foreach ($id in @('Foo.Bar; calc', 'Foo"Bar', '$(x)')) {
        $r = Invoke-Detect -AppID $id -Stub (New-Result -ExitCode 0 -Output $id)
        Assert-Equal 1 $r.Output.Count "one return value for '$id'"
        Assert-Equal 1 $r.Output[0] "not detected for '$id'"
        Assert-Equal 0 $r.Calls.Count "helper not called for '$id'"
        Assert-True (-not $r.InstallCalled) "Install-WinGet not run for '$id'"
        Assert-Like '*`[ERROR`]*is not a valid WinGet package ID*' $r.Log "ERROR logged for '$id'"
    }
}

# ---------------------------------------------------------------------------
# Cases: result logic (stubbed helper)
# ---------------------------------------------------------------------------

Add-TestCase 'R01' 'Exit 0 and the ID in the output (any case): detected (0), helper called once with the right arguments' {
    $r = Invoke-Detect -AppID 'Flameshot.Flameshot' -Stub (New-Result -ExitCode 0 -Output "Name Id Version`nFlameshot flameshot.flameshot 12.1.0 winget")
    Assert-Equal 1 $r.Output.Count 'one return value'
    Assert-Equal 0 $r.Output[0] 'detected'
    Assert-Equal 1 $r.Calls.Count 'one helper call'
    Assert-Equal 'list --id Flameshot.Flameshot --exact --source winget --accept-source-agreements --disable-interactivity' $r.Calls[0].Arguments 'arguments'
    Assert-Equal 300 $r.Calls[0].TimeoutSec 'time limit'
    Assert-Equal 'C:\Fake Path\winget.exe' $r.Calls[0].WinGetPath 'WinGet path from Install-WinGet'
    Assert-Like '*`[SUCCESS`]*END | Application Flameshot.Flameshot detected!*' $r.Log 'success logged'
}

Add-TestCase 'R02' 'Exit 0x8A150014 (no installed package): not detected (1), logged as a normal result, not an ERROR' {
    $r = Invoke-Detect -AppID 'Flameshot.Flameshot' -Stub (New-Result -ExitCode ([int]-1978335212) -Output 'No installed package found matching input criteria.')
    Assert-Equal 1 $r.Output.Count 'one return value'
    Assert-Equal 1 $r.Output[0] 'not detected'
    Assert-Like '*NOT detected (no installed package found)*' $r.Log 'not-detected logged'
    Assert-NotLike '*`[ERROR`]*' $r.Log 'no ERROR'
}

Add-TestCase 'R03' 'Timeout: not detected (1), WARNING says the list call timed out' {
    $r = Invoke-Detect -AppID 'Flameshot.Flameshot' -Stub (New-Result -ExitCode $null -TimedOut $true -Output 'Flameshot.Flameshot')
    Assert-Equal 1 $r.Output.Count 'one return value'
    Assert-Equal 1 $r.Output[0] 'not detected even with the ID in partial output'
    Assert-Like '*`[WARNING`]*winget list timed out after 300s*not detected*' $r.Log 'timeout warning'
}

Add-TestCase 'R04' 'Other non-zero exit code (ID in output): not detected (1), code logged in decimal and hex' {
    $r = Invoke-Detect -AppID 'Flameshot.Flameshot' -Stub (New-Result -ExitCode ([int]-1978335217) -Output 'Flameshot Flameshot.Flameshot 12.1.0 winget')
    Assert-Equal 1 $r.Output[0] 'not detected'
    Assert-Like '*`[ERROR`]*winget list failed with exit code -1978335217 (0x8A15000F)*' $r.Log 'exit code logged'
}

Add-TestCase 'R05' 'Exit 0 with the "No installed package found" text: not detected (1)' {
    $r = Invoke-Detect -AppID 'Flameshot.Flameshot' -Stub (New-Result -ExitCode 0 -Output 'No installed package found matching input criteria.')
    Assert-Equal 1 $r.Output[0] 'not detected'
    Assert-Like '*exited with code 0 but reported no installed package*' $r.Log 'logged'
}

Add-TestCase 'R06' 'Exit 0 with a shortened ID in the table: still detected (0)' {
    # WinGet cuts long IDs in its table (for example "Microsoft.DotNet.DesktopRu..."); exit 0 with --id --exact is the answer
    $r = Invoke-Detect -AppID 'Microsoft.DotNet.DesktopRuntime.8' -Stub (New-Result -ExitCode 0 -Output "Name Id Version`nMicrosoft .NET Windows Desktop Runtime 8 Microsoft.DotNet.DesktopRu... 8.0.11")
    Assert-Equal 0 $r.Output[0] 'detected'
}

Add-TestCase 'R08' 'Source by ID shape: dotted ID uses winget, Microsoft Store product ID uses msstore' {
    $r = Invoke-Detect -AppID 'Google.Chrome' -Stub (New-Result -ExitCode 0 -Output 'Google.Chrome')
    Assert-Like '*--source winget *' $r.Calls[0].Arguments 'winget for a dotted ID'
    foreach ($id in @('9WZDNCRFJ3PZ', '9PMMSR1CGPWG', 'XPDP273C0XHQH2')) {
        $r = Invoke-Detect -AppID $id -Stub (New-Result -ExitCode 0 -Output $id)
        Assert-Equal ("list --id $id --exact --source msstore --accept-source-agreements --disable-interactivity") $r.Calls[0].Arguments "msstore for '$id'"
        Assert-Equal 0 $r.Output[0] "detected '$id'"
    }
}

Add-TestCase 'R07' 'Helper not loaded: ERROR logged, not detected, Install-WinGet not run' {
    $r = Invoke-Detect -AppID 'Flameshot.Flameshot' -NoHelper
    Assert-Equal 1 $r.Output.Count 'one return value'
    Assert-Equal 1 $r.Output[0] 'not detected'
    Assert-True (-not $r.InstallCalled) 'Install-WinGet not run'
    Assert-Like '*`[ERROR`]*Could not load C:\Fake\Installers\Invoke-PDWinGetProcess.ps1 (file not found)*' $r.Log 'ERROR logged'
}

# ---------------------------------------------------------------------------
# Cases: real helper with winget.exe stand-ins
# ---------------------------------------------------------------------------

Add-TestCase 'H01' 'Real helper: stand-in receives the guarded arguments; found package is detected' {
    $r = Invoke-Detect -AppID 'Flameshot.Flameshot' -RealHelper -WinGetPath $script:ListFoundCmd
    Assert-Equal 1 $r.Output.Count 'one return value'
    Assert-Equal 0 $r.Output[0] 'detected'
    Assert-Equal 'list --id Flameshot.Flameshot --exact --source winget --accept-source-agreements --disable-interactivity' $r.WinGetArgs 'arguments seen by winget'
}

Add-TestCase 'H02' 'Real helper: 0x8A150014 from the stand-in is not detected' {
    $r = Invoke-Detect -AppID 'Flameshot.Flameshot' -RealHelper -WinGetPath $script:ListNotFoundCmd
    Assert-Equal 1 $r.Output[0] 'not detected'
    Assert-Like '*NOT detected (no installed package found)*' $r.Log 'normal not-detected'
}

Add-TestCase 'H03' 'Real helper: a prompt reads end-of-input instead of waiting' {
    $r = Invoke-Detect -AppID 'Flameshot.Flameshot' -RealHelper -WinGetPath $script:ListPromptCmd -TimeoutSec 60
    Assert-Equal 0 $r.Output[0] 'detected'
    Assert-True ($r.ElapsedSec -lt 30) "returned without waiting on the prompt ($([int]$r.ElapsedSec)s)"
}

Add-TestCase 'H04' 'Real helper: a hung list is stopped at the time limit and counts as not detected' {
    $r = Invoke-Detect -AppID 'Flameshot.Flameshot' -RealHelper -WinGetPath $script:ListHangCmd -TimeoutSec 3
    Assert-Equal 1 $r.Output.Count 'one return value'
    Assert-Equal 1 $r.Output[0] 'not detected'
    Assert-True ($r.ElapsedSec -lt 30) "stopped near the limit ($([int]$r.ElapsedSec)s)"
    Assert-Like '*`[WARNING`]*winget list timed out after 3s*' $r.Log 'timeout warning'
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
