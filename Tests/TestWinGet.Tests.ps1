<#

.SYNOPSIS
    Offline behavioural tests for Function TestWinGet in Installers\Install-WinGet.ps1, the check that decides
    whether a WinGet path works.

.DESCRIPTION
    Same dependency-free harness as Tests\WinGetDownload.Tests.ps1.

    TestWinGet is loaded from the file through the AST. Write-Log and PrepWinGetSources are replaced by
    recording stand-ins (PrepWinGetSources leaves $LASTEXITCODE = 1, as a failed "winget source update"
    would, to prove the result no longer depends on it). $WinGet points at small .cmd/.ps1 stand-ins in a
    temp folder whose name holds a space and a single quote. Nothing here runs the real WinGet.

        powershell -NoProfile -ExecutionPolicy Bypass -File Tests\TestWinGet.Tests.ps1
        pwsh       -NoProfile -ExecutionPolicy Bypass -File Tests\TestWinGet.Tests.ps1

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
$script:ScriptPath = Join-Path $repoRoot 'Installers\Install-WinGet.ps1'
if (-not (Test-Path -LiteralPath $script:ScriptPath)) { Write-Host "FATAL: $script:ScriptPath not found"; exit 2 }
# Invoke-PDWinGetProcess lives in its own file, dot-sourced by Install-WinGet.ps1 and the detection template
$script:HelperPath = Join-Path $repoRoot 'Installers\Invoke-PDWinGetProcess.ps1'
if (-not (Test-Path -LiteralPath $script:HelperPath)) { Write-Host "FATAL: $script:HelperPath not found"; exit 2 }

function Get-FunctionAst {
    param([string]$Path, [string]$Name)
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$parseErrors)
    $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }, $true)
    if (-not $fn) { throw "Function $Name not found in $Path" }
    return $fn
}

$script:TestWinGetText = (Get-FunctionAst -Path $script:ScriptPath -Name 'TestWinGet').Extent.Text
$script:HelperText     = (Get-FunctionAst -Path $script:HelperPath -Name 'Invoke-PDWinGetProcess').Extent.Text
$script:PrepText       = (Get-FunctionAst -Path $script:ScriptPath -Name 'PrepWinGetSources').Extent.Text

$script:TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('PowerDeploy-TestWinGetTests-' + [guid]::NewGuid().ToString('N'))
# A space and a single quote in the stand-in folder exercise the quoting of $WinGet in the child command
$script:StandInDir = Join-Path $script:TempRoot "Win Get's stand-ins"
New-Item -ItemType Directory -Path $script:StandInDir -Force | Out-Null

Write-Host "================================================================"
Write-Host " TestWinGet tests"
Write-Host " Engine : PowerShell $($PSVersionTable.PSVersion)"
Write-Host " Temp   : $script:TempRoot"
Write-Host "================================================================"
Write-Host ""

# ---------------------------------------------------------------------------
# Stand-ins for winget.exe
# ---------------------------------------------------------------------------

function New-StandIn {
    param([string]$Name, [string]$Text)
    $path = Join-Path $script:StandInDir $Name
    [System.IO.File]::WriteAllText($path, $Text, [System.Text.Encoding]::ASCII)
    return $path
}

$script:ArgsFile = Join-Path $script:TempRoot 'args.txt'
$script:PidFile  = Join-Path $script:TempRoot 'pids.txt'

# Prints a search result table like WinGet's and records its arguments
$script:OkCmd = New-StandIn 'ok.cmd' (@"
@echo off
echo %*> "$script:ArgsFile"
echo Name       Id                   Version Source
echo ------------------------------------------------
echo PowerShell Microsoft.PowerShell 7.5.4.0 winget
exit /b 0
"@)

$script:OkPs1 = New-StandIn 'ok.ps1' (@'
Write-Output 'Name       Id                   Version Source'
Write-Output 'PowerShell Microsoft.PowerShell 7.5.4.0 winget'
exit 0
'@)

# Exit 0 but no match (what WinGet prints when the package is not found would come with a non-zero code;
# this covers a WinGet that exits 0 without a result)
$script:NoIdCmd = New-StandIn 'noid.cmd' (@"
@echo off
echo No package found matching input criteria.
exit /b 0
"@)

# The ID is in the output but the exit code is a WinGet error (0x8A15000F, -1978335217)
$script:FailCmd = New-StandIn 'fail.cmd' (@"
@echo off
echo PowerShell Microsoft.PowerShell 7.5.4.0 winget
echo Failed when searching source: winget
exit /b -1978335217
"@)

# Writes to stderr only, exit 3
$script:StdErrCmd = New-StandIn 'stderr.cmd' (@"
@echo off
echo Source error on stderr 1>&2
exit /b 3
"@)

# Hangs: records its own PID and starts a grandchild that records its PID, then both wait
$script:HangPs1 = New-StandIn 'hang.ps1' (@"
`$PID | Out-File -FilePath '$($script:PidFile.Replace("'", "''"))' -Encoding ascii -Append
`$child = Start-Process -FilePath (Join-Path `$env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -ArgumentList '-NoProfile','-NonInteractive','-Command','`$PID | Out-File -FilePath ''$($script:PidFile.Replace("'", "''''"))'' -Encoding ascii -Append; Start-Sleep -Seconds 600' -NoNewWindow -PassThru
Start-Sleep -Seconds 600
"@)

# Hangs through cmd.exe: cmd starts a PowerShell grandchild that records its PID and waits
$script:HangCmd = New-StandIn 'hang.cmd' (@"
@echo off
echo searching...
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "`$PID | Out-File -FilePath '$($script:PidFile.Replace("'", "''"))' -Encoding ascii -Append; Start-Sleep -Seconds 600"
exit /b 0
"@)

# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

function Invoke-TestWinGet {
    param([string]$WinGetPath, [int]$LimitSec = 30)

    $state = @{ Log = New-Object System.Collections.ArrayList; PrepCalls = 0 }
    $sb = {
        param($fnText, $helperText, $state, $winGetPath, $limitSec)
        $WinGet = $winGetPath
        $WinGetTestTimeoutSec = $limitSec
        function Write-Log { param([string]$Message, [string]$Level = 'INFO') [void]$state.Log.Add("[$Level] $Message") }
        function PrepWinGetSources { $state.PrepCalls++; $global:LASTEXITCODE = 1 }
        . ([scriptblock]::Create($helperText))
        . ([scriptblock]::Create($fnText))
        $global:LASTEXITCODE = 1
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $output = @(TestWinGet)
        $sw.Stop()
        return @{ Output = $output; ElapsedSec = $sw.Elapsed.TotalSeconds; ExitCode = $global:LASTEXITCODE }
    }
    $r = & $sb $script:TestWinGetText $script:HelperText $state $WinGetPath $LimitSec
    return [pscustomobject]@{
        Output     = $r.Output
        Result     = if ($r.Output.Count -gt 0) { $r.Output[-1] } else { $null }
        ElapsedSec = $r.ElapsedSec
        ExitCode   = $r.ExitCode
        Log        = ($state.Log -join "`n")
        PrepCalls  = $state.PrepCalls
    }
}

function Assert-Failed {
    param($Result, [string]$ReasonPattern)
    Assert-Equal 1 $Result.Output.Count 'exactly one output object'
    Assert-True ($Result.Result -ne $True) 'result is not $True'
    Assert-Like 'WinGet not working. Error: *' $Result.Result 'failure string prefix'
    Assert-Like $ReasonPattern $Result.Result 'failure reason'
    Assert-Equal 1 $Result.PrepCalls 'PrepWinGetSources called once'
}

function Get-RecordedPids {
    if (-not (Test-Path -LiteralPath $script:PidFile)) { return @() }
    return @(Get-Content -LiteralPath $script:PidFile | Where-Object { $_ -match '^\d+$' } | ForEach-Object { [int]$_ })
}

function Wait-ForPidCount {
    param([int]$Count, [int]$MaxSeconds = 20)
    for ($i = 0; $i -lt ($MaxSeconds * 4); $i++) {
        if ((Get-RecordedPids).Count -ge $Count) { return }
        Start-Sleep -Milliseconds 250
    }
}

# ---------------------------------------------------------------------------
# Cases: file shape
# ---------------------------------------------------------------------------

Add-TestCase 'M01' 'Production $WinGetTestTimeoutSec is 300, set once at script scope' {
    $text = [System.IO.File]::ReadAllText($script:ScriptPath)
    Assert-Equal 1 ([regex]::Matches($text, '(?m)^\$WinGetTestTimeoutSec = ').Count) 'one setting'
    Assert-True ($text -match '(?m)^\$WinGetTestTimeoutSec = 300\r?$') '300'
}

Add-TestCase 'M02' 'TestWinGet no longer uses Start-Process -Wait, searches by exact ID, sets LASTEXITCODE on success' {
    Assert-NotLike '*Start-Process*' $script:TestWinGetText 'no Start-Process'
    Assert-Like '*search --id $SearchId --exact --source winget --accept-source-agreements*' $script:TestWinGetText 'search arguments'
    Assert-Like "*`$SearchId = 'Microsoft.PowerShell'*" $script:TestWinGetText 'search ID'
    Assert-Like '*$global:LASTEXITCODE = 0*' $script:TestWinGetText 'LASTEXITCODE set on success'
}

# ---------------------------------------------------------------------------
# Cases: behaviour
# ---------------------------------------------------------------------------

Add-TestCase 'B01' 'Exit 0 and ID in output (.cmd): $True, LASTEXITCODE 0, arguments passed, output logged' {
    if (Test-Path -LiteralPath $script:ArgsFile) { Remove-Item -LiteralPath $script:ArgsFile -Force }
    $r = Invoke-TestWinGet -WinGetPath $script:OkCmd
    Assert-Equal 1 $r.Output.Count 'exactly one output object'
    Assert-True ($r.Result -is [bool] -and $r.Result -eq $True) "result is `$True (got '$($r.Result)')"
    Assert-Equal 0 $r.ExitCode 'LASTEXITCODE reset to 0 although PrepWinGetSources left 1'
    Assert-Equal 1 $r.PrepCalls 'PrepWinGetSources called once'
    Assert-Equal 'search --id Microsoft.PowerShell --exact --source winget --accept-source-agreements' ((Get-Content -LiteralPath $script:ArgsFile -Raw).Trim()) 'arguments'
    Assert-Like '*WINGET: PowerShell Microsoft.PowerShell 7.5.4.0 winget*' $r.Log 'child output logged'
    Assert-Like '*with exit code 0 (0x00000000)*' $r.Log 'exit code logged'
    Assert-Like '*WinGet working at target destination:*' $r.Log 'success logged'
}

Add-TestCase 'B02' 'Exit 0 and ID in output (.ps1): $True, LASTEXITCODE 0' {
    $r = Invoke-TestWinGet -WinGetPath $script:OkPs1
    Assert-Equal 1 $r.Output.Count 'exactly one output object'
    Assert-True ($r.Result -is [bool] -and $r.Result -eq $True) "result is `$True (got '$($r.Result)')"
    Assert-Equal 0 $r.ExitCode 'LASTEXITCODE 0'
}

Add-TestCase 'B03' 'Exit 0 but ID absent: failure string naming the missing ID' {
    $r = Invoke-TestWinGet -WinGetPath $script:NoIdCmd
    Assert-Failed $r '*exited with code 0 but Microsoft.PowerShell was not in its output*'
    Assert-Like '*WINGET: No package found matching input criteria.*' $r.Log 'child output logged'
}

Add-TestCase 'B04' 'Non-zero exit with ID in output: failure string with the exit code' {
    $r = Invoke-TestWinGet -WinGetPath $script:FailCmd
    Assert-Failed $r '*WinGet search failed with exit code -1978335217 (0x8A15000F)*'
    Assert-Like '*WINGET: Failed when searching source: winget*' $r.Log 'child output logged'
}

Add-TestCase 'B05' 'Stderr output is logged; non-zero exit fails' {
    $r = Invoke-TestWinGet -WinGetPath $script:StdErrCmd
    Assert-Failed $r '*exit code 3 (0x00000003)*'
    Assert-Like '*WINGET: Source error on stderr*' $r.Log 'stderr logged'
}

Add-TestCase 'B06' 'WinGet path that does not exist: failure string, no hang' {
    $r = Invoke-TestWinGet -WinGetPath (Join-Path $script:StandInDir 'missing.exe')
    Assert-Failed $r '*WinGet search failed with exit code 1*'
    Assert-True ($r.ElapsedSec -lt 25) ("finished quickly, took {0:N1} s" -f $r.ElapsedSec)
}

Add-TestCase 'B07' 'Hang (.ps1 with a grandchild): fails near a 4 s limit, stand-in and grandchild are gone' {
    if (Test-Path -LiteralPath $script:PidFile) { Remove-Item -LiteralPath $script:PidFile -Force }
    $r = Invoke-TestWinGet -WinGetPath $script:HangPs1 -LimitSec 4
    Assert-Failed $r '*WinGet search timed out after 4s*'
    Assert-True ($r.ElapsedSec -ge 3.5 -and $r.ElapsedSec -lt 20) ("stopped near the limit, took {0:N1} s" -f $r.ElapsedSec)
    $pids = Get-RecordedPids
    Assert-Equal 2 $pids.Count 'stand-in and grandchild both started and recorded their PIDs'
    foreach ($p in $pids) {
        Assert-True ($null -eq (Get-Process -Id $p -ErrorAction SilentlyContinue)) "PID $p is gone"
    }
}

Add-TestCase 'B08' 'Hang (.cmd starting a grandchild): fails near a 4 s limit, cmd and grandchild are gone' {
    if (Test-Path -LiteralPath $script:PidFile) { Remove-Item -LiteralPath $script:PidFile -Force }
    $r = Invoke-TestWinGet -WinGetPath $script:HangCmd -LimitSec 4
    Assert-Failed $r '*WinGet search timed out after 4s*'
    Assert-True ($r.ElapsedSec -ge 3.5 -and $r.ElapsedSec -lt 20) ("stopped near the limit, took {0:N1} s" -f $r.ElapsedSec)
    $pids = Get-RecordedPids
    Assert-Equal 1 $pids.Count 'grandchild started and recorded its PID'
    Assert-True ($null -eq (Get-Process -Id $pids[0] -ErrorAction SilentlyContinue)) "grandchild PID $($pids[0]) is gone"
    $cmdLeft = @(Get-CimInstance Win32_Process -Filter "Name = 'cmd.exe'" | Where-Object { $_.CommandLine -like '*hang.cmd*' })
    Assert-Equal 0 $cmdLeft.Count 'no cmd.exe running the stand-in'
    Assert-Like '*WINGET: searching...*' $r.Log 'output before the hang is logged'
}

# ---------------------------------------------------------------------------
# PrepWinGetSources: stand-ins and runner
# ---------------------------------------------------------------------------

$script:CallsFile = Join-Path $script:TempRoot 'calls.txt'

# Source calls succeed; search prints a result
$script:SrcOkCmd = New-StandIn 'src-ok.cmd' (@"
@echo off
echo %*>> "$script:CallsFile"
if "%1"=="source" (
  echo Done
  exit /b 0
)
echo PowerShell Microsoft.PowerShell 7.5.4.0 winget
exit /b 0
"@)

# Source calls fail (0x8A150014, -1978335212); search still works
$script:SrcFailCmd = New-StandIn 'src-fail.cmd' (@"
@echo off
echo %*>> "$script:CallsFile"
if "%1"=="source" (
  echo Failed to update source: winget
  exit /b -1978335212
)
echo PowerShell Microsoft.PowerShell 7.5.4.0 winget
exit /b 0
"@)

# "source reset" hangs with a grandchild; every other call succeeds
$script:SrcHangPs1 = New-StandIn 'src-hang.ps1' (@"
(`$args -join ' ') | Out-File -FilePath '$($script:CallsFile.Replace("'", "''"))' -Encoding ascii -Append
if (`$args[0] -eq 'source' -and `$args[1] -eq 'reset') {
    `$PID | Out-File -FilePath '$($script:PidFile.Replace("'", "''"))' -Encoding ascii -Append
    `$child = Start-Process -FilePath (Join-Path `$env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -ArgumentList '-NoProfile','-NonInteractive','-Command','`$PID | Out-File -FilePath ''$($script:PidFile.Replace("'", "''''"))'' -Encoding ascii -Append; Start-Sleep -Seconds 600' -NoNewWindow -PassThru
    Start-Sleep -Seconds 600
}
Write-Output 'PowerShell Microsoft.PowerShell 7.5.4.0 winget'
exit 0
"@)

function Get-Calls {
    if (-not (Test-Path -LiteralPath $script:CallsFile)) { return @() }
    return @(Get-Content -LiteralPath $script:CallsFile | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

function Reset-Recordings {
    foreach ($p in @($script:CallsFile, $script:PidFile)) { if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force } }
}

# Runs the real PrepWinGetSources (and, with -WithTest, the real TestWinGet on top of it)
function Invoke-Prep {
    param([string]$WinGetPath, [int]$SourceLimitSec = 30, [switch]$WithTest)

    $state = @{ Log = New-Object System.Collections.ArrayList }
    $sb = {
        param($helperText, $prepText, $testText, $state, $winGetPath, $sourceLimitSec, $withTest)
        $WinGet = $winGetPath
        $WinGetSourceTimeoutSec = $sourceLimitSec
        $WinGetTestTimeoutSec = 30
        function Write-Log { param([string]$Message, [string]$Level = 'INFO') [void]$state.Log.Add("[$Level] $Message") }
        . ([scriptblock]::Create($helperText))
        . ([scriptblock]::Create($prepText))
        . ([scriptblock]::Create($testText))
        $global:LASTEXITCODE = 1
        $caught = $null
        $output = @()
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            if ($withTest) { $output = @(TestWinGet) } else { $output = @(PrepWinGetSources) }
        } catch { $caught = $_ }
        $sw.Stop()
        return @{ Output = $output; Error = $caught; ElapsedSec = $sw.Elapsed.TotalSeconds; ExitCode = $global:LASTEXITCODE }
    }
    $r = & $sb $script:HelperText $script:PrepText $script:TestWinGetText $state $WinGetPath $SourceLimitSec ([bool]$WithTest)
    return [pscustomobject]@{
        Output     = $r.Output
        Error      = $r.Error
        ElapsedSec = $r.ElapsedSec
        ExitCode   = $r.ExitCode
        Log        = ($state.Log -join "`n")
    }
}

Add-TestCase 'M03' 'One child-process implementation: PrepWinGetSources and TestWinGet both use Invoke-PDWinGetProcess' {
    $text = [System.IO.File]::ReadAllText($script:ScriptPath)
    Assert-Equal 0 ([regex]::Matches($text, '(?mi)^\s*function Invoke-PDWinGetProcess\b').Count) 'Install-WinGet.ps1 no longer defines the helper'
    Assert-Equal 0 ([regex]::Matches($text, 'System\.Diagnostics\.ProcessStartInfo').Count) 'no ProcessStartInfo left in Install-WinGet.ps1'
    Assert-Like "*`$InvokePDWinGetProcessScript = Join-Path `$PSScriptRoot 'Invoke-PDWinGetProcess.ps1'*" $text 'helper path built from the script folder'
    Assert-True ($text -match '(?m)^\s*\.\s+\$InvokePDWinGetProcessScript\s*$') 'Install-WinGet.ps1 dot-sources the helper'
    $loadAt = $text.IndexOf('. $InvokePDWinGetProcessScript')
    $firstCall = $text.IndexOf('$Search = Invoke-PDWinGetProcess')
    Assert-True (($loadAt -ge 0) -and ($loadAt -lt $firstCall)) 'helper loaded before its first call'
    Assert-True ($text -match '(?s)\.\s+\$InvokePDWinGetProcessScript\s*\}\s*catch\s*\{[^}]*"ERROR"[^}]*Exit 1') 'a missing helper logs an ERROR and exits 1'

    # Exactly one definition across Installers and Templates (Other_Tools\Get-WinGetAppDescription.ps1 has an
    # unrelated function of the same name and is not part of this check)
    $definers = @(Get-ChildItem -LiteralPath (Join-Path $repoRoot 'Installers'), (Join-Path $repoRoot 'Templates') -Filter '*.ps1' -File |
        Where-Object { [System.IO.File]::ReadAllText($_.FullName) -match '(?mi)^\s*function Invoke-PDWinGetProcess\b' })
    Assert-Equal 1 $definers.Count ('helper defined once in Installers+Templates (found: {0})' -f (($definers | ForEach-Object { $_.Name }) -join ', '))
    Assert-Equal 'Invoke-PDWinGetProcess.ps1' $definers[0].Name 'the definition is in Installers\Invoke-PDWinGetProcess.ps1'
    Assert-Equal 1 ([regex]::Matches([System.IO.File]::ReadAllText($script:HelperPath), 'System\.Diagnostics\.ProcessStartInfo').Count) 'one ProcessStartInfo in the helper file'

    # The helper file only defines the function: nothing runs when it is dot-sourced
    $helperAst = [System.Management.Automation.Language.Parser]::ParseFile($script:HelperPath, [ref]$null, [ref]$null)
    $topLevel = @($helperAst.EndBlock.Statements)
    Assert-Equal 1 $topLevel.Count 'one top-level statement in the helper file'
    Assert-True ($topLevel[0] -is [System.Management.Automation.Language.FunctionDefinitionAst]) 'that statement is the function definition'
    Assert-Equal 1 ([regex]::Matches($text, '(?m)^\$WinGetSourceTimeoutSec = 300\r?$').Count) 'source limit 300, set once'
    Assert-Like '*Invoke-PDWinGetProcess*-TimeoutSec $WinGetTestTimeoutSec*' $script:TestWinGetText 'TestWinGet uses the helper'
    Assert-Like '*Invoke-PDWinGetProcess*-TimeoutSec $WinGetSourceTimeoutSec*' $script:PrepText 'PrepWinGetSources uses the helper'
    Assert-True ($script:PrepText -notmatch '&\s*\$winget') 'no direct winget call left in PrepWinGetSources'
}

Add-TestCase 'M04' 'Install-WinGet.ps1 without Invoke-PDWinGetProcess.ps1 beside it logs an ERROR and exits 1' {
    # A copy of the script alone in a temp folder stops at the dot-source, before the main body runs
    $dir = Join-Path $script:TempRoot 'no-helper'
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $copy = Join-Path $dir 'Install-WinGet.ps1'
    Copy-Item -LiteralPath $script:ScriptPath -Destination $copy
    $work = Join-Path $dir 'work'
    $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $out = & $exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $copy -WorkingDirectory $work 2>&1 | Out-String
    $code = $LASTEXITCODE
    Assert-Equal 1 $code "exit code (output: $out)"
    Assert-Like '*`[ERROR`] SCRIPT: Install-WinGet.ps1 | Could not load *Invoke-PDWinGetProcess.ps1*' $out 'ERROR logged'
}

Add-TestCase 'P01' 'Source calls succeed: reset --force then update, exit codes logged, no output, no error' {
    Reset-Recordings
    $r = Invoke-Prep -WinGetPath $script:SrcOkCmd
    Assert-True ($null -eq $r.Error) "no error ($($r.Error))"
    Assert-Equal 0 $r.Output.Count 'no pipeline output'
    Assert-Equal 'source reset --force|source update' ((Get-Calls) -join '|') 'calls in order'
    Assert-Like '*winget source reset --force finished in * with exit code 0 (0x00000000)*' $r.Log 'reset exit code logged'
    Assert-Like '*winget source update finished in * with exit code 0 (0x00000000)*' $r.Log 'update exit code logged'
    Assert-Like '*WINGET: Done*' $r.Log 'output logged'
    Assert-NotLike '*WARNING]*' $r.Log 'no warning'
}

Add-TestCase 'P02' 'Source calls fail: both still run, exit codes logged as warnings, run not failed' {
    Reset-Recordings
    $r = Invoke-Prep -WinGetPath $script:SrcFailCmd
    Assert-True ($null -eq $r.Error) "no error ($($r.Error))"
    Assert-Equal 0 $r.Output.Count 'no pipeline output'
    Assert-Equal 'source reset --force|source update' ((Get-Calls) -join '|') 'both calls ran'
    Assert-Like '*WARNING] winget source reset --force exited with code -1978335212 (0x8A150014). Continuing.*' $r.Log 'reset failure logged'
    Assert-Like '*WARNING] winget source update exited with code -1978335212 (0x8A150014). Continuing.*' $r.Log 'update failure logged'
    Assert-Like '*WINGET: Failed to update source: winget*' $r.Log 'output logged'
}

Add-TestCase 'P03' 'source reset hangs: stopped near a 4 s limit with a clear line, update still runs, stand-in and grandchild gone' {
    Reset-Recordings
    $r = Invoke-Prep -WinGetPath $script:SrcHangPs1 -SourceLimitSec 4
    Assert-True ($null -eq $r.Error) "no error ($($r.Error))"
    Assert-Equal 0 $r.Output.Count 'no pipeline output'
    Assert-True ($r.ElapsedSec -ge 3.5 -and $r.ElapsedSec -lt 25) ("stopped near the limit, took {0:N1} s" -f $r.ElapsedSec)
    Assert-Equal 'source reset --force|source update' ((Get-Calls) -join '|') 'update ran after the stopped reset'
    Assert-Like '*WARNING] winget source reset --force timed out after 4s*' $r.Log 'timeout logged'
    Assert-Like '*WARNING] winget source reset --force was stopped after 4s. Continuing.*' $r.Log 'continue logged'
    Assert-Like '*winget source update finished in * with exit code 0 (0x00000000)*' $r.Log 'update exit code logged'
    $pids = Get-RecordedPids
    Assert-Equal 2 $pids.Count 'stand-in and grandchild both started and recorded their PIDs'
    foreach ($p in $pids) {
        Assert-True ($null -eq (Get-Process -Id $p -ErrorAction SilentlyContinue)) "PID $p is gone"
    }
}

Add-TestCase 'P04' 'TestWinGet with the real PrepWinGetSources: failing source calls do not decide the result' {
    Reset-Recordings
    $r = Invoke-Prep -WinGetPath $script:SrcFailCmd -WithTest
    Assert-True ($null -eq $r.Error) "no error ($($r.Error))"
    Assert-Equal 1 $r.Output.Count 'exactly one output object'
    Assert-True ($r.Output[0] -is [bool] -and $r.Output[0] -eq $True) "result is `$True (got '$($r.Output[0])')"
    Assert-Equal 0 $r.ExitCode 'LASTEXITCODE 0'
    Assert-Equal 'source reset --force|source update|search --id Microsoft.PowerShell --exact --source winget --accept-source-agreements' ((Get-Calls) -join '|') 'calls in order'
}

# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

try {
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
} finally {
    # Stop anything a failed hang case left behind
    foreach ($p in (Get-RecordedPids)) { Stop-Process -Id $p -Force -ErrorAction SilentlyContinue }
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
