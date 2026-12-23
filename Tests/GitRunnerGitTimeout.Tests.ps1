<#

.SYNOPSIS
    Offline behavioural tests for Git-Runner's time-limited git runner (Invoke-PDGit in
    Templates\Git-Runner_TEMPLATE.ps1) and for its use in the template's main flow.

.DESCRIPTION
    Same dependency-free harness as Tests\GitRunnerGitInstall.Tests.ps1.

    Write-Log and Invoke-PDGit are loaded from the template (AST). Most cases pass Windows PowerShell 5.1
    (powershell.exe running a stand-in script) as -GitPath, so no git is needed for them. Everything they
    create is under a temp folder.

    The R cases use the real git on PATH, only against throwaway repos in the temp folder, plus one pull
    from an address that refuses connections (https://127.0.0.1:9). They are skipped when git is not on PATH.
    Nothing here reaches the internet or changes a repo outside the temp folder.

        powershell -NoProfile -ExecutionPolicy Bypass -File Tests\GitRunnerGitTimeout.Tests.ps1
        pwsh       -NoProfile -ExecutionPolicy Bypass -File Tests\GitRunnerGitTimeout.Tests.ps1

    Exit code 0 = every case passed (skipped cases are listed separately).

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

function Assert-NotLike {
    param([string]$Pattern, [object]$Actual, [string]$Message)
    if (([string]$Actual) -like $Pattern) { throw "Expected '$Pattern' NOT to match '$Actual'. $Message" }
}

# Thrown by a case body to mark it skipped
function Skip-TestCase { param([string]$Reason) throw "PDSKIP: $Reason" }

# ---------------------------------------------------------------------------
# Code under test
# ---------------------------------------------------------------------------

$repoRoot      = Split-Path $PSScriptRoot -Parent
$gitRunnerPath = Join-Path $repoRoot 'Templates\Git-Runner_TEMPLATE.ps1'
$script:Ps51   = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

foreach ($path in @($gitRunnerPath, $script:Ps51)) {
    if (-not (Test-Path -LiteralPath $path)) { Write-Host "FATAL: $path not found"; exit 2 }
}

$parseErrors = $null
$script:TemplateAst = [System.Management.Automation.Language.Parser]::ParseFile($gitRunnerPath, [ref]$null, [ref]$parseErrors)
if (@($parseErrors).Count -gt 0) { Write-Host "FATAL: the template does not parse"; exit 2 }
$script:TemplateText = [System.IO.File]::ReadAllText($gitRunnerPath)

function Get-FunctionText {
    param([string]$Name)
    $fn = $script:TemplateAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }, $true)
    if (-not $fn) { throw "Function $Name not found in $gitRunnerPath" }
    return $fn.Extent.Text
}

foreach ($helper in @('Protect-PDLogText', 'Write-Log', 'Invoke-PDGit')) {
    . ([scriptblock]::Create((Get-FunctionText -Name $helper)))
}

$script:TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('PowerDeploy-GitTimeoutTests-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $script:TempRoot -Force | Out-Null
$LogPath = Join-Path $script:TempRoot 'git-runner.log'

Write-Host "================================================================"
Write-Host " GitRunnerGitTimeout tests"
Write-Host " Engine : PowerShell $($PSVersionTable.PSVersion)"
Write-Host " Temp   : $script:TempRoot"
Write-Host "================================================================"
Write-Host ""

# ---------------------------------------------------------------------------
# Stand-in for git: powershell.exe -File standin.ps1 <mode> [<arg>]
# ---------------------------------------------------------------------------

$script:StandIn = Join-Path $script:TempRoot 'standin.ps1'
$standInText = @'
param([string]$Mode, [string]$Arg)
switch ($Mode) {
    'ok'     { [Console]::Out.WriteLine('pd-out-1'); [Console]::Out.WriteLine('pd-out-2'); exit 0 }
    'exit7'  { [Console]::Out.WriteLine('pd-out-before-error'); [Console]::Error.WriteLine('pd-err-line'); exit 7 }
    'big'    {
        $line = ('x' * 1023) + "`n"
        [Console]::Out.Write($line * 1024)
        [Console]::Error.Write((('e' * 255) + "`n") * 1024)
        exit 0
    }
    'env'    { [Console]::Out.WriteLine("PROMPT=$env:GIT_TERMINAL_PROMPT"); [Console]::Out.WriteLine("GCM=$env:GCM_INTERACTIVE"); exit 0 }
    'cwd'    { [Console]::Out.WriteLine("CWD=" + [System.IO.Directory]::GetCurrentDirectory()); exit 0 }
    'stdin'  { $in = [Console]::In.ReadToEnd(); [Console]::Out.WriteLine("STDIN=[$in]"); exit 0 }
    'hang'   { [Console]::Out.WriteLine('pd-started'); Start-Sleep -Seconds 120; exit 0 }
    'child'  {
        $c = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList '-NoProfile', '-Command', 'Start-Sleep -Seconds 120' -PassThru -WindowStyle Hidden
        [System.IO.File]::WriteAllText($Arg, [string]$c.Id)
        Start-Sleep -Seconds 120
        exit 0
    }
    'lock'   {
        $gitDir = Join-Path ([System.IO.Directory]::GetCurrentDirectory()) '.git'
        New-Item -ItemType Directory -Path $gitDir -Force | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $gitDir 'index.lock'), 'lock')
        Start-Sleep -Seconds 120
        exit 0
    }
    default  { exit 99 }
}
'@
[System.IO.File]::WriteAllText($script:StandIn, $standInText, (New-Object System.Text.UTF8Encoding($true)))

# Runs Invoke-PDGit with the stand-in; returns output, exit code, failure note, elapsed seconds.
function Invoke-StandIn {
    param([string]$Mode, [string]$Arg = '', [int]$TimeoutSec = 30, [string]$WorkingDirectory, [string]$RepoPath)
    $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script:StandIn, $Mode)
    if ($Arg) { $arguments += $Arg }
    $extra = @{}
    if ($WorkingDirectory) { $extra.WorkingDirectory = $WorkingDirectory }
    if ($RepoPath) { $extra.RepoPath = $RepoPath }
    $global:LASTEXITCODE = 12345
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $out = @(Invoke-PDGit -Arguments $arguments -TimeoutSec $TimeoutSec -GitPath $script:Ps51 @extra)
    $sw.Stop()
    return [pscustomobject]@{ Output = $out; ExitCode = $global:LASTEXITCODE; Note = $script:PDGitFailureNote; ElapsedSec = $sw.Elapsed.TotalSeconds }
}

function Get-LogText { if (Test-Path -LiteralPath $LogPath) { return [System.IO.File]::ReadAllText($LogPath) } return '' }

function New-CaseDir {
    $dir = Join-Path $script:TempRoot ([guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    return $dir
}

# ---------------------------------------------------------------------------
# Cases: Invoke-PDGit with the stand-in
# ---------------------------------------------------------------------------

Add-TestCase 'P01' 'Exit 0: stdout lines returned, LASTEXITCODE 0, no failure note' {
    $r = Invoke-StandIn -Mode 'ok'
    Assert-Equal 0 $r.ExitCode 'exit code'
    Assert-Equal 2 $r.Output.Count 'line count'
    Assert-Equal 'pd-out-1' $r.Output[0] 'first line'
    Assert-Equal 'pd-out-2' $r.Output[1] 'second line'
    Assert-True ($r.Output[0] -is [string]) 'lines are strings'
    Assert-Equal '' $r.Note 'no note'
}

Add-TestCase 'P02' 'Non-zero exit passed through as LASTEXITCODE; stderr captured after stdout' {
    $r = Invoke-StandIn -Mode 'exit7'
    Assert-Equal 7 $r.ExitCode 'exit code'
    Assert-Equal 'pd-out-before-error' $r.Output[0] 'stdout first'
    Assert-Equal 'pd-err-line' $r.Output[1] 'stderr captured'
    Assert-Equal '' $r.Note 'a plain failure is not a timeout'
}

Add-TestCase 'P03' 'About 1 MB on stdout plus 256 KB on stderr: no deadlock, every line returned' {
    $r = Invoke-StandIn -Mode 'big' -TimeoutSec 60
    Assert-Equal 0 $r.ExitCode 'exit code'
    Assert-Equal 2048 $r.Output.Count 'line count'
    Assert-Equal 1023 $r.Output[0].Length 'stdout line length'
    Assert-Equal 255 $r.Output[2047].Length 'stderr line length'
    Assert-True ($r.ElapsedSec -lt 30) ("finished quickly, took {0:N1} s" -f $r.ElapsedSec)
}

Add-TestCase 'P04' 'Timeout: stops near the limit, LASTEXITCODE 1, note and ERROR log line say it timed out' {
    $r = Invoke-StandIn -Mode 'hang' -TimeoutSec 3
    Assert-Equal 1 $r.ExitCode 'exit code'
    Assert-True ($r.ElapsedSec -ge 2.9 -and $r.ElapsedSec -lt 20) ("stopped near the limit, took {0:N1} s" -f $r.ElapsedSec)
    Assert-Equal ' Timed out after 3 seconds.' $r.Note 'note'
    Assert-True ($r.Output -contains 'pd-started') 'output written before the timeout is returned'
    Assert-Like '*ERROR] git -NoProfile did not finish within 3 seconds. Stopping it (process ID: *) and its child processes.*' (Get-LogText) 'log line'
}

Add-TestCase 'P05' 'Timeout: a child process started by the stand-in is stopped too (process tree)' {
    $dir = New-CaseDir
    $pidFile = Join-Path $dir 'child.pid'
    $childPid = 0
    try {
        $r = Invoke-StandIn -Mode 'child' -Arg $pidFile -TimeoutSec 6
        Assert-Equal 1 $r.ExitCode 'exit code'
        Assert-True (Test-Path -LiteralPath $pidFile) 'child was started'
        $childPid = [int]([System.IO.File]::ReadAllText($pidFile))
        $alive = $null
        for ($i = 0; $i -lt 20; $i++) {
            $alive = Get-Process -Id $childPid -ErrorAction SilentlyContinue
            if (-not $alive) { break }
            Start-Sleep -Milliseconds 250
        }
        Assert-True ($null -eq $alive) "child process $childPid stopped"
    } finally {
        if ($childPid) { Stop-Process -Id $childPid -Force -ErrorAction SilentlyContinue }
    }
}

Add-TestCase 'P06' 'GIT_TERMINAL_PROMPT=0 and GCM_INTERACTIVE=never reach git, even when this process has other values' {
    $savedPrompt = $env:GIT_TERMINAL_PROMPT
    $savedGcm = $env:GCM_INTERACTIVE
    try {
        $env:GIT_TERMINAL_PROMPT = '1'
        $env:GCM_INTERACTIVE = 'always'
        $r = Invoke-StandIn -Mode 'env'
        Assert-True ($r.Output -contains 'PROMPT=0') ("GIT_TERMINAL_PROMPT, got: " + ($r.Output -join ' | '))
        Assert-True ($r.Output -contains 'GCM=never') ("GCM_INTERACTIVE, got: " + ($r.Output -join ' | '))
        Assert-Equal '1' $env:GIT_TERMINAL_PROMPT 'this process is not changed'
    } finally {
        $env:GIT_TERMINAL_PROMPT = $savedPrompt
        $env:GCM_INTERACTIVE = $savedGcm
    }
}

Add-TestCase 'P07' 'stdin is closed: a git that reads input gets end-of-file instead of waiting' {
    $r = Invoke-StandIn -Mode 'stdin' -TimeoutSec 20
    Assert-Equal 0 $r.ExitCode 'exit code'
    Assert-True ($r.Output -contains 'STDIN=[]') ("got: " + ($r.Output -join ' | '))
}

Add-TestCase 'P08' 'Runs in the current PowerShell location (Push-Location), not the process working directory' {
    $dir = New-CaseDir
    Push-Location -LiteralPath $dir
    try {
        $r = Invoke-StandIn -Mode 'cwd'
    } finally {
        Pop-Location
    }
    Assert-Equal "CWD=$dir" $r.Output[0] 'working directory'
}

Add-TestCase 'P09' 'Timeout: index.lock written during the run is removed; an older index.lock is left in place' {
    $newRepo = New-CaseDir
    $r = Invoke-StandIn -Mode 'lock' -TimeoutSec 5 -WorkingDirectory $newRepo
    Assert-Equal 1 $r.ExitCode 'exit code'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $newRepo '.git\index.lock'))) 'new lock removed'
    Assert-Like "*WARNING] Removed $newRepo\.git\index.lock, left by the stopped git -NoProfile.*" (Get-LogText) 'removal logged'

    $oldRepo = New-CaseDir
    $oldLock = Join-Path $oldRepo '.git\index.lock'
    New-Item -ItemType Directory -Path (Join-Path $oldRepo '.git') -Force | Out-Null
    [System.IO.File]::WriteAllText($oldLock, 'old')
    (Get-Item -LiteralPath $oldLock).LastWriteTimeUtc = [DateTime]::UtcNow.AddHours(-1)
    $r = Invoke-StandIn -Mode 'hang' -TimeoutSec 3 -WorkingDirectory $oldRepo
    Assert-Equal 1 $r.ExitCode 'exit code'
    Assert-True (Test-Path -LiteralPath $oldLock) 'older lock kept'
    Assert-Like "*$oldLock is older than this run's git -NoProfile and was left in place.*" (Get-LogText) 'kept lock logged'
}

Add-TestCase 'P10' 'Timeout with -RepoPath: the lock is looked for in RepoPath (the clone target), not the working directory' {
    $target = New-CaseDir
    $r = Invoke-StandIn -Mode 'lock' -TimeoutSec 5 -WorkingDirectory $target -RepoPath $target
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $target '.git\index.lock'))) 'lock removed'

    $elsewhere = New-CaseDir
    $other = New-CaseDir
    $r = Invoke-StandIn -Mode 'lock' -TimeoutSec 5 -WorkingDirectory $elsewhere -RepoPath $other
    Assert-True (Test-Path -LiteralPath (Join-Path $elsewhere '.git\index.lock')) 'a lock outside RepoPath is not touched'
}

Add-TestCase 'P11' 'git that cannot be started: LASTEXITCODE 1, ERROR logged, no exception' {
    $global:LASTEXITCODE = 0
    $out = @(Invoke-PDGit -Arguments @('pull') -TimeoutSec 5 -GitPath (Join-Path $script:TempRoot 'no-such-git.exe'))
    Assert-Equal 1 $global:LASTEXITCODE 'exit code'
    Assert-Equal 0 $out.Count 'no output'
    Assert-Equal ' git could not be started.' $script:PDGitFailureNote 'note'
    Assert-Like '*ERROR] git pull could not be started*' (Get-LogText) 'logged'
}

Add-TestCase 'P12' 'A timeout note does not carry over to the next call' {
    [void](Invoke-StandIn -Mode 'hang' -TimeoutSec 2)
    Assert-Equal ' Timed out after 2 seconds.' $script:PDGitFailureNote 'set by the timeout'
    $r = Invoke-StandIn -Mode 'ok'
    Assert-Equal '' $r.Note 'cleared'
}

# ---------------------------------------------------------------------------
# Cases: the template
# ---------------------------------------------------------------------------

Add-TestCase 'T01' 'No bare git invocation is left in the template (every git run goes through Invoke-PDGit)' {
    $gitCommands = @($script:TemplateAst.FindAll({ param($n)
        $n -is [System.Management.Automation.Language.CommandAst] -and (@('git', 'git.exe') -contains $n.GetCommandName())
    }, $true))
    $where = ($gitCommands | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Extent.Text)" }) -join '; '
    Assert-Equal 0 $gitCommands.Count "bare git commands: $where"
    $callOperator = @($script:TemplateAst.FindAll({ param($n)
        $n -is [System.Management.Automation.Language.CommandAst] -and $n.InvocationOperator -ne 'Unknown' -and $n.CommandElements[0].Extent.Text -match 'git'
    }, $true))
    Assert-Equal 0 $callOperator.Count 'no & git'
}

Add-TestCase 'T02' 'Every git command of the main flow uses Invoke-PDGit with one of the three limits' {
    $calls = @($script:TemplateAst.FindAll({ param($n)
        $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Invoke-PDGit'
    }, $true))
    # Argument list start -> limit variable, and how many calls have it
    $expected = @(
        @{ Args = "@('config', '--global', '--get-all', 'safe.directory')"; Limit = 'GitLocalTimeoutSec';   Count = 1 }
        @{ Args = "@('config', '--global', '--add', 'safe.directory',";    Limit = 'GitLocalTimeoutSec';   Count = 1 }
        @{ Args = "@('init', '-b', 'main')";                               Limit = 'GitLocalTimeoutSec';   Count = 1 }
        @{ Args = "@('remote', 'add', 'origin',";                          Limit = 'GitLocalTimeoutSec';   Count = 1 }
        @{ Args = "@('fetch', 'origin')";                                  Limit = 'GitNetworkTimeoutSec'; Count = 1 }
        @{ Args = "@('reset', '--hard', 'origin/main')";                   Limit = 'GitLocalTimeoutSec';   Count = 1 }
        @{ Args = "@('branch', '--set-upstream-to=origin/main', 'main')";  Limit = 'GitLocalTimeoutSec';   Count = 1 }
        @{ Args = "@('stash')";                                            Limit = 'GitLocalTimeoutSec';   Count = 1 }
        @{ Args = "@('pull')";                                             Limit = 'GitNetworkTimeoutSec'; Count = 2 }
        @{ Args = "@('clone',";                                            Limit = 'GitCloneTimeoutSec';   Count = 1 }
        @{ Args = "@('switch',";                                           Limit = 'GitLocalTimeoutSec';   Count = 1 }
        @{ Args = "@('reset', '--hard', 'HEAD')";                          Limit = 'GitLocalTimeoutSec';   Count = 1 }
    )
    Assert-Equal 13 $calls.Count 'call count'
    foreach ($e in $expected) {
        $match = @($calls | Where-Object { $_.Extent.Text.Contains("-Arguments $($e.Args)") })
        Assert-Equal $e.Count $match.Count "calls with $($e.Args)"
        foreach ($m in $match) { Assert-True ($m.Extent.Text.Contains("-TimeoutSec `$$($e.Limit)")) "limit $($e.Limit) on: $($m.Extent.Text)" }
    }
    Assert-Like '*-RepoPath $LocalRepoPath*' (@($calls | Where-Object { $_.Extent.Text -like "*'clone'*" })[0].Extent.Text) 'clone checks the lock in the clone target'
}

Add-TestCase 'T03' 'Production limits: 300 s network, 600 s clone, 120 s local; after the first ##### marker' {
    Assert-True ($script:TemplateText -match '(?m)^\$GitNetworkTimeoutSec = 300\b') 'network'
    Assert-True ($script:TemplateText -match '(?m)^\$GitCloneTimeoutSec = 600\b') 'clone'
    Assert-True ($script:TemplateText -match '(?m)^\$GitLocalTimeoutSec = 120\b') 'local'
    $marker = $script:TemplateText.IndexOf('#####')
    Assert-True ($marker -ge 0 -and $script:TemplateText.IndexOf('$GitNetworkTimeoutSec = ') -gt $marker) 'after the marker'
}

Add-TestCase 'T04' 'Failures still end with Exit 1 (never 1618), and the failure lines carry the timeout note' {
    Assert-NotLike '*Sometimes it gets frozen here*' $script:TemplateText 'old TODO removed'
    $lines = $script:TemplateText -split "`r?`n"
    $noteLines = @($lines | Where-Object { $_ -like '*| END |*PDGitFailureNote*' -or $_ -like '*| END |*cloneFailureNote*' })
    Assert-True ($noteLines.Count -ge 10) "failure lines with the note: $($noteLines.Count)"
    foreach ($line in $noteLines) { Assert-NotLike '*1618*' $line 'no 1618 on a git failure' }
    # Each Invoke-PDGit call outside Set-GitSafeDirectory is followed by an Exit 1 before the next call
    $callLines = @()
    for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -match '= Invoke-PDGit ' -and $lines[$i] -notmatch 'safe\.directory') { $callLines += $i } }
    for ($k = 0; $k -lt $callLines.Count; $k++) {
        $end = if ($k + 1 -lt $callLines.Count) { $callLines[$k + 1] } else { [Math]::Min($lines.Count, $callLines[$k] + 40) }
        $block = $lines[$callLines[$k]..($end - 1)] -join "`n"
        Assert-True ($block -match '(?i)exit 1\b') "Exit 1 after line $($callLines[$k] + 1)"
        Assert-True ($block -notmatch 'Exit 1618') "no 1618 after line $($callLines[$k] + 1)"
    }
}

Add-TestCase 'T05' 'Repair path: every failure removes the half-made .git before Exit 1; an empty RepoBranch means main' {
    $lines = $script:TemplateText -split "`r?`n"
    foreach ($nm in @('git init', 'git remote add', 'git fetch', 'git reset --hard origin/main', 'git branch --set-upstream-to')) {
        $hit = @($lines | Where-Object { $_ -like "*Failed at: $nm.*" })
        Assert-Equal 1 $hit.Count "one failure line for $nm"
        Assert-Like '*Remove-PDIncompleteRepairGitDir; Exit 1 }*' $hit[0] "$nm removes the incomplete .git, then exits 1"
    }
    Assert-Like '*function Remove-PDIncompleteRepairGitDir*' $script:TemplateText 'cleanup function defined'
    Assert-True ($script:TemplateText.Contains('if ([string]::IsNullOrWhiteSpace($RepoBranch)) { $RepoBranch = "main" }')) 'empty branch -> main'
}

# ---------------------------------------------------------------------------
# Cases: real git, throwaway repos in the temp folder only
# ---------------------------------------------------------------------------

$script:RealGit = Get-Command git -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1

function Invoke-RealGit {
    # Test setup only (not the code under test)
    param([string]$Dir, [string[]]$GitArgs)
    $ErrorActionPreference = 'Continue'   # Windows PowerShell 5.1 turns git's progress on stderr into errors
    $out =& $script:RealGit.Source -C $Dir -c user.name=PDTest -c user.email=pdtest@example.invalid -c init.defaultBranch=main @GitArgs 2>&1
    if ($LASTEXITCODE -ne 0) { throw "setup git $($GitArgs -join ' ') failed: $($out -join ' | ')" }
}

Add-TestCase 'R01' 'Real git: pull from a local bare repo succeeds and brings the new commit' {
    if (-not $script:RealGit) { Skip-TestCase 'git is not on PATH' }
    $dir = New-CaseDir
    $bare = Join-Path $dir 'origin.git'
    $work = Join-Path $dir 'work'
    $endpoint = Join-Path $dir 'endpoint'
    Invoke-RealGit $dir @('init', '--bare', '-b', 'main', $bare)
    Invoke-RealGit $dir @('clone', $bare, $work)
    [System.IO.File]::WriteAllText((Join-Path $work 'a.txt'), 'one')
    Invoke-RealGit $work @('add', 'a.txt')
    Invoke-RealGit $work @('commit', '-m', 'first')
    Invoke-RealGit $work @('push', 'origin', 'main')

    # Clone through the helper, as the clone path does
    $out = @(Invoke-PDGit -Arguments @('clone', $bare, $endpoint) -TimeoutSec 60 -WorkingDirectory $dir -RepoPath $endpoint)
    Assert-Equal 0 $global:LASTEXITCODE ("clone: " + ($out -join ' | '))
    Assert-True (Test-Path -LiteralPath (Join-Path $endpoint 'a.txt')) 'cloned file'

    [System.IO.File]::WriteAllText((Join-Path $work 'b.txt'), 'two')
    Invoke-RealGit $work @('add', 'b.txt')
    Invoke-RealGit $work @('commit', '-m', 'second')
    Invoke-RealGit $work @('push', 'origin', 'main')

    Push-Location -LiteralPath $endpoint
    try {
        $out = @(Invoke-PDGit -Arguments @('pull') -TimeoutSec 60)
    } finally {
        Pop-Location
    }
    Assert-Equal 0 $global:LASTEXITCODE ("pull: " + ($out -join ' | '))
    Assert-True (Test-Path -LiteralPath (Join-Path $endpoint 'b.txt')) 'pulled file'
    Assert-True ($out.Count -gt 0) 'output returned'
}

Add-TestCase 'R02' 'Real git: pull from an unreachable remote (https://127.0.0.1:9) fails fast with a non-zero exit, not a timeout' {
    if (-not $script:RealGit) { Skip-TestCase 'git is not on PATH' }
    $dir = New-CaseDir
    Invoke-RealGit $dir @('init', '-b', 'main')
    Invoke-RealGit $dir @('remote', 'add', 'origin', 'https://127.0.0.1:9/x.git')
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $out = @(Invoke-PDGit -Arguments @('pull', 'origin', 'main') -TimeoutSec 60 -WorkingDirectory $dir)
    $sw.Stop()
    Assert-True ($global:LASTEXITCODE -ne 0) 'non-zero exit'
    Assert-Equal '' $script:PDGitFailureNote 'not a timeout'
    Assert-True ($sw.Elapsed.TotalSeconds -lt 30) ("fast, took {0:N1} s" -f $sw.Elapsed.TotalSeconds)
    Assert-True (@($out | Where-Object { $_ -like '*127.0.0.1*' }).Count -gt 0) ("error text returned: " + ($out -join ' | '))
}

Add-TestCase 'R03' 'Real git: arguments with spaces, quotes and trailing backslashes reach git unchanged' {
    if (-not $script:RealGit) { Skip-TestCase 'git is not on PATH' }
    $dir = New-CaseDir
    $configFile = Join-Path $dir 'test config.ini'
    $values = @('plain', 'two words', 'say "hi" now', 'C:\Program Files\x\', 'ends with \\', 'C:/Users/x y/repo')
    for ($i = 0; $i -lt $values.Count; $i++) {
        [void](Invoke-PDGit -Arguments @('config', '--file', $configFile, "pd.v$i", $values[$i]) -TimeoutSec 30 -WorkingDirectory $dir)
        Assert-Equal 0 $global:LASTEXITCODE "set value $i"
    }
    for ($i = 0; $i -lt $values.Count; $i++) {
        $out = @(Invoke-PDGit -Arguments @('config', '--file', $configFile, '--get', "pd.v$i") -TimeoutSec 30 -WorkingDirectory $dir)
        Assert-Equal 0 $global:LASTEXITCODE "get value $i"
        Assert-Equal $values[$i] $out[0] "value $i round trip"
    }
}

Add-TestCase 'R04' 'Real git: an empty argument reaches git and fails there (non-zero exit), instead of a binding error that leaves the old 0' {
    if (-not $script:RealGit) { Skip-TestCase 'git is not on PATH' }
    $dir = New-CaseDir
    Invoke-RealGit $dir @('init', '-b', 'main', $dir)
    $global:LASTEXITCODE = 0
    $threw = $null
    try { [void](Invoke-PDGit -Arguments @('switch', '') -TimeoutSec 30 -WorkingDirectory $dir) } catch { $threw = $_ }
    Assert-True ($null -eq $threw) "no exception ($threw)"
    Assert-True ($global:LASTEXITCODE -ne 0) "git switch '' failed with a non-zero exit (got $global:LASTEXITCODE)"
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
            if ($_.Exception.Message -like 'PDSKIP: *') {
                $script:Skipped += $case.Id
                Write-Host ("SKIP  {0,-6} {1} ({2})" -f $case.Id, $case.Name, $_.Exception.Message.Substring(8)) -ForegroundColor DarkYellow
                continue
            }
            $script:Failures += @{ Id = $case.Id; Name = $case.Name; Reason = $_.Exception.Message; Site = $_.InvocationInfo.PositionMessage }
            Write-Host ("FAIL  {0,-6} {1}" -f $case.Id, $case.Name) -ForegroundColor Red
            Write-Host ("      {0}" -f $_.Exception.Message) -ForegroundColor Yellow
        }
    }
} finally {
    if (-not $KeepTemp) {
        try { Remove-Item -LiteralPath $script:TempRoot -Recurse -Force -ErrorAction SilentlyContinue } catch { }
    } else {
        Write-Host "Temp kept at $script:TempRoot"
    }
}

Write-Host ""
Write-Host "================================================================"
Write-Host (" Engine  : PowerShell {0}" -f $PSVersionTable.PSVersion)
Write-Host (" Passed  : {0} / {1}" -f $script:Passed, $script:Cases.Count)
Write-Host (" Skipped : {0}" -f $script:Skipped.Count)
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
