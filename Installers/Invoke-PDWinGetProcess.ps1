# Invoke-PDWinGetProcess: the one way PowerDeploy runs a WinGet command with a time limit and no prompts.
# Dot-sourced by Installers\Install-WinGet.ps1, Installers\General_WinGet_Installer.ps1 and
# Templates\Detection-Script-Application_TEMPLATE.ps1.
# Defines the function only; nothing runs when this file is dot-sourced. The caller must define
# Write-Log([string]$Message, [string]$Level = "INFO").

function Invoke-PDWinGetProcess {
    # Runs "& <WinGetPath> <Arguments>" in a child Windows PowerShell process with a time limit, and logs the
    # output. A child process (as the WinGet test has always used) keeps a WinGet problem out of this session; the
    # child exits with WinGet's own exit code. If the child runs past $TimeoutSec, its whole process tree is
    # stopped. Returns one object: ExitCode ($null on timeout), TimedOut, Output (stdout + stderr text),
    # Lines (logged output lines) and ElapsedSec. Does not change $LASTEXITCODE except through taskkill on timeout.
    # $Arguments is put into the child command as written, so it must come from the calling script, not from input;
    # a caller that puts a value from its parameters into it must first check that value against a strict pattern.
    param(
        [string]$WinGetPath,
        [string]$Arguments,
        [int]$TimeoutSec
    )

    $label = "winget $Arguments"
    $taskkill = Join-Path $env:SystemRoot 'System32\taskkill.exe'
    $quotedWinGet = "'" + ([string]$WinGetPath).Replace("'", "''") + "'"
    $childCommand = "& $quotedWinGet $Arguments; " + 'if ($null -eq $LASTEXITCODE) { exit 1 }; exit $LASTEXITCODE'

    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $startInfo.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' + $childCommand + '"'
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardInput = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true

    Write-Log "Running: $label (time limit: $($TimeoutSec)s)..."
    $process = $null
    try {
        # Stopwatch, not the system clock: a time sync can move the clock and would stretch or cut the limit.
        $elapsed = [System.Diagnostics.Stopwatch]::StartNew()
        $process = [System.Diagnostics.Process]::Start($startInfo)
        $process.StandardInput.Close() # Any prompt reads end-of-input instead of waiting
        # Both streams are read in the background so a full pipe can never block the child
        $stdOutTask = $process.StandardOutput.ReadToEndAsync()
        $stdErrTask = $process.StandardError.ReadToEndAsync()

        $timedOut = $False
        while (-not $process.WaitForExit(250)) {
            if ($elapsed.Elapsed.TotalSeconds -ge $TimeoutSec) { $timedOut = $True; break }
        }
        if ($timedOut) {
            Write-Log "$label still running after $($TimeoutSec)s. Stopping process tree (PID $($process.Id))..." "WARNING"
            & $taskkill /T /F /PID $process.Id 2>&1 | Out-Null
            [void]$process.WaitForExit(10000)
        }
        $elapsed.Stop()

        # Once the tree is gone the pipes close and the reads finish; the wait is bounded either way
        [void][System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($stdOutTask, $stdErrTask), 10000)
        $output = ''
        if ($stdOutTask.Status -eq 'RanToCompletion') { $output += $stdOutTask.Result }
        if ($stdErrTask.Status -eq 'RanToCompletion') { $output += "`n" + $stdErrTask.Result }
        # Skip blank lines and the progress spinner
        $lines = @($output -split '\r\n|\r|\n' | Where-Object { $_ -notmatch '^\s*[-\\|/]?\s*$' })
        ForEach ($line in $lines) { Write-Log "WINGET: $line" }

        $exitCode = $null
        if ($timedOut) {
            Write-Log ("{0} timed out after {1}s" -f $label, $TimeoutSec) "WARNING"
        } else {
            $exitCode = $process.ExitCode
            Write-Log ("{0} finished in {1:N1}s with exit code {2} (0x{2:X8})" -f $label, $elapsed.Elapsed.TotalSeconds, $exitCode)
        }

        return [pscustomobject]@{
            ExitCode   = $exitCode
            TimedOut   = $timedOut
            Output     = $output
            Lines      = $lines
            ElapsedSec = $elapsed.Elapsed.TotalSeconds
        }
    } finally {
        if ($process) {
            try {
                if (-not $process.HasExited) { & $taskkill /T /F /PID $process.Id 2>&1 | Out-Null }
            } catch { }
            $process.Dispose()
        }
    }
}
