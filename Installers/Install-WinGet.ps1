# Check/Install WinGet

Param(


    [Parameter(Mandatory=$true)]
    [string]$WorkingDirectory, # Recommended param: "C:\ProgramData\COMPANY_NAME"

    [Boolean]$forcemachinecontext=$false,

    [Boolean]$ReturnWinGetPath=$False # This returns the path WinGet at the end of the script instead of Exit 0. Return is needed if being ran as a component of another scirpt.




)

##########
## Vars ##
##########

$LocalRepoPath = "$WorkingDirectory\$RepoNickName"
$LogRoot = "$WorkingDirectory\Logs\Installer_Logs"
$LogPath = "$LogRoot\Install-WinGet_Log_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"
$ThisFileName = $MyInvocation.MyCommand.Name

# Time limit for downloading the App Installer bundle (about 217 MB) in Install-WinGet Method 1. Intune runs
# installs one at a time, so a stalled download would hold up every install behind it.
$WinGetBundleDownloadTimeoutSec = 1800

# Time limit for the WinGet search run by TestWinGet. A healthy search finishes in seconds; a search that hangs
# (stalled source, a prompt, a stuck App Installer) would otherwise hold up every install queued behind it.
$WinGetTestTimeoutSec = 300

# Time limit for each "winget source ..." call in PrepWinGetSources. A source update downloads the source package
# and normally takes well under a minute; a stalled one would otherwise hold up every install queued behind it.
$WinGetSourceTimeoutSec = 300



###############
## Functions ##
###############

function Write-Log {
    param(
        [string]$Message,
        [string]$Level = "INFO"
    )
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logEntry = "[$timestamp] [$Level] $Message"
    
    switch ($Level) {
        "ERROR"   { Write-Host $logEntry -ForegroundColor Red }
        "WARNING" { Write-Host $logEntry -ForegroundColor Yellow }
        "SUCCESS" { Write-Host $logEntry -ForegroundColor Green }
        "DRYRUN"  { Write-Host $logEntry -ForegroundColor Cyan }
        default   { Write-Host $logEntry }
    }
    
    # Ensure log directory exists
    $logDir = Split-Path $LogPath -Parent
    if (!(Test-Path $logDir)) {
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
    }
    
    # Resilient log write: retry an atomic append so a transient AV/EDR file lock
    # (Defender, CrowdStrike, etc.) cannot throw "Stream was not readable" and spam the
    # console. Encoding::Default (system ANSI) matches the prior Add-Content behavior.
    for ($logAttempt = 1; $logAttempt -le 5; $logAttempt++) {
        try {
            [System.IO.File]::AppendAllText($LogPath, $logEntry + [Environment]::NewLine, [System.Text.Encoding]::Default)
            break
        } catch {
            if ($logAttempt -eq 5) { break }   # give up quietly after ~160ms of retries
            Start-Sleep -Milliseconds 40
        }
    }
}

# NOTE: This function will not use write-log.
function Test-PathSyntaxValidity {
    param(
        [Parameter(Mandatory=$true)]
        [hashtable]$Paths,
        [switch]$ExitOnError
    )
    
    # Windows illegal path characters (excluding : for drive letters and \ for path separators)
    $illegalChars = '[<>"|?*]'
    
    # Reserved Windows filenames
    $reservedNames = @(
        'CON', 'PRN', 'AUX', 'NUL',
        'COM1', 'COM2', 'COM3', 'COM4', 'COM5', 'COM6', 'COM7', 'COM8', 'COM9',
        'LPT1', 'LPT2', 'LPT3', 'LPT4', 'LPT5', 'LPT6', 'LPT7', 'LPT8', 'LPT9'
    )
    
    $allValid = $true
    $issues = @()
    
    foreach ($paramName in $Paths.Keys) {
        $path = $Paths[$paramName]
        
        # Skip if null or empty
        if ([string]::IsNullOrWhiteSpace($path)) {
            $issues += "Parameter '$paramName' is null or empty"
            $allValid = $false
            continue
        }
        
        # Check for trailing backslash before closing quote pattern (common BAT file issue)
        if ($path -match '\\["\' + "']$") {
            $issues += "Parameter '$paramName' has trailing backslash before quote: '$path' - This will cause escape character issues"
            $allValid = $false
        }
        
        # Check for illegal characters
        if ($path -match $illegalChars) {
            $matches = [regex]::Matches($path, $illegalChars)
            $foundChars = ($matches | ForEach-Object { $_.Value }) -join ', '
            $issues += "Parameter '$paramName' contains illegal characters ($foundChars): '$path'"
            $allValid = $false
        }
        
        # Check for invalid double backslashes (except at start for UNC paths)
        if ($path -match '(?<!^)\\\\') {
            $issues += "Parameter '$paramName' contains double backslashes (not a UNC path): '$path'"
            $allValid = $false
        }
        
        # Check for reserved Windows names in path components
        $pathComponents = $path -split '[\\/]'
        foreach ($component in $pathComponents) {
            $nameWithoutExt = [System.IO.Path]::GetFileNameWithoutExtension($component)
            if ($nameWithoutExt -in $reservedNames) {
                $issues += "Parameter '$paramName' contains reserved Windows name '$nameWithoutExt': '$path'"
                $allValid = $false
            }
        }
        
        # Check for paths that are too long (MAX_PATH = 260 characters in Windows)
        if ($path.Length -gt 260) {
            $issues += "Parameter '$paramName' exceeds maximum path length (260 characters): '$path' (Length: $($path.Length))"
            $allValid = $false
        }
        
        # Check for invalid drive letter format
        if ($path -match '^[a-zA-Z]:' -and $path -notmatch '^[a-zA-Z]:\\') {
            $issues += "Parameter '$paramName' has invalid drive format (missing backslash after colon): '$path'"
            $allValid = $false
        }
        
        # Check for spaces at beginning or end of path (common copy-paste issue)
        if ($path -ne $path.Trim()) {
            $issues += "Parameter '$paramName' has leading or trailing whitespace: '$path'"
            $allValid = $false
        }
    }
    
    # Report results
    if (-not $allValid) {
        Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX PATH VALIDATION FAILED - Issues detected:"
        foreach ($issue in $issues) {
            Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX - $issue"
        }
        
        if ($ExitOnError) {
            Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX Exiting script due to path validation errors"
            Exit 1
        }
    } else {
        Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX Path validation successful - all parameters valid"
    }
    
    #return $allValid

}

function Invoke-PDWinGetProcess {
    # Runs "& <WinGetPath> <Arguments>" in a child Windows PowerShell process with a time limit, and logs the
    # output. A child process (as the WinGet test has always used) keeps a WinGet problem out of this session; the
    # child exits with WinGet's own exit code. If the child runs past $TimeoutSec, its whole process tree is
    # stopped. Returns one object: ExitCode ($null on timeout), TimedOut, Output (stdout + stderr text),
    # Lines (logged output lines) and ElapsedSec. Does not change $LASTEXITCODE except through taskkill on timeout.
    # $Arguments is put into the child command as written, so it must come from this script, not from input.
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

# Simple tester to see if current $WinGet path is working. This is used throughout the script to test if WinGet is working at various stages and locations.
Function TestWinGet {

    Write-Log "Function: $($MyInvocation.MyCommand.Name) | Begin"

    Try {

        Write-Log "Current WinGet command: $WinGet"
        $whoami = [Environment]::UserName
        Write-Log "Current user: $whoami"

        PrepWinGetSources

        # Pass = exit code 0 AND the package ID appears in the output
        $SearchId = 'Microsoft.PowerShell'
        Write-Log "Running test..."
        $Search = Invoke-PDWinGetProcess -WinGetPath $WinGet -Arguments "search --id $SearchId --exact --source winget --accept-source-agreements" -TimeoutSec $WinGetTestTimeoutSec

        If ($Search.TimedOut) {
            Throw ("WinGet search timed out after {0}s" -f $WinGetTestTimeoutSec)
        }
        If ($Search.ExitCode -ne 0) {
            Throw ("WinGet search failed with exit code {0} (0x{0:X8})" -f $Search.ExitCode)
        }
        If ($Search.Output -notlike "*$SearchId*") {
            Throw "WinGet search exited with code 0 but $SearchId was not in its output"
        }

        Write-Log "WinGet working at target destination: $WinGet"
        Write-Log "Function: $($MyInvocation.MyCommand.Name) | End"

        # Callers of Install-WinGet.ps1 check $LASTEXITCODE after it returns
        $global:LASTEXITCODE = 0
        Return $True

    } catch {

        Write-Log "WinGet not working. Error: $_" "WARNING"
        Write-Log "Function: $($MyInvocation.MyCommand.Name) | End"

        Return "WinGet not working. Error: $_"

    }


}

# Looks for WinGet in various locations and tests if it works. Returns path to $WinGet if successful, "Failure" if not.
Function Check-WinGet{

    Write-Log "Function: $($MyInvocation.MyCommand.Name) | Begin"

    # TODO: I should turn this into sub-functions...

    #$NeedToInstallWinGet = $False


    # Determine if/where WinGet is 
    
    # Default path
    #NOTE: This is honestly not needed, the script is going to look for a more reliable location. Keeping it here just in case.
    <#
        Write-Log "--- Checking if WinGet exists in PATH ---"
        Try {

            $winget = "winget.exe"
            $Test = TestWinGet
            if ($Test -ne $True){Throw $Test} else {

                Write-Log "WinGet is present and working via PATH variable at: $winget"
                $WinGet = $winget

            }


        } Catch {

            Write-Log "WinGet not accessible via path. Error: $_"
            # Write-Log "Assumed that it is not installed. Proceeding to install."
            # $NeedToInstallWinGet = $True
        }

    #>

    # Program Files location
        Write-Log "--- Checking if WinGet exists in Program Files location ---"
        $WinGetSystemFilesLocation = $Null
        $ProgramFilesLocationSuccess = $False
        Try {

                $resolveWingetPath = Resolve-Path "C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_*__8wekyb3d8bbwe"
                
                if ($resolveWingetPath) {
                    $wingetPath = $resolveWingetPath[-1].Path
                    $wingetPath = $wingetPath + "\winget.exe"
                    Write-Log "Found WinGet path: $wingetPath"
                    $winget = $wingetPath

                    $Test = TestWinGet
                    if ($Test -ne $True){Throw $Test} else {

                        Write-Log "WinGet is present and working in Program Files at: $winget"
                        $WinGetSystemFilesLocation = $Winget
                        $ProgramFilesLocationSuccess = $True

                    }

                
                } else {

                    Throw "Could not resolve WinGet path."

                }

        } Catch {

            Write-Log "WinGet at Program Files location could not be used. This could be because access to the path was denied. Return message: $_" "WARNING"

        }

    # AppData location
        Write-Log "--- Checking if WinGet exists in an AppData location ---"
        $AppDataLocationSuccess = $False
        $AppDataSuccessfulPaths = @()
        Try {

            # Paths to test
            $WinGetPaths = @(
                "$env:LOCALAPPDATA\Microsoft\WindowsApps\winget.exe",
                "$env:LOCALAPPDATA\Microsoft\WindowsApps\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe\winget.exe"
            )

            ForEach ($WinGetPath in $WinGetPaths) {

                Write-Log "Testing WinGet path at: $WinGetPath"
                
                Try {

                    if (Test-Path ($WinGetPath)) {

                        Write-Log "Confirmed WinGet exists at: $WinGetPath"
                        Write-Log "Now checking if this path is callable"

                        $WinGet = $WinGetPath
                        $Test = TestWinGet
                        if ($Test -ne $True){
                            
                            Throw "WinGet found at $WinGetPath but not working: $Test"
                        
                        } else {

                            Write-Log "Confirmed this path for WinGet is callable: $WinGetPath"
                            $AppDataSuccessfulPaths += $WinGetPath
                            $AppDataLocationSuccess = $True

                        }


                    } else {

                        Throw "Could not find WinGet at $WinGetPath"
                    }

                } Catch {

                    Write-Log "Could not use path: $WinGetPath"
                    Write-Log "Error received: $_"

                }


            }

            if ($AppDataLocationSuccess -eq $False){

                Throw "No successful paths"

            } else {

                Write-Log "Here are your successful AppData paths for WinGet: $AppDataSuccessfulPaths"

            }
        } Catch {

            Write-Log "Could not resolve any AppData paths for WinGet. Error message: $_" "WARNING"

        }

    # NEEDS TESTING
    # This snippet will attempt to have WinGet run as System. Currently can't fully test because a bunch of Microsoft services are offline (10/29/25)
        <#
        Write-Log "--- Attempting to run as System ---"

        # TODO: I need to add proper logging
        $RunAsSystemSuccess = $False
        Try {

            Write-Log "Installing module: Invoke-CommandAs"
            Write-Log "Installing pre-reqs first."

            # Check your current PowerShellGet version
            $CurrentPSgetVer = Get-Module -Name PowerShellGet -ListAvailable | Select-Object "Version"
            Write-Log "Current PowerShellGet version: $CurrentPSgetVer"

            # Update PowerShellGet
            Write-Log "Attempting to update PowerShellGet"
            Install-Module -Name PowerShellGet -Force -AllowClobber

            Write-Log "Installing NuGet" # TODO: I should see if I can swap this out with the dedicated function
            # 1) Install NuGet package provider silently if missing
            if (-not (Get-PackageProvider -Name NuGet -ListAvailable -ErrorAction SilentlyContinue)) {
                Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -Confirm:$false
            } else { Write-Log "NuGet already present"}

            Write-Log "Trusting PowerShell Gallery"
            # 2) Trust the PowerShell Gallery to avoid the "Untrusted repository" prompt
            if ((Get-PSRepository -Name PSGallery -ErrorAction SilentlyContinue).InstallationPolicy -ne 'Trusted') {
                Set-PSRepository -Name PSGallery -InstallationPolicy Trusted
            } else {Write-Log "PowerShell Gallery already trusted"}

            Write-Log "Installing module: Invoke-CommandAs"
            # 3) Install the module without prompts
            # Use -Scope CurrentUser if you don't have admin rights; otherwise AllUsers is fine.
            Install-Module -Name Invoke-CommandAs -Repository PSGallery -Force -Confirm:$false -Scope AllUsers

            Write-Log "Attempting to test if WinGet runs" # NEEDS TESTING. Really just need to figure out how to pass vars in and out of this script block.

            Invoke-CommandAs -ScriptBlock {

                    Try {

                        Write-Log "Current WinGet command: $WinGet"
                        $whoami = [Environment]::UserName
                        Write-Log "Current user: $whoami"
                        Write-Log "Running test..."
                        #& $WinGet --info --accept-source-agreements| out-null
                        & $winget search "Microsoft.PowerShell" --accept-source-agreements | out-null # this function will force accept of source agreements
                        Write-Log "WinGet working at target destination."
                        Return $True

                    } catch {

                        Write-Log "WinGet not working. Error: $_" "WARNING"
                        Return "WinGet not working. Error: $_"

                    }
            
            
            } -AsSystem

            if ($LASTEXITCODE -ne 0) { Throw $LASTEXITCODE}

        } Catch {

            Write-Log "Failed to use Invoke-CommandAs. Error: $_"

        }
        #>

    # NEEDS TESTING
    # Another snippet that runs as logged in user instead of script runner.
        <#
    
        Write-Log "--- Attempting to run as Windows User ($LoggedInUser) ---"

        $RunAsWindowsUserSuccess = $False
        Try {

            Write-Log "Installing module: Invoke-CommandAs"
            Write-Log "Installing pre-reqs first."

            Write-Log "Installing NuGet"
            # 1) Install NuGet package provider silently if missing
            if (-not (Get-PackageProvider -Name NuGet -ListAvailable -ErrorAction SilentlyContinue)) {
                Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -Confirm:$false
            } else { Write-Log "NuGet already present"}

            Write-Log "Trusting PowerShell Gallery"
            # 2) Trust the PowerShell Gallery to avoid the "Untrusted repository" prompt
            if ((Get-PSRepository -Name PSGallery -ErrorAction SilentlyContinue).InstallationPolicy -ne 'Trusted') {
                Set-PSRepository -Name PSGallery -InstallationPolicy Trusted
            } else {Write-Log "PowerShell Gallery already trusted"}

            Write-Log "Installing module: Invoke-CommandAs"
            # 3) Install the module without prompts
            # Use -Scope CurrentUser if you don't have admin rights; otherwise AllUsers is fine.
            Install-Module -Name Invoke-CommandAs -Repository PSGallery -AcceptLicense -Force -Confirm:$false -Scope AllUsers


            Write-Log "Attempting to test if WinGet runs" # NEEDS TESTING
            Invoke-CommandAs -ScriptBlock { TestWinGet } -AsUser $LoggedInUser


            if ($LASTEXITCODE -ne 0) { Throw $LASTEXITCODE}

        } Catch {

            Write-Log "Failed to use Invoke-CommandAs. Error: $_"

        }

        #>

    # Return failure if nothing works so far

    if ($AppDataLocationSuccess -eq $False -and $ProgramFilesLocationSuccess -eq $False -and $RunAsSystemSuccess -eq $False){

        Write-Log "No Successful intances of WinGet found." "WARNING"
        Return "Failure"

    }

    #Determine if running in system or user context
    Write-Log "--- Checking if script is being ran as System or User ---"
    Try {
    
        if ($env:USERNAME -like "*$env:COMPUTERNAME*" -or $forcemachinecontext -eq $true -or $scriptUser -eq "NT AUTHORITY\SYSTEM") {
            Write-Log "Running in System Context"
            $Context = "Machine"

            if($ProgramFilesLocationSuccess -eq $True){

                # Use Program Files location
                Write-Log "Using ProgramFiles location..."
                $WinGet = $WinGetSystemFilesLocation

            } else {

                Write-Log "ProgramFiles location not available" "WARNING"
                Throw "ProgramFiles location not available"


            }



        } else {

            Write-Log "Running in User Context"
            $Context = "User"


            if ($AppDataLocationSuccess -eq $True){
            
                # Use AppData location primarily...
                Write-Log "Using AppData location..."
                $winget = $AppDataSuccessfulPaths[0] 

            } elseif ($ProgramFilesLocationSuccess -eq $True){

                # Use ProgramFiles location secondarily...
                Write-Log "Using ProgramFiles location..."
                $winget = $WinGetSystemFilesLocation

            } else {

                # Return error if neither are available...
                Write-Log "Neither AppData not ProgamFiles location are available." "WARNING"
                Throw "Neither AppData not ProgamFiles location are available." 

            }

        }

        Write-Log "Final WinGet path: $WinGet"
        Write-Log "Running final check if winget works"
        # Final check?
        $Test = TestWinGet

        Write-Log "Function: $($MyInvocation.MyCommand.Name) | End"

        if ($Test -ne $True){ 

            return "Failure"

        } else {

            return $WinGet
        }

    } Catch {

        Write-Log "Could not get WinGet running in config for $context context. Error: $_" "WARNING"
        Write-Log "Function: $($MyInvocation.MyCommand.Name) | End"

        return "Failure"

    }

    

    # default
    #$winget = "winget.exe"



    ###
    # Write-Log "We are going to pretend that WinGet is not working for testing purposes." "WARNING"
    # $Result = $False
    ###

    

}

Function CheckAndInstall-NuGet{

    Write-Log "Installing NuGet"
    # 1) Install NuGet package provider silently if missing
    if (-not (Get-PackageProvider -Name NuGet -ListAvailable -ErrorAction SilentlyContinue)) {
        Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -Confirm:$false
    } else { Write-Log "NuGet already present"}

    Write-Log "Trusting PowerShell Gallery"
    # 2) Trust the PowerShell Gallery to avoid the "Untrusted repository" prompt
    if ((Get-PSRepository -Name PSGallery -ErrorAction SilentlyContinue).InstallationPolicy -ne 'Trusted') {
        Set-PSRepository -Name PSGallery -InstallationPolicy Trusted
    } else {Write-Log "PowerShell Gallery already trusted"}

}

function Save-PDDownloadWithDeadline {
    # Downloads $Url to $OutFile, streaming to disk, with a hard wall-clock limit of $TimeoutSec over the whole
    # transfer. In Windows PowerShell 5.1, Invoke-WebRequest -TimeoutSec does not bound reading the body, and a
    # cancellation token may not interrupt a blocked read on .NET Framework, so every network wait (response
    # headers, each body read) is a Task.Wait bounded by the time left. Redirects are followed.
    # Throws TimeoutException when the limit is reached; on any failure the partial file is deleted and the
    # error is thrown. Everything is disposed on every path.
    param(
        [string]$Url,
        [string]$OutFile,
        [int]$TimeoutSec
    )

    Add-Type -AssemblyName System.Net.Http
    # Stopwatch, not the system clock: a time sync during setup can move the clock and would stretch or cut the limit.
    $elapsed = [System.Diagnostics.Stopwatch]::StartNew()
    $msLeft = { [int][Math]::Max(0, [Math]::Ceiling(($TimeoutSec * 1000.0) - $elapsed.Elapsed.TotalMilliseconds)) }
    $timeoutMessage = "Download did not finish within $($TimeoutSec)s: $Url"

    $client = $null
    $response = $null
    $source = $null
    $target = $null
    try {
        $handler = New-Object System.Net.Http.HttpClientHandler
        $handler.AllowAutoRedirect = $true
        $client = New-Object System.Net.Http.HttpClient($handler) # The client disposes the handler
        $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan # The deadline below is the limit
        $client.DefaultRequestHeaders.UserAgent.ParseAdd('PowerDeploy')

        $getTask = $client.GetAsync($Url, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead)
        if (-not $getTask.Wait((& $msLeft))) { throw (New-Object System.TimeoutException $timeoutMessage) }
        $response = $getTask.Result
        if (-not $response.IsSuccessStatusCode) {
            throw "HTTP $([int]$response.StatusCode) $($response.ReasonPhrase): $Url"
        }
        $expectedLength = $response.Content.Headers.ContentLength

        $streamTask = $response.Content.ReadAsStreamAsync()
        if (-not $streamTask.Wait((& $msLeft))) { throw (New-Object System.TimeoutException $timeoutMessage) }
        $source = $streamTask.Result

        $target = New-Object System.IO.FileStream($OutFile, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        $buffer = New-Object byte[] 81920
        [long]$written = 0
        while ($true) {
            $readTask = $source.ReadAsync($buffer, 0, $buffer.Length)
            if (-not $readTask.Wait((& $msLeft))) { throw (New-Object System.TimeoutException $timeoutMessage) }
            $read = $readTask.Result
            if ($read -le 0) { break }
            $target.Write($buffer, 0, $read)
            $written += $read
        }
        if ($null -ne $expectedLength -and $written -ne $expectedLength) {
            throw "Download ended early: received $written of $expectedLength bytes: $Url"
        }
    } catch {
        $failure = $_
        if ($target) { $target.Dispose(); $target = $null }
        try {
            if (Test-Path -LiteralPath $OutFile) { Remove-Item -LiteralPath $OutFile -Force -ErrorAction Stop }
        } catch { }
        throw $failure
    } finally {
        if ($target) { $target.Dispose() }
        if ($source) { $source.Dispose() }
        if ($response) { $response.Dispose() }
        if ($client) { $client.Dispose() }
    }
}

Function Install-WinGet {

    # Methods run in name order (Install-WinGet-1-..., -2-, -4-) until one works.

    # Method 1 (runs first): Microsoft's aka.ms/getwinget link, no GitHub API lookup
    Function Install-WinGet-1-Offline-installer--Add-AppxProvisionedPackage-Online{
        # TODO: NEEDS TESTING
        # METHOD: Offline-installer--Add-AppxProvisionedPackage-Online 
        Write-Log "Function: $($MyInvocation.MyCommand.Name) | Begin"

        try {

            Write-Log "Attempting to provision App Installer (offline)..."
            $temp = join-path $WorkingDirectory "Temp\AppInstaller"
            #y$temp = Join-Path $env:TEMP "AppInstaller"
            Write-Log "Creating download folder: $temp"
            New-Item -path $temp -ItemType "Directory" -Force | Out-Null
            $bundle = Join-Path $temp "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.msixbundle"
            
            # Use official shortlink which redirects to the current App Installer bundle
            $url = "https://aka.ms/getwinget"
            Write-Log "Downloading the App Installer bundle from $url to $bundle (time limit: $($WinGetBundleDownloadTimeoutSec)s)..."
            try {
                Save-PDDownloadWithDeadline -Url $url -OutFile $bundle -TimeoutSec $WinGetBundleDownloadTimeoutSec
            } catch {
                $downloadError = $_.Exception
                while ($downloadError.InnerException) { $downloadError = $downloadError.InnerException }
                Write-Log "App Installer bundle download failed ($($downloadError.GetType().FullName): $($downloadError.Message))" "WARNING"
                throw
            }
            Write-Log "Downloaded the App Installer bundle." "SUCCESS"

            Add-AppxProvisionedPackage -Online -PackagePath $bundle -SkipLicense | Out-Null
            Write-Log "Provisioned App Installer."

        } catch {

            #throw "Provisioning failed: $($_.Exception.Message)"
            Write-Log "Provisioning failed: $_" "ERROR"
            throw "$_"

        }

    }

    # Method 2: third-party winget-install script. It looks up the WinGet release on api.github.com (60
    # requests per hour per public IP, shared by every device behind the same address), both as SYSTEM and
    # when run by a local admin, so it runs after Method 1.
    Function Install-WinGet-2-AsherotoScript{

        # METHOD: Asheroto installer script
        Write-Log "Function: $($MyInvocation.MyCommand.Name) | Begin"

        # Pre Reqs
        Write-Log "Running pre-reqs"
        CheckAndInstall-NuGet

        Try{

            Write-Log "Now installing WinGet via Asheroto script"
            Install-Script -Name winget-install -Force -Scope CurrentUser 2>&1
            # Refresh environment variables
            Start-Sleep 3
            $env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User")
            Start-Sleep 3
            #$result =
            winget-install -force # More options to try: https://github.com/asheroto/winget-install
            #ForEach ($line in $result) { Write-Log "WINGET-INSTALL: $line" } #; if ($LASTEXITCODE -ne 0) {Write-Log "SCRIPT: $ThisFileName | END | Failed. Exit code: $LASTEXITCODE" "ERROR"; Exit 1 }

            Write-Log "WinGet installed successfully."

        } Catch {

            Write-Log "Provisioning failed: $_" "ERROR"
            throw "$_"

        }

        # Start-Sleep -Seconds 5
        # $winget = Get-WingetPath
    }

    # Method 3 was removed: it asked api.github.com for the same bundle Method 1 downloads, and installed it
    # for the current account only.

    # Method 4
    Function Install-WinGet-4-OfficialMethod{

        # TODO: NEEDS TESTING
        # Use official MS Sandbox snippet (modified): https://learn.microsoft.com/en-us/windows/package-manager/winget/#install-winget
        Write-Log "Function: $($MyInvocation.MyCommand.Name) | Begin"
        
        # Pre Reqs?
        Write-Log "Running pre-reqs"
        CheckAndInstall-NuGet
        
        Try {
            
            $progressPreference = 'silentlyContinue'
            Write-Log "Installing WinGet PowerShell module from PSGallery..."
            # Install-PackageProvider -Name NuGet -Force | Out-Null
            Install-Module -Name Microsoft.WinGet.Client -Force -Repository PSGallery | Out-Null
            # Write-Host "Using Repair-WinGetPackageManager cmdlet to bootstrap WinGet..."
            # Repair-WinGetPackageManager -AllUsers
            # Write-Host "Done."
            
        } Catch {

            Write-Log "Provisioning failed: $_" "ERROR"
            throw "$_"

        }

    }

    ## Main Mini ##
    $InstallSuccess = $False
    $Counter = 0
    $MethodsToUse = @()
    $methods = Get-Command -CommandType Function -Name "Install-WinGet-*" | Select-Object -ExpandProperty Name
    $methods | ForEach-Object {$MethodsToUse+=$_}
    $max = $MethodsToUse.count
    $counterMax = $max

    # Run each WinGet install method until success
    Do {

        $TargetMethod = $MethodsToUse[$Counter]

        Try {


            Write-Log "--- Now doing: $TargetMethod ---"

            Write-Log "Killing WinGet processes..." # This may not be necessary
            Get-Process winget, AppInstallerCLI -ErrorAction SilentlyContinue | Stop-Process -Force
            taskkill /IM winget.exe /T /F
            taskkill /IM AppInstallerCLI.exe /T /F

            Write-Log "Now running method $TargetMethod"
            & $TargetMethod

            Write-Log "Resolving path of WinGet"
            $WinGet = Check-WinGet

            # Shouldn't be needed, Check-WinGet runs a test
            # Write-Log "Testing method: $TargetMethod"
            # $result = test-WinGet
            
            If ($WinGet -eq "Failure") {

                Throw "Check the logs for Check-WinGet for more details on why WinGet is not working after using method: $TargetMethod"

            } else {

                $InstallSuccess = $True

            }

        } Catch {

            Write-Log "Failed at install winget method: $TargetMethod with the following error: $_" "WARNING"

        }

        $Counter++
        Write-Log "Counter: $counter / $counterMax"

    } while ($InstallSuccess -eq $False -and $counter -ne $counterMax) 


    If($InstallSuccess -eq $False){

        Write-Log "Could not install WinGet" "ERROR"
        Exit 1

    } else {

        Write-Log "--- Install of WinGet reported success by using method: $TargetMethod ---"

    }


    # Post-Install

    PrepWinGetSources

    Write-Log "Install success"
    Return $WinGet

}

Function PrepWinGetSources{

    Try {
        # Prep sources (first-run) and install packages
        Write-Log "Prepping WinGet source"
        # A failed or timed-out call is logged and the next one still runs; the result of the WinGet test
        # (TestWinGet) decides whether WinGet works.
        ForEach ($SourceArguments in @('source reset --force', 'source update')) {
            $SourceRun = Invoke-PDWinGetProcess -WinGetPath $winget -Arguments $SourceArguments -TimeoutSec $WinGetSourceTimeoutSec
            if ($SourceRun.TimedOut) {
                Write-Log "winget $SourceArguments was stopped after $($WinGetSourceTimeoutSec)s. Continuing." "WARNING"
            } elseif ($SourceRun.ExitCode -ne 0) {
                Write-Log ("winget {0} exited with code {1} (0x{1:X8}). Continuing." -f $SourceArguments, $SourceRun.ExitCode) "WARNING"
            }
        }
    } Catch {
        Write-Log "Could not prep WinGet sources. Error: $_" "ERROR"
        # throw "$_"
    }
}

##########
## Main ##
##########

## Pre-Check

Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"
Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX PRE-CHECK for SCRIPT: $ThisFileName"
Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX NOTE: PRE-CHECK is not logged"
Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX Checking if supplied paths are valid"
# Test the paths

if ($UpdateLocalRepoOnly -eq $True){

    $pathsToValidate = @{
        'WorkingDirectory' = $WorkingDirectory

    }

} else {

    $pathsToValidate = @{
        'WorkingDirectory' = $WorkingDirectory
    }

}
Test-PathSyntaxValidity -Paths $pathsToValidate -ExitOnError

Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX Checking the user contexts..."
Try{
    $scriptUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX Script User: $scriptUser"

    $loggedInUser = (Get-WmiObject -Class Win32_ComputerSystem).UserName
    Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX Windows User: $loggedInUser"

    $isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX Is Script User admin? $isAdmin"

} Catch {
    Write-Error "Could not collect user context info. Error: $_"
    Exit 1
}

Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"



#####################
## Begin main body ##
#####################


Write-Log "+++++ WinGet Installer +++++"
Write-Log "WorkingDirectory: $WorkingDirectory"
Write-Log "Force Machine Install Context: $forcemachinecontext"
Write-Log "Return WinGet Path: $ReturnWinGetPath"
Write-Log "Script User: $scriptUser"
Write-Log "Windows User: $loggedInUser"

Write-Log "++++++++++++++++++++++++++++"

##  Figure out use case situation ##
Write-Log "----- Determining script context -----"
# Am I running as the same account as the Windows session?
if ($scriptUser -eq $loggedInUser) {
    Write-Log "Script is running as the logged-in user: $scriptUser"

    # Am I running as an admin account?
    if ($isAdmin) {
        Write-Log "Running with Administrator privileges. All should be good."
    } else {
        Write-Log "NOT running with Administrator privileges. Script will likely fail. You are advised to either script while logged in to a local admin account, ran as that local admin. Script will not exit at this point." "WARNING"
    }

} else {

    Write-Log "Script user ($scriptUser) differs from logged-in user ($loggedInUser). If Script User is System, this should be fine."

    # Am I running as system?
    if ($scriptUser -eq "NT AUTHORITY\SYSTEM") {
        Write-Log "Running as SYSTEM account. All should be good."
    } else {
        Write-Log "NOT running as SYSTEM (Current Script User: $scriptUser). YOU MAY RUN IN TO ISSUES. If this user has their own profile on this machine already with WinGet installed in that profile, this script may return a success. Script will not exit at this point." "WARNING"
    }

}
Write-Log "--------------------------------------"


## 

# Check if WinGet is installed
Write-Log "Checking if WinGet is installed..."

$WinGet = Check-WinGet

# If check failed...
if ($WinGet -eq "Failure"){
    
    # ...Attempt to install WinGet...
    Write-Log "Failed to confirm WinGet is installed and working. Now proceeding to attempt installing WinGet." "WARNING"
    
    Install-WinGet
    
    $WinGet = Check-WinGet

    # Final check
    if ($WinGet -eq "Failure"){

        Write-Log "SCRIPT: $ThisFileName | END | Failed to confirm WinGet is working after installation. Please investigate." "ERROR"
        Exit 1

    }

}

Write-Log "WinGet check/install success!! Final location: $WinGet" #"SUCCESS"
# Return the path of WinGet to be used
if ($ReturnWinGetPath -eq $True){

    Write-Log "++++++++++++++++++++++++++++"
    Write-Log "SCRIPT: $ThisFileName | END | Returning WinGet location..." #"SUCCESS"
    Return $WinGet
    
} else {

    Write-Log "++++++++++++++++++++++++++++"
    Write-Log "SCRIPT: $ThisFileName | END" "SUCCESS"

}