# App detection script. Runs from the local repo: Intune detection reaches it through a generated Git-Runner,
# and the installers call it directly. WinGet detection checks/installs WinGet with Installers\Install-WinGet.ps1.

## Vars

Param(

    [string]$AppToDetect,# = "Dell Command Update", # ENTER THE NICK NAME OF THE APPLICATION TO DETECT HERE    
    [Parameter(Mandatory=$true)]
    [string]$WorkingDirectory, # This is one of the few scripts that needs this param explicitly set. It is ran independently from InTune and doesn't inherit this param from anywhere.
    [string]$AppID,# = "Dell.CommandUpdate", # ENTER THE EXACT WINGET APP ID HERE
    [String]$DisplayName,# = "Dell Command Update", # ENTER THE DISPLAY NAME TO SEARCH FOR IN REGISTRY OR AppXProvisionedPackage HERE,
    [String]$AppXpackageName, # ENTER THE EXACT APPX PACKAGE NAME HERE
    [String]$SkipWinGet = $False, # if true, WinGet functionality will be skipped. This is useful for end user sessions where winget is not accessible, for example when using an elevated session within a non admin user session.
    [int]$FinalCheckRetryCount = 5,
    [String]$DetectMethod# = "WinGet" # Possible values: "WinGet", "MSI_Registry"

)


$forcemachinecontext=$false
# $ReturnWinGetPath=$False # I don't remember why I had this here...


$LocalRepoPath = "$WorkingDirectory\$RepoNickName"
$LogRoot = "$WorkingDirectory\Logs\Detection_Logs"
$ThisFileName = $MyInvocation.MyCommand.Name

# One copy of the WinGet check/install code, shared with the installers. This script lives in <repo>\Templates.
$InstallWinGetScript = Join-Path (Split-Path -Path $PSScriptRoot -Parent) 'Installers\Install-WinGet.ps1'

# Shared helper that runs a WinGet command with a time limit and no prompts (also used by Install-WinGet.ps1)
$InvokePDWinGetProcessScript = Join-Path (Split-Path -Path $PSScriptRoot -Parent) 'Installers\Invoke-PDWinGetProcess.ps1'

# Time limit for the "winget list" call in WinGet detection. A healthy list finishes in seconds. Intune processes
# no other app until a detection returns, so a list that hangs (a prompt, a stalled source) would stall the whole
# Enrollment Status Page. A timed-out list counts as not detected, so the installer runs.
$WinGetListTimeoutSec = 300

# Allowed WinGet package IDs for detection. The ID is put into a child PowerShell command line, so anything outside
# letters, digits and . _ + - is rejected rather than escaped. \z (not $) so a trailing newline cannot slip through.
$WinGetAppIdPattern = '^[A-Za-z0-9][A-Za-z0-9._+-]*\z'

# Make sure log path is clean because AppToDetect could be anything

$inputString = $AppToDetect

# 1. Get the list of illegal characters for the current OS
$illegalChars = [System.IO.Path]::GetInvalidFileNameChars()

# 2. Escape them for Regex (so characters like '[' or '.' don't break the logic)
$regexPattern = "[" + [RegEx]::Escape(-join $illegalChars) + "]"

# 3. Identify which characters are actually present in your string
$foundIllegal = [char[]]$inputString | Where-Object { $illegalChars -contains $_ } | Select-Object -Unique

if ($foundIllegal) {

    Write-Host "Found illegal characters in AppToDetect var: $( -join $foundIllegal )" -ForegroundColor Yellow

    # 4. Perform the replacement
    $cleanString = $inputString -replace $regexPattern, "-"

    Write-Host "Original: $inputString"
    Write-Host "Cleaned:  $cleanString" 

    Write-Host "This name will only be used in the log file name."

    $LogPath = "$LogRoot\DetectionScript-WinGet_$cleanString._Log_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"

} else {

    $LogPath = "$LogRoot\DetectionScript-WinGet_$AppToDetect._Log_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"
    
}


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

function Detect--MSI-ApplicationInstalled {

    if ($DisplayName -eq $null -or $DisplayName -eq ""){

        # Write-Log "SCRIPT: $ThisFileName | No DisplayName supplied for MSI_Registry detection. Exiting." "WARNING"
        # Return 1

        Write-Log "SCRIPT: $ThisFileName | No DisplayName supplied for MSI_Registry detection. Will attempt to use AppToDetect." "WARNING"
        $DisplayName = $AppToDetect

    }
    
    Write-Log "SCRIPT: $ThisFileName | Searching for application as MSI in registry: $DisplayName"
    
    try {
        # Check both 32-bit and 64-bit registry locations
        $registryPaths = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
        )
        
        Write-Log "Checking registry uninstall keys..."
        
        $installedApp = Get-ItemProperty -Path $registryPaths -ErrorAction SilentlyContinue | 
                        Where-Object { $_.DisplayName -like "*$DisplayName*" } | 
                        Select-Object -Property DisplayName, DisplayVersion, Publisher, InstallDate, UninstallString -First 1
        
        if ($installedApp) {
            Write-Log "Application found in registry!" "SUCCESS"
            Write-Log "  Display Name: $($installedApp.DisplayName)"
            if ($installedApp.DisplayVersion) {
                Write-Log "  Version: $($installedApp.DisplayVersion)"
            }
            if ($installedApp.Publisher) {
                Write-Log "  Publisher: $($installedApp.Publisher)"
            }
            if ($installedApp.InstallDate) {
                Write-Log "  Install Date: $($installedApp.InstallDate)"
            }
            
            Write-Log "SCRIPT: $ThisFileName | End | Application ""$DisplayName"" detected in registry" "SUCCESS"
            Write-Log "-----------------------------------------"
            Return 0
        } else {
            #Write-Log "Application not found in registry" "WARNING"
            Write-Log "SCRIPT: $ThisFileName | End | Application ""$DisplayName"" not detected in registry" "WARNING"
            Write-Log "-----------------------------------------"
            Return 1
        }
        
    } catch {
        Write-Log "SCRIPT: $ThisFileName | End | Error checking registry: $_" "ERROR"
        #Write-Log "SCRIPT: $ThisFileName | End"
        Write-Log "-----------------------------------------"
        Return 1
    }
}

Function Detect--WinGetApplicationInstalled {

    if($appID -eq $null -or $AppID -eq ""){

        Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | No AppID supplied for WinGet detection. Cannot run WinGet List." "WARNING"
        Return 1

    }

    if ([string]$AppID -notmatch $WinGetAppIdPattern) {

        Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END | AppID '$AppID' is not a valid WinGet package ID (allowed: letters, digits and . _ + -). Treating as not detected." "ERROR"
        Return 1

    }

    if (-not (Get-Command -Name 'Invoke-PDWinGetProcess' -CommandType Function -ErrorAction SilentlyContinue)) {

        Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END | Could not load $InvokePDWinGetProcessScript ($InvokePDWinGetProcessLoadError). Treating as not detected." "ERROR"
        Return 1

    }

    # Check if WinGet is installed
    Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) |Checking if WinGet is installed..."

    # Install-WinGet.ps1 checks WinGet, installs it if needed, and with -ReturnWinGetPath returns its path as the
    # last pipeline value (it writes its own log under Logs\Installer_Logs). Take only that value, so its other
    # output can't join this function's return value and make "$Detect -eq 0" fail. Same call as the installers.
    # Install-WinGet.ps1 fails only with "Exit 1". On success it returns (no exit), so LASTEXITCODE then holds the
    # last native command's code: reset it first so an older 1 can't count as a failure.
    $global:LASTEXITCODE = 0
    $WinGet = & $InstallWinGetScript -ReturnWinGetPath:$True -WorkingDirectory $WorkingDirectory | Select-Object -Last 1
    if ($LASTEXITCODE -eq 1 -or [string]::IsNullOrWhiteSpace([string]$WinGet) -or $WinGet -eq "Failure"){

        Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END | Could not verify or install WinGet (exit code: $LASTEXITCODE, returned: $WinGet). Check the Install-WinGet log." "ERROR"
        Return 1

    }

    Write-Log "WinGet check/install success!! Final location: $WinGet" "SUCCESS"
    Write-Log "--------------------------------------"

    Write-Log "Now attempting to use WinGet to detect app: $AppID"

    $Result = $null
    Try {

        # Same helper as Install-WinGet: child process with stdin closed (a prompt reads end-of-input) and a time
        # limit. The helper logs WinGet's output lines. One source only: winget community IDs always contain a
        # "." (Publisher.Package), Microsoft Store product IDs (such as 9WZDNCRFJ3PZ) never do.
        if ($AppID -like '*.*') { $ListSource = 'winget' } else { $ListSource = 'msstore' }
        $List = Invoke-PDWinGetProcess -WinGetPath $WinGet -Arguments "list --id $AppID --exact --source $ListSource --accept-source-agreements --disable-interactivity" -TimeoutSec $WinGetListTimeoutSec

        if ($List.TimedOut) {
            Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END | winget list timed out after $($WinGetListTimeoutSec)s. Treating $AppID as not detected (the installer will run)." "WARNING"
            $Result = 1
        } elseif ($List.ExitCode -eq -1978335212) {
            # 0x8A150014 = no installed package found: the normal "not installed" answer
            Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END | Application $AppID NOT detected (no installed package found)." "WARNING"
            $Result = 1
        } elseif ($List.ExitCode -ne 0) {
            Write-Log ("SCRIPT: {0} | FUNCTION: {1} | END | winget list failed with exit code {2} (0x{2:X8}). Treating {3} as not detected." -f $ThisFileName, $MyInvocation.MyCommand.Name, $List.ExitCode, $AppID) "ERROR"
            $Result = 1
        } elseif ([string]$List.Output -match 'No installed package found') {
            # Exit code 0 with the "not found" text: still not installed
            Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END | winget list exited with code 0 but reported no installed package. Application $AppID NOT detected." "WARNING"
            $Result = 1
        } else {
            # With --id --exact, exit code 0 means a match was found. The ID is not required in the output text:
            # WinGet can shorten long IDs in its table, and that must not turn an installed app into "not detected".
            Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END | Application $AppID detected!" "SUCCESS"
            $Result = 0
        }

    } Catch {

        Write-Log "FUNCTION: $($MyInvocation.MyCommand.Name) | Error encountered when running search: $_" "ERROR"
        $Result =  1

    }

    Return $Result

}

Function Detect--AppXPackageInstalled {

    Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Searching for application as AppX Provisioned package: $AppToDetect"


    if ($AppXpackageName -eq $null -and $AppXpackageName -eq ""){

        Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | No AppXpackageName supplied for AppXpackage detection. Will attempt to use DisplayName and NickName. Results will be reported after attempts are made." "WARNING"

        if ($AppToDetect -ne $null -and $AppToDetect -ne ""){

            Try {

                Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Attempting to use nickname: $AppToDetect"
                $Detection1 = Get-AppxPackage -AllUsers -Name $AppToDetect

            } Catch {

                Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Error attempting to use nickname: $AppToDetect. Error: $_" "WARNING"
                $Detection1 = $null
            }

        } else {$Detection1 = $null}

        if ($DisplayName -ne $null -and $DisplayName -ne ""){

            Try {

                Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Attempting to use DisplayName: $DisplayName"
                $Detection2 = Get-AppxPackage -AllUsers -Name $DisplayName

            } Catch {

                Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Error attempting to use DisplayName: $DisplayName. Error: $_" "WARNING"
                $Detection2 = $null
            }

        } else {$Detection2 = $null}

        if ($Detection1 -ne $null){

            Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Application detected by AppXpackageName: $AppToDetect" "SUCCESS"
            Return 0

        } elseif ($Detection2 -ne $null){

            Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Application detected by DisplayName: $DisplayName" "SUCCESS"
            Return 0

        } else {

            Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Application NOT detected by AppXpackageName or DisplayName" "WARNING"
            Return 1

        }
        

    } elseif ($AppXpackageName -ne $null -and $AppXpackageName -ne ""){
        
        Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Searching for application as AppX package: $AppXpackageName"

        $Detection = Get-AppxPackage -AllUsers -Name $AppXpackageName

        if ($Detection -ne $null){

            Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Application detected by AppXpackageName: $AppXpackageName" "SUCCESS"
            Return 0

        } else {

            Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Application NOT detected by AppXpackageName: $AppXpackageName" "WARNING"
            Return 1

        }

    } else {

        Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Insufficient parameters for AppXpackage detection." "WARNING"
        Return 1

    }

    



}

# TODO: Bring up to speed with the non provisiond function
Function Detect--AppXProvisionedPackageInstalled {

    Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Searching for application as AppX Provisioned package: $AppToDetect"

    if ($AppXpackageName -eq $null -and $AppXpackageName -eq ""){

        Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | No AppXpackageName supplied for AppXpackage detection. Will attempt to use DisplayName and NickName. Results will be reported after attempts are made." "WARNING"

        if ($AppToDetect -ne $null -and $AppToDetect -ne ""){

            Try {

                Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Attempting to use nickname: $AppToDetect"
                $Detection1 = Get-AppxProvisionedPackage -Name $AppToDetect

            } Catch {

                Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Error attempting to use nickname: $AppToDetect. Error: $_" "WARNING"
                $Detection1 = $null
            }

        } else {$Detection1 = $null}

        if ($DisplayName -ne $null -and $DisplayName -ne ""){

            Try {

                Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Attempting to use DisplayName: $DisplayName"
                $Detection2 = Get-AppxProvisionedPackage -Name $DisplayName

            } Catch {

                Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Error attempting to use DisplayName: $DisplayName. Error: $_" "WARNING"
                $Detection2 = $null
            }

        } else {$Detection2 = $null}

        if ($Detection1 -ne $null){

            Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Application detected by AppXpackageName: $AppToDetect" "SUCCESS"
            Return 0

        } elseif ($Detection2 -ne $null){

            Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Application detected by DisplayName: $DisplayName" "SUCCESS"
            Return 0

        } else {

            Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Application NOT detected by AppXpackageName or DisplayName" "WARNING"
            Return 1

        }
        

    } elseif ($AppXpackageName -ne $null -and $AppXpackageName -ne ""){
        
        Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Searching for application as AppX package: $AppXpackageName"

        $Detection = Get-AppxProvisionedPackage -Name $AppXpackageName

        if ($Detection -ne $null){

            Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Application detected by AppXpackageName: $AppXpackageName" "SUCCESS"
            Return 0

        } else {

            Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Application NOT detected by AppXpackageName: $AppXpackageName" "WARNING"
            Return 1

        }

    } else {

        Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Insufficient parameters for AppXpackage detection." "WARNING"
        Return 1

    }



}

Function Detect--CIM {

    Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Searching for application as CIM instance"

    Try {

        if ($AppToDetect -ne $null -and $AppToDetect -ne ""){

            Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Attempting detection by AppToDetect: $AppToDetect"
            $Detection1 = Get-CimInstance -ClassName Win32_Product | Where-Object { $_.Name -like "$AppToDetect*"} | Select-object name
            
        } elseif ($DisplayName -ne $null -and $DisplayName -ne ""){

            Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Attempting detection by DisplayName: $DisplayName"
            $Detection2 = Get-CimInstance -ClassName Win32_Product | Where-Object { $_.Name -like "$DisplayName*"} | Select-object name
        
        } else {

            Throw "No supplied AppToDetect or DisplayName vars. Cannot run detection."
        }

    } Catch {

        Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Error during CIM detection: $_" "ERROR"
        Return 1

    }

    if ($Detection1 -ne $null -or $Detection2 -ne $null){
        Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Application detected by CIM Win32_Product" "SUCCESS"
        Return 0

    } else {

        Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Application NOT detected by CIM Win32_Product" "WARNING"
        Return 1

    }

}

# Load Invoke-PDWinGetProcess. If it is missing or fails to load, Detect--WinGetApplicationInstalled logs an
# ERROR and reports not detected; the other detection methods do not need it.
$InvokePDWinGetProcessLoadError = $null
try {
    . $InvokePDWinGetProcessScript
} catch {
    $InvokePDWinGetProcessLoadError = $_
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

if ($UpdateLocalRepoOnly -eq $True){ # I don't remember why I had this condition...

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

# Make sure log path is clean because AppToDetect could be anything
Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX Testing log path name validity..."
    $inputString = $AppToDetect

    # 1. Get the list of illegal characters for the current OS
    $illegalChars = [System.IO.Path]::GetInvalidFileNameChars()

    # 2. Escape them for Regex (so characters like '[' or '.' don't break the logic)
    $regexPattern = "[" + [RegEx]::Escape(-join $illegalChars) + "]"

    # 3. Identify which characters are actually present in your string
    $foundIllegal = [char[]]$inputString | Where-Object { $illegalChars -contains $_ } | Select-Object -Unique

    if ($foundIllegal) {

        Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX Found illegal characters in AppToDetect var: $( -join $foundIllegal )" #-ForegroundColor Yellow

        # 4. Perform the replacement
        $cleanString = $inputString -replace $regexPattern, "-"

        Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX Original: $inputString"
        Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX Cleaned:  $cleanString" 

        Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX This name will only be used in the log file name."

        $LogPath = "$LogRoot\DetectionScript-WinGet_$cleanString._Log_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"

    } else {

        $LogPath = "$LogRoot\DetectionScript-WinGet_$AppToDetect._Log_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"

    } 

    Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX Log path: $LogPath"

Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"





#####################
## Begin main body ##
#####################

Write-Log "++++++++++++++++++++++++++++"

Write-Log "SCRIPT: $ThisFileName | START"
Write-Log "++++++++++++++++++++++++++++"

Write-Log "App to detect: $AppName"
Write-Log "WorkingDirectory: $WorkingDirectory"
Write-Log "Force Machine Install Context: $forcemachinecontext"
#Write-Log "Return WinGet Path: $ReturnWinGetPath"
Write-Log "Script User: $scriptUser"
Write-Log "Windows User: $loggedInUser"
Write-Log "Detect Method: $DetectMethod"
Write-Log "WinGet AppID to detect: $AppID"
Write-Log "DisplayName to detect: $DisplayName"

Write-Log "++++++++++++++++++++++++++++"

##  Figure out use case situation ##
Write-Log "SCRIPT: $ThisFileName | Determining script context "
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

# Determine the detect method

$detectionSuccess = $False

$methods = @()

if ($DetectMethod -eq "WinGet") {

    Write-Log "SCRIPT: $ThisFileName | Using WinGet detection method."

    $methods = @("Detect--WinGetApplicationInstalled")

} elseif ($DetectMethod -eq "MSI_Registry") {

    Write-Log "SCRIPT: $ThisFileName | Using MSI Registry detection method."

    $methods = @("Detect--MSI-ApplicationInstalled")

} elseif($DetectMethod -eq "AppXpackage") {

    Write-Log "SCRIPT: $ThisFileName | Using AppXpackage detection method."

    $methods = @("Detect--AppXPackageInstalled")

} elseif($DetectMethod -eq "AppXProvisionedPackage") {

    Write-Log "SCRIPT: $ThisFileName | Using AppXProvisionedPackage detection method."

    $methods = @("Detect--AppXProvisionedPackageInstalled")

}elseif($DetectMethod -eq "CIM") {

    Write-Log "SCRIPT: $ThisFileName | Using CIM detection method."

    $methods = @("Detect--CIM")

} elseif ($DetectMethod -eq "All") {


    Write-Log "SCRIPT: $ThisFileName | Using ALL detection methods."

    $methods = Get-Command -CommandType Function -Name "Detect--*" | Select-Object -ExpandProperty Name

    if ($SkipWinGet -eq $True){

        Write-Log "SkipWinGet is set to true. Removing WinGet method from available detect methods." "WARNING"
        $methods = $methods | Where-Object { $_ -ne "Detect--WinGetApplicationInstalled" }

    }
    
}else{

    Write-Log "Unsupported detect method: $DetectMethod" "ERROR"
    Write-Log "SCRIPT: $ThisFileName | END | Exiting script." "ERROR"
    Exit 1

}

ForEach ($method in $methods){

    Write-Log "SCRIPT: $ThisFileName | Attempting detection method: $method"

    Try {

        $Detect = & $method

        if ($Detect -eq 0){

            Write-Log "SCRIPT: $ThisFileName | Detection method $method reported success!" "SUCCESS"
            $detectionSuccess = $True
            Break

        } else {

            Write-Log "SCRIPT: $ThisFileName | Detection method $method reported failure." "WARNING"

        }

    } Catch {

        Write-Log "SCRIPT: $ThisFileName | Detection method $method encountered error: $_" "ERROR"

    }

}


if ($detectionSuccess -eq $True){

    Write-Log "SCRIPT: $ThisFileName | END | Application detected by method: $DetectMethod!" "SUCCESS"
    Exit 0

} else {

    Write-Log "SCRIPT: $ThisFileName | END | Application NOT detected by method: $DetectMethod!" "WARNING"
    Exit 1

}




# Return the path of WinGet to be used
# if ($ReturnWinGetPath -eq $True){

#     Write-Log "++++++++++++++++++++++++++++"
#     Write-Log "SCRIPT: $ThisFileName | END | Returning WinGet location..." "SUCCESS"
#     Return $WinGet
    
# } else {

#     Write-Log "++++++++++++++++++++++++++++"
#     Write-Log "SCRIPT: $ThisFileName | END" "SUCCESS"

# }

