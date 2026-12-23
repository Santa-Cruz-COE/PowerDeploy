Param(

    [string]$TargetAppName,
    [string]$DisplayName,
    [string]$DownloadURL,
    [string]$DownloadType, # e.g. "EXE", "ZIP", etc.
    [string]$InstallType, # e.g. "MSI", "EXE", etc.
    [string]$ExtractedPathFromDownloadRoot, # Only needed if DownloadType is ZIP - this is the relative path from the root of the extracted ZIP to the installer file (e.g. "Adobe Acrobat/AcroPro.msi")
    [string]$InstallArgs, # Optional custom install arguments to pass to the installer
    [int[]]$ExpectedExitCodes = @(0) # Optional array of expected exit codes for EXE installers (default is 0 for success) # NOTE: UNTESTED

)


##########
## VARS ##
##########

if($TargetAppName -eq "" -or $TargetAppName -eq $null){
    Write-Log "No TargetAppName specified. Exiting." -ForegroundColor Red
    Exit 1
}

$ProgressPreference = 'SilentlyContinue' # for faster web invoke downloads without progress bars

$RepoRoot = (Split-Path -Path $PSScriptRoot -Parent)

$WorkingDirectory = Split-Path -Path $RepoRoot -Parent

#$LocalJSONpath = "$WorkingDirectory\TEMP\Downloads\ApplicationData.json"

$PublicJSONpath = "$RepoRoot\Templates\ApplicationData_TEMPLATE.json"

$ThisFileName = $MyInvocation.MyCommand.Name

$LogRoot = "$WorkingDirectory\Logs\Installer_Logs"

$TimeStamp = Get-Date -Format 'yyyyMMdd_HHmmss'

$LogPath = "$LogRoot\$ThisFileName.$TargetAppName._Log_$TimeStamp.log"

$OrgRegReader_ScriptPath = "$RepoRoot\Templates\OrganizationCustomRegistryValues-Reader_TEMPLATE.ps1"

$General_WinGet_Installer_ScriptPath = "$RepoRoot\Installers\General_WinGet_Installer.ps1"

$DownloadAzureBlobSAS_ScriptPath = "$RepoRoot\Downloaders\DownloadFrom-AzureBlob-SAS.ps1"

$MSIinstallScriptPath = "$RepoRoot\Installers\General_MSI_Installer.ps1"

$EXEInstallScriptPath = "$RepoRoot\Installers\General_EXE_Installer.ps1"

$AppDetect_ScriptPath = "$RepoRoot\Templates\Detection-Script-Application_TEMPLATE.ps1"

###############
## FUNCTIONS ##
###############

# PD-LOGMASK-BEGIN
# Keeps secrets out of console and log text. This block is the same in every script that has it;
# Tests\LogRedaction.Tests.ps1 checks that.

Function Protect-PDLogText {

    # Returns the text with these hidden: the signature of a SAS URL or SAS token, the user part of a URL,
    # GitHub and GitLab tokens, and the value of an argument, property or JSON name that ends in SASkey,
    # SASurl or Token. Knows the plain, URL-encoded and JSON-escaped forms. Never throws. A text it cannot
    # handle is replaced as a whole, so nothing unchecked is shown.

    Param([AllowNull()][object]$Text)

    try {
        $safe = [string]$Text

        # oauth2:<token>@host is how a repo token is put into a URL. A pasted token can hold a space, a slash
        # or a quote, so everything up to the last @ of the line goes (without an @: the rest of the line).
        $safe = [regex]::Replace($safe, '(?i)(oauth2(?::|%(?:25){0,3}3a))(?:[^\r\n]*(@|%(?:25){0,3}40)|[^\r\n]+)', '$1***$2')

        # User part of any other URL: first user:password, where the password can hold a slash (a port number
        # is not a password), then what is left. The same again for a URL-encoded URL.
        $safe = [regex]::Replace($safe, '(?i)(?<=[a-z0-9+.-])(:(?:\\?/){2})[^/\s"<>@:]+:(?!\d{1,5}(?:[/\\?#\s"'']|$))(?:(?!:(?:\\?/){2})[^\s"<>])*@', '$1***@')
        $safe = [regex]::Replace($safe, '(?i)(?<=[a-z0-9+.-])(:(?:\\?/){2})[^/\s"<>]+@', '$1***@')
        $safe = [regex]::Replace($safe, '(?i)(%(?:25){0,3}3a(?:%(?:25){0,3}2f){2})(?:(?!%(?:25){0,3}(?:2f|3a|40))[^\s"<>])+%(?:25){0,3}3a(?!\d{1,5}(?:[^0-9a-z]|$))(?:(?!%(?:25){0,3}3a(?:%(?:25){0,3}2f){2})[^\s"<>])*(%(?:25){0,3}40)', '$1***$2')
        $safe = [regex]::Replace($safe, '(?i)(%(?:25){0,3}3a(?:%(?:25){0,3}2f){2})(?:(?!%(?:25){0,3}2f)[^\s"<>])+(%(?:25){0,3}40)', '$1***$2')

        # Signature of a SAS token
        $safe = [regex]::Replace($safe, '(?i)((?:(?<![a-z])|(?<=%(?:25){0,3}[0-9a-f]{2}|\\[nrt]|\\u[0-9a-f]{4}))sig(?:=|\\{1,3}u003d|%(?:25){0,3}3d)(?:\\{0,3}["'']|\\{1,3}u002[27])?)(?:%(?!(?:25){0,3}26)[0-9a-f]{2}|\\{1,3}u(?!002[267]|003[ce])[0-9a-f]{4}|\\/|[a-z0-9+/=._-])+', '$1***')

        # GitHub and GitLab tokens
        $safe = [regex]::Replace($safe, '(?:(?<![A-Za-z0-9])|(?<=%[0-9A-Fa-f]{2}))(gh[pousr]_|github_pat_|gl(?:pat|dt|ft|rt|cbt|ptt|soat)-)[A-Za-z0-9_.-]{10,}', '$1***')
        $safe = [regex]::Replace($safe, '(gh[pousr]_|github_pat_)[A-Za-z0-9]{20,}', '$1***')

        # Values given by name: -ApiToken abc, -SomeSASkey "a b", -X_Token:abc, APITOKEN=abc, "ApiToken": "abc"
        $start  = '(?:(?<![\w-])|(?<=\\[nrt]|\\u[0-9a-f]{4}))'
        $names  = '(?:SASkey|SASurl|Token|RegistryChanges)'
        $quoted = '(?<q>\\{0,3}["'']|\\{1,3}u002[27])(?:\k<q>\k<q>|`.|(?!\k<q>)[^\r\n])*(?:\k<q>)?'
        $bare   = '(?:(?!\\{0,3}["''])[^\s"''])+'
        $safe = [regex]::Replace($safe, "(?i)$start([-\u2013-\u2015][\w-]*$names(?:[ \t]*[:=][ \t]*|[ \t]+(?!-[a-z])))(?:$quoted|$bare)", '$1${q}***${q}')
        $safe = [regex]::Replace($safe, "(?i)$start(?!PublicKeyToken=)([\w-]*$names=)(?:$quoted|$bare)", '$1${q}***${q}')
        $safe = [regex]::Replace($safe, "(?i)(?<k>\\{0,3}[`"'])([\w .-]*$names)\k<k>([ \t]*:[ \t]*)$quoted", '${k}$1${k}$2${q}***${q}')
        return $safe
    } catch {
        return 'This log text could not be checked for secrets, so it is not shown.'
    }
}

Function Test-PDSecretName {

    # $true when a value with this name is a secret. A value without a name counts as one.

    Param([AllowNull()][object]$Name)

    try {
        $nameText = ([string]$Name).Trim(" `t'""")
        if ($nameText -eq '') { return $true }
        return ($nameText -match '(?i)(?:SASkey|SASurl|Token)$|^(?:RegistryChanges|ScriptParams|ScriptParamsBase64)$')
    } catch {
        return $true
    }
}

Function Get-PDLogValue {

    # Returns what may be shown for a named value. The name decides: a secret is only ever "blank" or
    # "set (hidden)". In any other value the query string of a URL is left out, because that is where a
    # SAS token sits.

    Param([AllowNull()][object]$Name, [AllowNull()][object]$Value)

    try {
        if (Test-PDSecretName -Name $Name) {
            if ([string]::IsNullOrWhiteSpace([string]$Value)) { return 'blank' }
            return 'set (hidden)'
        }
        # The text of a nested object can hold names and values of its own
        foreach ($item in @($Value)) { if ($item -is [System.Management.Automation.PSCustomObject]) { return '(details not shown)' } }
        # Masked before as well: a "?" inside the user part of a URL is not the start of its query string
        $safe = [regex]::Replace((Protect-PDLogText -Text $Value), '(?i)(https?:(?:\\?/){2}[^\s?"''<>]*)(?:\?[^\s"''<>]*)?', '$1')
        return (Protect-PDLogText -Text $safe)
    } catch {
        return 'not shown'
    }
}
# PD-LOGMASK-END

function Write-Log {
    param(
        [string]$Message,
        [string]$Level = "INFO"
    )
    $Message = Protect-PDLogText -Text $Message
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

function Get-PDUrlHead {

    # HEAD request for the file details. Fails the way Invoke-WebRequest itself does: when this script was
    # started inside a caller's try block the error ends it and the caller catches it, otherwise the error is
    # printed and the script goes on with the file name from the URL. Only the text of the error can differ:
    # the query string of the URL, which can hold a SAS token, is left out.

    [CmdletBinding()]
    param([string]$Url)

    try {
        return (Invoke-WebRequest -Uri $Url -Method Head -UseBasicParsing)
    } catch {
        $HeadError = $_
        $Query = ($Url -split '\?', 2)[1]
        $ErrorText = "$HeadError"
        if ($Query) { $ErrorText = $ErrorText.Replace($Query, '(hidden)') }
        $ErrorText = Get-PDLogValue -Name 'Error' -Value $ErrorText

        # The exception itself is kept when nothing in it, inner errors included, had to be left out
        $ShownException = $HeadError.Exception
        $AllText = [string]$ShownException
        if (($Query -and $AllText.Contains($Query)) -or ((Get-PDLogValue -Name 'Error' -Value $AllText) -cne $AllText)) {
            $ShownException = New-Object System.Exception $ErrorText
        }

        # A new record without the target object, which is the request with its full URL
        $ShownError = New-Object System.Management.Automation.ErrorRecord ($ShownException, 'HeadRequestFailed', $HeadError.CategoryInfo.Category, $null)
        if ($HeadError.ErrorDetails) { $ShownError.ErrorDetails = New-Object System.Management.Automation.ErrorDetails $ErrorText }
        $PSCmdlet.ThrowTerminatingError($ShownError)
    }
}


##########
## MAIN ##
##########


Write-Log "SCRIPT: $ThisFileName | START"
Write-Log ""
Write-Log "Received parameters:"
Write-Log "TargetAppName: $TargetAppName"
Write-Log "DownloadURL: $(Get-PDLogValue -Name 'DownloadURL' -Value $DownloadURL)"
Write-Log "DownloadType: $DownloadType"
Write-Log "InstallType: $InstallType"
Write-Log "ExtractedPathFromDownloadRoot: $ExtractedPathFromDownloadRoot"
Write-Log "InstallArgs: $InstallArgs"
Write-Log "ExpectedExitCodes: $($ExpectedExitCodes -join ', ')"
Write-Log "WorkingDirectory: $WorkingDirectory"
Write-Log ""

Write-Log "SCRIPT: $ThisFileName | Checking if app is already installed..."
& $AppDetect_ScriptPath -AppToDetect $TargetAppName -WorkingDirectory $WorkingDirectory -DisplayName $DisplayName -SkipWinGet $SkipWinGet -DetectMethod "MSI_Registry"
if($LASTEXITCODE -eq 0){
    Write-Log "SCRIPT: $ThisFileName | END | App is already installed. Exiting with code 0." "SUCCESS"
    Exit 0
} else {
    Write-Log "SCRIPT: $ThisFileName | App is not installed. Proceeding with installation..." "WARNING"
}

# Download the application from a URL
#$DownloadURL = $AppData.DownloadURL # Shouldn't be needed


# $DownloadURL = "https://prod-rel-ffc-ccm.oobesaas.adobe.com/adobe-ffc-external/core/v1/wam/download?sapCode=KCCC&wamFeature=nuj-live"

$Response = Get-PDUrlHead -Url $DownloadURL
$ContentDisposition = $Response.Headers['Content-Disposition']

# Content-Disposition looks like: attachment; filename="CreativeCloudSetup.exe"
if ($ContentDisposition -match 'filename="?([^"]+)"?') {
    $FileName = $Matches[1]
    $ShownFileName = $FileName
} else {
    # Fallback to using the last segment of the URL if Content-Disposition header is not present or doesn't contain a filename
    $FileName = Split-Path $DownloadURL -Leaf
    # For the logs only: the same name without the query string, which can hold a SAS token
    $ShownFileName = Split-Path (Get-PDLogValue -Name 'DownloadURL' -Value $DownloadURL) -Leaf
}

Write-Log "Detected Filename: $ShownFileName"


# $FileNameFromURL = Split-Path $DownloadURL -Leaf

if (!(Test-Path "$WorkingDirectory\TEMP\Downloads\")){

    Write-Log "SCRIPT: $ThisFileName | Creating download directory at: $WorkingDirectory\TEMP\Downloads\"

    New-Item -ItemType Directory -Path "$WorkingDirectory\TEMP\Downloads\" -Force | Out-Null
}

$DownloadPath = "$WorkingDirectory\TEMP\Downloads\$TimeStamp.$fileName"
$ShownDownloadPath = "$WorkingDirectory\TEMP\Downloads\$TimeStamp.$ShownFileName"

Write-Log "SCRIPT: $ThisFileName | Attempting to download application from URL: $(Get-PDLogValue -Name 'DownloadURL' -Value $DownloadURL)"

Try {
    Invoke-WebRequest -Uri $DownloadURL -OutFile $DownloadPath -UseBasicParsing
    Write-Log "SCRIPT: $ThisFileName | Successfully downloaded application to: $ShownDownloadPath"
} catch {
    # An error message can repeat the URL and the file name
    $ErrorText = "$_"
    if (-not [string]::IsNullOrEmpty($FileName)) { $ErrorText = $ErrorText.Replace($FileName, $ShownFileName) }
    Write-Log "SCRIPT: $ThisFileName | END | Failed to download application from URL: $(Get-PDLogValue -Name 'Error' -Value $ErrorText)" "ERROR"
    Exit 1
}

# Determine if file downloaded successfully
if (Test-Path $DownloadPath) {
    Write-Log "SCRIPT: $ThisFileName | Download verified. File exists at: $ShownDownloadPath"
} else {
    Write-Log "SCRIPT: $ThisFileName | END | Download failed. File does not exist at: $ShownDownloadPath" "ERROR"
    Exit 1
}

If ($DownloadType -eq "ZIP"){

    # $tempname = $($FileNameFromURL -replace '.zip$', '')
    # if ($tempname -eq $null -or $tempname -eq ""){

    #     $ExtractedPath = "$WorkingDirectory\TEMP\Extracted\$TimeStamp.$tempname"

    # } else {

    #     $ExtractedPath = "$WorkingDirectory\TEMP\Extracted\$TimeStamp.$TargetAppName"

    # }

    
    $ExtractedPath = "$WorkingDirectory\TEMP\Extracted\$TimeStamp.$fileName"
    $ShownExtractedPath = "$WorkingDirectory\TEMP\Extracted\$TimeStamp.$ShownFileName"

    # Extract the ZIP file to a temporary location
    Write-Log "SCRIPT: $ThisFileName | Extracting to path: $ShownExtractedPath"

    # Create the extracted path directory if it doesn't exist
    if (!(Test-Path $ExtractedPath)) {
        New-Item -ItemType Directory -Path $ExtractedPath
    }

    # Extract the ZIP file using PowerShell's built-in functionality
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::ExtractToDirectory($DownloadPath, $ExtractedPath)

    Write-Log "SCRIPT: $ThisFileName | Successfully extracted ZIP file to: $ShownExtractedPath"

    $InstallerPath = "$ExtractedPath\$ExtractedPathFromDownloadRoot"

    $InstallerPath = $InstallerPath.Replace('/', '\')

    if (Test-Path $InstallerPath) {
        Write-Log "SCRIPT: $ThisFileName | Installer found at expected path: $ShownExtractedPath\$ExtractedPathFromDownloadRoot"

    } else {
        Write-Log "SCRIPT: $ThisFileName | END | Installer not found at expected path: $ShownExtractedPath\$ExtractedPathFromDownloadRoot" "ERROR"
        Exit 1  
    }

} else {

    $InstallerPath = $DownloadPath

}

# Install the application using the appropriate method based on the file type (e.g., MSI, EXE)
if ($InstallType -eq "MSI"){


    # Install the MSI

    Write-Log "SCRIPT: $ThisFileName | Calling General_MSI_Installer script to install $FileNameFromURL..."

    # $MSIPath2 = $MSIPathFromContainerRoot.Replace('/', '\')

    Try {
        if ($InstallArgs) {
            Write-Log "SCRIPT: $ThisFileName | Using custom install arguments: $InstallArgs"
            & $MSIinstallScriptPath -MSIPath "$InstallerPath" -InstallArgs $InstallArgs -WorkingDirectory $WorkingDirectory -AppName $TargetAppName -DisplayName $DisplayName

        } else {
            & $MSIinstallScriptPath -MSIPath "$InstallerPath" -WorkingDirectory $WorkingDirectory -AppName $TargetAppName -DisplayName $DisplayName

        }
    } Catch {

        Write-Log "SCRIPT: $ThisFileName | END | MSI installation failed: $_" "ERROR"
        Exit 1

    }

    Write-Log "SCRIPT: $ThisFileName | END"



} elseif ($InstallType -eq "EXE"){

        
    # Install the EXE

    Write-Log "Calling General_EXE_Installer script to install $FileNameFromURL..."

    # $EXEPath2 = $EXEPathFromContainerRoot.Replace('/', '\')

    Try {

        # & $EXEinstallScriptPath -EXEPath "$InstallerPath" -ArgumentList $InstallArgs -WorkingDirectory $WorkingDirectory -AppName $TargetAppName -DisplayName $DisplayName -ExpectedExitCodes $ExpectedExitCodes


        if ($InstallArgs) {
            Write-Log "SCRIPT: $ThisFileName | Using custom install arguments: $InstallArgs"
            & $EXEinstallScriptPath -EXEPath "$InstallerPath" -InstallArgs $InstallArgs -WorkingDirectory $WorkingDirectory -AppName $TargetAppName -DisplayName $DisplayName -ExpectedExitCodes $ExpectedExitCodes

        } else {
            & $EXEinstallScriptPath -EXEPath "$InstallerPath" -WorkingDirectory $WorkingDirectory -AppName $TargetAppName -DisplayName $DisplayName -ExpectedExitCodes $ExpectedExitCodes


        }

        if($LASTEXITCODE -ne 0){Throw $LASTEXITCODE }

    } Catch {

        Write-Log "SCRIPT: $ThisFileName | END | EXE installation failed: $_" "ERROR"
        Exit 1

    }


    # Write-Log "SCRIPT: $ThisFileName | END"


} else {
    Write-Log "Unknown InstallType specified in JSON: $InstallType" "ERROR"
    Exit 1
}

if($LASTEXITCODE -ne 0){

    Write-Log "SCRIPT: $ThisFileName | END | Installation completed with unexpected exit code: $LASTEXITCODE" "ERROR"
    
    Throw $LASTEXITCODE 

} else {
    Write-Log "SCRIPT: $ThisFileName | END | Installation completed successfully with exit code: $LASTEXITCODE" "SUCCESS"
}