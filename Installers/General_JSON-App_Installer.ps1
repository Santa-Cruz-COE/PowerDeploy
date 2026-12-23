# Install app from JSON

Param(

    #[Parameter(Mandatory=$true)]
    [string]$TargetAppName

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

$LogPath = "$LogRoot\$ThisFileName.$TargetAppName._Log_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"


$OrgRegReader_ScriptPath = "$RepoRoot\Templates\OrganizationCustomRegistryValues-Reader_TEMPLATE.ps1"

$General_WinGet_Installer_ScriptPath = "$RepoRoot\Installers\General_WinGet_Installer.ps1"

$DownloadAzureBlobSAS_ScriptPath = "$RepoRoot\Downloaders\DownloadFrom-AzureBlob-SAS.ps1"

$MSIinstallScriptPath = "$RepoRoot\Installers\General_MSI_Installer.ps1"

$EXEInstallScriptPath = "$RepoRoot\Installers\General_EXE_Installer.ps1"

$URL_DL_InstallerScriptPath = "$RepoRoot\Installers\General_URL_DL_Installer.ps1"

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

Function InstallApp-via-WinGet {

    Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | START | Calling General_WinGet_Installer script to install $TargetAppName via WinGet..."
    
    Try {

        if ($Version){

            & $General_WinGet_Installer_ScriptPath -AppName $TargetAppName -AppID $WinGetID -WorkingDirectory $WorkingDirectory -Version $Version

        } else {

            & $General_WinGet_Installer_ScriptPath -AppName $TargetAppName -AppID $WinGetID -WorkingDirectory $WorkingDirectory

        }

    } Catch {

        Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END |WinGet installation failed: $_" "ERROR"
        Exit 1

    }


    Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END"
}

Function InstallApp-via-MSI-Private-AzureBlob {

    # Works

    # Download the custom MSI from Azure Blob Storage
    Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | START | Downloading MSI from Private Azure Blob Storage..."

    $MSIPathFromContainerRoot

    $MSIname = Split-Path $MSIPathFromContainerRoot -Leaf

    # Grab organization custom registry values
    Try{
    # Grab organization custom registry values
        Write-Log "Retrieving organization custom registry values..." 
        $ReturnHash = & $OrgRegReader_ScriptPath #| Out-Null

        # Check the returned hashtable
        if(($ReturnHash -eq $null) -or ($ReturnHash.Count -eq 0)){
            Write-Log "No data returned from Organization Registry Reader script!" "ERROR"
            Throw "No data returned from Organization Registry Reader script!"
        }
        #Write-Log "Organization custom registry values retrieved:"
        foreach ($key in $ReturnHash.Keys) {
            $value = $ReturnHash[$key]
            Write-Log "   $key : $(Get-PDLogValue -Name $key -Value $value)" 
        }    

        # Turn the returned hashtable into variables
        Write-Log "Setting organization custom registry values as local variables..." 
        foreach ($key in $ReturnHash.Keys) {
            Set-Variable -Name $key -Value $ReturnHash[$key] -Scope Local
            Write-Log "Should be: $key = $(Get-PDLogValue -Name $key -Value $ReturnHash[$key])" 
            $targetValue = Get-Variable -Name $key -Scope Local
            Write-Log "Ended up as: $key = $(Get-PDLogValue -Name $key -Value $targetValue.Value)" 

        }
    } Catch {
        Write-Log "Error retrieving organization custom registry values: $_" "ERROR"
        Write-Log "The script will continue without these values, but installation will fail if the application doesn't exist in the public repo." "WARNING"

        #Exit 1
    }

    # Construct blob URI

    $parts = $ApplicationDataJSONpath -split '/', 2

    $ApplicationData_JSON_ContainerName = $parts[0]      
    $ApplicationData_JSON_BlobName = $parts[1]

    $SasToken = $ApplicationContainerSASkey

    Write-Log "Final values to be used to build $MSIname URI:" 
    Write-Log "StorageAccountName: $StorageAccountName"
    Write-Log "SasToken: $(Get-PDLogValue -Name 'SasToken' -Value $SasToken)"
    Write-Log "ApplicationData_JSON_ContainerName: $ApplicationData_JSON_ContainerName"
    Write-Log "ApplicationData_JSON_BlobName: $ApplicationData_JSON_BlobName"

    $applicationJSONUri = "https://$StorageAccountName.blob.core.windows.net/$ApplicationData_JSON_ContainerName/$MSIPathFromContainerRoot"+"?"+"$SasToken"

    Write-Log "Attempting to access ApplicationData.json with this URI: $(Get-PDLogValue -Name 'applicationJSONUri' -Value $applicationJSONUri)"

    Try{


        Write-Log "Beginning download..."
        & $DownloadAzureBlobSAS_ScriptPath -WorkingDirectory $WorkingDirectory -BlobName $MSIPathFromContainerRoot -StorageAccountName $StorageAccountName -ContainerName $ApplicationData_JSON_ContainerName -SasToken $SasToken
        if($LASTEXITCODE -ne 0){Throw $LASTEXITCODE }


    }catch{

        Write-Log "Download MSI failed. Exit code returned: $(Get-PDLogValue -Name 'Error' -Value $_)"
        Exit 1
        
    }

    # Install the MSI

    Write-Log "Calling General_MSI_Installer script to install $MSIname..."

    $MSIPath2 = $MSIPathFromContainerRoot.Replace('/', '\')

    Try {
        if ($InstallArgs) {
            Write-Log "Using custom install arguments: $InstallArgs"
            & $MSIinstallScriptPath -MSIPath "$WorkingDirectory\TEMP\Downloads\$MSIPath2" -InstallArgs $InstallArgs -WorkingDirectory $WorkingDirectory -AppName $TargetAppName -DisplayName $DisplayName

        } else {
            & $MSIinstallScriptPath -MSIPath "$WorkingDirectory\TEMP\Downloads\$MSIPath2" -WorkingDirectory $WorkingDirectory -AppName $TargetAppName -DisplayName $DisplayName

        }
    } Catch {

        Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END | MSI installation failed: $_" "ERROR"
        Exit 1

    }

    Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END"

}

Function InstallApp-via-EXE-Private-AzureBlob {

    # Works

    # Download the custom MSI from Azure Blob Storage
    Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | START | Downloading MSI from Private Azure Blob Storage..."


    $EXEPathFromContainerRoot

    $EXEname = Split-Path $EXEPathFromContainerRoot -Leaf

    # Grab organization custom registry values
    Try{
    # Grab organization custom registry values
        Write-Log "Retrieving organization custom registry values..." 
        $ReturnHash = & $OrgRegReader_ScriptPath #| Out-Null

        # Check the returned hashtable
        if(($ReturnHash -eq $null) -or ($ReturnHash.Count -eq 0)){
            Write-Log "No data returned from Organization Registry Reader script!" "ERROR"
            Throw "No data returned from Organization Registry Reader script!"
        }
        #Write-Log "Organization custom registry values retrieved:"
        foreach ($key in $ReturnHash.Keys) {
            $value = $ReturnHash[$key]
            Write-Log "   $key : $(Get-PDLogValue -Name $key -Value $value)" 
        }    

        # Turn the returned hashtable into variables
        Write-Log "Setting organization custom registry values as local variables..." 
        foreach ($key in $ReturnHash.Keys) {
            Set-Variable -Name $key -Value $ReturnHash[$key] -Scope Local
            Write-Log "Should be: $key = $(Get-PDLogValue -Name $key -Value $ReturnHash[$key])" 
            $targetValue = Get-Variable -Name $key -Scope Local
            Write-Log "Ended up as: $key = $(Get-PDLogValue -Name $key -Value $targetValue.Value)" 

        }
    } Catch {
        Write-Log "Error retrieving organization custom registry values: $_" "ERROR"
        Write-Log "The script will continue without these values, but installation will fail if the application doesn't exist in the public repo." "WARNING"

        # Exit 1
    }

    # Construct blob URI

    $parts = $ApplicationDataJSONpath -split '/', 2

    $ApplicationData_JSON_ContainerName = $parts[0]      
    $ApplicationData_JSON_BlobName = $parts[1]

    $SasToken = $ApplicationContainerSASkey

    Write-Log "Final values to be used to build $MSIname URI:" 
    Write-Log "StorageAccountName: $StorageAccountName"
    Write-Log "SasToken: $(Get-PDLogValue -Name 'SasToken' -Value $SasToken)"
    Write-Log "ApplicationData_JSON_ContainerName: $ApplicationData_JSON_ContainerName"
    Write-Log "ApplicationData_JSON_BlobName: $ApplicationData_JSON_BlobName"

    $applicationJSONUri = "https://$StorageAccountName.blob.core.windows.net/$ApplicationData_JSON_ContainerName/$EXEPathFromContainerRoot"+"?"+"$SasToken"

    Write-Log "Attempting to access ApplicationData.json with this URI: $(Get-PDLogValue -Name 'applicationJSONUri' -Value $applicationJSONUri)"

    Try{


        Write-Log "Beginning download..."
        & $DownloadAzureBlobSAS_ScriptPath -WorkingDirectory $WorkingDirectory -BlobName $EXEPathFromContainerRoot -StorageAccountName $StorageAccountName -ContainerName $ApplicationData_JSON_ContainerName -SasToken $SasToken
        if($LASTEXITCODE -ne 0){Throw $LASTEXITCODE }


    }catch{

        Write-Log "Download EXE failed. Exit code returned: $(Get-PDLogValue -Name 'Error' -Value $_)"
        Exit 1
        
    }
    
    # Install the EXE

    Write-Log "Calling General_EXE_Installer script to install $EXEname..."

    $EXEPath2 = $EXEPathFromContainerRoot.Replace('/', '\')

    Try {

        & $EXEinstallScriptPath -EXEPath "$WorkingDirectory\TEMP\Downloads\$EXEPath2" -InstallArgs $InstallArgs -WorkingDirectory $WorkingDirectory -AppName $TargetAppName -DisplayName $DisplayName -ExpectedExitCodes $ExpectedExitCodes

        if($LASTEXITCODE -ne 0){Throw $LASTEXITCODE }

    } Catch {

        Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END | EXE installation failed: $_" "ERROR"
        Exit 1

    }


    Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END"

}

Function InstallApp-via-CustomScript-AzureBlob {

}

Function InstallApp-via-MSI-Online {

}

Function InstallApp-via-URLdownload {

    Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | START"

    Write-Log "Calling script..."

    & $URL_DL_InstallerScriptPath -WorkingDirectory $WorkingDirectory -DownloadURL $DownloadURL -DownloadType $DownloadType -ExtractedPathFromDownloadRoot $ExtractedPathFromDownloadRoot -InstallType $InstallType -InstallArgs $InstallArgs -TargetAppName $TargetAppName -DisplayName $DisplayName -ExpectedExitCodes $ExpectedExitCodes

}

Function InstallApp-via-CustomScript {

    Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | START |Calling custom installation script: $ScriptPathFromRepoRoot"

    $CustomScriptPath = "$RepoRoot\$ScriptPathFromRepoRoot"

    if ($CustomScriptArgs)
    {
        Write-Log "Passing script arguments: $(Get-PDLogValue -Name 'CustomScriptArgs' -Value $CustomScriptArgs)"
        #"$CustomScriptPath -WorkingDirectory ""$WorkingDirectory"" $CustomScriptArgsList"
        #& $CustomScriptPath -WorkingDirectory "$WorkingDirectory" $ParsedArgs


            
            # Construct the full command string
            # We use single quotes around the path to handle spaces safely
            $Command = "& '$CustomScriptPath' -WorkingDirectory '$WorkingDirectory' $CustomScriptArgs"
            
            Write-Log "Constructed command: $(Get-PDLogValue -Name 'Command' -Value $Command)"

            # Execute the string as code
            Invoke-Expression $Command


    } else {

        & $CustomScriptPath -WorkingDirectory $WorkingDirectory

    }

    Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END"

}

Function ParseJSON {

    param(
        [string]$JSONpath
    )

    Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | START"
    
    if (Test-Path $JSONpath) {Write-Log "Local JSON found. Attempting to get content."} else { Write-Log "Local JSON not found" "ERROR"; throw "Local JSON not found" }

    try {
        $jsonText = Get-Content -LiteralPath $JSONpath -Raw -Encoding UTF8
        $jsonData = $jsonText | ConvertFrom-Json -ErrorAction Stop
    } catch {
        Write-Log "ConvertFrom-Json failed: $(Get-PDLogValue -Name 'Error' -Value $_.Exception.Message)" "ERROR"
        Throw $_
    }

    Write-Log ""

    # Can comment out
    # Write-Log "Here are all the applications we found from the JSON:"
    # Write-Log ""
    # $list = $jsonData.applications.ApplicationName 
    # Foreach ($item in $list) {
    #     Write-Log "$item"
    # }
    # Write-Log "" 

    Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END"
    return $jsonData

}

Function InstallSomethingMain{

    Param(

        $AppNameToFind,

        $InstallIt = $true
    )

    Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | START | Searching for application: $AppNameToFind"
    Write-Log "Parsing Public JSON"

    $PublicJSONdata = ParseJSON -JSONpath $PublicJSONpath
    $list = $PublicJSONdata.applications.ApplicationName


    if ($list -contains $AppNameToFind) {

        Write-Log "Found $AppNameToFind in public JSON data."
        $AppData = $PublicJSONdata.applications | Where-Object { $_.ApplicationName -eq $AppNameToFind }

        Write-log "Application data for $AppNameToFind retrieved from JSON:"
        Write-Log (Get-PDLogValue -Name 'ApplicationData' -Value ($AppData | ConvertTo-Json -Depth 10))

    } else {

        ### If nothing found, attempt to search the  JSON...

        Write-Log "Application $AppNameToFind not found in public JSON data." "WARNING"

        ### Download the private JSON file from Azure Blob Storage

        Write-Log "Now constructing URI for accessing private json..." 
        

        $parts = $ApplicationDataJSONpath -split '/', 2

        $ApplicationData_JSON_ContainerName = $parts[0]      
        $ApplicationData_JSON_BlobName = $parts[1]

        #$ApplicationContainerSASkey
        $SasToken = $ApplicationContainerSASkey
        #$SasToken

        #pause

        Write-Log "Final values to be used to build ApplicationData.json URI:"
        Write-Log "StorageAccountName: $StorageAccountName"
        Write-Log "SasToken: $(Get-PDLogValue -Name 'SasToken' -Value $SasToken)"
        Write-Log "ApplicationData_JSON_ContainerName: $ApplicationData_JSON_ContainerName" 
        Write-Log "ApplicationData_JSON_BlobName: $ApplicationData_JSON_BlobName" 
        $applicationJSONUri = "https://$StorageAccountName.blob.core.windows.net/$ApplicationData_JSON_ContainerName/$ApplicationData_JSON_BlobName"+"?"+"$SasToken"


        Write-Log "Attempting to access ApplicationData.json with this URI: $(Get-PDLogValue -Name 'applicationJSONUri' -Value $applicationJSONUri)"

        Try{


            Write-Log "Beginning download..."
            & $DownloadAzureBlobSAS_ScriptPath -WorkingDirectory $WorkingDirectory -BlobName $ApplicationData_JSON_BlobName -StorageAccountName $StorageAccountName -ContainerName $ApplicationData_JSON_ContainerName -SasToken $SasToken
            if($LASTEXITCODE -ne 0){Throw $LASTEXITCODE }

            ### Ingest the private JSON data

            Write-Log "Parsing Private JSON"
            $PrivateJSONpath = "$WorkingDirectory\TEMP\Downloads\$ApplicationData_JSON_BlobName"
            $JSONpath = $PrivateJSONpath

            $PrivateJSONdata = ParseJSON -JSONpath $JSONpath
            $list = $PrivateJSONdata.applications.ApplicationName 

        }catch{

            Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END | Accessing JSON from private share failed. Exit code returned: $(Get-PDLogValue -Name 'Error' -Value $_)" "ERROR"
            Exit 1
            
        }
        
        ### Search for the target application in the private JSON data

        if ($list -contains $AppNameToFind) {
            Write-Log "Found $AppNameToFind in private JSON data."
            $AppData = $PrivateJSONdata.applications | Where-Object { $_.ApplicationName -eq $AppNameToFind }

            Write-log "Application data for $AppNameToFind retrieved from private JSON:"
            Write-Log (Get-PDLogValue -Name 'ApplicationData' -Value ($AppData | ConvertTo-Json -Depth 10))
        } else {
            Write-Log "Application $AppNameToFind not found in either public or private JSON data." "ERROR"
            Exit 1
        }

    }


    # Convert the JSON values into local variables for access later
    Write-Log "Setting application data values as local variables..."
    foreach ($property in $AppData.PSObject.Properties) {

        $propName = $property.Name
        $propValue = $property.Value
        Set-Variable -Name $propName -Value $propValue -Scope Local
        Write-Log "Should be: $propName = $(Get-PDLogValue -Name $propName -Value $propValue)"
        $targetValue = Get-Variable -Name $propName -Scope Local
        Write-Log "Ended up as: $propName = $(Get-PDLogValue -Name $propName -Value $targetValue.Value)"

    }

    if ($Prerequisites){
        # Set the Prerequisites variable to global scope so it can be accessed later
        Set-Variable -Name "Prerequisites" -Value $Prerequisites -Scope Global
    } else {
        # Ensure Prerequisites variable is empty if not set in JSON
        Set-Variable -Name "Prerequisites" -Value $null -Scope Global
    }

    if ($InstallIt) {
        InstallRunner -AppToInstall $AppNameToFind
    } else {
        Write-Log "InstallIt parameter set to false. Skipping installation for $AppNameToFind."# "DRYRUN"
    }

    Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END"
}

Function InstallRunner {

    Param (

        $AppToInstall

    )

    ### Determine installation method
    Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | START | Requested installation method: $InstallMethod"

    if($InstallMethod -eq "WinGet"){

        Write-Log "Beginning installation via WinGet..."
        InstallApp-via-WinGet

    } elseif ($InstallMethod -eq "MSI-Private-AzureBlob") {

        Write-Log "Beginning installation via MSI from Private Azure Blob..."
        InstallApp-via-MSI-Private-AzureBlob

    } elseif ($InstallMethod -eq "EXE-Private-AzureBlob") {

        Write-Log "Beginning installation via EXE from Private Azure Blob..."
        InstallApp-via-EXE-Private-AzureBlob

    } elseif ($InstallMethod -eq "MSI-Online") {

        Write-Log "Beginning installation via MSI from Online source..."
        InstallApp-via-MSI-Online

    } elseif ($InstallMethod -eq "Custom_Script") {

        Write-Log "Beginning installation via Custom Script..."
        InstallApp-via-CustomScript

    } elseif($InstallMethod -eq "URL_Download"){

        Write-Log "Beginning installation via URL download..."
        InstallApp-via-URLdownload

    } else { # TODO: Make this "$InstallMethod" able to be the direct name of the function to call

        Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | Unknown installation method specified: $InstallMethod" "ERROR"
        Exit 1

    }

    Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END"

}

##########
## MAIN ##
##########

# Ingest the registry data
Write-Log ""
Write-Log "================================="
Write-Log "SCRIPT: $ThisFileName | START"
Write-Log "================================="
Write-Log ""

if($TargetAppName -eq "" -or $TargetAppName -eq $null){
    Write-Log "No TargetAppName specified. Exiting." "ERROR"
    Exit 1
}

Write-Log "Target Application to install: $TargetAppName"

Write-Log "================================="



Try{
# Grab organization custom registry values
    Write-Log "Retrieving organization custom registry values..."
    $ReturnHash = & $OrgRegReader_ScriptPath #| Out-Null

    # Check the returned hashtable
    if(($ReturnHash -eq $null) -or ($ReturnHash.Count -eq 0)){
        Write-Log "No data returned from Organization Registry Reader script!" "ERROR"
        Throw "No data returned from Organization Registry Reader script!"
    }
    
    #Write-Log "Organization custom registry values retrieved:"
    foreach ($key in $ReturnHash.Keys) {
        $value = $ReturnHash[$key]
        Write-Log "   $key : $(Get-PDLogValue -Name $key -Value $value)"
    }    

    # Turn the returned hashtable into variables
    Write-Log "Setting organization custom registry values as local variables..."
    foreach ($key in $ReturnHash.Keys) {
        Set-Variable -Name $key -Value $ReturnHash[$key] -Scope Local
        Write-Log "Should be: $key = $(Get-PDLogValue -Name $key -Value $ReturnHash[$key])"
        $targetValue = Get-Variable -Name $key -Scope Local
        Write-Log "Ended up as: $key = $(Get-PDLogValue -Name $key -Value $targetValue.Value)"

    }
    
} Catch {
    Write-Log "Error retrieving organization custom registry values: $_" "ERROR"
    Write-Log "The script will continue without these values, but installation will fail if the application doesn't exist in the public repo." "WARNING"
    #Exit 1
}


Write-Log ""
Write-Log "================================="


# Check if the target application exists in either JSON and if it has prerequisites
Write-Log "Checking for application $TargetAppName and its prerequisites..."
InstallSomethingMain -AppNameToFind $TargetAppName -InstallIt $false # Setting this to false so it only retrieves the data and doesn't attempt to install yet

Write-Log "================================="

## If there are prerequisites, install them first
if ($Prerequisites) {  

    Write-Log "SCRIPT: $ThisFileName | Beginning installation of prerequisite applications: $Prerequisites"
    # Take the prerequisites string and split into an array
    $PrereqList = $Prerequisites -split ','

    Foreach ($Prereq in $PrereqList) {

        Write-Log "SCRIPT: $ThisFileName | Beginning installation of prerequisite application: $Prereq"

        # Call the InstallRunner function for each prerequisite
        $PreReqAppName = $Prereq.Trim()

        InstallSomethingMain -AppNameToFind $PreReqAppName -InstallIt $true

        # Check for success/fail
        if($LASTEXITCODE -ne 0){
            Write-Log "SCRIPT: $ThisFileName | END | Prerequisite installation for $Prereq failed with exit code $LASTEXITCODE" "ERROR"
            Exit $LASTEXITCODE
        } else {
            Write-Log "SCRIPT: $ThisFileName | Prerequisite installation for $Prereq completed successfully." "SUCCESS"
        }

   } 

    Write-Log "SCRIPT: $ThisFileName | All prerequisites installed successfully." "SUCCESS"

} Else {

    Write-Log "SCRIPT: $ThisFileName | No prerequisites specified for $TargetAppName. Proceeding to main installation."
}

Write-Log "================================="

## Install main requested application

Write-Log "SCRIPT: $ThisFileName | Beginning installation of main application: $TargetAppName"

InstallSomethingMain -AppNameToFind $TargetAppName -InstallIt $true

Write-Log "================================="

# Check for success/fail
if($LASTEXITCODE -ne 0){
    Write-Log "SCRIPT: $ThisFileName | END | Installation script failed with exit code $LASTEXITCODE" "ERROR"
    Exit $LASTEXITCODE
} else {
    Write-Log "SCRIPT: $ThisFileName | END | Installation script completed successfully." "SUCCESS"
    Exit 0
}

### Determine install variables from JSON data

