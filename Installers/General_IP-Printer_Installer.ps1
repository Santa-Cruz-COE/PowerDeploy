<#

.Synopsis
    Installs an IP Printer using supplied parameters or by retrieving printer data from a JSON file stored in Azure Blob Storage.

.DESCRIPTION
    This script installs an IP Printer on a Windows machine. It can either use parameters supplied directly to the script or retrieve printer configuration data from a JSON file stored in Azure Blob Storage. The script handles downloading the necessary driver files, staging the driver, creating the printer port, and installing the printer driver.

    This script is called by the Setup.ps1 script when setting up a local printer or a new printer deployment for InTune.

    .PARAMETER PrinterName
    The name of the printer to be installed.

    The only mandatory parameter is PrinterName. 
    If other parameters are not supplied, the script will attempt to retrieve them from the JSON file.

    Otherwise sufficient parameters must be supplied to successfully install the printer.

    If the registry is not set up to supply the needed Azure Blob Storage information, the following parameters must be supplied:

        .PARAMETER PrinterData_JSON_BlobName
            The name of the JSON blob containing printer data.
        .PARAMETER PrinterData_JSON_ContainerName
            The name of the container where the JSON blob is stored.

    Then either:

        Scenario A:
        .PARAMETER BlobSASurl
        The full SAS URL for accessing the JSON blob.

        or

        Scenario B:
        .PARAMETER StorageAccountName
        The name of the Azure Storage account.
        .PARAMETER SasToken
        The SAS token for accessing the Azure Blob Storage.



    However, if you want to not use Azure Blob to provide all necessary printer information directly, you must supply the following parameters:

        .PARAMETER PortName
            The name of the printer port to be created.
        .PARAMETER PrinterIP
            The IP address of the printer.
        .PARAMETER DriverName
            The name of the printer driver to be used.
        .PARAMETER INFFile  
            The INF file name for the printer driver.
        .PARAMETER DriverZip    
            The full path to the driver zip file in Azure Blob Storage.
        .PARAMETER WorkingDirectory
            The working directory for files and logs.

.EXAMPLE
    .\General_IP-Printer_Installer.ps1 -PrinterName "OfficePrinter01" -WorkingDirectory "C:\ProgramData\COMPANY_NAME"

        Installs the printer named "OfficePrinter01" using printer data retrieved from the JSON file in Azure Blob Storage. The working directory for files and logs is set to "C:\ProgramData\COMPANY_NAME".

    .\General_IP-Printer_Installer.ps1 -PrinterName "OfficePrinter01" -WorkingDirectory "C:\ProgramData\COMPANY_NAME" `
    -PortName "IP_192.168.1.100" -PrinterIP "192.168.1.100" -DriverName "HP Universal Printing PCL 6" -INFFile "hpcu345u.inf -DriverZip "drivers/hp/hp_universal_printing_pcl6.zip"

        Installs the printer named "OfficePrinter01" using the supplied parameters for port name, printer IP, driver name, INF file, and driver zip file. The working directory for files and logs is set to "C:\ProgramData\COMPANY_NAME".

#>

[CmdletBinding()]
Param (


    [String]$PortName,


    [String]$PrinterIP,

    [Parameter(Mandatory = $True)]
    [String]$PrinterName,


    [String]$DriverName,


    [String]$INFFile,

    [string]$DriverZip, # Should contain the full path, equal to what's in the JSON

    [Parameter(Mandatory=$true)]
    [string]$WorkingDirectory, # Recommended param: "C:\ProgramData\COMPANY_NAME"


    # TODO: Add a switch for driver download method (Add Google Drive, maybe local file server, in the future)

    # Optional params to pass to DownloadFrom-AzureBlob-SAS.ps1

    #[Parameter(Mandatory=$true)]
    #[string]$BlobName,
    [string]$PrinterData_JSON_BlobName = "PrinterData.json",
    [string]$PrinterData_JSON_ContainerName = "printers",

    # Scenario A: Full URL supplied
    [string]$BlobSASurl,

    # Scenario B: Individual pieces of URL supplied
    [string]$StorageAccountName,
    #[string]$DriverZip_ContainerName, # Ex: "applications\7-zip" if file you are targetting is "applications\7-zip\7zip.exe"
    [string]$SasToken # Config tested: Signing method: Account key - Signing Key: key 1 - permissions: read - Allowed Protocols: HTTPS only


)

##########
## Vars ##
##########

$LogRoot = "$WorkingDirectory\Logs\Installer_Logs"
$ThisFileName = $MyInvocation.MyCommand.Name
$LogPath = "$LogRoot\$ThisFileName.$PrinterName._Log_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"
$RepoRoot = Split-Path -Path $PSScriptRoot -Parent

$DownloadAzureBlobSAS_ScriptPath = "$RepoRoot\Downloaders\DownloadFrom-AzureBlob-SAS.ps1"

$OrgRegReader_ScriptPath = "$RepoRoot\Templates\OrganizationCustomRegistryValues-Reader_TEMPLATE.ps1"


$PrinterData_JSON_BlobName = "PrinterData.json"
$PrinterData_JSON_ContainerName = "printers"

###############
## Pre-Check ##
###############

# Reset Error catching variable
$Throwbad = $Null

# Run script in 64bit PowerShell to enumerate correct path for pnputil
# If ($ENV:PROCESSOR_ARCHITEW6432 -eq "AMD64") {
#     Try {
#         &"$ENV:WINDIR\SysNative\WindowsPowershell\v1.0\PowerShell.exe" -File $PSCOMMANDPATH -PortName $PortName -PrinterIP $PrinterIP -DriverName $DriverName -PrinterName $PrinterName -INFFile $INFFile
#     }
#     Catch {
#         Write-Error "Failed to start $PSCOMMANDPATH"
#         Write-Warning "$($_.Exception.Message)"
#         $Throwbad = $True
#     }
# }

if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Write-Host "Detected 32-bit PowerShell on 64-bit OS. Relaunching in 64-bit..." "WARNING"
    
    # Build arguments for relaunch
    $arguments = @(
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', "`"$PSCommandPath`""
    )
    
    # Add all original parameters
    foreach ($key in $PSBoundParameters.Keys) {
        $value = $PSBoundParameters[$key]
        if ($value -is [switch]) {
            if ($value) { $arguments += "-$key" }
        } elseif ($value -is [string]) {
            $arguments += "-$key", "`"$value`""
        } else {
            $arguments += "-$key", $value
        }
    }
    
    # Relaunch in 64-bit
    $proc = Start-Process "$env:WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" `
        -ArgumentList $arguments `
        -Wait -PassThru -NoNewWindow
    
    exit $proc.ExitCode
}


###############
## Functions ##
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

function Set-VariablesFromObject {
    param(
        [Parameter(Mandatory, ValueFromPipeline)] $InputObject,
        #[string]$Prefix = 'Printer_',
        [ValidateSet('Local','Script','Global')] [string]$Scope = 'Local'
    )
    process {
        foreach ($p in $InputObject.PSObject.Properties) {
            # sanitize to a valid PowerShell variable name
            $name = $p.Name -replace '[^A-Za-z0-9_]', '_'
            if ($name -notmatch '^[A-Za-z_]') { $name = "_$name" }

            #$varName = "$Prefix$name"
            $VarName= $Name
            Set-Variable -Name $varName -Value $p.Value -Scope $Scope -Force
        }
    }
}

##########
## Main ##
##########



Write-Log "##################################"
Write-Log "Installation started"
Write-Log "##################################"
Write-Log "Install Printer using the following values..."
Write-Log "Port Name: $PortName"
Write-Log "Printer IP: $PrinterIP"
Write-Log "Printer Name: $PrinterName"
Write-Log "Driver Name: $DriverName"
Write-Log "INF File: $INFFile"
Write-Log "DriverZip: $DriverZip"

Write-Log "##################################"

# TODO: Determine if SAS key was provided an if not, obtain from the registry 


# Determine if params were sufficient for PRINTER info or if Printer JSON is needed
$GetJSON = $False

Write-Log "Determining if enough printer data was supplied or if reaching out for the JSON is needed..."
if($PortName -ne "" -and $PortName -ne $null -and $PrinterIP -ne "" -and $PrinterIP -ne $null -and $DriverName -ne "" -and $DriverName -ne $null -and $INFFile -ne "" -and $INFFile -ne $null -and $DriverZip -ne "" -and $DriverZip -ne $null){

    Write-Log "Printer info confirmed present"
    
} else {

    Write-Log "Insufficient data, attempting to access JSON"
    $GetJSON = $True

}


if($GetJSON -eq $True) {

    # Scenario A: Get JSON from Azure
    Write-Log "Determining URI for the PrinterData.json based on supplied params"
    if($StorageAccountName -ne "" -and $StorageAccountName -ne $null -and $SasToken -ne "" -and $SasToken -ne $null -and $PrinterData_JSON_ContainerName -ne "" -and $PrinterData_JSON_ContainerName -ne $null -and $PrinterData_JSON_BlobName -ne "" -and $PrinterData_JSON_BlobName -ne $null){

        $printerJSONUri = "https://$StorageAccountName.blob.core.windows.net/$PrinterData_JSON_ContainerName/$PrinterData_JSON_BlobName"+"?"+"$SasToken"

    } else {

        # Scenario B: Get the JSON URI from the registry
        Write-Log "No specific Azure Blob info supplied, attempting to read Custom Organization Registry values..."

        $ReturnHash = & $OrgRegReader_ScriptPath

        # Check the returned hashtable
        if(($ReturnHash -eq $null) -or ($ReturnHash.Count -eq 0)){
            Write-Log "No data returned from Organization Registry Reader script!" "ERROR"
            Exit 1
        }
        Write-Log "Organization custom registry values retrieved:"
        foreach ($key in $ReturnHash.Keys) {
            $value = $ReturnHash[$key]
            Write-Log "   $key : $(Get-PDLogValue -Name $key -Value $value)"
        }    

        # Turn the returned hashtable into variables
        Write-Log "Setting organization custom registry values as local variables..."
        foreach ($key in $ReturnHash.Keys) {
            Set-Variable -Name $key -Value $ReturnHash[$key] -Scope Local
            # Write-Log "Should be: $key = $($ReturnHash[$key])"
            $targetValue = Get-Variable -Name $key -Scope Local
            Write-Log "Ended up as: $key = $(Get-PDLogValue -Name $key -Value $targetValue.Value)"

        }

        # Create the URI

        # Split on the first backslash only
        #$parts = $PrinterDataJSONpath -split '\', 2
        $parts = $PrinterDataJSONpath -split '/', 2

        $PrinterData_JSON_ContainerName = $parts[0]      
        $PrinterData_JSON_BlobName = $parts[1]

        # $parts = $ApplicationDataJSONpath -split '\\', 2
        # $ApplicationData_JSON_ContainerName = $parts[0]      
        # $ApplicationData_JSON_BlobName = $parts[1]

        $SasToken = $PrinterContainerSASkey

        # Write-Log "Insufficient params. Each of these cannot be empty:" "ERROR"
        # Write-Log "StorageAccountName: $StorageAccountName"
        # Write-Log "SasToken: $SasToken"
        # Write-Log "PrinterData_JSON_ContainerName: $PrinterData_JSON_ContainerName"
        # Write-Log "PrinterData_JSON_BlobName: $PrinterData_JSON_BlobName"
        # Exit 1

        Write-Log "Final values to be used to build PrinterData.json URI:"
        Write-Log "StorageAccountName: $StorageAccountName"
        Write-Log "SasToken: $(Get-PDLogValue -Name 'SasToken' -Value $SasToken)"
        Write-Log "PrinterData_JSON_ContainerName: $PrinterData_JSON_ContainerName"
        Write-Log "PrinterData_JSON_BlobName: $PrinterData_JSON_BlobName"

        $printerJSONUri = "https://$StorageAccountName.blob.core.windows.net/$PrinterData_JSON_ContainerName/$PrinterData_JSON_BlobName"+"?"+"$SasToken"

    }


    Write-Log "Attempting to access PrinterData.json with this URI: $(Get-PDLogValue -Name 'printerJSONUri' -Value $printerJSONUri)"

    Try{

        # TODO: Try and create a snippet that can directly parse JSOn from web
        #$data = Invoke-RestMethod "$printerJSONUri"

        #$Result =Invoke-WebRequest -Uri $printerJSONUri -OutFile "$WorkingDirectory\temp\PrinterData.json" -UseBasicParsing

        Write-Log "Beginning download..."
        & $DownloadAzureBlobSAS_ScriptPath -WorkingDirectory $WorkingDirectory -BlobName $PrinterData_JSON_BlobName -StorageAccountName $StorageAccountName -ContainerName $PrinterData_JSON_ContainerName -SasToken $SasToken
        if($LASTEXITCODE -ne 0){Throw $LASTEXITCODE }

        Write-Log "Parsing JSON"
        $LocalJSONpath = "$WorkingDirectory\TEMP\Downloads\$PrinterData_JSON_BlobName"
        if (Test-Path $LocalJSONpath) {Write-Log "Local JSON found"} else { Write-Log "Local JSON not found"}
        #$jsonData = Get-Content -Raw $LocalJSONpath | ConvertFrom-Json
        try {
            $jsonText = Get-Content -LiteralPath $LocalJSONpath -Raw -Encoding UTF8
            $jsonData = $jsonText | ConvertFrom-Json -ErrorAction Stop
        } catch {
            Write-Log "ConvertFrom-Json failed: $(Get-PDLogValue -Name 'Error' -Value $_.Exception.Message)" "ERROR"
            Throw $_
        }

        # "Printers count: {0}" -f ($jsonData.printers.Count)
        # $jsonData.printers[0] | Format-List *

        # Can comment out
        Write-Log "Here are all the printers we found from the JSON:"
        $jsonData.printers.PrinterName # TODO: Make this into a write-log


        Write-Log "This run is asking to install this printer: $PrinterName. Here is all the data on that printer:"
        $printer = @($jsonData.printers | Where-Object { $_.PrinterName -eq $PrinterName })

        # Duplicate names would copy an array into every field and blank them; fail before installing anything
        if ($printer.Count -gt 1) {
            Write-Log "'$PrinterName' appears $($printer.Count) times in PrinterData.json; printer names must be unique." "ERROR"
            Exit 1
        }

        if ($printer.Count -eq 1) {
            $printer = $printer[0]
            
            # Write-Log "Formatted list:"
            # $printer | Format-List *

            # Write-Log "This is the IP address"
            # $printer.PrinterIP


            Write-Log "Attempting to digest data into PowerShell objects..."
            Set-VariablesFromObject -InputObject $printer -Scope Script

            Write-Log "These are the obtained values that are now PowerShell objects:"
            Write-Log "Port Name: $PortName"
            Write-Log "Printer IP: $PrinterIP"
            Write-Log "Printer Name: $PrinterName"
            Write-Log "Driver Name: $DriverName"
            Write-Log "INF File: $INFFile"
            Write-Log "DriverZip: $DriverZip"
            Write-Log "PresetDriver: $PresetDriver"

            if ($PresetDriver -ne "" -and $PresetDriver -ne $null){
                Write-Log "Pulling preset driver from JSON: $PresetDriver"
                
                Try { 

                    Write-Log "Overriding driver vars with presets from JSON: $DriverName"

                    $TempDriver = $jsonData.drivers | Where-Object { $_.PresetDriver -eq $PresetDriver }
                    Set-VariablesFromObject -InputObject $TempDriver -Scope Script

                    # $DriverName = $TempDriver.PresetDriver
                    Write-Log "DriverName set to: $DriverName"
                    # $INFFile = $TempDriver.Preset_INFFile
                    Write-Log "INFFile set to: $INFFile"
                    # $DriverZip = $TempDriver.Preset_DriverZip
                    Write-Log "DriverZip set to: $DriverZip"


                } catch {

                    Write-Log "Could not find preset driver info in JSON for PresetDriver: $PresetDriver" "ERROR"
                    Write-Log "Will attempt to use specified DriverName from JSON: $DriverName"
                }



            } else {
                Write-Log "No PresetDriver found in JSON, using DriverName from JSON: $DriverName"
            }

            # Final check to make sure there is enough var data 

            $ListOfVarsToCheck = @("$PortName","$PrinterIP","$DriverName","$INFFile","$DriverZip")

            ForEach ($var in $ListOfVarsToCheck){

                if ($var -eq "" -or $var -eq $null){

                    Write-Log "Variable missing or empty after JSON parse: $var" "ERROR"
                    Write-Log 'Required vars: "$PortName","$PrinterIP","$DriverName","$INFFile","$DriverZip' "ERROR"

                    Exit 1

                } else {

                    Write-Log "Variable confirmed present: $var"

                }

            }


        } else {
            Write-Log "Printer '$PrinterName' not found." "ERROR"
            Exit 1
        }
        # Store the result
        #$foundPrinter = $data.printers | Where-Object { $_.PrinterName -eq "Example-Printer-02" }


    }catch{

        Write-Log "Accessing JSON failed. Exit code returned: $(Get-PDLogValue -Name 'Error' -Value $_)"
        Exit 1
        
    }


}



# Verify the data from the JSON is good and get the vars needed to invoke the download

#If ($DriverZip -ne "" -and $DriverZip -ne $null -and ($DriverZip_ContainerName -eq "" -or $DriverZip_ContainerName -eq $null)){
If ($DriverZip -ne "" -and $DriverZip -ne $null){

    Write-Log "Inferring the following:"


    $DriverZip_BlobName = Split-Path -Path $DriverZip -Leaf

    Write-Log "DriverZip_BlobName: $DriverZip_BlobName"

    $DriverZip_ContainerName  = Split-Path -Path $DriverZip -Parent # For some reason this converts / into \ and breaks things
    $DriverZip_ContainerName = ($DriverZip_ContainerName -replace '\\','/') -replace '(?<!:)/{2,}','/'

    Write-Log "DriverZip_ContainerName: $DriverZip_ContainerName"

    # if ($DriverZip_ContainerName -match "/" -or $DriverZip_ContainerName -match "\"){


    # } else {


    # }

} else {
    
    Write-Log "Format issue for DriverZip variable. It should be formatted like (DriverZip_ContainerName/Zip.zip). Current value: $DriverZip" "ERROR"
    Exit 1
}

# Download and extract the DriverZip

Try {

    Write-Log "Downloading the DriverZip"
    & $DownloadAzureBlobSAS_ScriptPath -WorkingDirectory $WorkingDirectory -BlobName $DriverZip_BlobName -StorageAccountName $StorageAccountName -ContainerName $DriverZip_ContainerName -SasToken $SasToken
    if($LASTEXITCODE -ne 0){Throw $LASTEXITCODE }

    $LocalDriverZipPath = "$WorkingDirectory\TEMP\Downloads\$DriverZip_BlobName"
    $EXTRACTED_LocalDriverZipPath = "$LocalDriverZipPath-EXTRACTED"

    # Extract the zip

    Write-Log "Extracting the zip"
    if(Test-path $EXTRACTED_LocalDriverZipPath) {Write-Log "File already exists at $EXTRACTED_LocalDriverZipPath. Will attempt to overwrite." "WARNING"}

    Expand-Archive -Path "$LocalDriverZipPath" -DestinationPath "$EXTRACTED_LocalDriverZipPath" -Force -ErrorAction Stop

    Write-Log "Unzipping completee. Files live at $EXTRACTED_LocalDriverZipPath."
    #Pause


    # TODO: Identify the needed files from within the zip




} catch {


    Write-Log "Download/extract of DriverZip failed. Exit code returned: $(Get-PDLogValue -Name 'Error' -Value $_)"

}




#Pause


<#
# Determine the BlobURI to be used to download the printer files. Currently only supports Azure Blob.

# Determine if this is scenario A or B



    $BlobName = $INFFile


    If($BlobSASurl -ne "" -and $BlobSASurl -ne $null){

        # Scenario A
        Write-Log "Scenario A: Full URL supplied"

        $BlobUri = $BlobSASurl


    } elseif ($StorageAccountName -ne "" -and $StorageAccountName -ne $null -and $ContainerName -ne "" -and $ContainerName -ne $null -and $SasToken -ne "" -and $SasToken -ne $null){

        # Scenario B
        Write-Log "Scenario B: Individual pieces of URL supplied"

        If ($ContainerPath -ne ""){

            $BlobUri = "https://$StorageAccountName.blob.core.windows.net/$ContainerName/$ContainerPath/$BlobName"+"?"+"$SasToken"

        } else {

            $BlobUri = "https://$StorageAccountName.blob.core.windows.net/$ContainerName/$BlobName"+"?"+"$SasToken"

        }



    

    } else {

        # Failed
        Write-Log "Not enough information supplied. Please make sure that you supplied enough/correct data." "ERROR"
        exit 1
        # Write-Log "Insufficient data, attempting to access JSON"
        # $GetJSON = $True

    }


Write-Log "Target URL: $BlobUri"

########################




# Download the INF file

& $DownloadAzureBlobSAS_ScriptPath -WorkingDirectory $WorkingDirectory -BlobSASurl $BlobUri -BlobName $INFFile
if ($LASTEXITCODE -ne 0){Write-Log "Could not download file. Please check Azure Blob Downloader script logs." "ERROR"; Exit 1}


$TargetDirectory = "$WorkingDirectory\TEMP"
$LocalDestinationPath = "$TargetDirectory\$INFFile"

# Test if download was successful
if ((Test-Path $LocalDestinationPath)){

    Write-Log "Confirmed INF file exists at specified location: $LocalDestinationPath" 

} else {

    Write-Log "Cannot find INF file at specified location: $LocalDestinationPath" "ERROR"
    Exit 1

}


$INFFilePath = $LocalDestinationPath


# Download/Read the JSON


#>
#############################

# Everything above here is working as intended in my limited test scenario

# Install and print driver staging logic below originally based on a script by Ben Whitmore

#############################


# $INFARGS = @(
#     "/add-driver"
#     "$INFFile"
# )


# $INFFile = "hpcu345u.inf"
# $DriverName = "HP Universal Printing PCL 6"

If (-not $ThrowBad) {

    # Try {

        # Stage driver to driver store
        Write-Log "Staging Driver to Windows Driver Store using INF ""$($INFFile)"""
        #Write-Log "Running command: Start-Process pnputil.exe -ArgumentList $($INFARGS) -wait -passthru"
        #Push-Location $TargetDirectory


        # --- Locate the INF -------------------------------------------------
        # Step 1 (unchanged behavior): look for the INF at the root of the
        # extracted zip. Every DriverZip that works today has it here, so this
        # fast path keeps existing JSON entries behaving byte-identically.
        #
        # Step 2 (new): if it is NOT at the root, search the tree. Raw vendor
        # packs nest their INFs (e.g. KONICA MINOLTA ships
        # Driver\PCL\Driver\Win_x64\KOAWOJ__.inf) instead of flattening them,
        # which previously forced hand-gutting the zip before it could be used.
        #
        # Step 3 (new): vendor packs commonly ship the SAME INF filename for
        # multiple architectures (Win_x64 and Win_x86 both contain
        # KOAWOJ__.inf). Path depth cannot tell these apart, so disambiguate on
        # the INF's own [Manufacturer] decoration - "NTamd64" vs "NTx86" - which
        # is the authoritative architecture marker. Picking the x86 INF on a
        # 64-bit box installs a driver that cannot be used, so this matters.
        # Note: HP writes "NTAMD64", KM writes "NTamd64" -> compare case-insensitively.

        $INFLeafName = Split-Path $INFFile -Leaf
        $INFpath = "$EXTRACTED_LocalDriverZipPath\$INFFile"

        If (Test-Path $INFpath) {

            Write-Log "INF File found here: $INFpath"

        } else {

            Write-Log "INF not at the root of the extracted zip. Searching subfolders for '$INFLeafName'..." "WARNING"

            $Candidates = @(Get-ChildItem -Path $EXTRACTED_LocalDriverZipPath -Filter $INFLeafName -Recurse -File -ErrorAction SilentlyContinue)

            if ($Candidates.Count -eq 0) {

                # Fail loudly AND show what is actually in the zip - this turns a
                # dead-end error into an actionable one.
                Write-Log "INF File '$INFLeafName' NOT found anywhere in: $EXTRACTED_LocalDriverZipPath" "ERROR"
                Write-Log "INF files that ARE present in this zip:" "ERROR"
                $Present = @(Get-ChildItem -Path $EXTRACTED_LocalDriverZipPath -Filter *.inf -Recurse -File -ErrorAction SilentlyContinue)
                if ($Present.Count -eq 0) {
                    Write-Log "   (none - the zip contains no .inf files at all)" "ERROR"
                } else {
                    foreach ($p in $Present) {
                        Write-Log "   $($p.FullName.Substring($EXTRACTED_LocalDriverZipPath.Length).TrimStart('\'))" "ERROR"
                    }
                }
                Throw "INF File NOT found: $INFLeafName"
            }

            if ($Candidates.Count -gt 1) {

                Write-Log "Found $($Candidates.Count) copies of '$INFLeafName'. Disambiguating by architecture." "WARNING"
                foreach ($c in $Candidates) { Write-Log "   candidate: $($c.FullName)" }

                # Prefer the INF whose [Manufacturer] decoration matches this OS.
                $WantArch = if ([Environment]::Is64BitOperatingSystem) { 'NTamd64' } else { 'NTx86' }
                Write-Log "This OS wants INF architecture: $WantArch"

                $ArchMatched = @($Candidates | Where-Object {
                    $ManufacturerLine = Select-String -Path $_.FullName -Pattern '^\s*%.*%\s*=' -ErrorAction SilentlyContinue |
                                        Select-Object -First 1
                    ($ManufacturerLine -ne $null) -and ($ManufacturerLine.Line -match [regex]::Escape($WantArch))
                })

                if ($ArchMatched.Count -ge 1) {
                    $Candidates = $ArchMatched
                    Write-Log "Architecture match narrowed candidates to $($Candidates.Count)."
                } else {
                    Write-Log "No INF declared $WantArch. Falling back to shallowest path." "WARNING"
                }
            }

            # Final tie-break: shallowest path, then alphabetical, so the choice is
            # deterministic rather than dependent on enumeration order.
            $Chosen = $Candidates |
                      Sort-Object @{Expression={$_.FullName.Split([char]'\').Count}}, FullName |
                      Select-Object -First 1

            $INFpath = $Chosen.FullName
            Write-Log "INF File found here: $INFpath" "SUCCESS"
        }

        $FullINFPath = [System.IO.Path]::GetFullPath($INFPath)
        Write-Log "Attempting pnputil with fully qualified path: $FullINFPath"

        # if (-not (Test-Path $FullINFPath)) {
        #     Throw "ERROR: INF file not accessible at: $FullINFPath"
        # }

        #Start-Process pnputil.exe -ArgumentList $INFARGS -wait -passthru
        #pnputil /add-driver "`"$INFPath`"" /install #| Out-Null

        # $result = pnputil /a $INFPath

        if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
            # Running 32-bit on 64-bit OS - use Sysnative
            $pnputilPath = "$env:WINDIR\Sysnative\pnputil.exe"
            Write-Log "Using 64-bit pnputil via Sysnative"

        } else {
            # Running native
            $pnputilPath = "$env:WINDIR\System32\pnputil.exe"
            Write-Log "Using native pnputil"

        }

        # A lot of this is unnecessary but useful for troubleshooting path issues

        # Extra validation for troubleshooting
        #Write-Log "=== FILE SYSTEM CHECK ==="
        $parentDir = Split-Path $FullINFPath -Parent
        Write-Log "Parent Directory: $parentDir"
        Write-Log "Parent Dir Exists: $(Test-Path $parentDir)"
        Write-Log "Files in parent dir:"
        Get-ChildItem $parentDir | ForEach-Object {
            Write-Log "  - $($_.Name) [$(if($_.PSIsContainer){'DIR'}else{'FILE'})]"
        }

        # Try alternate path formats
        $alternativePath = (Get-Item $INFpath).FullName
        Write-Log "Alternative path resolution: $alternativePath"
        Write-Log "Alternative path exists: $(Test-Path $alternativePath)"

        # Save current location and change to the driver directory
        $originalLocation = Get-Location
        Write-Log "Current directory: $originalLocation"
        # CD to the folder the INF actually lives in - NOT the extract root.
        # The INF's internal file references (CopyFiles, SourceDisksFiles) resolve
        # relative to the working directory, so for a nested INF the extract root
        # would be wrong. When the INF is at the root this is the same directory
        # as before, so existing DriverZips are unaffected.
        $INFDirectory = Split-Path $INFpath -Parent
        Write-Log "Changing to driver directory: $INFDirectory"

        Push-Location $INFDirectory

        try {
            Write-Log "Working directory for pnputil: $(Get-Location)"
            Write-Log "Executing: $pnputilPath /add-driver `"$INFLeafName`" "

            $result = & $pnputilPath /add-driver "$INFLeafName" 2>&1
            $exitCode = $LASTEXITCODE
            
            # Log all output
            foreach ($line in $result) {
                if ($line -match "error|failed" -and $exitCode -ne 0) {
                    Write-Log "PNPUTIL ERROR: $line" "ERROR"
                } else {
                    Write-Log "PNPUTIL: $line"
                }
            }
            
            Write-Log "PNPUTIL Exit Code: $exitCode"
            
            if ($exitCode -ne 0) {
                # If relative path fails, try with full path as fallback
                Write-Log "Relative path failed, trying with full path as fallback..." "WARNING"
                $result = & $pnputilPath /add-driver "$FullINFPath" 2>&1
                $exitCode = $LASTEXITCODE
                
                foreach ($line in $result) {
                    Write-Log "PNPUTIL (fallback): $line"
                }
                
                if ($exitCode -ne 0) {
                    throw "PnpUtil failed with exit code: $exitCode"
                }
            }
            
            Write-Log "Driver successfully staged to Windows Driver Store" "SUCCESS"

        } Catch {

            Write-Log "Error staging driver to Driver Store" "ERROR"
            Write-Log "$($_.Exception.Message)" "ERROR"
            $ThrowBad = $True

        }

        # Always restore the original directory
        Pop-Location
        Write-Log "Restored working directory to: $(Get-Location)"


        # Write-Log "Executing pnputil command: $pnputilPath /add-driver $FullINFPath"

        # #$result = & $pnputilPath /a $INFPath
        # $result = & $pnputilPath /add-driver $FullINFPath

        # # $result = & $pnputilPath /add-driver "$FullINFPath" /install
        # $alt=$false
        # Foreach ($line in $result){
        #     Write-Log "pnputil.exe : $Line"
        #     if ($line -match "failed" -or $line -match "error"){
        #         $alt=$true
        #     }
        # }

        # if ($alt -eq $true){
        #     Write-Log "pnputil reported errors, attempting alternate command with /install switch"
        #     $result2 = & $pnputilPath /add-driver "$alternativePath"
        #     Foreach ($line in $result2){
        #         Write-Log "pnputil.exe (alt) : $Line"
        #     }
        # }

        # Write-Log "Refining INF path..." # This may not be necessary but this is where I got it from: https://serverfault.com/questions/968120/unable-to-add-printer-driver-using-add-printerdriver-on-2012-r2-print-server

        # Write-Log "Old INFpath: $INFPath"

        # $INFPath = Get-WindowsDriver -All -Online | Where-Object {$_.OriginalFileName -like '*hpcu345u.inf'} | Select-Object -ExpandProperty OriginalFileName #-OutVariable infPath
        # Write-Log "New INFpath: $INFPath"
        
        #$INFPath
        # $yy = Get-Content -Path $infPath
        # Foreach ($line in $yy){Write-Log "$INFPath : $Line"}

        #Pause
        # $driver = Get-PrinterDriver -Name $DriverName -ErrorAction SilentlyContinue
        # if (-not $driver) {
        #     throw "Driver '$DriverName' still not found after installing INF. Check the exact model name inside the INF."
        # }

            # New method
                # Start-Process pnputil.exe -ArgumentList @("/add-driver", "`"$INFFilePath`"", "/subdirs", "/install") -Wait -PassThru

                # Write-Log "Checking if driver is staged"
                # pnputil /enum-drivers | Select-String -Pattern "DriverName" -ErrorAction SilentlyContinue

        #Pop-Location

    # }
    # Catch {
    #     Write-Log "Error staging driver to Driver Store" "ERROR"
    #     Write-Log "$($_.Exception.Message)" "ERROR"
    #     # Write-Log "Error staging driver to Driver Store" "ERROR"
    #     # Write-Log "$($_.Exception)" "ERROR"
    #     $ThrowBad = $True
    # }
}


If (-not $ThrowBad) {
    Try {
    

        # Check if the required driver is already installed

        Write-Log "Checking if driver ($DriverName) is already installed"
        $DriverExist = Get-PrinterDriver -Name $DriverName -ErrorAction SilentlyContinue


        # Install driver

        if (-not $DriverExist) {
            Write-Log "Driver is not already installed."
            Write-Log "Adding Printer Driver: $DriverName"


                Write-Log "Running this command: Add-PrinterDriver -Name $DriverName -ErrorAction Stop"
                $Result = Add-PrinterDriver -Name $DriverName -ErrorAction Stop
                Foreach ($line in $result){Write-Log "Add-PrinterDriver : $Line"}

            
        }
        else {
            Write-Log "Print Driver ""$($DriverName)"" already exists. Skipping driver installation." "WARNING"
        }
    }
    Catch {
        Write-Log "Error installing Printer Driver" "ERROR"
        Write-Log "$($_.Exception.Message)" "ERROR"
        Write-Log "Make sure the architecture of driver/machine matches!!!" "WARNING"
        # Write-Log "Error installing Printer Driver" "ERROR"
        # Write-Log "$($_.Exception)" "ERROR"
        $ThrowBad = $True
    }
}

If (-not $ThrowBad) {
    Try {

        # Create Printer Port
        $PortExist = Get-Printerport -Name $PortName -ErrorAction SilentlyContinue
        if (-not $PortExist) {
            Write-Log "Adding Port ""$($PortName)"""
            Add-PrinterPort -name $PortName -PrinterHostAddress $PrinterIP -Confirm:$false -ErrorAction Stop
        }
        else {
            Write-Log "Port ""$($PortName)"" already exists. Skipping Printer Port installation." "WARNING"
        }
    }
    Catch {
        Write-Log "Error creating Printer Port" "ERROR"
        Write-Log "$($_.Exception.Message)" "ERROR"
        # Write-Log "Error creating Printer Port" "ERROR"
        # Write-Log "$($_.Exception)" "ERROR"
        $ThrowBad = $True
    }
}

If (-not $ThrowBad) {
    Try {

        # Add Printer
        $PrinterExist = Get-Printer -Name $PrinterName -ErrorAction SilentlyContinue
        if (-not $PrinterExist) {
            Write-Log "Adding Printer ""$($PrinterName)"""
            Add-Printer -Name $PrinterName -DriverName $DriverName -PortName $PortName -Confirm:$false -ErrorAction Stop
        }
        else {
            Write-Log "Printer ""$($PrinterName)"" already exists. Removing old printer..." "WARNING"
            Remove-Printer -Name $PrinterName -Confirm:$false -ErrorAction Stop
            Write-Log "Adding Printer ""$($PrinterName)"""
            Add-Printer -Name $PrinterName -DriverName $DriverName -PortName $PortName -Confirm:$false -ErrorAction Stop
        }

        $PrinterExist2 = Get-Printer -Name $PrinterName -ErrorAction SilentlyContinue
        if ($PrinterExist2) {
            Write-Log "Printer ""$($PrinterName)"" added successfully"
        }
        else {
            Write-Log "Error creating Printer" "ERROR"
            Write-Log "Printer ""$($PrinterName)"" error creating printer" "ERROR"
            $ThrowBad = $True
        }
    }
    Catch {
        Write-Log "Error creating Printer" "ERROR"
        Write-Log "$($_.Exception.Message)" "ERROR"
        # Write-Log "Error creating Printer" "ERROR"
        # Write-Log "$($_.Exception)" "ERROR"
        $ThrowBad = $True
    }
}

If ($ThrowBad) {
    Write-Log "An error was thrown during installation. Installation failed. Refer to the log file at ($LogPath) for details" "ERROR"
    Write-Log "Installation Failed" "ERROR"
    Exit 1
} else {

    Write-Log "Installation success!" "SUCCESS"
    Exit 0

}