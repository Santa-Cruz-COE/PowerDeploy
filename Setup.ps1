<#

.SYNOPSIS
    Setup script for Admin Script Suite. 

.DESCRIPTION
    This script is the main point of contact for the technician users of PowerDeploy. 
    Uses Azure Blob Storage based JSON files to set up printer and application deployments via Intune.
    It can:
    - Set up printer/app deployments via Intune (from Azure Blob Storage JSON)
    - Install a local printer/app (from Azure Blob Storage JSON)
    - Add printers and applications to the Azure Blob Storage JSON files

    PRE-REQUISITES:
    - Ensure you have the required Azure Blob Storage infrastructure set up:
        Documentation URL: will add soon
    - Ensure you have the required registry values set up for accessing the Azure Blob Storage. Recommend using Remediation Scripts for this.
        Documentation URL: will add soon
    
    DIRECTIONS FOR USE:
    - Run this script in an elevated PowerShell session (Run as Administrator) or run Setup_RUNNER.bat as admin
    - Follow the on-screen prompts to perform the desired setup tasks.


.NOTES


    TODO: Add a warning if script user != logged in user and script/user is not elevated (WinGet does not like this scenario)

    TODO: If app to add to InTune is a winget install, attempt to pull the desc from the ms store and dump into a txt for the user to copy and paste

    TODO: add this functionality:

      {
            "ApplicationName": "7zip.MSI",
            "InstallMethod": "MSI-Online",
            "URL":"https://www.7-zip.org/a/7z2201-x64.msi",
            "MSI_name":"7z2201-x64.msi"
        },

    TODO: Add ability to switch current branch of this script?

    TODO: Redo the update local git repo functionality


#>



$LocalFileName = $MyInvocation.MyCommand.Name


$WorkingDirectory = (Split-Path $PSScriptRoot -Parent)
$RepoRoot = $PSScriptRoot
$LocalRepoPath = $RepoRoot
$ThisRepoNickName = (Split-Path $PSScriptRoot -leaf)

$LogRoot = "$WorkingDirectory\Logs\Setup_Logs"
$LogPath = "$LogRoot\$LocalFileName._Log_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"

# path of WinGet installer
$WinGetInstallerScript = "$RepoRoot\Installers\General_WinGet_Installer.ps1"
# path of General uninstaller
$UninstallerScript = "$RepoRoot\Uninstallers\General_Uninstaller.ps1"
# path of the DotNet installer
$DotNetInstallerScript = "$RepoRoot\Installers\Install-DotNET.ps1"
# path to Git Runner
$GitRunnerScript = "$RepoRoot\Templates\Git-Runner_TEMPLATE.ps1"
# path of General_RemediationScriptSuite-Registry-Detection_TEMPLATE
$General_RemediationScript_Registry_TEMPLATE = "$RepoRoot\Templates\General_RemediationScript-Registry_TEMPLATE.ps1"
# path of Organization_CustomRegistryValues-Reader_TEMPLATE
$OrgRegReader_ScriptPath = "$RepoRoot\Templates\OrganizationCustomRegistryValues-Reader_TEMPLATE.ps1"
# path of Generate_Install-Command script
$GenerateInstallCommand_ScriptPath = "$RepoRoot\Other_Tools\Generate_Install-Command.ps1"
# path of the Azure Blob SAS downloader script
$DownloadAzureBlobSAS_ScriptPath = "$RepoRoot\Downloaders\DownloadFrom-AzureBlob-SAS.ps1"
# Path to the printer install script
$InstallPrinterIP_ScriptPath = "$RepoRoot\Installers\General_IP-Printer_Installer.ps1"
# Path to JSON app install script
$JSONAppInstaller_ScriptPath = "$RepoRoot\Installers\General_JSON-App_Installer.ps1"
# Path to printer uninstall script
$UninstallPrinter_ScriptPath = "$RepoRoot\Uninstallers\Uninstall-Printer.ps1"
# Path to app uninstall script
$UninstallApp_ScriptPath = "$RepoRoot\Uninstallers\General_Uninstaller.ps1"
# Path to install WinGet script
$InstallWinGet_ScriptPath = "$RepoRoot\Installers\Install-WinGet.ps1"
# Path to app detect script
$AppDetect_ScriptPath = "$RepoRoot\Templates\Detection-Script-Application_TEMPLATE.ps1"
# Path to Git Runner template
$GitRunnerTemplate_ScriptPath = "$RepoRoot\Templates\Git-Runner_TEMPLATE.ps1"
# Path to Adobe Uninstall Cleanup script
$AdobeUninstallCleanup_ScriptPath = "$RepoRoot\Uninstallers\Adobe_Uninstaller_Suite\Uninstall-AllAdobeProducts-FullClean.ps1"
# Path to Convert-VendorPack-ToDriverZip.ps1
$ConvertVendorPackToDriverZip_ScriptPath = "$RepoRoot\Other_Tools\Convert-VendorPack-ToDriverZip.ps1"
# Path to the one-pass print server export (printer JSON + driver zips)
$ExportPrintServer_ScriptPath = "$RepoRoot\Other_Tools\Export-PrintServer.ps1"
# Path to the Intune Graph helper library (dot-sourced below: functions only, no side effects)
$InTuneGraphHelperScriptPath = "$RepoRoot\Other_Tools\InTune-GraphAPI_Helpers.ps1"
# Path to the Intune uploader (dot-sourced below: its script body is skipped when dot-sourced)
$IntuneUploadScriptPath = "$RepoRoot\Other_Tools\Upload-InTuneWin32App.ps1"
# Path to the WinGet description lookup used for app Descriptions (dot-sourced below: functions only)
$WinGetDescriptionScriptPath = "$RepoRoot\Other_Tools\Get-WinGetAppDescription.ps1"
# Standard icon for every printer published to Intune (plain on purpose: users see "a printer")
$PrinterIconPath = "$RepoRoot\Templates\Printer-Icon.png"
# SVG-to-PNG converter for app icons: resvg v0.47.0 (MIT/Apache-2.0, github.com/linebender/resvg, the last
# release with a Windows build). Pinned by hash: a different file is never run. Update both lines together.
$SvgConverterExePath = "$RepoRoot\Other_Tools\resvg\resvg.exe"
$SvgConverterExeSha256 = '433A7C744CFF561ED64FCF73C7C04E239D7A07AE5F0AADBF1BA8471D63707402'
# Path to the shared printer/Intune builders (dot-sourced below: functions only)
$PrinterIntuneHelpersScriptPath = "$RepoRoot\Other_Tools\Printer-Intune_Helpers.ps1"
# Path to the shared org registry Intune naming (display names, description, file name) (dot-sourced below: functions only)
$OrgRegistryIntuneHelpersScriptPath = "$RepoRoot\Other_Tools\OrgRegistry-Intune_Helpers.ps1"
# Path to the org registry scripts API upload (Intune Remediation and Intune Platform Script) (dot-sourced below: functions only)
$OrgRegistryUploadScriptPath = "$RepoRoot\Other_Tools\Upload-InTuneOrgRegistryScripts.ps1"
# Path to the shared ESP keep-awake Intune naming (display name, description, file name) (dot-sourced below: functions only)
$EspKeepAwakeIntuneHelpersScriptPath = "$RepoRoot\Other_Tools\EspKeepAwake-Intune_Helpers.ps1"
# Path to the ESP keep-awake Intune Platform Script API upload (dot-sourced below: functions only)
$EspKeepAwakeUploadScriptPath = "$RepoRoot\Other_Tools\Upload-InTuneEspKeepAwakeScript.ps1"
# Path to the bulk printer tools: bulk create from PrinterData.json, bulk delete (dot-sourced below: functions only)
$PrinterIntuneBulkScriptPath = "$RepoRoot\Other_Tools\Printer-IntuneBulk.ps1"
# Path to the built-in sheet editor the bulk tools use when no program opens .csv files (dot-sourced below: functions only)
$CsvGridEditorScriptPath = "$RepoRoot\Other_Tools\CsvGrid-Editor_Helpers.ps1"

# ---------------------------------------------------------------------------
# Optional Intune upload feature (spec 3): loaded at SCRIPT scope, functions only
# ---------------------------------------------------------------------------
# Two reasons this lives here rather than inside a function:
#
#   1. Dot-sourcing inside a function defines those functions in that function's local scope, and
#      they vanish when it returns. That fails in the strangest possible way: a caller that already
#      loaded the library works, while a plain "run Setup.ps1" cannot see a single helper.
#   2. Both files are safe to dot-source. The library is functions only, and the uploader's script
#      body is guarded by $script:PDUploaderDotSourced, so importing it never runs an upload,
#      never prints anything, and never writes a log file. Neither file declares a top-level
#      param() block, because dot-sourcing a script that does writes every one of its parameters
#      into THIS scope as $null - which would silently erase live wizard state.
#
# A failure here is recorded, not fatal: guided manual publishing must keep working when the
# feature files are missing or the helper library cannot be read, and the menu says why.

$GraphUploadAvailable  = $false
$GraphUploadLoadError  = $null

try {

    if (-not (Test-Path -LiteralPath $InTuneGraphHelperScriptPath)) {
        throw "The Graph helper library was not found at $InTuneGraphHelperScriptPath"
    }
    . $InTuneGraphHelperScriptPath

    if (-not (Test-Path -LiteralPath $IntuneUploadScriptPath)) {
        throw "The Intune uploader was not found at $IntuneUploadScriptPath"
    }
    . $IntuneUploadScriptPath

    if (-not (Get-Command -Name 'Invoke-PDIntuneUpload' -CommandType Function -ErrorAction SilentlyContinue)) {
        throw "Upload-InTuneWin32App.ps1 loaded without defining Invoke-PDIntuneUpload; it may be from a different version."
    }
    if (-not (Get-Command -Name 'Get-PDGraphCredential' -CommandType Function -ErrorAction SilentlyContinue)) {
        throw "InTune-GraphAPI_Helpers.ps1 loaded without defining its credential functions; it may be from a different version."
    }

    # Give the uploader its own detailed log (same folder and name as a command-line run). Nothing
    # is written until an upload actually runs, so importing still never creates a log file.
    $script:PDUploadLogPath = "$WorkingDirectory\Logs\Other_Logs\Upload-InTuneWin32App.ps1._Log_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"

    $GraphUploadAvailable = $true

} Catch {

    $GraphUploadLoadError = $_.Exception.Message

}

# Optional WinGet description lookup (spec 6), loaded the same way and kept separate so a problem
# here only costs the description (it falls back to N/A), never the upload or the manual path.
$WinGetDescriptionLoadError = $null

try {

    if (-not (Test-Path -LiteralPath $WinGetDescriptionScriptPath)) {
        throw "The WinGet description lookup was not found at $WinGetDescriptionScriptPath"
    }
    . $WinGetDescriptionScriptPath

    if (-not (Get-Command -Name 'Get-WinGetAppDescription' -CommandType Function -ErrorAction SilentlyContinue)) {
        throw "Get-WinGetAppDescription.ps1 loaded without defining Get-WinGetAppDescription."
    }

} Catch {

    $WinGetDescriptionLoadError = $_.Exception.Message

}

# Shared printer/Intune builders, loaded the same way. Both Intune wizards (printer and app) build
# their Description/Notes with these, so a load failure is shown straight away instead of surfacing
# later as "command not found" halfway through a wizard.
$PrinterIntuneHelpersLoadError = $null

try {

    if (-not (Test-Path -LiteralPath $PrinterIntuneHelpersScriptPath)) {
        throw "The shared printer builders were not found at $PrinterIntuneHelpersScriptPath"
    }
    . $PrinterIntuneHelpersScriptPath

    if (-not (Get-Command -Name 'New-PDPrinterIntuneMetadata' -CommandType Function -ErrorAction SilentlyContinue)) {
        throw "Printer-Intune_Helpers.ps1 loaded without defining New-PDPrinterIntuneMetadata; it may be from a different version."
    }

} Catch {

    $PrinterIntuneHelpersLoadError = $_.Exception.Message
    Write-Host "WARNING: $PrinterIntuneHelpersLoadError" -ForegroundColor Yellow
    Write-Host "WARNING: The Intune setup wizards for printers and apps will not work until this is fixed." -ForegroundColor Yellow

}

# Shared org registry Intune naming, loaded the same way. OrganizationRegistryEntries--InTune-Setup
# names the Intune Platform Script and Remediation with these; a load failure is shown straight away
# and that wizard stops before generating anything.
$OrgRegistryIntuneHelpersLoadError = $null

try {

    if (-not (Test-Path -LiteralPath $OrgRegistryIntuneHelpersScriptPath)) {
        throw "The shared org registry Intune naming was not found at $OrgRegistryIntuneHelpersScriptPath"
    }
    . $OrgRegistryIntuneHelpersScriptPath

    if (-not (Get-Command -Name 'Get-PDOrgRegistryIntuneDisplayName' -CommandType Function -ErrorAction SilentlyContinue)) {
        throw "OrgRegistry-Intune_Helpers.ps1 loaded without defining Get-PDOrgRegistryIntuneDisplayName; it may be from a different version."
    }

} Catch {

    $OrgRegistryIntuneHelpersLoadError = $_.Exception.Message
    Write-Host "WARNING: $OrgRegistryIntuneHelpersLoadError" -ForegroundColor Yellow
    Write-Host "WARNING: OrganizationRegistryEntries--InTune-Setup will not work until this is fixed." -ForegroundColor Yellow

}

# The org registry scripts API upload (automatic setup via API and the deletion list in
# OrganizationRegistryEntries--InTune-Setup). Optional like the app uploader: a problem here only
# disables those two options, which say why; the guided manual steps keep working.
$OrgRegistryUploadLoadError = $null

try {

    if ($GraphUploadLoadError) {
        throw "The Intune API is not available on this PC: $GraphUploadLoadError"
    }
    if ($OrgRegistryIntuneHelpersLoadError) {
        throw $OrgRegistryIntuneHelpersLoadError
    }
    if (-not (Test-Path -LiteralPath $OrgRegistryUploadScriptPath)) {
        throw "The org registry scripts uploader was not found at $OrgRegistryUploadScriptPath"
    }
    . $OrgRegistryUploadScriptPath

    if (-not (Get-Command -Name 'Invoke-PDOrgRegistryUpload' -CommandType Function -ErrorAction SilentlyContinue)) {
        throw "Upload-InTuneOrgRegistryScripts.ps1 loaded without defining Invoke-PDOrgRegistryUpload; it may be from a different version."
    }

} Catch {

    $OrgRegistryUploadLoadError = $_.Exception.Message

}

# Shared ESP keep-awake Intune naming, loaded the same way. EspKeepAwake--InTune-Setup names the
# Intune Platform Script with these; a load failure is shown straight away and that wizard stops
# before generating anything.
$EspKeepAwakeIntuneHelpersLoadError = $null

try {

    if (-not (Test-Path -LiteralPath $EspKeepAwakeIntuneHelpersScriptPath)) {
        throw "The shared ESP keep-awake Intune naming was not found at $EspKeepAwakeIntuneHelpersScriptPath"
    }
    . $EspKeepAwakeIntuneHelpersScriptPath

    if (-not (Get-Command -Name 'Get-PDEspKeepAwakeIntuneDisplayName' -CommandType Function -ErrorAction SilentlyContinue)) {
        throw "EspKeepAwake-Intune_Helpers.ps1 loaded without defining Get-PDEspKeepAwakeIntuneDisplayName; it may be from a different version."
    }

} Catch {

    $EspKeepAwakeIntuneHelpersLoadError = $_.Exception.Message
    Write-Host "WARNING: $EspKeepAwakeIntuneHelpersLoadError" -ForegroundColor Yellow
    Write-Host "WARNING: EspKeepAwake--InTune-Setup will not work until this is fixed." -ForegroundColor Yellow

}

# The ESP keep-awake API upload (automatic setup via API and the deletion list in
# EspKeepAwake--InTune-Setup). Built on the org registry scripts upload, so it is optional the same
# way: a problem here only disables those two options, which say why; the guided manual steps keep
# working.
$EspKeepAwakeUploadLoadError = $null

try {

    if ($OrgRegistryUploadLoadError) {
        throw $OrgRegistryUploadLoadError
    }
    if ($EspKeepAwakeIntuneHelpersLoadError) {
        throw $EspKeepAwakeIntuneHelpersLoadError
    }
    if (-not (Test-Path -LiteralPath $EspKeepAwakeUploadScriptPath)) {
        throw "The ESP keep-awake script uploader was not found at $EspKeepAwakeUploadScriptPath"
    }
    . $EspKeepAwakeUploadScriptPath

    if (-not (Get-Command -Name 'Invoke-PDEspKeepAwakeUpload' -CommandType Function -ErrorAction SilentlyContinue)) {
        throw "Upload-InTuneEspKeepAwakeScript.ps1 loaded without defining Invoke-PDEspKeepAwakeUpload; it may be from a different version."
    }

} Catch {

    $EspKeepAwakeUploadLoadError = $_.Exception.Message

}

# Bulk printer tools (bulk create / bulk delete). Optional like the uploader: a problem here only
# disables the two bulk menu entries, which say why.
$PrinterIntuneBulkLoadError = $null

try {

    if (-not (Test-Path -LiteralPath $PrinterIntuneBulkScriptPath)) {
        throw "The bulk printer tools were not found at $PrinterIntuneBulkScriptPath"
    }
    . $PrinterIntuneBulkScriptPath

    if (-not (Get-Command -Name 'Invoke-PDPrinterBulkCreate' -CommandType Function -ErrorAction SilentlyContinue)) {
        throw "Printer-IntuneBulk.ps1 loaded without defining Invoke-PDPrinterBulkCreate; it may be from a different version."
    }

} Catch {

    $PrinterIntuneBulkLoadError = $_.Exception.Message

}

# Built-in sheet editor (optional): without it the bulk tools fall back to Notepad when this PC has
# no program for .csv files.
$CsvGridEditorLoadError = $null

try {

    if (-not (Test-Path -LiteralPath $CsvGridEditorScriptPath)) {
        throw "The built-in sheet editor was not found at $CsvGridEditorScriptPath"
    }
    . $CsvGridEditorScriptPath

    if (-not (Get-Command -Name 'Show-PDCsvGridEditor' -CommandType Function -ErrorAction SilentlyContinue)) {
        throw "CsvGrid-Editor_Helpers.ps1 loaded without defining Show-PDCsvGridEditor; it may be from a different version."
    }

} Catch {

    $CsvGridEditorLoadError = $_.Exception.Message

}

$PublicJSONpath = "$RepoRoot\Templates\ApplicationData_TEMPLATE.json"

$MyCompanyRepoURL = ""
$MyCompanyRepoURLTOKEN = ""
$OfficialPublicRepoURL = "github.com/Santa-Cruz-COE/PowerDeploy"
$Global:TargetRepoNickName = ""
$Global:TargetWorkingDirectory = ""
$Global:DeployMode = "" 

$ExamplePrinterJSON = get-content "$RepoRoot\Templates\PrinterData_TEMPLATE.json" | Out-String

#################
### Functions ###
#################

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
        [string]$Level = "INFO",
        # Write to the log file only. Used by Write-LogBlock, which shows the text on screen itself.
        [switch]$LogOnly
    )

    $Message = Protect-PDLogText -Text $Message
    # The organization's token is known here, so it is also hidden wherever it stands on its own
    if ("$CustomRepoToken".Trim().Length -ge 8) { $Message = $Message.Replace("$CustomRepoToken".Trim(), '***') }

    # Ensure log directory exists
    $logDir = Split-Path $LogPath -Parent
    if (!(Test-Path $logDir)) {
       #Write-Host "Creating log directory at $logDir" -ForegroundColor Green
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
    }
    


    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    
    if ($Level -eq "INFO2") {
        $logEntry = "[$timestamp] [INFO] $Message"
    } else {
        $logEntry = "[$timestamp] [$Level] $Message"
    }
    
    
    if (-not $LogOnly) { switch ($Level) {
        "ERROR"   { Write-Host $logEntry -ForegroundColor Red }
        "WARNING" { Write-Host $logEntry -ForegroundColor Yellow }
        "SUCCESS" { Write-Host $logEntry -ForegroundColor Green }
        "DRYRUN"  { Write-Host $logEntry -ForegroundColor Cyan }
        "INFO"    { Write-Host $logEntry -ForegroundColor Cyan }
        "INFO2"    { Write-Host $logEntry }

        default   { Write-Host $logEntry }
    } }
    

    # Resilient log write. A real-time AV/EDR filter driver (Defender, CrowdStrike, etc.)
    # can briefly grab a freshly-created log file mid-burst to scan it. The old bare
    # Add-Content had no retry, so a single locked moment threw "Stream was not readable"
    # and spammed the console for the rest of the (sub-second) run. Retry a few times
    # against an atomic append, and never let a logging failure surface as an error.
    # Encoding::Default (system ANSI) matches the prior Add-Content behavior so existing
    # log tooling sees no change other than resilience.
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

function Write-LogBlock {
    param([AllowNull()][object]$Text)

    # Shows a block exactly as-is (no timestamp prefix, so it can be copied straight into the Intune
    # portal) and records the same text in the log, one line at a time. Never pass command text or
    # anything else that can carry a repository token - that stays on screen only.
    $Block = [string]$Text
    Write-Host $Block
    foreach ($Line in ($Block -split "`r?`n")) {
        if (-not [string]::IsNullOrWhiteSpace($Line)) { Write-Log "    | $Line" "INFO2" -LogOnly }
    }
}

Function Set-URL {

    Write-Log "Before we begin, please confirm the deployment mode."
    Write-Log ""
    Write-Log "WHAT IS THIS?"
    Write-Log " - Determines which repo/branch the custom script/command will pull from during use"
    Write-Log ""
    Write-Log "WHICH ONE SHOULD I CHOOSE?"
    Write-Log " - To simply get a new asset in to production quickly, choose PRODUCTION"
    Write-Log " - If you are doing any form of dev/testing, do testing in order of 1-4 as appropriate"
    Write-Log ""

    #Write-Log "SCRIPT: $LocalFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | START"
    #Write-Log ""
    Write-Log "Deployment Mode Options:"
    # Write-Log "1 - TEST MODE: The resulting InTune application will utilize the official public repository for PowerDeploy. This is good for testing the latest code before merging it into your own code. Target URL: $OfficialPublicRepoURL"
    # Write-Log "2 - PRODUCTION MODE: The resulting InTune application will utilize your organization's custom repository for PowerDeploy. Target URL: $CustomRepoURL"
    Write-Log ""
    Write-Log "1 - [PUBLIC-DEVELOPMENT]:" 
    Write-Log "     - PUB/DEV"
    Write-Log "     - For TESTING purposes."
    Write-Log "     - Uses official public PowerDeploy repo (DEV branch)" 
    Write-Log "     - For testing public dev code if you are a public developer"
    Write-Log ""

    Write-Log "2 - [PUBLIC-TESTING]:"
    Write-Log "     - PUB/MAIN"
    Write-Log "     - For TESTING purposes."
    Write-Log "     - Uses official public PowerDeploy repo (MAIN branch)"
    Write-Log "     - For testing the latest code before merging it into your own repo."
    Write-Log ""

    Write-Log "3 - [PRIVATE-DEVELOPMENT]:"
    Write-Log "     - PRVT/DEV"
    Write-Log "     - For TESTING purposes."
    Write-Log "     - Uses your organization's custom PowerDeploy repository (DEV branch)"
    Write-Log "     - For testing YOUR dev code if you are a developer of your org repo."

    Write-Log ""

    Write-Log "4 - [PRODUCTION]:"
    Write-Log "     - PRVT/MAIN"
    Write-Log "     - For PRODUCTION deployments."
    Write-Log "     - Uses your organization's custom PowerDeploy repository (MAIN branch)"
    Write-Log "     - For deploying your latest stable code from your org repo."
    Write-Log "     - If the InTune asset is intended for production use, this is the mode to choose."
    Write-Log ""

    $modeSelected = $false
    $modeSelected1 = $false

    while (-not $modeSelected) {
        $userInput = Read-Host "Please enter a number (1-4) to select the deployment mode"
        Write-Log ""

        
         switch ($userInput) {
            '1' {
                $Global:DeployMode = "PUBLIC-DEVELOPMENT"
                $RepoUrl = $OfficialPublicRepoURL
                $Global:RepoBranch = "dev"
                
                $modeSelected1 = $true
            }
            '2' {
                $Global:DeployMode = "PUBLIC-TESTING"
                $RepoUrl = $OfficialPublicRepoURL
                $Global:RepoBranch = "main"
                $modeSelected1 = $true
            }
            '3' {
                $Global:DeployMode = "PRIVATE-DEVELOPMENT"

                    if ($CustomRepoToken -ne "" -and $CustomRepoToken -ne $null) {
                        # Insert token into URL for authentication
                        $RepoUrl = $CustomRepoURL -replace 'https://', "https://oauth2:$CustomRepoToken@"
                    } else {
                        $RepoUrl = $CustomRepoURL
                    }
                $Global:RepoBranch = "dev"
                $modeSelected1 = $true
            }
            '4' {
                $Global:DeployMode = "PRODUCTION"

                    if ($CustomRepoToken -ne "" -and $CustomRepoToken -ne $null) {
                        # Insert token into URL for authentication
                        $RepoUrl = $CustomRepoURL -replace 'https://', "https://oauth2:$CustomRepoToken@"
                    } else {
                        $RepoUrl = $CustomRepoURL
                    }
                $Global:RepoBranch = "main"
                $modeSelected1 = $true
            }
            default {
                Write-Log "Invalid input. Please enter a number between '1' and '4'." "WARNING"

            }

        }

        if ($modeSelected1) {

            if ($userinput -eq "3" -or $userinput -eq "4") {
                # Verify that CustomRepoURL is set
                if ([string]::IsNullOrWhiteSpace($CustomRepoURL)) {
                    Write-Log "ERROR: Organization CustomRepoURL is not set in registry. Cannot proceed with PRIVATE-DEVELOPMENT or PRODUCTION mode. Please set your custom org repo by forking the public repo and then set the registry appropriately with your custom URL/token using one of these Setup options: OrganizationRegistryEntries--InTune-Setup (for your fleet) or OrganizationRegistryEntries--Local-Setup (for this PC only)" "ERROR"
                    $modeSelected1 = $False
                }
            }
        }

        if ($modeSelected1) {

            $Global:ProgamDataFolderName = "PowerDeploy--$Global:DeployMode"
            #$Global:TargetRepoNickName = "PowerDeploy-Repo--$Global:DeployMode"
            $Global:TargetRepoNickName = "PowerDeploy-Repo"
            $Global:TargetWorkingDirectory = "C:\ProgramData\$Global:ProgamDataFolderName"

            Write-Log "You have selected the following:"
            Write-Log ""
            Write-Log " Target Deployment mode:                 $Global:DeployMode"
            Write-Log " Target Repo URL set to:                 $RepoUrl"
            Write-Log " Target Repo branch:                     $Global:RepoBranch"
            Write-Log " Target Local Repo Nickname set to:      $Global:TargetRepoNickName"
            Write-Log " Target Local Working Directory set to:  $Global:TargetWorkingDirectory"
            Write-Log ""
            Write-Log "Is this acceptable? (y/n)" "WARNING"
            $confirmation = Read-Host "(y/n)"
            if ($confirmation -eq "y") {
                $modeSelected = $true
            } else {
                Write-Log "Let's try again to select the deployment mode." "WARNING"
            }

        }

        Write-Log ""




    }

    Write-Log "Deployment mode set to $Global:DeployMode" "WARNING"
    Write-Log ""
    Write-Log "The end product you create will use the above repository for its scripts."
    Write-Log ""
    Write-Log ""
    #Pause
    Clear
    Return $RepoUrl

    
}

Function Printer--Export-From-PrintServer {

    Clear

    Write-Log "==========================================================================================="
    Write-Log "SCRIPT: $LocalFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | START"
    Write-Log "==========================================================================================="

    Write-Log ""
    Write-Log "Exports printers and their drivers from a Windows print server into a PrinterData.json file and driver zips."
    Write-Log "Nothing is changed on the print server and nothing is uploaded."
    Write-Log "Another server can be read from here: drivers come from its print$ share, which needs no administrator rights on it. Only a driver missing from print$ needs them."
    Write-Log ""

    $ServerName = ([string](Read-Host "Print server name (leave blank if this computer is the print server)")).Trim().TrimStart('\')

    Write-Log ""
    $ExistingPrinterData = $null
    $UpdateNote = @"
NOTE: If yes, the print server export will be compared to your current PrinterData.json from blob storage. For any printer or driver already in the file with different details, you will be asked whether to keep or replace it. Nothing is uploaded back automatically, you will need to upload the finished JSON yourself.
"@
    if (Read-GraphUploadYesNo -Question "Would you like to automatically update your PrinterData.json from your blob?" -Default $true -Note $UpdateNote) {
        $ExistingPrinterData = Get-PrinterBulkJsonPath -Source Blob
        if (-not $ExistingPrinterData) {
            Write-Log "No PrinterData.json to update. The export continues; it ends with this server's printers in a file of their own." 'WARNING'
        }
    }

    Write-Host ""
    # The printer-list review and the already-in-PrinterData decisions use the same sheet editor as the
    # bulk tools (Excel, LibreOffice, built-in window, Notepad).
    $EditSheet = { param($Path, $Kind) Edit-PrinterBulkSheet -Path $Path -Kind $Kind }
    & $ExportPrintServer_ScriptPath -ComputerName $ServerName -ExistingPrinterData $ExistingPrinterData -EditSheet $EditSheet

}

Function Printer--Convert-Vendor-DriverPack {

    Clear

    Write-Log "==========================================================================================="
    Write-Log "SCRIPT: $LocalFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | START"
    Write-Log "==========================================================================================="

    Write-Log ""

    Write-Log "Enter the path of your manufacturer driver pack. ZIP or EXE accepted."

    $PackPath = Read-Host "PATH"

    Write-Host ""
    Try{

        & $ConvertVendorPackToDriverZip_ScriptPath -PackPath $PackPath

    } Catch {

        Throw $_

    }

}

# DONE (still need testing) 1/14/26
function Printer--InTune-Setup{

    # Determine if this is a test or production deployment
    $RepoUrl = Set-URL

    # Select-PrinterFromJSON copies the chosen record's properties into script scope and never
    # clears the ones a record does not have, so a printer without a Location would inherit the
    # previous selection's Location. Clear the optional Intune metadata fields first (spec I04).
    foreach ($StaleField in @('Department', 'Location', 'Model', 'Asset', 'Verified', 'Publisher')) {
        Remove-Variable -Name $StaleField -Scope Script -ErrorAction SilentlyContinue
    }

    Write-Log "==========================================================================================="
    Write-Log "SCRIPT: $LocalFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | START"
    Write-Log "==========================================================================================="

    Write-Log ""

    # vars

    $parts = $PrinterDataJSONpath -split '/', 2

    $PrinterData_JSON_ContainerName = $parts[0]      
    $PrinterData_JSON_BlobName = $parts[1]

    # main 




    # User needs:
        # - Printer Name
        # - Printer IP and Port
        # - Printer Driver INF file
        # - Printer Driver Name
        # - Printer Driver Zip Location in Azure Blob

    Write-Log "Have you already set up the printer configuration for your desired printer in the PrinterData.json file in Azure Blob Storage?" "WARNING"
    $Answer = Read-Host "(y/n)"
    While ($Answer -ne "y" -and $Answer -ne "n") {
        Write-Log "Invalid input. Please enter 'y' for yes or 'n' for no." "ERROR"
        $Answer = Read-Host "(y/n)"
    }

    if ($Answer -eq "y" ){

        Write-Log "Please select the printer from the PrinterData.json:"

        $script:PrinterSelectionError = $null
        $PrinterName = Select-PrinterFromJSON -DialogueSelection "B"

        # A duplicate PrinterName stops this printer's setup before anything is packaged (spec 12.2);
        # the screen is left as-is so the error stays readable. Setup itself keeps running.
        if ($script:PrinterSelectionError) {
            Write-Log ""
            Write-Log "Printer setup stopped: $($script:PrinterSelectionError)" "ERROR"
            Write-Log "Fix PrinterData.json so each PrinterName appears once, then run this setup again." "WARNING"
            $script:PrinterSelectionError = $null
            Pause
            return
        }

        Clear

        if ($PrinterName -eq $null -or $PrinterName -eq "") {
            Write-Log "No printer selected. Proceeding with guided setup." "WARNING"
            $Answer = "n"
        } else {
            Write-Log "You have selected printer: $PrinterName"
        }
    } 

    Write-Log ""

    if ($Answer -eq "n") {

        Write-Log "==========================================================================================="
        Write-Log "PRE-REQUISITES FOR PRINTER SETUP"
        Write-Log "==========================================================================================="
        Write-Log ""

    
        Write-Log "These 7 items are required to set up a printer:"
        Write-Log ""
        Write-Log "     1 - Printer Name"
        Write-Log "     2 - Printer IP"
        Write-Log "     3 - Printer Port (Could be same as IP but formatted as full length eg 000.000.000.000)"
        Write-Log "     4 - Printer Driver (Select from list of PresetDrivers in your private JSON or enter a new one)"
        Write-Log ""
        Write-Log "     > Each print driver entry requires the following. If you need to enter a new Printer Driver, the script will help guide you."
        Write-Log "     5 - Printer Driver INF file"
        Write-Log "     6 - Printer Driver Name"
        Write-Log "     7 - Printer Driver Zip Location in Azure Blob (after you upload the driver)"
        Write-Log ""
        # Write-Log "Save these details, as you will need them shortly."
        # Write-Log ""
        Pause
        Write-Log ""
        Write-Log "Please enter the name of your printer:" "WARNING"
        $PrinterName = Read-Host "Printer Name"
        While ([string]::IsNullOrWhiteSpace($PrinterName)) {
            Write-Log "No printer name provided. Please enter a printer name." "ERROR"
            $PrinterName = Read-Host "Printer Name"
        }
        Write-Log "Printer Name set to: $PrinterName"




        Write-Log ""

        Write-Log "==========================================================================================="
        Write-Log "NAVIGATE TO AZURE BLOB STORAGE"
        Write-Log "==========================================================================================="
        Write-Log ""
        # Determine the location of the azure blob based off of registry values:
            # Go to "https://portal.azure.com/#view/Microsoft_Azure_StorageHub/StorageHub.MenuView/~/StorageAccountsBrowse"
            # Select this storage account: $AzureStorageAccountName
            # Select "Containers" from the left menu
            # Select this container: $AzureBlobContainerName
        Write-Log "Next we will navigate to your Azure Blob Storage container to create the required resources (Driver and PrinterData)"
        Write-Log ""
        Write-Log "Instructions for navigating to your Azure Blob Storage container as follows:"
        Write-Log ""
        Write-Log " 1 - Go to https://portal.azure.com/#view/Microsoft_Azure_StorageHub/StorageHub.MenuView/~/StorageAccountsBrowse"
        Write-Log ""
        Write-Log " 2 - Select this storage account: $StorageAccountName"
        Write-Log ""
        Write-Log " 3 - Select 'Data Storage' > 'Containers' from the left menu"
        Write-Log ""
        Write-Log " 4 - Select this container: $PrinterData_JSON_ContainerName"
        # Write-Log ""
        # Pause
        Write-Log ""

    } 


    # Write-Log ""

    Write-Log "Have you uploaded the required printer driver ZIP file to Azure Blob Storage? If not you will be guided in the next step." "WARNING"
    $Answer2 = Read-Host "(y/n)"

    if ($Answer2 -ne "y" -and $Answer2 -ne "n") {
        Write-Log "Invalid input. Please enter 'y' for yes or 'n' for no." "ERROR"
        $Answer2 = Read-Host "(y/n)"
    }

    Write-Log ""

    If ($Answer2 -eq "n") {

        Write-Log "==========================================================================================="
        Write-Log "UPLOAD PRINTER DRIVER TO AZURE BLOB STORAGE"
        Write-Log "==========================================================================================="
        Write-Log ""

        # Tell the user of the location to place the print drivers in Azure Blob
        Write-Log "Next we need to ensure the correct printer drivers are in our Azure Blob Storage."
        Write-Log ""
        Write-Log "The location of your printer driver ZIP files in your Azure Blob Storage is: $PrinterData_JSON_ContainerName\Drivers"
        Write-Log ""
        Write-Log "Please note the following"
        Write-Log "     - Use the Drivers folder to keep a neat structure of general driver packs from the manufacturers." 
        Write-Log "     - Example: $PrinterData_JSON_ContainerName\Drivers\HP\HP_Universal_Printing_PCL_6\[latestVersion].zip" 
        Write-Log "     - These driver packs carry the INF file needed for installation for most of the specific manufacturer's printers."
        Write-Log "     - Most of the time you WILL NOT need to upload a new driver if you have pre-existing manufacturer driver packs (PCL/PostScript) here."
        Write-Log "     - How do you determine the appropriate INF?"
        Write-Log "       - EXAMPLE: After looking up your specific Printer's driver for Windows Server..."
        Write-Log "       - If HP says an appropriate driver is ""HP Universal Print Driver for Windows PCL6 (64-bit)"", then the INF file that should end up being targetted is always hpcu***u.inf (the only INF in that pack with those drivers)"
        Write-Log "     - If you end up needing to download the driver, when you are looking for the driver online you may need to change the target OS to Windows Server in order to find the PCL/PostScript drivers."
        Write-Log ""    
        Write-Log "If your required printer driver is not already in Azure Blob, please upload it now. Record the path you upload it to for later use."
        Write-Log ""    
        Pause
    
    }   

    Write-Log ""

    # Write-Log "Have you updated your PrinterData.json file to include your new printer? If not you will be guided in the next step." "WARNING"
    # $Answer2 = Read-Host "(y/n)"

    # if ($Answer2 -ne "y" -and $Answer2 -ne "n") {
    #     Write-Log "Invalid input. Please enter 'y' for yes or 'n' for no." "ERROR"
    #     $Answer2 = Read-Host "(y/n)"
    # }

    if ($Answer -eq "n") {

        Write-Log "==========================================================================================="
        Write-Log "EDIT PRINTER DATA JSON"
        Write-Log "==========================================================================================="
        Write-Log ""
        # Tell the user what the possible location of the printerJSON is in Azure Blob
        # From within the container, the path to the printer JSON should be: $AzureBlobContainerPath\$PrinterJSONFileName
        # Click on the JSON and navigate to edit
        Write-Log "Next we need to edit the Printer Data JSON file that contains the details of all printers available for deployment."
        Write-Log ""    
        Write-Log "From within the container, the path to the printer JSON should be: $PrinterDataJSONpath"
        Write-Log ""
        Write-Log "Click on the JSON and select to ""edit"""
        Write-Log ""
        Write-Log "Here is an example of what the JSON should look like:"
        Write-Log ""
        Write-Host $ExamplePrinterJSON
        Write-Log ""
        Write-Log "Add your new printer details to the JSON now, following the existing format within. Save when you are finished." "WARNING"


        Pause

    }

    Write-Log ""

    Write-Log "==========================================================================================="
    Write-Log "TEST PRINTER INSTALLATION FROM JSON"
    Write-Log "==========================================================================================="
    Write-Log ""




    # Suggest testing the JSON with the local install script
    Write-Log "After completing the Printer Data JSON, it is highly recommended to test the installation of the new printer on a local machine before proceeding with Intune deployment."
    Write-Log ""
    Write-Log "This will help ensure that all details are correct and the installation process works as expected."
    Write-Log ""
    Write-Log "Would you like to TEST by installing this printer from the JSON on this local machine?" "WARNING"
    $Answer = Read-Host "(y/n)"
    Write-Log ""


        if ($answer -eq "y"){

            Write-Log "Before proceeding, please make sure this printer is not already installed locally on this machine. If it is, please uninstall it first." "WARNING"
            Pause
            Write-Log ""

            Write-Log "Proceeding with local installation test..."

            Write-Log ""


            & Printer--Install-Local -PrinterName $PrinterName

            Write-Log ""

            if($LASTEXITCODE -ne 0){
                Write-Log "Local printer installation test failed with exit code: $LASTEXITCODE" "ERROR"
                Write-Log "Please resolve any issues before proceeding with Intune deployment."
                Exit $LASTEXITCODE
            } else {
                Write-Log "Local printer installation test succeeded! This configuration for the JSON works!" "SUCCESS"
                Pause
            }   

        } else {

            Write-Log "Skipping local installation test. Proceeding with Intune deployment setup."

        }

    Write-Log "==========================================================================================="
    Write-Log "AUTOMATIC CREATION OF:"
    Write-Log " - INTUNE WIN32 APP PACKAGE"
    Write-Log " - INSTALL/UNINSTALL COMMANDS/SCRIPTS"
    Write-Log "==========================================================================================="


    Write-Log ""
    Write-Log "Next we will automatically create the Intune Win32 app package for deploying the printer."
    Write-Log ""
    # Pause
    Write-Log ""

    # Add the printer to InTune
        # Create the win32app
        # Tell the user where it is and how to import it into InTune
        # Create the detection script
        # Tell the user where it is and how to import it into InTune
    Make-InTuneWin -SourceFile "$GitRunnerScript" 
    $PrinterIntuneWinPath = $Global:intunewinpath
    Write-Log ""    
    Write-Log "The Intune Win32 app package has been created at: $PrinterIntuneWinPath"
    Write-Log ""    
    Write-Log "Next we will automatically create the install/uninstall commands/scripts and the detection script required for the Intune Win32 app."

    Write-Log "" "INFO2"

        # Install/uninstall commands, detection script, display name, Description, Notes and the upload
        # metadata come from the shared printer builder (Other_Tools\Printer-Intune_Helpers.ps1), the
        # same code the bulk printer tools use, so a printer looks the same however it was published.
        try {
            $PrinterBuild = New-PDPrinterIntuneMetadata -PrinterName $PrinterName `
                -Department $Department -Location $Location -Model $Model -Asset $Asset -PrinterIP $PrinterIP `
                -Verified $Verified -Publisher $publisher `
                -IntuneWinPath $PrinterIntuneWinPath `
                -RepoUrl $RepoURL -RepoNickName $Global:TargetRepoNickName -RepoBranch $Global:RepoBranch `
                -TargetWorkingDirectory $Global:TargetWorkingDirectory -DeployMode $Global:DeployMode `
                -RepoRoot $RepoRoot -IconPath $PrinterIconPath `
                -GenerateInstallCommandPath $GenerateInstallCommand_ScriptPath `
                -Log { param($Message, $Level) Write-Log $Message $Level }
        } Catch {
            # 'No data returned!' was already logged by the builder, exactly as before it moved out.
            if ($_.Exception.Message -ne 'No data returned!') { Write-Log "$($_.Exception.Message)" "ERROR" }
            Exit 1
        }

        # The same local variables this wizard had when the builder was inline (the guided walkthrough
        # below prints several of them).
        foreach ($BuildValues in @($PrinterBuild.InstallValues, $PrinterBuild.UninstallValues)) {
            foreach ($key in $BuildValues.Keys) {
                Set-Variable -Name $key -Value $BuildValues[$key] -Scope Local
            }
        }
        $CurrentGitVer              = $PrinterBuild.SourceCommit
        $PotentialPrinterInTuneName = $PrinterBuild.DisplayName
        $PrinterDescriptionText     = $PrinterBuild.Description
        $PrinterTechnicalNotes      = $PrinterBuild.TechnicalNotes
        $PrinterIntuneMetadata      = $PrinterBuild.Metadata

    Clear
    Write-Log ""
    Write-Log "Install command, uninstall command, and detection script created!" "SUCCESS"
    Write-Log ""
    # Write-Log "When you are ready we can move on to the final step of uploading and creating the Intune Win32 application."
    # Write-Log ""
    # Pause
    # Write-Log ""

    Clear
    Write-Log "==========================================================================================="
    Write-Log "UPLOAD AND CREATE INTUNE WIN32 APPLICATION"
    Write-Log "==========================================================================================="
    Write-Log ""

    if ((Read-IntunePublishChoice) -eq '2') {
        # An earlier app for this printer in this deploy mode (any commit, any department) is offered
        # for replacement, by the same rule the bulk tool uses. That rule lives in the optional bulk
        # library; without it the upload still works but cannot see older apps for this printer.
        $PrinterAutoUploadArgs = @{
            Metadata                  = $PrinterIntuneMetadata
            ExistingAppNoun           = 'printer'
            ExistingAppBulkDeleteTool = 'Printer--InTune-BulkDelete'
            ReplaceBackupFolderName   = 'PrinterSingle'
        }
        if ($null -eq $PrinterIntuneBulkLoadError) {
            # GetNewClosure() runs the block in a new module that sees only global functions; when
            # Setup is started from a console (.\Setup.ps1) the bulk library's functions are in this
            # script's scope, not global. The function itself is captured, so the call never looks
            # its name up.
            $LookupPrinterName = [string]$PrinterName
            $LookupDeployMode  = [string]$Global:DeployMode
            $LookupFunction    = ${function:Find-PDPrinterExistingApps}
            $PrinterAutoUploadArgs.ExistingAppLookup = {
                param($AuthContext)
                & $LookupFunction -PrinterName $LookupPrinterName -DeployMode $LookupDeployMode -AuthContext $AuthContext
            }.GetNewClosure()
        } else {
            Write-Log "Existing Intune apps for this printer cannot be checked for replacement: $PrinterIntuneBulkLoadError" 'WARNING'
            Write-Log ""
        }
        if (Invoke-InTuneAutoUpload @PrinterAutoUploadArgs) { return }
        Clear
        Write-Log "==========================================================================================="
        Write-Log "UPLOAD AND CREATE INTUNE WIN32 APPLICATION (GUIDED)"
        Write-Log "==========================================================================================="
        Write-Log ""
    }

    Write-Log "Next we will manually create a Win32 application in InTune for this printer using the new intunewin file, script, and install command."
    Write-Log ""
    Write-Log "InTune Win32 Application creation instructions:"
    Write-Log ""           
    Write-Log ""    
    Write-Log " 1 - Navigate to Microsoft Endpoint Manager admin center > Devices > Windows > Windows apps"
    Write-Log "     - Alt url: https://intune.microsoft.com/#view/Microsoft_Intune_DeviceSettings/AppsWindowsMenu/~/windowsApps"
    Write-Log "     - + Create > App type: Windows app (Win32)"
    Write-Log ""   
    Pause
    Write-Log ""  
    Write-Log " 2 - Upload the .intunewin file located here:"
    Write-LogBlock "`n$PrinterIntuneWinPath`n"
    Write-Log ""   
    Pause
    Write-Log ""  
    Write-Log " 3 - APP INFORMATION:"
    write-log "     - NAME (Pre-made default):"
Write-LogBlock "`n$PotentialPrinterInTuneName`n"
    Write-Log "     - DESCRIPTION (Pre-made default, shown to users in the Company Portal):"

    Write-Host ""
    Write-LogBlock $PrinterDescriptionText
    Write-Host ""

    # Stamped once here, kept in its own variable so the technical block is never stamped twice
    $PrinterManualNotes = Complete-IntuneManualNotes -Notes $PrinterTechnicalNotes

    Write-Log "     - NOTES (Pre-made default, admins only - near the bottom of the App information page):"
    Write-Host ""
    Write-LogBlock $PrinterManualNotes
    Write-Host ""

    Write-Log "     - PUBLISHER: Your organization name (default is PowerDeploy)"
    Write-Log "     - VERSION: "
    
    Write-LogBlock "`n$CurrentGitVer`n"
    
    Write-Log "     - Category: Printers (Create this category if you do not already have, it will take some time to show up: https://learn.microsoft.com/en-us/intune/intune-service/apps/apps-add#create-and-edit-categories-for-apps)"
    if (Test-Path -LiteralPath $PrinterIconPath) {
        Write-Log "     - LOGO: Select image and upload the standard printer icon:"
        Write-LogBlock "`n$PrinterIconPath`n"
    } else {
        Write-Log "     - Logo: Optional - You could create something with Canva using your organization logo, but standardize it"
    }
    Write-Log ""   
    Pause
    Write-Log ""   
    Write-Log " 4 - PROGRAM:"
    Write-Log "     - Install command:" 
    Write-Log "         - Use the install command found inside this file: $MainInstallCommandTXT" # I don't remember why I named this "main"
    Write-Host ""
    Write-Host "Install Command:"
    Write-Host ""
    Write-Host ((Get-Content -LiteralPath $MainInstallCommandTXT -Raw).TrimEnd())
    Write-Host ""
    Write-Log "     - Uninstall command:" 
    Write-Log "         - Use the uninstall command found inside this file: $UninstallCommandTXT"
    Write-Host ""
    Write-Host "Uninstall Command:"
    Write-Host ""
    Write-Host ((Get-Content -LiteralPath $UninstallCommandTXT -Raw).TrimEnd())
    Write-Host ""
    Write-Log "     - Install time: 60 minutes"
    Write-Log "     - Allow available uninstall: Yes"
    Write-Log "     - Install behavior: System"
    Write-Log "     - Device restart behavior: No specific action"
    Write-Log ""   
    Pause
    Write-Log ""    
    Write-Log " 5 - REQUIREMENTS:"
    Write-Log "     - Check operating system architecture if needed (most printers will work on both x86 and x64 but not ARM64). You can skip if desired."
    Write-Log "     - Minimum operating system: Doesn't matter."
    Write-Log ""   
    Pause
    Write-Log ""  
    Write-Log " 6 - DETECTION:"
    Write-Log "     - Rules format: Use a custom detection script"
    Write-Log "     - Script File: Upload this script:"
    Write-LogBlock "`n$DetectPrinterScript`n"
    Write-Log "     - Run script as 32-bit process on 64-bit clients: No"
    Write-Log "     - Enforce script signature check: No"
    Write-Log ""   
    Pause
    Write-Log ""  
    Write-Log " 7 - DEPENDENCIES: None"
    Write-Log ""   
    Pause
    Write-Log ""  
    Write-Log " 8 - SUPERSEDENCE: None"
    Write-Log ""   
    Pause
    Write-Log ""  
    Write-Log " 9 - ASSIGNMENTS: Assign to the required groups/devices for your organization."
    Write-Log ""
    Pause
    Write-Log ""
    Write-Log "Printer deployment setup is complete! Please verify functionality on a test device. The printer will both be available from the Company Portal for the assigned devices AND from the local Printer Installer function in this script." "SUCCESS"
    Write-Log ""    
    Pause


}
# ---------------------------------------------------------------------------
# Bulk printer tools (logic: Other_Tools\Printer-IntuneBulk.ps1; plan: printer-bulk-tools.buildplan.md)
# ---------------------------------------------------------------------------
# The two menu entries below own every prompt; the library does the work. Neither ever calls exit:
# every failure returns to the main menu.

Function Test-PrinterBulkReady {

    # Shared preconditions for the bulk tools (printers and Windows apps). Returns $true when the
    # tool can run. -ToolName starts every message.
    param([string]$ToolName = 'The bulk printer tools')

    if ($PrinterIntuneHelpersLoadError) {
        Write-Log "$ToolName cannot run: $PrinterIntuneHelpersLoadError" 'ERROR'
        return $false
    }
    if ($PrinterIntuneBulkLoadError) {
        Write-Log "$ToolName cannot run: $PrinterIntuneBulkLoadError" 'ERROR'
        return $false
    }
    if (-not $GraphUploadAvailable) {
        Write-Log "$ToolName cannot run: the Intune API is not available on this PC ($GraphUploadLoadError)." 'ERROR'
        return $false
    }

    # An expired or nearly expired secret gets an offer to renew it before the run starts; declined
    # or failed renewal means the tool cannot run, as with no usable credential.
    if (-not (Confirm-GraphUploadSecretFresh)) {
        Write-Log ""
        Write-Log "$ToolName cannot run without a usable client secret. The client secret is set up and rotated with InTuneAPI--Setup-and-Manage." 'WARNING'
        return $false
    }

    try {
        $Credential = Get-PDGraphCredential
        foreach ($Warning in @($Credential.Warnings)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$Warning)) { Write-Log $Warning 'WARNING' }
        }
    } Catch {
        Show-GraphUploadError -Failure $_
        Write-Log ""
        Write-Log "The client secret is set up and rotated with InTuneAPI--Setup-and-Manage." 'WARNING'
        return $false
    }

    return $true
}

Function Open-PrinterBulkSheet {
    param([Parameter(Mandatory = $true)][string]$Path)

    Write-Log "The sheet is here:"
    Write-LogBlock "`n$Path`n"
    try {
        Start-Process -FilePath $Path -ErrorAction Stop
        Write-Log "It has been opened for you (usually in Excel)." "INFO2"
    } Catch {
        Write-Log "It could not be opened automatically. Open it from the path above." 'WARNING'
    }
}

Function Wait-PrinterBulkSheet {

    # $true when the operator says the sheet is saved, $false when they cancel.
    Write-Log ""
    Write-Log "Edit the sheet, SAVE it (keep the CSV format), and close it." 'WARNING'
    $Answer = ([string](Read-Host "Press Enter when it is saved, or type exit to cancel")).Trim()
    return ($Answer -ine 'exit')
}

Function Edit-PrinterBulkSheet {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][ValidateSet('Create', 'Delete', 'DeleteApps', 'PrintServerExport', 'PrintServerConflicts')][string]$Kind,
        [AllowEmptyCollection()][string[]]$Problems = @()
    )

    # Opens the sheet for editing and waits. $true when it is saved and ready to check, $false when
    # the operator cancels. In order: the PC's own program for .csv files (usually Excel); LibreOffice
    # Calc if it is installed, or offered for install (never installed without a yes); PowerDeploy's
    # built-in editor window; Notepad.
    $Program = $null
    if (Get-Command -Name 'Get-PDCsvAssociatedProgram' -CommandType Function -ErrorAction SilentlyContinue) { $Program = Get-PDCsvAssociatedProgram }

    if ($Program) {
        Open-PrinterBulkSheet -Path $Path
        return (Wait-PrinterBulkSheet)
    }

    $LibreOffice = $null
    if (-not $CsvGridEditorLoadError) {
        $LibreOffice = Find-PDLibreOffice

        # Asked once per Setup session: a "no" is not repeated every time the sheet is re-checked.
        if (-not $LibreOffice -and -not $script:PrinterBulkLibreOfficeDeclined) {
            Write-Log ""
            Write-Log "No program is set up to open .csv files on this PC." 'WARNING'
            Write-Log "PowerDeploy can install LibreOffice (free, open source spreadsheet; about 360 MB download) from its app catalog, and open the sheet in it."
            if (Read-GraphUploadYesNo -Question 'Install LibreOffice now?' -Default $false -Note "Answer n to use PowerDeploy's basic built-in editor instead (you will not be asked again until Setup restarts).") {
                # Installed like any catalog app: the 'LibreOffice' entry in the public catalog
                # (Templates\ApplicationData_TEMPLATE.json, InstallMethod WinGet) through the JSON app
                # installer, exactly what WindowsApp--Install-Local runs for it.
                Write-Log "Installing LibreOffice from the PowerDeploy app catalog (WinGet). This can take several minutes..."
                & $JSONAppInstaller_ScriptPath -TargetAppName 'LibreOffice'
                $InstallExit = $LASTEXITCODE
                $LibreOffice = Find-PDLibreOffice
                if ($LibreOffice) {
                    Write-Log "LibreOffice is installed." 'SUCCESS'
                } else {
                    Write-Log "LibreOffice could not be installed (exit code $InstallExit). The installer logs under Logs\Installer_Logs have the details. Using the built-in editor instead." 'ERROR'
                    $script:PrinterBulkLibreOfficeDeclined = $true
                }
            } else {
                $script:PrinterBulkLibreOfficeDeclined = $true
            }
        }
    }

    if ($LibreOffice) {
        Write-Log ""
        Write-Log "Opening the sheet in LibreOffice Calc:"
        Write-LogBlock "`n$Path`n"
        Write-Log "When you save (Ctrl+S), LibreOffice asks which format to keep: choose 'Use Text CSV Format!'." 'WARNING'
        Write-Log "Then close LibreOffice (or at least this sheet) before pressing Enter here."
        try {
            Start-Process -FilePath $LibreOffice -ArgumentList (Get-PDLibreOfficeCsvArguments -Path $Path) -ErrorAction Stop
            return (Wait-PrinterBulkSheet)
        } Catch {
            Write-Log "LibreOffice could not be started: $($_.Exception.Message). Using the built-in editor instead." 'WARNING'
        }
    }

    if ($CsvGridEditorLoadError) {
        Write-Log "The built-in sheet editor is not available: $CsvGridEditorLoadError" 'WARNING'
    } else {
        if ($Kind -eq 'Create') {
            $Instructions = "Tick Include for every printer to create; untick the ones to leave out.`r`n" +
                            "RequiredGroups: groups the printer is installed on automatically. AvailableGroups: groups that can install it from the Company Portal.`r`n" +
                            "Separate several groups with ';'. Use exact group names or object IDs, or /AllDevices or /AllUsers.`r`n" +
                            "Grey columns are for reference only. To fill many rows at once: select the cells, type the groups in 'Set selected cells to', and press Apply."
            $Editable = @('RequiredGroups', 'AvailableGroups')
            $Flags    = @('Include')
            $Title    = 'PowerDeploy - Bulk create printers'
        } elseif ($Kind -eq 'PrintServerExport') {
            $Instructions = "Untick Include for every printer that should stay on the print server; only ticked printers are migrated.`r`n" +
                            "White columns can be edited: PrinterName is the name users see; PresetDriver links a printer to its driver (printers that share a driver share the code).`r`n" +
                            "Grey columns come from the print server and are for reference only."
            $Editable = @('PrinterName', 'PrinterIP', 'PortName', 'PresetDriver', 'Model', 'Location', 'Comment', 'Asset', 'Department')
            $Flags    = @('Include')
            $Title    = 'PowerDeploy - Review printers to migrate'
        } elseif ($Kind -eq 'PrintServerConflicts') {
            $Instructions = "These printers and drivers are already in your PrinterData.json with different details.`r`n" +
                            "Tick Replace for each one that should take the details exported from the print server. Unticked ones stay exactly as they are.`r`n" +
                            "Current = your PrinterData.json; Exported = the print server. When several fields differ, they are separated by |."
            $Editable = @()
            $Flags    = @('Replace')
            $Title    = 'PowerDeploy - Printers and drivers already in PrinterData.json'
        } elseif ($Kind -eq 'Delete') {
            $Instructions = "Tick Delete for every printer app to delete from Intune. Grey columns are for reference only.`r`n" +
                            "Devices that already have a printer keep it; this only cleans up Intune."
            $Editable = @()
            $Flags    = @('Delete')
            $Title    = 'PowerDeploy - Bulk delete printer apps'
        } else {
            $Instructions = "Tick Delete for every Windows app to delete from Intune. Grey columns are for reference only.`r`n" +
                            "Devices that already have the application keep it; this only cleans up Intune."
            $Editable = @()
            $Flags    = @('Delete')
            $Title    = 'PowerDeploy - Bulk delete Windows apps'
        }

        Write-Log ""
        Write-Log "The sheet opens in PowerDeploy's own editor window." 'WARNING'
        Write-Log "Edit it there and press 'Save and continue'. (If you don't see it, check the taskbar.)"
        $Edited = Show-PDCsvGridEditor -Path $Path -Title $Title -Instructions $Instructions -EditableColumns $Editable -FlagColumns $Flags -Messages $Problems
        if ($Edited.Result -eq 'Saved') { Write-Log "Sheet saved." 'SUCCESS'; return $true }
        if ($Edited.Result -eq 'Cancelled') { return $false }
        Write-Log "The built-in editor could not open: $($Edited.Reason)" 'WARNING'
    }

    Write-Log "Opening the sheet in Notepad instead. Keep the commas and quotes exactly as they are; only change values." 'WARNING'
    Write-LogBlock "`n$Path`n"
    try { Start-Process -FilePath 'notepad.exe' -ArgumentList ('"{0}"' -f $Path) -ErrorAction Stop } Catch { Write-Log "Notepad could not be started. Open the file from the path above." 'WARNING' }
    return (Wait-PrinterBulkSheet)
}

Function Get-PrinterBulkJsonPath {
    param([Parameter(Mandatory = $true)][ValidateSet('Blob', 'Local')][string]$Source)

    # Returns a local PrinterData.json path, or $null when the operator cancels. A failed download
    # offers a local file instead of ending the run.
    if ($Source -eq 'Blob') {

        $DownloadProblem = $null
        if ([string]::IsNullOrWhiteSpace($PrinterDataJSONpath) -or [string]::IsNullOrWhiteSpace($StorageAccountName) -or [string]::IsNullOrWhiteSpace($PrinterContainerSASkey)) {
            $DownloadProblem = "This PC does not have the organization's printer storage settings (PrinterDataJSONpath, StorageAccountName, PrinterContainerSASkey), so PrinterData.json cannot be downloaded."
        } else {
            $parts = $PrinterDataJSONpath -split '/', 2
            $PrinterData_JSON_ContainerName = $parts[0]
            $PrinterData_JSON_BlobName = $parts[1]

            Write-Log "Downloading the current PrinterData.json..."
            & $DownloadAzureBlobSAS_ScriptPath -WorkingDirectory $WorkingDirectory -BlobName $PrinterData_JSON_BlobName -StorageAccountName $StorageAccountName -ContainerName $PrinterData_JSON_ContainerName -SasToken $PrinterContainerSASkey
            $LocalJSONpath = "$WorkingDirectory\TEMP\Downloads\$PrinterData_JSON_BlobName"
            if ($LASTEXITCODE -ne 0) {
                $DownloadProblem = "Downloading PrinterData.json failed (exit code $LASTEXITCODE). The Azure Blob downloader logs have the details."
            } elseif (-not (Test-Path -LiteralPath $LocalJSONpath)) {
                $DownloadProblem = "The download reported success, but the file is not at $LocalJSONpath."
            } else {
                return $LocalJSONpath
            }
        }

        Write-Log $DownloadProblem 'ERROR'
        if (-not (Read-GraphUploadYesNo -Question 'Use a PrinterData.json file on this PC instead?' -Default $false)) { return $null }
    }

    While ($true) {
        $Typed = ([string](Read-Host "Full path to the PrinterData.json file (or exit)")).Trim().Trim('"').Trim("'")
        if ($Typed -ieq 'exit') { return $null }
        if (-not [string]::IsNullOrWhiteSpace($Typed) -and (Test-Path -LiteralPath $Typed -PathType Leaf)) { return $Typed }
        Write-Log "No file was found at '$Typed'." 'ERROR'
    }
}

Function Printer--InTune-BulkCreate {

    Write-Log "==========================================================================================="
    Write-Log "SCRIPT: $LocalFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | START"
    Write-Log "==========================================================================================="
    Write-Log ""
    Write-Log "BULK CREATE PRINTERS IN INTUNE"
    Write-Log ""
    Write-Log "Creates Intune apps for many printers from PrinterData.json in one go:"
    Write-Log "  1 - You get a sheet (CSV) with every printer. Set Include to N (or delete the row) for printers you don't want, and fill in the groups."
    Write-Log "  2 - The sheet is checked: every group must exist, and printers already in Intune (same name, same deployment mode) are found."
    Write-Log "  3 - For printers that already exist you choose: override (the new app is created, then the old one is backed up and deleted) or skip."
    Write-Log "  4 - Nothing is created until you confirm the summary."
    Write-Log ""

    if (-not (Test-PrinterBulkReady)) { Pause; return }

    $RepoUrl = Set-URL

    # --- One question: how to start --------------------------------------------------------------
    # Printer details (IP, driver, department) always come from PrinterData.json; a sheet only holds
    # the operator's choices (which printers, which groups). So a pre-existing sheet still needs the
    # JSON, and gets the current one from blob.
    Write-Log "How do you want to start?" 'WARNING'
    Write-Log ""
    Write-Log "     1 - Start a fresh spreadsheet export from PrinterData.json in Azure Blob (normal)"
    Write-Log "     2 - Start a fresh spreadsheet export from a PrinterData.json file on this PC"
    Write-Log "     3 - Use a pre-existing sheet (you can resume previous runs with this)"
    Write-Log ""
    While ($true) {
        $StartChoice = ([string](Read-Host "1/2/3 (or exit)")).Trim()
        if ($StartChoice -ieq 'exit') { Write-Log "Cancelled. Nothing was created." 'WARNING'; Pause; return }
        if (@('1', '2', '3') -contains $StartChoice) { break }
        Write-Log "Invalid input. Please enter 1, 2 or 3." 'ERROR'
    }

    $Earlier = $null
    if ($StartChoice -eq '3') {
        # Offer the most recent earlier runs by number. A run's results.csv marks only the printers
        # that did not finish as Include = Y; a run that never got that far offers its draft.csv.
        $RecentSheets = @()
        $BulkRoot = Join-Path $WorkingDirectory 'TEMP\PrinterBulk'
        if (Test-Path -LiteralPath $BulkRoot) {
            foreach ($RunDir in @(Get-ChildItem -LiteralPath $BulkRoot -Directory -Filter 'Create_*' | Sort-Object Name -Descending)) {
                foreach ($Candidate in @('results.csv', 'draft.csv')) {
                    $CandidatePath = Join-Path $RunDir.FullName $Candidate
                    if (Test-Path -LiteralPath $CandidatePath) { $RecentSheets += $CandidatePath; break }
                }
                if ($RecentSheets.Count -ge 5) { break }
            }
        }

        if ($RecentSheets.Count -gt 0) {
            Write-Log ""
            Write-Log "Recent sheets from earlier runs (newest first):"
            for ($i = 0; $i -lt $RecentSheets.Count; $i++) {
                $Marked = '?'
                try { $Marked = @(Read-PDBulkCsv -Path $RecentSheets[$i] -RequiredColumns @('Include') | Where-Object { Test-PDBulkYes -Value $_.Include }).Count } Catch { }
                Write-Log ("     {0} - {1}\{2}  ({3} printer(s) marked Include = Y)" -f ($i + 1), (Split-Path (Split-Path $RecentSheets[$i] -Parent) -Leaf), (Split-Path $RecentSheets[$i] -Leaf), $Marked)
            }
            Write-Log ""
        }

        While ($true) {
            $Earlier = ([string](Read-Host "Enter a number from the list, or the full path to a sheet (or exit)")).Trim().Trim('"').Trim("'")
            if ($Earlier -ieq 'exit') { Write-Log "Cancelled. Nothing was created." 'WARNING'; Pause; return }
            $Picked = 0
            if ([int]::TryParse($Earlier, [ref]$Picked) -and $Picked -ge 1 -and $Picked -le $RecentSheets.Count) { $Earlier = $RecentSheets[$Picked - 1] }
            if (-not [string]::IsNullOrWhiteSpace($Earlier) -and (Test-Path -LiteralPath $Earlier -PathType Leaf)) { break }
            Write-Log "No file was found at '$Earlier'." 'ERROR'
        }
        Write-Log "Using: $Earlier"
        Write-Log ""
        Write-Log "The printer details for that sheet come from the current PrinterData.json." 'INFO2'
    }

    # --- PrinterData.json --------------------------------------------------------------------------
    $JsonSource = 'Blob'
    if ($StartChoice -eq '2') { $JsonSource = 'Local' }
    $JsonPath = Get-PrinterBulkJsonPath -Source $JsonSource
    if (-not $JsonPath) { Write-Log "Cancelled. Nothing was created." 'WARNING'; Pause; return }

    $Catalog = Get-PDPrinterJsonCatalog -Path $JsonPath
    if (@($Catalog.Errors).Count -gt 0) {
        Write-Log ""
        Write-Log "PrinterData.json has problems that must be fixed first:" 'ERROR'
        foreach ($Problem in @($Catalog.Errors)) { Write-Log "     - $Problem" 'ERROR' }
        Pause
        return
    }

    Write-Log ""
    Write-Log ("Found {0} printer(s) in PrinterData.json." -f @($Catalog.Printers).Count) 'SUCCESS'
    if ($Catalog.Problems.Count -gt 0) {
        Write-Log ("{0} of them would fail to install as written; they start with Include = N and the reason in the Problem column." -f $Catalog.Problems.Count) 'WARNING'
    }
    Write-Log ""

    $SourceCommit = Get-PDPrinterSourceCommit -RepoRoot $RepoRoot
    $RunFolder    = Join-Path $WorkingDirectory ("TEMP\PrinterBulk\Create_" + (Get-Date -Format 'yyyyMMdd_HHmmss'))
    $SheetPath    = Join-Path $RunFolder 'draft.csv'

    # --- The sheet ---------------------------------------------------------------------------------
    if ($StartChoice -eq '3') {
        New-Item -ItemType Directory -Path $RunFolder -Force | Out-Null
        Copy-Item -LiteralPath $Earlier -Destination $SheetPath -Force
    } else {
        # Default groups (decision D4): pre-filled into every row; blank skips it.
        Write-Log ""
        Write-Log "DEFAULT GROUPS: pre-filled into every row of the sheet, and you can still change any row." 'WARNING'
        Write-Log "Leave both blank to skip this and start with empty group columns."
        Write-Log ""
        [string[]]$DefaultRequired  = @(Read-IntuneGroupList -Intent 'Required')
        Write-Log ""
        [string[]]$DefaultAvailable = @(Read-IntuneGroupList -Intent 'Available')
        Write-Log ""

        # Picking a handful out of many is easier from an all-unticked sheet.
        $IncludeAll = Read-GraphUploadYesNo -Question 'Start with every printer enabled?' -Default $true `
                                            -Note 'Answer n to start with none ticked, then tick only the printers you want.'
        Write-Log ""

        $Draft = New-PDPrinterBulkDraft -Catalog $Catalog -DeployMode $Global:DeployMode -SourceCommit $SourceCommit `
                                        -DefaultRequiredGroups $DefaultRequired -DefaultAvailableGroups $DefaultAvailable `
                                        -IncludeByDefault $IncludeAll
        Write-PDBulkCsv -Rows $Draft -Columns (Get-PDPrinterBulkDraftColumns -Catalog $Catalog) -Path $SheetPath
    }

    Write-Log ""
    Write-Log "HOW TO EDIT THE SHEET:" 'WARNING'
    Write-Log "     - Include:          Y to create the printer, N (or delete the row) to leave it out."
    Write-Log "     - RequiredGroups:   groups the printer is installed on automatically. Separate several with ';'."
    Write-Log "     - AvailableGroups:  groups that can install it from the Company Portal. Separate several with ';'."
    Write-Log "       Use exact group names or object IDs, or /AllDevices or /AllUsers."
    Write-Log "     - Every other column is for reference only, straight from PrinterData.json, and edits to it are ignored."
    Write-Log "       Change printer details in PrinterData.json itself. PrinterName must not be changed."
    Write-Log ""

    $AuthContext = @{ Credential = (Get-PDGraphCredential) }

    # --- Stage: check the sheet until it is clean ------------------------------------------------
    # The problems from the last check go back into the editor window, so they can be fixed in place.
    $LastProblems = @()
    While ($true) {

        if (-not (Edit-PrinterBulkSheet -Path $SheetPath -Kind 'Create' -Problems $LastProblems)) { Write-Log "Cancelled. Nothing was created." 'WARNING'; Pause; return }
        $LastProblems = @()

        try {
            $Rows = @(Read-PDBulkCsv -Path $SheetPath -RequiredColumns @('Include', 'PrinterName', 'RequiredGroups', 'AvailableGroups'))
        } Catch {
            Write-Log $_.Exception.Message 'ERROR'
            $LastProblems = @($_.Exception.Message)
            continue
        }

        Write-Log ""
        Write-Log "Checking the sheet against Intune (reads only, nothing is created)..."

        try {
            $Included = @($Rows | Where-Object { Test-PDBulkYes -Value (Get-PDBulkCell -Row $_ -Name 'Include') })
            $Groups   = Resolve-PDBulkGroups -Rows $Included -AuthContext $AuthContext
            $Existing = @(Get-PDIntunePrinterApps -AuthContext $AuthContext)
            $Stage    = Resolve-PDPrinterBulkStage -Rows $Rows -Catalog $Catalog -ExistingApps $Existing -GroupMap $Groups.Map `
                                                   -DeployMode $Global:DeployMode -SourceCommit $SourceCommit
            $CategoryCheck = Find-PDIntuneCategory -Category $script:PDBulk.Category -AuthContext $AuthContext
        } Catch {
            Show-GraphUploadError -Failure $_
            if (Read-GraphUploadYesNo -Question 'Check the sheet again?' -Default $true -Note 'Answer n to cancel. Nothing has been created.') { continue }
            Pause
            return
        }

        $SheetProblems = @(@($Groups.Errors) + @($Stage.Errors))
        if ($SheetProblems.Count -gt 0) {
            Write-Log ""
            Write-Log ("The sheet has {0} problem(s). Nothing has been created:" -f $SheetProblems.Count) 'ERROR'
            foreach ($Problem in $SheetProblems) { Write-Log "     - $Problem" 'ERROR' }
            Write-Log ""
            Write-Log "Fix them in the sheet, save it, and it will be checked again."
            $LastProblems = $SheetProblems
            continue
        }

        if (@($Stage.Rows).Count -eq 0) {
            Write-Log "No printers are marked Include = Y." 'WARNING'
            $LastProblems = @('No printers are marked Include = Y.')
            continue
        }

        break
    }

    # --- Printers that already exist (decision D3) ----------------------------------------------
    $Conflicts = @($Stage.Rows | Where-Object { $_.Action -eq 'Conflict' })
    if ($Conflicts.Count -gt 0) {
        Write-Log ""
        Write-Log ("{0} printer(s) already exist in Intune in {1} mode:" -f $Conflicts.Count, $Global:DeployMode) 'WARNING'
        foreach ($Row in $Conflicts) {
            foreach ($Old in @($Row.Matches)) { Write-Log ("     {0}  ->  existing: {1} ({2})" -f $Row.PrinterName, $Old.DisplayName, $Old.AppId) }
        }
        Write-Log ""
        Write-Log "Override = create the new app, then back up and delete the existing one (its install history in Intune is lost)."
        Write-Log "Skip     = leave the existing app alone and do not create this printer."
        Write-Log ""
        Write-Log "     1 - Override all"
        Write-Log "     2 - Skip all"
        Write-Log "     3 - Decide each"
        Write-Log ""
        While ($true) {
            $ConflictChoice = ([string](Read-Host "1/2/3")).Trim()
            if (@('1', '2', '3') -contains $ConflictChoice) { break }
            Write-Log "Invalid input. Please enter 1, 2 or 3." 'ERROR'
        }

        foreach ($Row in $Conflicts) {
            switch ($ConflictChoice) {
                '1' { $Row.Action = 'Override' }
                '2' { $Row.Action = 'Skip' }
                '3' {
                    $ExistingNames = (@($Row.Matches) | ForEach-Object { $_.DisplayName }) -join '; '
                    if (Read-GraphUploadYesNo -Question ("Override '{0}' (existing: {1})?" -f $Row.PrinterName, $ExistingNames) -Default $false) {
                        $Row.Action = 'Override'
                    } else {
                        $Row.Action = 'Skip'
                    }
                }
            }
        }
    }

    $StagedPath = Join-Path $RunFolder 'staged.csv'
    Write-PDBulkCsv -Rows $Stage.Rows -Columns $script:PDBulk.StagedColumns -Path $StagedPath

    $Creates   = @($Stage.Rows | Where-Object { $_.Action -eq 'Create' })
    $Overrides = @($Stage.Rows | Where-Object { $_.Action -eq 'Override' })
    $Skips     = @($Stage.Rows | Where-Object { $_.Action -eq 'Skip' })
    $OldApps   = 0
    foreach ($Row in $Overrides) { $OldApps += @($Row.Matches).Count }
    $OtherMode = @($Stage.Rows | Where-Object { @($_.OtherModeMatches).Count -gt 0 })

    # --- Summary and confirmation -------------------------------------------------------------
    Clear
    Write-Log "==========================================================================================="
    Write-Log "SUMMARY - nothing has been created in Intune yet"
    Write-Log "==========================================================================================="
    Write-Log ""
    Write-Log " Deployment mode:  $Global:DeployMode"
    Write-Log (" Repo / branch:    {0} ({1})" -f (Get-IntuneDisplayUrl -Url $RepoUrl), $Global:RepoBranch)
    Write-Log ""
    Write-Log (" Create:    {0}" -f $Creates.Count)
    Write-Log (" Override:  {0}  (then {1} existing app(s) backed up and deleted)" -f $Overrides.Count, $OldApps)
    Write-Log (" Skip:      {0}" -f $Skips.Count)
    Write-Log (" Left out:  {0}  (Include = N)" -f $Stage.Excluded)
    Write-Log ""
    if ($null -ne $CategoryCheck -and [string]$CategoryCheck.Status -ne 'Resolved') {
        Write-Log ("The '{0}' app category was not found in Intune, so the apps will be created without a category." -f $script:PDBulk.Category) 'WARNING'
        Write-Log ""
    }
    $EditedCells = @($Stage.Warnings)
    if ($EditedCells.Count -gt 0) {
        Write-Log ("{0} reference cell(s) in the sheet differ from PrinterData.json. They are IGNORED: printers are built from PrinterData.json." -f $EditedCells.Count) 'WARNING'
        foreach ($Edited in @($EditedCells | Select-Object -First 10)) { Write-Log "     $Edited" 'WARNING' }
        if ($EditedCells.Count -gt 10) { Write-Log ("     ...and {0} more." -f ($EditedCells.Count - 10)) 'WARNING' }
        Write-Log "To change printer details, edit PrinterData.json and start a fresh export." 'WARNING'
        Write-Log ""
    }
    if ($OtherMode.Count -gt 0) {
        Write-Log ("For information: {0} printer(s) also exist in another deployment mode. Those apps are never touched:" -f $OtherMode.Count) 'INFO2'
        foreach ($Row in $OtherMode) {
            foreach ($Other in @($Row.OtherModeMatches)) { Write-Log ("     {0} ({1})" -f $Other.DisplayName, $Other.AppId) 'INFO2' }
        }
        Write-Log ""
    }
    Write-Log "The full plan, row by row, is in:"
    Write-LogBlock "`n$StagedPath`n"

    if (($Creates.Count + $Overrides.Count) -eq 0) {
        Write-Log "Nothing to create. Nothing was changed in Intune." 'WARNING'
        Pause
        return
    }

    $Confirm = ([string](Read-Host "Type yes to create these printers in Intune")).Trim()
    if ($Confirm -ine 'yes') { Write-Log "Cancelled. Nothing was created." 'WARNING'; Pause; return }

    # --- Run --------------------------------------------------------------------------------------
    # Every printer uses the same package (the Git-Runner template), so it is built once.
    Write-Log ""
    Write-Log "Building the Intune package (shared by every printer)..."
    try {
        Make-InTuneWin -SourceFile "$GitRunnerScript"
    } Catch {
        Write-Log "The Intune package could not be built: $($_.Exception.Message)" 'ERROR'
        Write-Log "Nothing was created in Intune." 'WARNING'
        Pause
        return
    }
    $BulkIntuneWinPath = $Global:intunewinpath

    $Context = @{
        RepoUrl                    = $RepoUrl
        RepoNickName               = $Global:TargetRepoNickName
        RepoBranch                 = $Global:RepoBranch
        TargetWorkingDirectory     = $Global:TargetWorkingDirectory
        DeployMode                 = $Global:DeployMode
        RepoRoot                   = $RepoRoot
        IconPath                   = $PrinterIconPath
        GenerateInstallCommandPath = $GenerateInstallCommand_ScriptPath
        IntuneWinPath              = $BulkIntuneWinPath
        BackupFolder               = (Join-Path $RunFolder 'backups')
        CredentialPath             = ''
    }

    Write-Log ""
    Write-Log ("Creating {0} printer(s). Each one takes a little while..." -f ($Creates.Count + $Overrides.Count))
    Write-Log ""

    $Results = @(Invoke-PDPrinterBulkCreate -StagedRows $Stage.Rows -Catalog $Catalog -Context $Context -AuthContext $AuthContext `
        -OnProgress {
            param($Index, $Total, $Row, $Result)
            $Level = 'SUCCESS'
            if ($Result.Result -eq 'Failed') { $Level = 'ERROR' } elseif ($Result.Result -eq 'CreatedOldNotDeleted') { $Level = 'WARNING' }
            $Detail = ''
            if ($Result.NewAppId) { $Detail = " (new app $($Result.NewAppId)" + $(if ($Result.DeletedAppIds) { ", replaced $($Result.DeletedAppIds))" } else { ')' }) }
            if ([int]("0" + $Result.Attempts) -gt 1) { $Detail += " [attempt $($Result.Attempts)]" }
            if (([int]("0" + $Result.StorageRenewals) -gt 0) -or ([int]("0" + $Result.StorageWaits) -gt 0)) { $Detail += " [storage: $($Result.StorageRenewals) renewal(s), $($Result.StorageWaits) wait(s)]" }
            if ($Result.Result -ne 'Created' -and $Result.Result -ne 'Overridden' -and $Result.Error) { $Detail += ": $($Result.Error)" }
            Write-Log ("[{0}/{1}] {2} ... {3}{4}" -f $Index, $Total, $Result.IntuneDisplayName, $Result.Result, $Detail) $Level
            if ($Result.AssignmentChanges) {
                Write-Log ("     {0} is not assigned like the app it replaces:" -f $Result.PrinterName) 'WARNING'
                foreach ($Change in ($Result.AssignmentChanges -split ' \| ')) { Write-Log "          $Change" 'WARNING' }
            }
        } `
        -Log { param($Message, $Level) Write-Log $Message $Level -LogOnly })

    $ResultsPath = Join-Path $RunFolder 'results.csv'
    Write-PDBulkCsv -Rows $Results -Columns $script:PDBulk.ResultColumns -Path $ResultsPath

    # --- Report -----------------------------------------------------------------------------------
    Write-Log ""
    Write-Log "==========================================================================================="
    Write-Log "BULK CREATE FINISHED"
    Write-Log "==========================================================================================="
    foreach ($Outcome in @('Created', 'Overridden', 'CreatedOldNotDeleted', 'Failed', 'Skipped')) {
        $Count = @($Results | Where-Object { $_.Result -eq $Outcome }).Count
        if ($Count -gt 0) { Write-Log (" {0,-22} {1}" -f $Outcome, $Count) }
    }
    $NeedsAttention = @($Results | Where-Object { $_.Result -eq 'Failed' -or $_.Result -eq 'CreatedOldNotDeleted' })
    if ($NeedsAttention.Count -gt 0) {
        Write-Log ""
        Write-Log "Needs attention:" 'WARNING'
        foreach ($Row in $NeedsAttention) { Write-Log ("     {0}: {1}" -f $Row.PrinterName, $Row.Error) 'WARNING' }
        Write-Log ""
        Write-Log "To retry the failed printers, run this again and choose 'Use a pre-existing sheet'; this run is offered at the top of the list."
        Write-Log "An old app that could not be removed can be deleted with Printer--InTune-BulkDelete."
    }
    $ChangedRows = @($Results | Where-Object { $_.AssignmentChanges })
    if ($ChangedRows.Count -gt 0) {
        Write-Log ""
        Write-Log ("{0} printer(s) are not assigned like the app they replaced (column AssignmentChanges in the results):" -f $ChangedRows.Count) 'WARNING'
        foreach ($Row in $ChangedRows) { Write-Log ("     {0}: {1}" -f $Row.PrinterName, $Row.AssignmentChanges) 'WARNING' }
    }
    Write-Log ""
    Write-Log "Results (one row per printer):"
    Write-LogBlock "`n$ResultsPath`n"
    if (Test-Path -LiteralPath $Context.BackupFolder) {
        Write-Log "Backups of the apps that were replaced:"
        Write-LogBlock "`n$($Context.BackupFolder)`n"
    }
    Write-Log "Please verify a few of the new printers on a test device." 'WARNING'
    Pause
}

Function Invoke-IntuneAppBulkDeleteSheet {

    # The bulk delete sheet flow shared by Printer--InTune-BulkDelete and WindowsApp--InTune-BulkDelete:
    # list -> delete.csv (mark rows) -> match by AppId against a fresh list -> typed confirmation ->
    # back up (app JSON + assignments) and delete each app, continuing past failures.
    param([Parameter(Mandatory = $true)][ValidateSet('Printer', 'WindowsApp')][string]$Kind)

    if ($Kind -eq 'Printer') {
        $Kinds = @{
            Title        = 'BULK DELETE PRINTER APPS FROM INTUNE'
            ToolName     = 'The bulk printer tools'
            Intro        = @('Lists every PowerDeploy printer app in Intune (all deploy modes) in a sheet. You mark the', 'ones to delete; each one is backed up to a file and then deleted.')
            Keeps        = 'This only cleans up Intune. Devices that already have a printer KEEP it.'
            Reading      = 'Reading the printer apps from Intune...'
            NoneFound    = 'No PowerDeploy printer apps were found in Intune.'
            Found        = 'Found {0} printer app(s):'
            DevicesKeep  = 'Devices keep their printers.'
            Folder       = 'PrinterBulk'
            SheetKind    = 'Delete'
            Columns      = $script:PDBulk.DeleteColumns
            ResultColumns = $script:PDBulk.DeleteResultColumns
            List         = { param($Auth) Get-PDIntunePrinterApps -AuthContext $Auth }
            Delete       = { param($Apps, $Folder, $Auth, $Progress) Invoke-PDPrinterBulkDelete -Apps $Apps -BackupFolder $Folder -AuthContext $Auth -OnProgress $Progress }
        }
    } else {
        $Kinds = @{
            Title        = 'BULK DELETE WINDOWS APPS FROM INTUNE'
            ToolName     = 'WindowsApp--InTune-BulkDelete'
            Intro        = @('Lists every PowerDeploy Windows app in Intune (every Win32 app whose name starts with "APP: ", all deploy modes)', 'in a sheet. You mark the ones to delete; each one is backed up to a file and then deleted.')
            Keeps        = 'This only cleans up Intune. Devices that already have an application KEEP it installed.'
            Reading      = 'Reading the Windows apps from Intune...'
            NoneFound    = 'No PowerDeploy Windows apps were found in Intune.'
            Found        = 'Found {0} Windows app(s):'
            DevicesKeep  = 'Devices keep the installed application.'
            Folder       = 'AppBulk'
            SheetKind    = 'DeleteApps'
            Columns      = $script:PDBulk.AppDeleteColumns
            ResultColumns = $script:PDBulk.AppDeleteResultColumns
            List         = { param($Auth) Get-PDIntuneWindowsApps -AuthContext $Auth }
            Delete       = { param($Apps, $Folder, $Auth, $Progress) Invoke-PDWindowsAppBulkDelete -Apps $Apps -BackupFolder $Folder -AuthContext $Auth -OnProgress $Progress }
        }
    }

    Write-Log $Kinds.Title
    Write-Log ""
    foreach ($Line in @($Kinds.Intro)) { Write-Log $Line }
    Write-Log ""
    Write-Log $Kinds.Keeps 'WARNING'
    Write-Log ""

    if (-not (Test-PrinterBulkReady -ToolName $Kinds.ToolName)) { Pause; return }

    $AuthContext = @{ Credential = (Get-PDGraphCredential) }

    Write-Log $Kinds.Reading
    try {
        $Apps = @(& $Kinds.List $AuthContext)
    } Catch {
        Show-GraphUploadError -Failure $_
        Pause
        return
    }

    if ($Apps.Count -eq 0) {
        Write-Log $Kinds.NoneFound 'WARNING'
        Pause
        return
    }

    Write-Log ($Kinds.Found -f $Apps.Count) 'SUCCESS'
    foreach ($Group in @($Apps | Group-Object DeployMode | Sort-Object Name)) { Write-Log ("     {0,-22} {1}" -f $Group.Name, $Group.Count) }
    Write-Log ""

    $RunFolder = Join-Path $WorkingDirectory ("TEMP\{0}\Delete_{1}" -f $Kinds.Folder, (Get-Date -Format 'yyyyMMdd_HHmmss'))
    $SheetPath = Join-Path $RunFolder 'delete.csv'
    Write-PDBulkCsv -Rows (New-PDIntuneAppDeleteSheet -Apps $Apps -Columns $Kinds.Columns) -Columns $Kinds.Columns -Path $SheetPath

    Write-Log "HOW TO EDIT THE SHEET:" 'WARNING'
    Write-Log "     - Put Y in the Delete column of every app to delete. Leave it blank to keep the app."
    Write-Log "     - Rows are matched by AppId only; the other columns are for reference."
    Write-Log ""
    $LastProblems = @()

    While ($true) {

        if (-not (Edit-PrinterBulkSheet -Path $SheetPath -Kind $Kinds.SheetKind -Problems $LastProblems)) { Write-Log "Cancelled. Nothing was deleted." 'WARNING'; Pause; return }
        $LastProblems = @()

        try {
            $Rows = @(Read-PDBulkCsv -Path $SheetPath -RequiredColumns @('Delete', 'AppId'))
        } Catch {
            Write-Log $_.Exception.Message 'ERROR'
            $LastProblems = @($_.Exception.Message)
            continue
        }

        # A fresh list, so an app deleted or renamed since the sheet was written is caught here.
        try {
            $Current = @(& $Kinds.List $AuthContext)
        } Catch {
            Show-GraphUploadError -Failure $_
            if (Read-GraphUploadYesNo -Question 'Try again?' -Default $true -Note 'Answer n to cancel. Nothing has been deleted.') { continue }
            Pause
            return
        }

        $Selection = Resolve-PDIntuneAppDeleteSelection -Rows $Rows -CurrentApps $Current

        if (@($Selection.Errors).Count -gt 0) {
            Write-Log "The sheet has problems. Nothing has been deleted:" 'ERROR'
            foreach ($Problem in @($Selection.Errors)) { Write-Log "     - $Problem" 'ERROR' }
            $LastProblems = @($Selection.Errors)
            continue
        }

        if (@($Selection.Gone).Count -gt 0) {
            Write-Log "These marked apps are no longer in Intune and will be skipped:" 'WARNING'
            foreach ($Gone in @($Selection.Gone)) { Write-Log ("     {0} ({1})" -f $Gone.DisplayName, $Gone.AppId) 'WARNING' }
            Write-Log ""
        }

        if (@($Selection.Selected).Count -eq 0) {
            Write-Log "No apps are marked for deletion." 'WARNING'
            $LastProblems = @('No apps are marked for deletion. Tick Delete on the apps to remove, or press Cancel.')
            continue
        }

        break
    }

    $ToDelete = @($Selection.Selected)

    Clear
    Write-Log "==========================================================================================="
    Write-Log "CONFIRM - nothing has been deleted yet"
    Write-Log "==========================================================================================="
    Write-Log ""
    foreach ($App in $ToDelete) { Write-Log ("     {0}  ({1})" -f $App.DisplayName, $App.AppId) }
    Write-Log ""
    Write-Log ("{0} app(s) will be backed up and then DELETED from Intune. {1}" -f $ToDelete.Count, $Kinds.DevicesKeep) 'WARNING'
    Write-Log ""

    $Typed = ([string](Read-Host ("Type {0} (the number of apps) to delete them, or anything else to cancel" -f $ToDelete.Count))).Trim()
    if ($Typed -ne [string]$ToDelete.Count) { Write-Log "Cancelled. Nothing was deleted." 'WARNING'; Pause; return }

    $BackupFolder = Join-Path $RunFolder 'backups'
    Write-Log ""

    $Results = @(& $Kinds.Delete $ToDelete $BackupFolder $AuthContext {
            param($Index, $Total, $Row)
            $Level = 'SUCCESS'
            if (@('Deleted', 'AlreadyGone') -notcontains $Row.Result) { $Level = 'ERROR' }
            Write-Log ("[{0}/{1}] {2} ... {3}" -f $Index, $Total, $Row.DisplayName, $Row.Result) $Level
        })

    $ResultsPath = Join-Path $RunFolder 'delete-results.csv'
    Write-PDBulkCsv -Rows $Results -Columns $Kinds.ResultColumns -Path $ResultsPath

    Write-Log ""
    Write-Log "==========================================================================================="
    Write-Log "BULK DELETE FINISHED"
    Write-Log "==========================================================================================="
    foreach ($Outcome in @('Deleted', 'AlreadyGone', 'BackupFailed', 'DeleteFailed')) {
        $Count = @($Results | Where-Object { $_.Result -eq $Outcome }).Count
        if ($Count -gt 0) { Write-Log (" {0,-14} {1}" -f $Outcome, $Count) }
    }
    $Failed = @($Results | Where-Object { @('Deleted', 'AlreadyGone') -notcontains $_.Result })
    if ($Failed.Count -gt 0) {
        Write-Log ""
        foreach ($Row in $Failed) { Write-Log ("     {0}: {1}" -f $Row.DisplayName, $Row.Error) 'ERROR' }
    }
    Write-Log ""
    Write-Log "Results:"
    Write-LogBlock "`n$ResultsPath`n"
    Write-Log "Backups (one JSON file per app, including its group assignments):"
    Write-LogBlock "`n$BackupFolder`n"
    Pause
}

Function Printer--InTune-BulkDelete {

    Write-Log "==========================================================================================="
    Write-Log "SCRIPT: $LocalFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | START"
    Write-Log "==========================================================================================="
    Write-Log ""

    Invoke-IntuneAppBulkDeleteSheet -Kind 'Printer'
}

Function WindowsApp--InTune-BulkDelete {

    Write-Log "==========================================================================================="
    Write-Log "SCRIPT: $LocalFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | START"
    Write-Log "==========================================================================================="
    Write-Log ""

    Invoke-IntuneAppBulkDeleteSheet -Kind 'WindowsApp'
}


# DONE (still need testing) 1/14/26
Function WindowsApp--InTune-Setup{

    # Determine if this is a test or production deployment
    $RepoUrl = Set-URL

    # SearchJSONForApp copies the chosen entry's properties into global scope and never clears
    # the ones an entry does not have, so an app without an AppDescription would inherit the
    # previous selection's. Clear the optional fields first (spec I04).
    foreach ($StaleField in @('AppDescription', 'Category', 'Verified', 'Publisher', 'PackagedVersion', 'Version', 'PreRequisites', 'DisplayName', 'WinGetID', 'InformationUrl', 'PrivacyUrl', 'IconUrl', 'IconFile', 'PDAppCatalogSource', 'PDAppPrereqCatalogInfo')) {
        Remove-Variable -Name $StaleField -Scope Global -ErrorAction SilentlyContinue
        Remove-Variable -Name $StaleField -Scope Script -ErrorAction SilentlyContinue
    }
    Write-Log "==========================================================================================="
    Write-Log "SCRIPT: $LocalFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | START"
    Write-Log "==========================================================================================="
    Write-Log ""



    # vars

    $parts = $ApplicationDataJSONpath -split '/', 2

    $ApplicationData_JSON_ContainerName = $parts[0]      
    $ApplicationData_JSON_BlobName = $parts[1]



    # main 

    Write-Log "Is your app already in either the public or private JSON files?" "WARNING"
    Write-Log ""

    Write-Log "NOTE: If you are unsure, select 'n' to proceed with guided setup." "WARNING"
    Write-Log ""

    $Answer = Read-Host "(y/n)"
    While ($Answer -ne "y" -and $Answer -ne "n") {
        Write-Log "Invalid input. Please enter 'y' for yes or 'n' for no." "ERROR"
        $Answer = Read-Host "(y/n)"
    }

    Write-Log ""


    If ($Answer -eq "n"){




        Write-Log "==========================================================================================="
        Write-Log "PRE-REQUISITES FOR APPLICATION SETUP"
        Write-Log "==========================================================================================="
        Write-Log ""
        

        Write-Log "To begin, we will prepare the data required to set up an app deployment via Intune."
        Write-Log ""
        Write-Log "App data is stored in one of two JSON files:"
        Write-Log ""
        Write-Log " - Public JSON: "
        Write-Log "     - Location:GitHub repository where this script is hosted."
        Write-Log "     - Updates: Maintained by the community and updated periodically."
        Write-Log " - Private JSON: "
        Write-Log "     - Location: Your organization's Azure Blob Storage."
        Write-Log "     - Updates: Managed by your organization for custom or proprietary apps."

        # User needs:
            # If application IS in the public or private JSON...
                # - Application Name (that's it!!)
            # If application IS NOT in the public or private JSON...
                # - Application Name
                # - Install Method
                    # if Winget:
                        # - Winget ID
                    # if MSI-Online
                        # - URL
                        # - MSI name
                    # if Custom_Script
                        # - Script Path from Repo Root
                        # - Custom Script Args (if any)
                # - PreRequisites (if any)


        Write-Log ""
        # Write-Log "REQUIRED RESOURCES:"
        # Write-Log ""
        # Write-Log "If application IS ALREADY in the public or private JSON..."
        # Write-Log "    1 - Application Name (that's it!!)"
        # Write-Log ""
        # Write-Log "If application IS NOT in the public or private JSON..."
        # Write-Log "    1 - Application Name"
        # Write-Log "    2 - Install Method"
        # Write-Log "        if Winget:"
        # Write-Log "            - Winget ID"
        # Write-Log "        if MSI-Online"
        # Write-Log "            - URL"
        # Write-Log "            - MSI name"
        # Write-Log "        if Custom_Script"
        # Write-Log "            - Script Path from Repo Root"
        # Write-Log "            - Custom Script Args (if any)"
        # Write-Log "    3 - PreRequisites (if any)"
        # Write-Log ""
        # Write-Log "Save these details, as you will need them shortly."
        # Write-Log ""

        # Pause
        Write-Log ""
        # Write-Log "Next we will see what applications are already available for us to put into InTune." 
        Write-Log "We can first see what apps are already available in the public and private JSON files." 
        Write-Log ""
        Write-Log "Choose an app from the selection or you can add your own!"
        Write-Log ""
        Write-Log "We will then make the InTune entry based off of the selected data in the JSON."
        Write-Log ""
        Write-Log "Would you like to select an existing application from the JSON files? (y/n)" "WARNING"
        $Answer = Read-Host "y/n"
        Write-Log ""

    }


    $TargetApp = $null
    if ($Answer -ne "n") {


        $DialogueSelection = "B"
        $TargetApp = Select-ApplicationFromJSON -DialogueSelection "$DialogueSelection"
        $DialogueSelection = "A" # reset for next use

        if ($TargetApp -eq $null) {

            $LoopIt = $true

            While ($LoopIt -eq $true) {

                Write-Log "No application selected from the JSON files. Do you want to try again? (y/n)" "WARNING"
                $Answer = Read-Host "y/n"
                Write-Log ""

                if ($Answer -eq "y"){

                    $TargetApp = Select-ApplicationFromJSON

                    if ($TargetApp -ne $null) {
                        $LoopIt = $false
                    }

                } else {
                    $LoopIt = $false
                }

            }

        }

        Write-Log "" 

        # If ($AppNameToFind -eq "" -or $AppNameToFind -eq $null) {
        #     Write-Log "Please enter the name of the application (as you want it to appear in the JSON) to set up for Intune deployment:" "WARNING"
        #     $AppNameToFind = Read-Host "Application Name"

        #     While ([string]::IsNullOrWhiteSpace($AppNameToFind) -or $AppNameToFind -eq "exit") {
        #         Write-Log "No application name provided. Please enter an application name." "ERROR"
        #         $AppNameToFind = Read-Host "Application Name"
        #     }
        # }


    }
    # Write-Log "If you see the app you want already there we will make the InTune entry based off of the data in the JSON." 
    # Write-Log ""
    # Write-Log "Otherwise if you do not see the app you want in the selection for the JSONs, you can exit the provided the selection to add it yourself."
    # Write-Log ""
    # Pause


    #     $TargetApp = Select-ApplicationFromJSON -AppNameToFind $AppNameToFind
    #     Write-Log ""

    #     #Write-Log "Application Name set to: $AppNameToFind"
    # } else {
    #     Write-Log "Using provided application name: $AppNameToFind"
    # }

    # Write-Log "" 


    if ($TargetApp -eq $null) {
        
        Write-Log "==========================================================================================="
        Write-Log "GUIDED SETUP FOR NEW APPLICATION ENTRY IN PRIVATE JSON"
        Write-Log "==========================================================================================="
        Write-Log ""

        
        # Write-Log "No pre-existing application entry for $AppNameToFind was selected from the JSON files. We will move forward with doing a new custom application entry in the private JSON."
        
        Write-Log "No pre-existing app selected."
        Write-Log ""
        Write-Log "We will now set up a new custom application entry in the private JSON."
        Write-Log ""
        Write-Log "Please enter the name of the application (as it will appear in the JSON):" "WARNING"
        $AppNameToFind = Read-Host "Application Name"

        While ([string]::IsNullOrWhiteSpace($AppNameToFind) -or $AppNameToFind -eq "exit") {
            Write-Log "No application name provided. Please enter an application name." "ERROR"
            $AppNameToFind = Read-Host "Application Name"
        }

        Write-Log "Application Name set to: $AppNameToFind"
        Write-Log ""

        # TODO: Add a function that searches WinGet for the app name and suggests the correct ID.

        Write-Log "Would you like assistance in finding the Winget ID for this application? (y/n)" "WARNING"
        $Answer = Read-Host "y/n"
        Write-Log ""
        
        if ($answer -eq "y"){

            Write-Log "Launching Winget search for application name: $AppNameToFind" "INFO2"
            Write-Log "" "INFO2"
            try{

                # NOTE: Write-Host used here to preserve formatting of winget output. It doesn't get logged tho.
                Write-Host ""
                Write-Host "================ Winget Search Results ===================="
                Write-Host ""
                winget search $AppNameToFind | Format-Table -AutoSize | Out-Host
                Write-Host ""
                Write-Host "==========================================================="
                Write-Host ""
                Write-Host "Winget search complete."
                Write-Host ""
                Write-Log "==========================================================================================="
                Write-Log "SELECT A WINGET ID FROM THE SEARCH RESULTS ABOVE"
                Write-Log "==========================================================================================="
                Write-Host ""
                Write-Log "1 - Review the above search results to find the appropriate Winget ID for your application."
                Write-Log ""
                Write-Log "2 - Test out the Winget ID locally first to ensure it installs the correct application before adding it to the JSON." #"WARNING"
                Write-Log "     - Example command to test locally: winget install <WingetID>"
                Write-Log ""
                Write-Log "3 - If you do not see a suitable match, you may need to research further to find the correct Winget ID or consider alternative installation methods."
                Write-Log ""
                Write-Log "Enter your selected Winget ID or leave blank to skip:" "WARNING"
                $SelectedWingetID = Read-Host "Winget ID"
                Write-Log ""
                # Write-Log "When you are ready we will update the private JSON with your new application/ID."


            } catch {
                Write-Log "An error occurred while attempting to search Winget. Please ensure Winget is installed and accessible from this script. Error: $_" "ERROR"
            }

            # Pause


        } else {

            Write-Log "Skipping Winget search assistance."

        }
        # Pause

        Write-Log ""
        Write-Log "==========================================================================================="
        Write-Log "NAVIGATE TO AZURE BLOB STORAGE"
        Write-Log "==========================================================================================="
        Write-Log ""

        Write-Log "Next we will navigate to our Azure Blob Storage container to edit the private JSON to add your new application."
        Write-Log ""
        Write-Log "Instructions for navigating to your Azure Blob Storage container as follows:"
        Write-Log ""
        Write-Log " 1 - Go to https://portal.azure.com/#view/Microsoft_Azure_StorageHub/StorageHub.MenuView/~/StorageAccountsBrowse"
        Write-Log ""
        Write-Log " 2 - Select this storage account: $StorageAccountName"
        Write-Log ""
        Write-Log " 3 - Select 'Data Storage' > 'Containers' from the left menu"
        Write-Log ""
        Write-Log " 4 - Select this container: $ApplicationData_JSON_ContainerName"
        Write-Log ""
        Pause
        Write-Log ""
        Write-Log "==========================================================================================="
        Write-Log "EDIT PRIVATE APPLICATION DATA JSON"
        Write-Log "==========================================================================================="

        Write-Log ""    
        Write-Log "Next we need to edit the private JSON file (ApplicationData.json) which contains the details of all custom applications available for deployment."
        Write-Log ""    
        Write-Log "From within the container, the path to the application JSON should be: $ApplicationDataJSONpath"
        Write-Log ""
        Write-Log "Click on the JSON and select to ""edit"""
        Write-Log ""

        Write-Log "REQUIRED RESOURCES:"

        Write-Log "    1 - Application Name"
        Write-Log "    2 - Install Method"
        Write-Log "        if Winget:"
        Write-Log "            - Winget ID ($SelectedWingetID)"
        Write-Log "        if MSI-Online"
        Write-Log "            - URL"
        Write-Log "            - MSI name"
        Write-Log "        if Custom_Script"
        Write-Log "            - Script Path from Repo Root"
        Write-Log "            - Custom Script Args (if any)"
        Write-Log "    3 - PreRequisites (if any)"
        Write-Log ""
        Write-Log "Look here is an example of JSON format: \Templates\ApplicationData_TEMPLATE.json"
        Write-Log ""
        Write-Log "Add your new application details to the JSON now, following the above format. Save when you are finished." "WARNING"
        Write-Log ""
        Write-Log "When you are ready we will check if you updated either JSON with the new application..."
        Write-Log ""
        Pause
        Write-Log "" "INFO2"

        $TargetApp = Select-ApplicationFromJSON -AppNameToFind $AppNameToFind

        if ($TargetApp -eq $null){

            Write-Log "The application '$AppNameToFind' was still not found in either JSON. Please ensure you have added it correctly and re-run this setup process." "ERROR"
            Exit 1

        } else {
            Write-Log "The application '$AppNameToFind' was successfully found in the JSON after your update!" "SUCCESS"
        }

        Write-Log ""

        # Suggest testing the JSON with the local install script
        Write-Log "After updating the Application Data JSON, it is highly recommended to test the installation of the new application on a local machine before proceeding with Intune deployment."
        Write-Log ""
        Write-Log "This will help ensure that all details are correct and the installation process works as expected."
        Write-Log ""

        #Pause


    }

    Write-Log "Application confirmed: $ApplicationName"
    Write-Log ""



    Write-Log "Would you like to TEST by having this script install the app based on the JSON configuration? (y/n)" "WARNING"
    $Answer = Read-Host "y/n"
    Write-Log ""


        if ($answer -eq "y"){

            Write-Log "Before proceeding, please make sure this application is not already installed locally on this machine. If it is, please uninstall it first." "WARNING"
            Pause
            Write-Log "Proceeding with local installation test for $AppNameToFind..."

            & WindowsApp--Install-Local -ApplicationName $AppNameToFind

            if($LASTEXITCODE -ne 0){
                Write-Log "Local application installation test failed with exit code: $LASTEXITCODE" "ERROR"
                Write-Log "Please resolve any issues before proceeding with Intune deployment."
                Exit $LASTEXITCODE
            } else {
                Write-Log "Local application installation test succeeded! This configuration for the JSON works!" "SUCCESS"
            }   

        } else {

            Write-Log "Skipping local installation test. Proceeding with Intune deployment setup."

        }

    Write-Log "==========================================================================================="
    Write-Log "AUTOMATIC CREATION OF:"
    Write-Log " - INTUNE WIN32 APP PACKAGE"
    Write-Log " - INSTALL/UNINSTALL COMMANDS/SCRIPTS"
    Write-Log "==========================================================================================="

    Write-Log ""
    Write-Log "Next we will automatically create the Win32 package for deploying the app from InTune."
    Write-Log ""

    # Pause

    Make-InTuneWin -SourceFile "$GitRunnerScript" 
    $ApplicationIntuneWinPath = $Global:intunewinpath
    Write-Log ""    
    Write-Log "The Intune Win32 app package has been created at: $ApplicationIntuneWinPath"
    Write-Log ""    

    Write-Log "Next we will automatically create the install/uninstall commands/scripts."
    Write-Log ""



    # If sufficient info is present from the JSON, we can generate the install command and detection script. Otherwise user needs to enter it manually and update their JSON.

    # Needed info:
            # - Install Method
                # if Winget:
                    # - Winget ID
                # if MSI-Online
                    # - URL
                    # - MSI name
                # if Custom_Script
                    # - Script Path from Repo Root
                    # - Custom Script Args (if any)
            # - PreRequisites (if any)


    While ($InstallMethod -eq $null -or ($InstallMethod -eq "")) {

        Write-Log "The application '$ApplicationName' does not have sufficient information for the InstallMethod var in the JSON to auto-generate install command and detection script." "WARNING"
        Write-Log "Please update your JSON and then continue this script." "WARNING"
        Pause   
        Select-ApplicationFromJSON -AppNameToFind $AppNameToFind

    }

    # If ($DetectMethod -eq $null -or ($DetectMethod -eq "")) {

        # Write-Log "The application '$ApplicationName' does not have information for the DetectMethod var in the JSON to auto-generate install command and detection script. This script will automatically choose a detect method based on the install method." "WARNING"

        # Write-Log ""

        if ($InstallMethod -eq "WinGet") {

            if($WinGetID -eq $null -or $WinGetID -eq ""){
                Write-Log "The application '$ApplicationName' does not have a WinGet ID specified in the JSON. Please update your JSON with the required fields and re-run this setup process for automatic generation." "ERROR"
                Exit 1
            }

            [hashtable]$FunctionParams = @{
                ApplicationName = $ApplicationName
                AppID = $WinGetID

            }

            if ($DetectMethod -eq $null -or $DetectMethod -eq "") {

                Write-Log "No DetectMethod specified in JSON, but sufficient info to auto-set it based on InstallMethod." "WARNING"

                Write-Log "Detect method set as WinGet" "WARNING"

                $DetectMethod = "WinGet"

                $FunctionParams.Add("DetectMethod", $DetectMethod)

            } else {

                Write-Log "DetectMethod specified in JSON, using that for generation: $DetectMethod" "INFO2"
                $FunctionParams.Add("DetectMethod", $DetectMethod)
            }


        } elseif ($InstallMethod -eq "MSI-Private-AzureBlob") {

            if ($DisplayName -eq $null -or $DisplayName -eq "") {
                Write-Log "The application '$ApplicationName' does not have a Display Name specified in the JSON. Please update your JSON with the required fields and re-run this setup process for automatic generation." "ERROR"
                Exit 1
            }

            [hashtable]$FunctionParams = @{
                ApplicationName = $ApplicationName
                DisplayName = $DisplayName
            }

            if ($DetectMethod -eq $null -or $DetectMethod -eq "") {

                Write-Log "No DetectMethod specified in JSON, but sufficient info to auto-set it based on InstallMethod." "WARNING"

                Write-Log "Detect method set as MSI_Registry" "WARNING"

                $DetectMethod = "MSI_Registry"

                $FunctionParams.Add("DetectMethod", $DetectMethod)
                
            } else {

                Write-Log "DetectMethod specified in JSON, using that for generation: $DetectMethod" "INFO2"
                $FunctionParams.Add("DetectMethod", $DetectMethod)
            }

        } elseif ($InstallMethod -eq "EXE-Private-AzureBlob") {

            if ($DisplayName -eq $null -or $DisplayName -eq "") {
                Write-Log "The application '$ApplicationName' does not have a Display Name specified in the JSON. Please update your JSON with the required fields and re-run this setup process for automatic generation." "ERROR"
                Exit 1
            }

            [hashtable]$FunctionParams = @{
                ApplicationName = $ApplicationName
                DisplayName = $DisplayName
            }

            if ($DetectMethod -eq $null -or $DetectMethod -eq "") {

                Write-Log "No DetectMethod specified in JSON, but sufficient info to auto-set it based on InstallMethod." "WARNING"

                Write-Log "Detect method set as MSI_Registry" "WARNING"

                $DetectMethod = "MSI_Registry"

                $FunctionParams.Add("DetectMethod", $DetectMethod)
                
            } else {

                Write-Log "DetectMethod specified in JSON, using that for generation: $DetectMethod" "INFO2"
                $FunctionParams.Add("DetectMethod", $DetectMethod)
            }


        } elseif ($InstallMethod -eq "URL_Download") {

            if ($DisplayName -eq $null -or $DisplayName -eq "") {
                Write-Log "The application '$ApplicationName' does not have a Display Name specified in the JSON. Please update your JSON with the required fields and re-run this setup process for automatic generation." "ERROR"
                Exit 1
            }

            [hashtable]$FunctionParams = @{
                ApplicationName = $ApplicationName
                DisplayName = $DisplayName
            }

            if ($DetectMethod -eq $null -or $DetectMethod -eq "") {

                Write-Log "No DetectMethod specified in JSON, but sufficient info to auto-set it based on InstallMethod." "WARNING"

                Write-Log "Detect method set as MSI_Registry" "WARNING"

                $DetectMethod = "MSI_Registry"

                $FunctionParams.Add("DetectMethod", $DetectMethod)
                
            } else {

                Write-Log "DetectMethod specified in JSON, using that for generation: $DetectMethod" "INFO2"
                $FunctionParams.Add("DetectMethod", $DetectMethod)
            }
            
        } else {

            Write-Log "Unknown Install Method or Detect Method. Please correct this in the JSON and re-run this setup process." "ERROR"
            Write-Log "Install Method: $InstallMethod" 
            Write-Log "Detect Method: $DetectMethod" 

            Exit 1

        }
    
    # }


    # Org registry values: decided here, when the command is generated - Git-Runner never guesses.
    # Yes = the install command gets -RequireOrgKeys 'Applications', so Git-Runner exits 1618 (Intune retry)
    # until the org registry values exist on the device.
    $AppOrgKeysDecision = Get-PDAppOrgKeysDecision -CatalogSource $Global:PDAppCatalogSource -InstallMethod $InstallMethod -PrereqCatalogInfo $Global:PDAppPrereqCatalogInfo
    if ($AppOrgKeysDecision.Required) {
        $FunctionParams.Add("RequireOrgKeys", "Applications")
        $AppWaitsForOrgKeys = "Yes"
    } else {
        $AppWaitsForOrgKeys = "No"
    }
    Write-Log "" "INFO2"
    Write-Log "Waits for organization registry keys: $AppWaitsForOrgKeys ($($AppOrgKeysDecision.Reason))" "INFO2"


    Write-Log "" "INFO2"
    Write-Log "Final method results:" "INFO2"
    Write-Log "   Install Method: $InstallMethod" "INFO2"
    Write-Log "Function Paramters:" "INFO2"
    # Write-Log "Detect Method: $DetectMethod" "INFO2"
    Foreach ($key in $FunctionParams.Keys) {
        Write-Log "   $key : $($FunctionParams[$key])" "INFO2"
    }
    Write-Log "" "INFO2"



    Write-Log "" "INFO2"
    Write-Log "Generating install command..." "INFO2"
    Write-Log "" "INFO2"

    <#
    # Run the automation script to generate the install command and detection script
    $ReturnHash2 = & $GenerateInstallCommand_ScriptPath -DesiredFunction "InstallAppWithJSON" -FunctionParams $FunctionParams
    #$ReturnHash2 = & $GenerateInstallCommand_ScriptPath -DesiredFunction "InstallPrinterByIP" -FunctionParams $FunctionParams

    # Check the returned hashtable
    if(($ReturnHash2 -eq $null) -or ($ReturnHash2.Count -eq 0)){
        Write-Log "No data returned!" "ERROR"
        Exit 1
    }
    
    Write-Log "Values retrieved:" "INFO2"

    #$ReturnHash2
    foreach ($key in $ReturnHash2.Keys) {
        $value = $ReturnHash2[$key]
        Write-Log "   $key : $(Get-PDLogValue -Name $key -Value $value)" "INFO2"
    }    

    # Turn the returned hashtable into variables
    Write-Log "Setting values as local variables..." "INFO2"
    foreach ($key in $ReturnHash2.Keys) {

        $value = $ReturnHash2[$key]
        Write-Log "   $key : $(Get-PDLogValue -Name $key -Value $value)" "INFO2"


        Set-Variable -Name $key -Value $value -Scope Local

        # Write-Log "Should be: $key = $($ReturnHash[$key])"
        $targetValue = Get-Variable -Name $key -Scope Local
        Write-Log "Ended up as: $key = $(Get-PDLogValue -Name $key -Value $targetValue.Value)" "INFO2"

    }
    #>

    
    # Call the generator; this now returns the hashtable we want
    $installResult = @{}
    $installResult = & $GenerateInstallCommand_ScriptPath `
        -DesiredFunction "InstallAppWithJSON" `
        -RepoURL $RepoURL `
        -RepoNickName $Global:TargetRepoNickName `
        -RepoBranch $Global:RepoBranch `
        -TargetWorkingDirectory $Global:TargetWorkingDirectory `
        -FunctionParams $FunctionParams

    # Sanity check
    if (($installResult -eq $null) -or ($installResult.Count -eq 0)) {
        Write-Log "No data returned from Generate_Install-Command.ps1!" "ERROR"
        exit 1
    }

    Write-Log "Values retrieved:" "INFO2"
    foreach ($key in $installResult.Keys) {
        Write-Log "   $key : $(Get-PDLogValue -Name $key -Value $installResult[$key])" "INFO2"
    }

    Write-Log "Setting values as local variables..." "INFO2"
    foreach ($key in $installResult.Keys) {
        $value = $installResult[$key]
        Write-Log "   $key : $(Get-PDLogValue -Name $key -Value $value)" "INFO2"

        Set-Variable -Name $key -Value $value -Scope Local

        $targetValue = Get-Variable -Name $key -Scope Local
        Write-Log "Ended up as: $key = $(Get-PDLogValue -Name $key -Value $targetValue.Value)" "INFO2"
    }



    ##  Create uninstall command ##
    Write-Log "" "INFO2"
    Write-Log "Generating uninstall command..." "INFO2"
    Write-Log "" "INFO2"

    ## Prereqs

        # Declare these variables if they do not yet exist to avoid errors
        if(!($Version)){ $Version = $null }
        if(!($WinGetID)){ $WinGetID = $null }
        if(!($DisplayName)){ $DisplayName = $null }

        # If InstallMethod is WinGet and UninstallType is not set, set UninstallType to WinGet by default
        if($InstallMethod -eq "WinGet" -and ($UninstallType -eq "" -or $UninstallType -eq $null)){

            Write-Log "UninstallType not provided for application '$ApplicationName' in the JSON file." "WARNING"

            Write-Log "Since the InstallMethod is WinGet, we will set the UninstallType to WinGet by default for uninstall command generation." "WARNING"

            $UninstallType = "WinGet"
        }

        # Exit out if UninstallType is still not set
        # TODO: Swap out for a loop that asks the user to input the uninstall type instead of exiting?
        If ($UninstallType -eq "" -or $UninstallType -eq $null) {

            Write-Log "UninstallType not provided for application '$ApplicationName' in the JSON file." "WARNING"

            # Write-Log "The application '$ApplicationName' does not have sufficient information for the UninstallType var in the JSON to auto-generate uninstall command." "WARNING"
            # Write-Log "Please update your JSON with uninstall data and then run this script again" "WARNING"
            Write-Log "" "WARNING"
            Write-Log "We will set uninstall type to 'All' to attempt to generate an uninstall command, but please note this may not work correctly." "WARNING" 
            Write-Log "" "WARNING"
            Write-Log "It is highly recommended to update the JSON with the correct uninstall information and re-run this setup process for proper uninstall command generation." "WARNING"
            
            $UninstallType = "All"
            Pause
            # Exit 1

        } 

    [hashtable]$FunctionParams2 = @{
        ApplicationName = $ApplicationName
        UninstallType = $UninstallType
        Version = $Version
        WinGetID = $WinGetID
        UninstallString_DisplayName = $DisplayName
    }

    if($UninstallArgs -ne $null -and $UninstallArgs -ne ""){
        $FunctionParams2.Add("UninstallArgs", $UninstallArgs)
    }

    if($UninstallCustomString -ne $null -and $UninstallCustomString -ne ""){
        $FunctionParams2.Add("UninstallCustomString", $UninstallCustomString)
    }

    Write-Log "" "INFO2"
    Write-Log "Uninstall Command Function Paramters:" "INFO2"
    # Write-Log "Detect Method: $DetectMethod" "INFO2"
    Foreach ($key in $FunctionParams2.Keys) {
        Write-Log "   $key : $($FunctionParams2[$key])" "INFO2"
    }
    Write-Log "" "INFO2"
    Write-Log "Calling uninstall command generator function..." "INFO2"
    Write-Log "" "INFO2"

    $ReturnHash3 = @{}
    $ReturnHash3 = & $GenerateInstallCommand_ScriptPath `
        -DesiredFunction "UninstallApp" `
        -RepoURL $RepoURL `
        -RepoNickName $Global:TargetRepoNickName `
        -RepoBranch $Global:RepoBranch `
        -TargetWorkingDirectory $Global:TargetWorkingDirectory `
        -FunctionParams $FunctionParams2

    # Check the returned hashtable
    if(($ReturnHash3 -eq $null) -or ($ReturnHash3.Count -eq 0)){
        Write-Log "No data returned!" "ERROR"
        Exit 1
    }

    Write-Log "Values retrieved:" "INFO2"

    foreach ($key in $ReturnHash3.Keys) {

        $value = $ReturnHash3[$key]
        Write-Log "   $key : $(Get-PDLogValue -Name $key -Value $value)" "INFO2"

    }    

    Write-Log "Setting values as local variables..." "INFO2"
    foreach ($key in $ReturnHash3.Keys) {
        Set-Variable -Name $key -Value $ReturnHash3[$key] -Scope Local
        # Write-Log "Should be: $key = $($ReturnHash[$key])"
        $targetValue = Get-Variable -Name $key -Scope Local
        Write-Log "Ended up as: $key = $(Get-PDLogValue -Name $key -Value $targetValue.Value)" "INFO2"


    }
    

    Write-Log ""
    Write-Log "Install/Uninstall command and detection script created!"
    Write-Log ""
    Write-Log "Next, we will manually create a Win32 app in InTune using the new .intunewin file, command, and script."
    Write-Log ""

    # Pause

    Clear
    Write-Log "==========================================================================================="
    Write-Log "UPLOAD AND CREATE INTUNE WIN32 APPLICATION"
    Write-Log "==========================================================================================="
    Write-Log ""
    Write-Log "All prep complete!"
    Write-Log ""
    Write-Log "Next we will create a Win32 application in InTune for this app using the new intunewin file, script, and install command."
    Write-Log ""




    # Specs of endpoint target repo
        # $Global:DeployMode
        # $RepoUrl
        # $Global:RepoBranch

    # Specs of working repo
        # Commit of the local repo, plus a marker if the packaged Git-Runner has uncommitted edits
        $CurrentGitVer = git -C $RepoRoot rev-parse --short HEAD 2>$null
        if (-not $CurrentGitVer) { $CurrentGitVer = "unknown" }
        $RunnerChanges = git -C $RepoRoot status --porcelain -- "Templates/Git-Runner_TEMPLATE.ps1"
        if ($RunnerChanges) { $CurrentGitVer = "$CurrentGitVer.UnstagedChanges" }


    # Get the potential name sorted out
    # Always based on ApplicationName (the admin-chosen label). DisplayName is the vendor's registry string used for detection/uninstall matching, so it is never used here.
    $PotentialAppInTuneName = "APP: $ApplicationName"

    if ($Global:DeployMode -ne "Production"){

            $PotentialAppInTuneName = "$PotentialAppInTuneName [MODE: $Global:DeployMode] [VER: $CurrentGitVer]"

    }



    $CatalogPublisher = $publisher
    if($publisher -eq "" -or $null -eq $publisher){$publisher = "PowerDeploy"}
    if($AppDescription -eq "" -or $null -eq $AppDescription){$AppDescription = "N/A"}
    if($PreRequisites -eq "" -or $null -eq $PreRequisites){$PreRequisites = "N/A"}
    if($Version -eq "" -or $null -eq $Version){$Version = "N/A"}
    if($PackagedVersion -eq "" -or $null -eq $PackagedVersion){$PackagedVersion = "N/A"}
    #if($PackagedVersion -eq "" -or $null -eq $PackagedVersion){$PackagedVersion = "N/A"}

    # Intune text, built once before any publishing choice (spec 5.1 step 2). $AppDescription stays
    # the JSON value; $TheAppDescription is the final Company Portal text (spec 4.3).
    # One WinGet lookup serves both the description and the publisher, and only runs when either
    # is missing from the catalog.
    $WinGetLookup = $null
    if (([string]$InstallMethod -eq 'WinGet') -and -not (Test-IntuneFieldMissing -Value $WinGetID) -and
        ((Test-IntuneFieldMissing -Value $AppDescription) -or (Test-IntuneFieldMissing -Value $CatalogPublisher) -or
         (Test-IntuneFieldMissing -Value $InformationUrl) -or (Test-IntuneFieldMissing -Value $PrivacyUrl))) {
        $WinGetLookup = Invoke-IntuneWinGetLookup -WinGetID $WinGetID
    }

    $AppDescriptionResult = Get-IntuneAppDescriptionText -AppDescription $AppDescription -InstallMethod $InstallMethod -WinGetID $WinGetID -Lookup $WinGetLookup
    $TheAppDescription = [string]$AppDescriptionResult.Text
    if ($AppDescriptionResult.Warning) { Write-Log $AppDescriptionResult.Warning "WARNING" }
    Write-Log "Description source: $($AppDescriptionResult.Source)" "INFO2"

    $AppPublisherResult = Get-IntuneAppPublisherText -CatalogPublisher $CatalogPublisher -InstallMethod $InstallMethod -Lookup $WinGetLookup
    $publisher = [string]$AppPublisherResult.Text
    Write-Log "Publisher: $publisher (source: $($AppPublisherResult.Source))" "INFO2"

    # Company Portal links: catalog InformationUrl / PrivacyUrl, else what WinGet reports.
    $AppLinks = Get-IntuneAppLinks -CatalogInformationUrl $InformationUrl -CatalogPrivacyUrl $PrivacyUrl -InstallMethod $InstallMethod -Lookup $WinGetLookup
    if ($AppLinks.InformationUrl) { Write-Log "Information URL: $($AppLinks.InformationUrl) (source: $($AppLinks.InformationSource))" "INFO2" }
    if ($AppLinks.PrivacyUrl)     { Write-Log "Privacy URL: $($AppLinks.PrivacyUrl) (source: $($AppLinks.PrivacySource))" "INFO2" }

    # App icon: a repo file (IconFile, relative to the repo root) wins over a download link (IconUrl).
    $AppIconFile = ""
    if (-not (Test-IntuneFieldMissing -Value $IconFile)) {
        $AppIconFile = [string]$IconFile
        if (-not [System.IO.Path]::IsPathRooted($AppIconFile)) { $AppIconFile = Join-Path $RepoRoot $AppIconFile }
        if (-not (Test-Path -LiteralPath $AppIconFile)) {
            Write-Log "The catalog IconFile '$IconFile' was not found at $AppIconFile; no icon will be used." "WARNING"
            $AppIconFile = ""
        }
    }
    $AppIconUrl = ""
    if ([string]::IsNullOrWhiteSpace($AppIconFile) -and -not (Test-IntuneFieldMissing -Value $IconUrl)) { $AppIconUrl = [string]$IconUrl }

    $AppNotesFields = [ordered]@{
        'InstallMethod'    = $InstallMethod
        'Target Version'   = $Version
        'Packaged Version' = $PackagedVersion
        'PreRequisites'    = $PreRequisites
    }
    $AppTechnicalNotes = New-IntuneTechnicalNotes -AppFields $AppNotesFields -TargetRepo $RepoUrl -TargetBranch $Global:RepoBranch -SourceCommit $CurrentGitVer -Verified $Verified -SourceRepoRoot $RepoRoot -WaitsForOrgKeys $AppWaitsForOrgKeys

    # AppVersion: PackagedVersion, else Version, else the PowerDeploy commit - like printers, and
    # never WinGet's version, because WinGet installs whatever is latest on each device.
    $AppIntuneVersion = [string]$CurrentGitVer
    if (-not (Test-IntuneFieldMissing -Value $PackagedVersion)) { $AppIntuneVersion = [string]$PackagedVersion }
    elseif (-not (Test-IntuneFieldMissing -Value $Version)) { $AppIntuneVersion = [string]$Version }

    $AppIntuneMetadata = @{
        IntuneWinPath           = $ApplicationIntuneWinPath
        DisplayName             = $PotentialAppInTuneName
        Description             = $TheAppDescription
        Publisher               = $publisher
        AppVersion              = $AppIntuneVersion
        Category                = $(if (Test-IntuneFieldMissing -Value $Category) { "" } else { [string]$Category })
        Notes                   = $AppTechnicalNotes
        InstallCommandFile      = $MainInstallCommandTXT
        UninstallCommandFile    = $UninstallCommandTXT
        DetectionScriptFile     = $DetectAppScript
        AllowAvailableUninstall = $false
        InformationUrl          = [string]$AppLinks.InformationUrl
        PrivacyUrl              = [string]$AppLinks.PrivacyUrl
        IconFile                = $AppIconFile
        IconUrl                 = $AppIconUrl
    }

    Write-Log ""
    if ((Read-IntunePublishChoice) -eq '2') {
        # An earlier app for this application in this deploy mode (any commit) is offered for
        # replacement: same name after "APP: " and same mode, the rule the printer wizard uses. That
        # rule lives in the optional bulk library; without it the upload still works but cannot see
        # older apps for this application.
        $AppAutoUploadArgs = @{
            Metadata                  = $AppIntuneMetadata
            ExistingAppNoun           = 'app'
            ExistingAppBulkDeleteTool = 'WindowsApp--InTune-BulkDelete'
            ReplaceBackupFolderName   = 'AppSingle'
        }
        if ($null -eq $PrinterIntuneBulkLoadError) {
            # The function is captured, not called by name: see Printer--InTune-Setup (GetNewClosure
            # sees only global functions when Setup is started from a console).
            $LookupAppName    = [string]$ApplicationName
            $LookupDeployMode = [string]$Global:DeployMode
            $LookupFunction   = ${function:Find-PDWindowsAppExistingApps}
            $AppAutoUploadArgs.ExistingAppLookup = {
                param($AuthContext)
                & $LookupFunction -AppName $LookupAppName -DeployMode $LookupDeployMode -AuthContext $AuthContext
            }.GetNewClosure()
        } else {
            Write-Log "Existing Intune apps for this app cannot be checked for replacement: $PrinterIntuneBulkLoadError" 'WARNING'
            Write-Log ""
        }
        if (Invoke-InTuneAutoUpload @AppAutoUploadArgs) { return }
        Clear
        Write-Log "==========================================================================================="
        Write-Log "UPLOAD AND CREATE INTUNE WIN32 APPLICATION (GUIDED)"
        Write-Log "==========================================================================================="
    }

    Write-Log ""
    Write-Log "InTune Win32 Application creation instructions:" "WARNING"
    Write-Log ""           
    Write-Log ""    
    Write-Log " 1 - Navigate to Microsoft Endpoint Manager admin center > Devices > Windows > Windows apps"
    Write-Log "     - Direct url: https://intune.microsoft.com/#view/Microsoft_Intune_DeviceSettings/AppsWindowsMenu/~/windowsApps"
    Write-Log "     - + Create > App type: Windows app (Win32)"
    Write-Log ""
    Pause   
    Write-Log ""
    Write-Log " 2 - Upload the .intunewin file located here:"
    Write-LogBlock "`n$ApplicationIntuneWinPath`n"
    Write-Log ""
    Pause   
    Write-Log "" 
    Write-Log " 3 - APP INFORMATION:"
    write-log "     - NAME (Pre-made default):"
    Write-LogBlock "`n$PotentialAppInTuneName`n"
    #Write-Log "         - What I recommend: ""$PotentialAppInTuneName"""

    # $Global:DeployMode = "PUBLIC-DEVELOPMENT"
    # $RepoUrl = $OfficialPublicRepoURL
    # $Global:RepoBranch = "dev"

    # Write-Log "     - Description: Up to your descretion. You could use the current repo commit number. Copying the description from Windows Store, App website, etc could be beneficial."
    # Write-Log "         - Sample Description with your commit #: `n`nPowered by PowerDeploy `n`nInstallMethod: $InstallMethod `nEndPoint Deployment Mode:$Global:DeployMode `nEndpoint Deployment Environment:`n   Git URL: $RepoUrl `n   Git Branch: $Global:RepoBranch `nThis Win32App Development Environment:`n   Git URL: $CurrentGitURL `n   Git Branch: $CurrentGitBranch `n   Git Commit Ver: $CurrentGitVer`n"
    
    Write-Log "     - DESCRIPTION (Pre-made default, shown to users in the Company Portal):"

    Write-Host ""
    Write-LogBlock $TheAppDescription
    Write-Host ""

    # Stamped once here, kept in its own variable so the technical block is never stamped twice
    $AppManualNotes = Complete-IntuneManualNotes -Notes $AppTechnicalNotes

    Write-Log "     - NOTES (Pre-made default, admins only - near the bottom of the App information page):"
    Write-Host ""
    Write-LogBlock $AppManualNotes
    Write-Host ""
    
    
    #Write-Log "     - Publisher: Look up the publisher if you are not sure. You can check the Windows Store, app website, etc."
    Write-Log "     - PUBLISHER: "
    Write-Host "`n"
    If ($publisher -eq "N/A"){Write-LogBlock "Currently empty. Look up the publisher if you are not sure. You can check the Windows Store, app website, etc."} else {Write-LogBlock "$Publisher"}
    Write-Host "`n"
    #Write-Log "     - Version: Recommend to leave blank unless you are using a static MSI installer with a set version."
    Write-Log "     - VERSION:"
    Write-Host "`n"
    #If ($VERSION -eq "N/A"){Write-Host "Currently empty."} else {Write-Host "$Publisher"}
    Write-LogBlock "$AppIntuneVersion"
    Write-Host "`n"
    #Write-Log "     - Category: Choose an existing category or create a new one here: https://learn.microsoft.com/en-us/intune/intune-service/apps/apps-add#create-and-edit-categories-for-apps"
    Write-Log "     - CATEGORY:"
    Write-Host "`n"
    If($Category -ne "" -and $Category -ne $null) {Write-LogBlock "$Category"} else {Write-LogBlock "Currently empty. Choose an existing category or create a new one here: https://learn.microsoft.com/en-us/intune/intune-service/apps/apps-add#create-and-edit-categories-for-apps"}
    Write-Host "`n"
    if ($AppLinks.InformationUrl) { Write-Log "     - INFORMATION URL:"; Write-LogBlock "`n$($AppLinks.InformationUrl)`n" }
    if ($AppLinks.PrivacyUrl)     { Write-Log "     - PRIVACY URL:";     Write-LogBlock "`n$($AppLinks.PrivacyUrl)`n" }
    if ($AppIconFile) {
        # An SVG is converted to a PNG for the operator, into Setup's Temp folder like a download.
        $GuidedIconFile = Resolve-IntuneSvgIconFile -Path $AppIconFile -Directory "$WorkingDirectory\Temp\Intune_Icons"
        if ($GuidedIconFile.Warning) {
            Write-Log "     $($GuidedIconFile.Warning)" "WARNING"
            Write-Log "     - LOGO: Convert this SVG to PNG yourself and upload it:"
            Write-LogBlock "`n$AppIconFile`n"
        } elseif ($GuidedIconFile.Converted) {
            Write-Log "     - LOGO: Select image and upload (converted to PNG from the catalog's SVG IconFile):"
            Write-LogBlock "`n$($GuidedIconFile.Path)`n"
        } else {
            Write-Log "     - LOGO: Select image and upload:"
            Write-LogBlock "`n$AppIconFile`n"
        }
    } elseif ($AppIconUrl) {
        # Download it for the operator, into Setup's Temp folder (beside the repo, never inside it).
        $GuidedIcon = Save-IntuneIconFromUrl -Url $AppIconUrl -Directory "$WorkingDirectory\Temp\Intune_Icons"
        if ($GuidedIcon.Path) {
            Write-Log "     - LOGO: Select image and upload (downloaded from the catalog's IconUrl):"
            Write-LogBlock "`n$($GuidedIcon.Path)`n"
        } else {
            Write-Log "     $($GuidedIcon.Warning)" "WARNING"
            Write-Log "     - LOGO: Download this image yourself and upload it:"
            Write-LogBlock "`n$AppIconUrl`n"
        }
    } else {
        Write-Log "     - LOGO: Optional - You could create something with Canva using your organization logo, but standardize it"
    }
    Write-Log "     - Everything else on this page is up to your discretion."
    Write-Log ""
    Pause   
    Write-Log "" 
    Write-Log " 4 - PROGRAM:"
    Write-Log "     - Install command:"
    Write-Log "         - Use the install command found inside this file: $MainInstallCommandTXT"
    # Shown on screen only, like the printer walkthrough: never logged, because the command can
    # carry the repository token.
    Write-Host ""
    Write-Host "Install Command:"
    Write-Host ""
    Write-Host ((Get-Content -LiteralPath $MainInstallCommandTXT -Raw).TrimEnd())
    Write-Host ""
    Write-Log "     - Uninstall command:"
    Write-Log "         - Use the uninstall command found inside this file: $UninstallCommandTXT"
    Write-Host ""
    Write-Host "Uninstall Command:"
    Write-Host ""
    Write-Host ((Get-Content -LiteralPath $UninstallCommandTXT -Raw).TrimEnd())
    Write-Host ""
    Write-Log "     - Install time: 60 minutes"
    Write-Log "     - Allow available uninstall: No"
    Write-Log "     - Install behavior: System"
    Write-Log "     - Device restart behavior: No specific action"
    Write-Log ""
    Pause   
    Write-Log ""  
    Write-Log " 5 - REQUIREMENTS:"
    Write-Log "     - Architecture: Unnecessary unless you know the app is specific to x86 or x64. WinGet apps will handle this automatically."
    Write-Log "     - Minimum operating system: Minimum available version unless you know otherwise."
    Write-Log ""
    Pause   
    Write-Log ""
    Write-Log " 6 - DETECTION:"
    Write-Log "     - Rules format: Use a custom detection script"
    Write-Log "     - Script File: Upload this script:"
    Write-LogBlock "`n$DetectAppScript`n"
    Write-Log "     - Run script as 32-bit process on 64-bit clients: No"
    Write-Log "     - Enforce script signature check: No"
    Write-Log ""
    Pause   
    Write-Log ""
    Write-Log " 7 - DEPENDENCIES: None"
    Write-Log ""
    Pause   
    Write-Log ""
    Write-Log " 8 - SUPERSEDENCE: None"
    Write-Log ""
    Pause   
    Write-Log ""
    Write-Log " 9 - ASSIGNMENTS: Assign to the required groups/devices for your organization."
    Write-Log ""
    Pause
    Write-Log ""
    Write-Log "Application deployment setup is complete! Please verify functionality on a test device. The application will both be available from the Company Portal for the assigned devices AND from the local Application Installer function in this script." "SUCCESS"
    Write-Log ""    
    Pause


}

# PD-SIGCHECK-BEGIN
# Checks who signed a downloaded program before it is started. This block is the same in every script that
# has it; Tests\InstallerSignature.Tests.ps1 checks that.

Function Get-PDSubjectValue {

    # Returns the values of one attribute (such as CN or O) of a certificate subject, as Windows writes it:
    #   CN=Some Name, OU=Unit, O="Example, Inc.", C=US
    # Parts are separated by a comma, or by a plus sign when they belong together. A value that holds one of
    # those characters is in double quotes, and a double quote inside it is written twice. A backslash is an
    # ordinary character. Returns nothing for a subject that is not written this way from start to end.

    Param([AllowNull()][string]$Subject, [string]$Attribute)

    if ([string]::IsNullOrEmpty($Subject)) { return }
    $parts = [regex]::Match($Subject, '\A(?:(?<name>(?>[^=,+;"]+))=(?<value>(?>\s*"(?:[^"]|"")*"\s*|[^=,+;"]*))(?:[,+;]|\z))+\z')
    if (-not $parts.Success) { return }
    for ($i = 0; $i -lt $parts.Groups['name'].Captures.Count; $i++) {
        if ($parts.Groups['name'].Captures[$i].Value.Trim() -ne $Attribute) { continue }
        $text = $parts.Groups['value'].Captures[$i].Value.Trim()
        if ($text.StartsWith('"')) { $text = $text.Substring(1, $text.Length - 2).Replace('""', '"') }
        $text
    }
}

Function Test-PDInstallerSignature {

    # Checks the Authenticode signature of the file at $Path. The expected signer is given as the exact name
    # (CN) or the exact organization (O) of the signer certificate. Never throws, never changes the file.
    # Returns Status, Signer, Message (a sentence for the log) and Result, which is one of:
    #   Trusted     the signature is valid and the signer is the expected one
    #   Rejected    the file is not signed, was changed after it was signed, has no signer certificate (an error
    #               page saved as an .exe, for example), or is missing or unreadable
    #   Unverified  there is a signer certificate, but it is another signer or Windows could not confirm the
    #               signature (for example because the root certificate is not on the device)
    # Only Trusted means that the file is what was expected. The caller decides what to do about Unverified.

    Param([AllowNull()][string]$Path, [string]$SignerName = '', [string]$SignerOrganization = '')

    $result = 'Rejected'
    $status = 'NotChecked'
    $reason = ''
    $signer = 'none'

    try {
        if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf -ErrorAction Stop)) { throw 'The file was not found.' }

        $certificate = $null
        $signature = $null
        try {
            try {
                $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
            } catch [System.Management.Automation.CommandNotFoundException] {
                # Windows PowerShell started from PowerShell 7 can find the wrong copy of the module, which it
                # cannot load. Load its own copy.
                Import-Module (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1') -ErrorAction Stop
                $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
            }
            if ($null -eq $signature) { throw 'The signature check returned nothing.' }
            $status = [string]$signature.Status
            $reason = [string]$signature.StatusMessage
            $certificate = $signature.SignerCertificate
        } catch {
            # Windows could not do the check. Only find out if the file has a signer certificate at all.
            $status = 'NotChecked'
            $reason = $_.Exception.Message
            $fullPath = (Get-Item -LiteralPath $Path -Force -ErrorAction Stop).FullName
            try { $certificate = [System.Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($fullPath) } catch { $certificate = $null }
        }

        if ($null -ne $certificate) {
            $names = @()
            $organizations = @()
            try {
                $signer = [string]$certificate.Subject
                $names = @(Get-PDSubjectValue -Subject $signer -Attribute 'CN')
                $organizations = @(Get-PDSubjectValue -Subject $signer -Attribute 'O')
            } catch {
                $signer = 'the name could not be read'
            }

            # Compared character by character: -eq and -ceq skip characters that cannot be seen
            $isExpected = ($SignerName -ne '') -or ($SignerOrganization -ne '')
            if (($SignerName -ne '') -and -not (($names.Count -eq 1) -and [string]::Equals($names[0], $SignerName, [System.StringComparison]::Ordinal))) { $isExpected = $false }
            if (($SignerOrganization -ne '') -and -not (($organizations.Count -eq 1) -and [string]::Equals($organizations[0], $SignerOrganization, [System.StringComparison]::Ordinal))) { $isExpected = $false }

            if (@('NotSigned', 'HashMismatch') -contains $status) {
                $result = 'Rejected'
            } elseif (($status -eq 'Valid') -and $isExpected) {
                $result = 'Trusted'
            } else {
                $result = 'Unverified'
                if ($status -eq 'Valid') { $reason = 'The signature is valid, but this is not the expected signer.' }
            }
        }
    } catch {
        $result = 'Rejected'
        $reason = $_.Exception.Message
    }

    # The signer and the reason can hold text from the file: one line, no invisible characters, limited length
    $shown = @($signer, $reason) | ForEach-Object {
        $text = ([string]$_ -replace '[\p{C}\p{Z}]+', ' ').Trim()
        if ($text.Length -gt 300) { $text = $text.Substring(0, 300) + '...' }
        $text
    }
    $expected = @()
    if ($SignerName -ne '') { $expected += "CN=$SignerName" }
    if ($SignerOrganization -ne '') { $expected += "O=$SignerOrganization" }
    $message = "Signature status: $status. Signer: $($shown[0])."
    if ($result -ne 'Trusted') { $message += " Expected signer: $($expected -join ', '). $($shown[1])" }

    return [pscustomobject]@{
        Result  = $result
        Status  = $status
        Signer  = $shown[0]
        Message = $message.Trim()
    }
}
# PD-SIGCHECK-END

Function Make-InTuneWin {

    param(
        [Parameter(Mandatory = $true)]
        [string]$SourceFile,   # Path to your installer/script (exe, msi, ps1, etc.)

        [string]$IntuneToolsDir = "$WorkingDirectory\Temp\Tools",
        [string]$TempRoot       = "$WorkingDirectory\Temp\IntuneWin_Source\$(Get-Date -Format 'yyyyMMdd_HHmmss')",
        [string]$OutputFolder   = "$WorkingDirectory\Temp\IntuneWin_Output\$(Get-Date -Format 'yyyyMMdd_HHmmss')"
    )

    $ErrorActionPreference = 'Stop'

    # Ensure the existence of the Intune Win32 Content Prep Tool

        # Where we'll store IntuneWinAppUtil.exe
        $IntuneWinAppUtil = Join-Path $IntuneToolsDir "IntuneWinAppUtil.exe"

        # URL for the Intune Win32 Content Prep Tool (from Microsoft download center)
        $IntuneWinAppUtilUrl = "https://github.com/microsoft/Microsoft-Win32-Content-Prep-Tool/raw/master/IntuneWinAppUtil.exe"

        # Ensure tools directory exists
        if (-not (Test-Path $IntuneToolsDir)) {
            New-Item -Path $IntuneToolsDir -ItemType Directory -Force | Out-Null
        }

        # Download IntuneWinAppUtil.exe if missing
        if (-not (Test-Path $IntuneWinAppUtil)) {
            Write-Log "Downloading IntuneWinAppUtil.exe..." "INFO2"
            Invoke-WebRequest -Uri $IntuneWinAppUtilUrl -OutFile $IntuneWinAppUtil
            Write-Log "Downloaded IntuneWinAppUtil.exe to $IntuneWinAppUtil" "INFO2"
        }

        # Resolve and split the source file
        $sourceFileFull = (Resolve-Path $SourceFile).Path
        $sourceFileName = Split-Path $sourceFileFull -Leaf
        $packageName    = [IO.Path]::GetFileNameWithoutExtension($sourceFileName)

        # Create unique temp source dir
        $timeStamp = Get-Date -Format 'yyyyMMdd_HHmmss'
        $workingDir = Join-Path $TempRoot "${packageName}_$timeStamp"

        New-Item -Path $workingDir -ItemType Directory -Force | Out-Null
        New-Item -Path $OutputFolder -ItemType Directory -Force | Out-Null

        # Copy target file into temp dir
        Copy-Item -Path $sourceFileFull -Destination $workingDir -Force
        #Write-Log "Source copied to: $workingDir"

        # Only start the tool if it is signed by Microsoft and unchanged. Checked before every use, because the
        # file stays in the tools folder. It is not deleted here: it may have been put there on purpose.
        $SignatureCheck = Test-PDInstallerSignature -Path $IntuneWinAppUtil -SignerOrganization 'Microsoft Corporation'
        if ($SignatureCheck.Result -ne 'Trusted') {
            Write-Log "IntuneWinAppUtil.exe is not a valid file signed by Microsoft Corporation, so it was not started and no package was created." "ERROR"
            Write-Log "File: $IntuneWinAppUtil" "ERROR"
            Write-Log $SignatureCheck.Message "ERROR"
            Write-Log "Delete or move that file, then run this again: a new copy is downloaded from $IntuneWinAppUtilUrl" "ERROR"
            Throw "Intune package creation failed: IntuneWinAppUtil.exe did not pass the signature check."
        }

        # Run Intune Win32 Content Prep Tool
        & $IntuneWinAppUtil `
            -c $workingDir `
            -s $sourceFileName `
            -o $OutputFolder `
            -q | Out-Null

        # Show the resulting .intunewin file
        # $intuneWin = Get-ChildItem -Path $OutputFolder -Filter '*.intunewin' -Recurse |
        #             Sort-Object LastWriteTime -Descending |
        #             Select-Object -First 1
        
        $intunewin = Get-ChildItem -path $outputfolder | Where-Object { $_.Extension -eq ".intunewin" }
        #$intunewin = Get-ChildItem -path $outputfolder | Where-Object { $_ -like "*.intunewin" }

        $Global:intunewin = $intunewin.name
        $Global:intunewinpath = "$outputfolder\$intunewin"
        # "intunewin file name: "

        # $intunewin


        if ($intuneWin) {
            #Write-Log "Created Intune package: $intuneWin"
            #return $intuneWin.FullName
        } else {
            Write-Log "No .intunewin file found in $OutputFolder." "ERROR"
            Throw "Intune package creation failed."
        }



    #Return $intuneWin

}

# DONE AND TESTED 1/14/26
Function Printer--Install-Local{
    Param(

        $PrinterName=$null

    )

    Write-Log "To begin we will access the PrinterData.json file stored in Azure Blob Storage to show you the available printers."
    Write-Log ""

    $PrinterName = Select-PrinterFromJSON -PrinterName $PrinterName -DialogueSelection "A"

    if ($PrinterName -eq $null -or $PrinterName -eq "") {
        Write-Log "No printer selected. Printer will not be installed." "WARNING"
        Return
    }

    # Pause

    # Call the Install-Printer-IP script with the obtained values
    Write-Log "" "INFO2"
    Write-Log "Next we will attempt to install the selected printer ($GLobal:PrinterName) using the install script."
    Write-Log ""
    # Pause

    & $InstallPrinterIP_ScriptPath -PrinterName $Global:PrinterName -WorkingDirectory $WorkingDirectory
    
    
    Write-Log "" 
    if($LASTEXITCODE -ne 0){
        Write-Log "Install-Printer-IP script failed with exit code: $LASTEXITCODE" "ERROR"
        Exit $LASTEXITCODE
    } else {
        Write-Log "Printer '$Global:PrinterName' installed successfully!" "SUCCESS"
    }   

}   

# DONE AND TESTED 1/14/26
Function Printer--Uninstall-Local{

    # Write-Log "Uninstalling a local printer function is still being developed." "ERROR"
    # Exit 1

    # List the installed printers
    $PrinterList = Get-Printer | Select-Object -ExpandProperty Name | Sort-Object
    $Counter = 1
    $HashTable = @{}

    Write-Log "Here are the installed printers on this machine:"
    Write-Log ""

    foreach ($printer in $PrinterList) {

            Write-Log "$Counter - $printer"

            $HashTable.Add($Counter,$printer)

            $Counter++

    }
    Write-Log ""
    $Exit = "n"
    While ($Exit -ne "y") {

            
        Write-Log "Please enter the number of the printer you wish to uninstall from the above list:" "WARNING"

        [int]$PrinterNumToFind = Read-Host "Please enter a number between 1 and $($COUNTER - 1)"


        While ( [int]$PrinterNumToFind -lt 1 -or [int]$PrinterNumToFind -ge $COUNTER ) {

                    Write-Log "Invalid choice. Please select a valid number from the list above." "WARNING"
                    $PrinterNumToFind = Read-Host "Please enter a number between 1 and $($COUNTER - 1)"
        }

        # $PrinterName = $HashTable[$PrinterNumToFind]

        [string]$PrinterNameToFind = $HashTable[[int]$PrinterNumToFind]

        $PrinterName = $PrinterNameToFind
        Write-Log ""
        Write-Log "You have selected to uninstall the printer: $PrinterName"
        Write-Log ""
        Write-Log "Is this acceptable?" "WARNING"
        $Exit = Read-Host "y/n"
        Write-Log ""

    }


    # Select a printer to uninstall
    # Write-Log "Please enter the name of the printer you wish to uninstall from the above list:" "WARNING"
    # $PrinterName = Read-Host "Printer Name"
    # While ([string]::IsNullOrWhiteSpace($PrinterName)) {
    #     Write-Log "No printer name provided. Please enter a printer name from the list above:" "ERROR"
    #     $PrinterName = Read-Host "Printer Name"
    # }

    # Call the uninstall script with the selected printer
    Try{
        & $UninstallPrinter_ScriptPath -PrinterName $PrinterName -WorkingDirectory $WorkingDirectory
    } catch {
        Write-Log "An error occurred while attempting to uninstall the printer: $_" "ERROR"
        Exit 1
    }

    if ($LASTEXITCODE -ne 0) {
        Write-Log "Uninstall-Printer script failed with exit code: $LASTEXITCODE" "ERROR"
        Exit $LASTEXITCODE
    } else {
        Write-Log "Printer '$PrinterName' uninstalled successfully!" "SUCCESS"
    }

    Pause
}

# DONE AND TESTED 1/14/26
Function WindowsApp--Uninstall-Local{

    # UNFINISHED
    Function JSON-zz-search-and-uninstall{

        Write-Log "To begin we will access the ApplicationData.json files, both public (local repo) and private (Azure Blob) to show you the available documented applications."
        Write-Log ""

        $TargetApp = Select-ApplicationFromJSON -DialogueSelection "C"

        if ($TargetApp -eq $null) {
            Write-Log "No application selected. Exiting." "ERROR"
            Exit 1
        } else {
            Write-Log "Valid application selected for uninstallation: $TargetApp"
        }

        # Determine if sufficient info is present from the JSON to generate uninstall command
        if ($UninstallType -eq "" -or $UninstallType -eq $null) {

            if ($installMethod -eq "WinGet") {

                $UninstallType = "WinGet"

            } else {

                Write-Log "The application '$TargetApp' does not have sufficient information for the UninstallType var in the JSON to auto-generate uninstall command." "WARNING"
                Write-Log "Please update your JSON with uninstall data and then run this script again" "WARNING"
                
                Exit 1
            }

        }

        # Format optional params to avoid issues with empty strings
        if ($Version -eq "" -or $Version -eq $null) {
            $Version = $null
        }

        if ($WinGetID -eq "" -or $WinGetID -eq $null) {
            $WinGetID = $null
        }

        if ($DisplayName -eq "" -or $DisplayName -eq $null) {
            $DisplayName = $null
        }
    
        & $UninstallApp_ScriptPath -AppName $TargetApp -UninstallType $UninstallType -WorkingDirectory $WorkingDirectory -Version $Version -WinGetID $WinGetID -UninstallString_DisplayName $DisplayName

        if ($LASTEXITCODE -ne 0) {
            Write-Log "Uninstall app script failed with exit code: $LASTEXITCODE" "ERROR"
            Exit 1
        } else {
            Write-Log "Application '$TargetApp' uninstalled successfully!" "SUCCESS"
            Exit 0
        }

    }

    # UNFINISHED
    Function Winget-zz-search-and-uninstall{

        # Install winget if not present

        $WinGet = & $InstallWinGet_ScriptPath
        
        # Winget Search

        $outFile = Join-Path $env:TEMP 'winget-export.json'

        & $winget export -o $outFile --include-versions *> $null

        $data = Get-Content $outFile -Raw | ConvertFrom-Json

        $result =$data.Sources | `
        ForEach-Object { $_.Packages } | `
        Select-Object PackageIdentifier, Version | `
        Sort-Object PackageIdentifier | `
        Format-Table -AutoSize

        $Result = $result | Out-String
        Write-Log "Local applications found with winget:"
        # ForEach ($line in $Result) {

        #     Write-Log $line

        # }

        $Counter = 1
        $HashTable = @{}

        ForEach ($app in $Result) {
            
            Write-Log "$Counter - $($result.PackageIdentifier.packages.packageidentifier)"

            $HashTable.Add($Counter, $($result.PackageIdentifier.packages.packageidentifier))

            $Counter++

        }

        # Ask for user input of EXACT winget ID

        # $WingetID = Read-Host "Enter the exact Winget Package Identifier of the application you wish to uninstall:"

        # # Search again to confirm presence with exact ID

        # if ( -not ($data.Sources.Packages | Where-Object { $_.PackageIdentifier -eq $WingetID }) ) {

        #     Write-Log "The specified Winget Package Identifier '$WingetID' was not found among the installed applications." "ERROR"
        #     Exit 1

        # } else {

        #     Write-Log "The specified Winget Package Identifier '$WingetID' was confirmed to be valid. Proceeding with uninstallation."

        # }



        $Exit = "n"

        While ($Exit -ne "y") {

            Write-Log ""
            $TargetAppNum = Read-Host "Please enter the # of the application you wish to uninstall from the above list:"

            While ($TargetAppNum -lt 1 -or $TargetAppNum -ge $COUNTER) {

                Write-Log "Invalid choice. Please select a valid number from the list above." "WARNING"
                $TargetAppNum = Read-Host "Enter the number of the app you wish to uninstall"

            }

            $TargetApp = $HashTable[[int]$TargetAppNum]

            Write-log "You selected to uninstall app: $TargetApp using method: CIM Win32_Product"
            Read-Host "Is this acceptable? (y/n)"
            if ($exit -eq "y") { break }
            

        }


        # Uninstall with winget uninstall

        & $UninstallApp_ScriptPath -AppName $TargetApp -UninstallType "WinGet" -WorkingDirectory $WorkingDirectory -WinGetID $TargetApp


        if ($LASTEXITCODE -ne 0) {
            Write-Log "Uninstall app script failed with exit code: $LASTEXITCODE" "ERROR"
            Exit 1
        } else {
            Write-Log "Application '$WingetID' uninstalled successfully!" "SUCCESS"
            Exit 0  
        }

    }

    # TESTED AND WORKING!
    Function CIM--search-and-uninstall{

        $Result = Get-CimInstance -ClassName Win32_Product | Select-Object Name

        Write-Log ""
        Write-Log "Local applications found via CIM Win32_Product:"
        Write-Log ""

        $UninstallMethod = "Remove-App-CIM"
        $HashTable = @{}
        $Counter = 1
        ForEach ($app in $Result) {
            #Write-Log "$($app.Name)"
            Write-Log "$Counter - $($App.name)"

            $HashTable.Add($Counter, $($App.name))

            $Counter++
        }

        $Exit = "n"

        While ($Exit -ne "y") {

            Write-Log ""
            Write-Log "Please enter the # of the application you wish to uninstall from the above list:" "WARNING"
            $numTodisplay = $COUNTER - 1
            [int]$TargetAppNum = Read-Host "Please enter a # between 1 and $numTodisplay "

            While ($TargetAppNum -lt 1 -or $TargetAppNum -ge $COUNTER) {

                Write-Log "Invalid choice. Please select a valid number from the list above." "WARNING"
                [int]$TargetAppNum = Read-Host "Please enter a # between 1 and $numTodisplay "

            }

            $TargetApp = $HashTable.$TargetAppNum

            Write-Log "You selected to uninstall app: $TargetApp using method: CIM Win32_Product | Is this acceptable?" "WARNING"
            $exit = Read-Host "(y/n)" 

            if ($exit -eq "y") { break }
            
        }


        
        Write-Log ""
        Write-Log "You selected to uninstall app: $TargetApp using method: $UninstallMethod"
        Write-Log ""



        Write-Log "Final selected app to uninstall: $TargetApp"

        & $UninstallApp_ScriptPath -AppName $TargetApp -UninstallType "Remove-App-CIM" -WorkingDirectory $WorkingDirectory -SkipWinGet $True

        if ($LASTEXITCODE -ne 0) {
            Write-Log "Uninstall app script failed with exit code: $LASTEXITCODE" "ERROR"
            Exit 1
        } else {
            Write-Log "Application '$TargetApp' uninstalled successfully!" "SUCCESS"
            Exit 0  
        }

    }

    # TESTED AND WORKING!
    Function Registry--search-and-uninstall{

        $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
        )

        $Result0 = Get-ItemProperty $paths |`
        Where-Object DisplayName |`
        Select-Object DisplayName, DisplayVersion, PSChildName |`
        Sort-Object DisplayName



        Write-Log "Please select an app to uninstall based on the above list:"
        Write-Log ""
        $Counter = 1
        $HashTable = @{}

        ForEach ($app in $Result0) {
            
            Write-Log "$Counter - $($app.DisplayName)"

            $HashTable.Add($Counter, $app.DisplayName)

            $Counter++

        }


        # Write-Log ""
        # [int]$Selection = Read-Host "Enter the # of the app you wish to uninstall"

        # $HashTable

        # While ($Selection -lt 1 -or $Selection -ge $COUNTER) {

        # #$HashTable.$Selection

        #     Write-Log "Invalid choice. Please select a valid number from the list above." "WARNING"
        #     $Selection = Read-Host "Enter the number of the app you wish to uninstall"

        # }




        $Exit = "n"

        

        While ($Exit -ne "y") {

            [int]$TargetAppNum = 0
            Write-Log ""
            [int]$TargetAppNum = Read-Host "Please enter the # of the application you wish to uninstall from the above list"

            While ($TargetAppNum -lt 1 -or $TargetAppNum -ge $COUNTER) {

                Write-Log "Invalid choice. Please select a valid number from the list above." "WARNING"
                [int]$TargetAppNum = Read-Host "Enter the number of the app you wish to uninstall"

            }

            $TargetApp = $HashTable[[int]$TargetAppNum]

            Write-log "You selected to uninstall app: $TargetApp. We will attempt to hit it with every uninstall method available." "WARNING"
            $exit =Read-Host "Is this acceptable? (y/n)"
            if ($exit -eq "y") { break }
            

        }




        Write-Log ""
        Write-log "You selected to uninstall app: $TargetApp. "

        # NOTE/TODO: there is a flaw here; sometimes there are duplicate DisplayNames. In the future we may want to list the found apps with indexes or other identifiers and have the user select one.
        <#

            Example of duplicates from my test machine:

            DisplayName                                                     DisplayVersion   PSChildName                           
            -----------                                                     --------------   -----------                           
            Flameshot                                                       13.3.0           {8FA03992-037E-4A23-B8A8-AF2768116FBC}
            Git                                                             2.51.2           Git_is1                               
            Google Chrome                                                   143.0.7499.41    {AFEF3E4D-0F28-305F-94EA-B5F732F974C2}
            Microsoft .NET Host - 8.0.15 (arm64)                            64.60.31149      {45BFB9A6-1426-467E-9F8E-93D5E9E63883}
            Microsoft .NET Host FX Resolver - 8.0.15 (arm64)                64.60.31149      {1658430D-653D-43AF-8FD2-5C283EEDF162}
            Microsoft .NET Runtime - 8.0.15 (arm64)                         64.60.31149      {77ACC55A-6671-48E3-9A3D-21E79B6627EF}
            Microsoft 365 Apps for enterprise - en-us                       16.0.19328.20266 O365ProPlusRetail - en-us             
            Microsoft Edge                                                  143.0.3650.96    Microsoft Edge                        
            Microsoft Edge WebView2 Runtime                                 143.0.3650.96    Microsoft EdgeWebView                 
            Microsoft Visual C++ 2022 Arm64 Runtime - 14.44.35211           14.44.35211      {88A3EF6C-D7E4-4707-B3F5-E530B3AD6081}
            Microsoft Visual C++ 2022 Redistributable (Arm64) - 14.44.35211 14.44.35211.0    {a87e42cd-475d-4f15-8848-e0d60c63c02f}
            Microsoft Windows Desktop Runtime - 8.0.15 (arm64)              8.0.15.34718     {754291a4-39ad-4334-b288-97b2515eca65}
            Microsoft Windows Desktop Runtime - 8.0.15 (arm64)              64.60.31203      {CD4994D0-62B1-46E9-BC33-61FAD70FFA57}
            Office 16 Click-to-Run Extensibility Component                  16.0.19328.20106 {90160000-008C-0000-1000-0000000FF1CE}
            Office 16 Click-to-Run Licensing Component                      16.0.19029.20244 {90160000-007E-0000-1000-0000000FF1CE}
            OpenSSL 3.5.1 for ARM (64-bit)                                  3.5.1            {44B11A22-49CB-4C70-9350-DAA6181BC86A}
            Parallels Tools                                                 26.1.2.57293     {4254F5B9-8150-4F44-AD56-A356893E9C80}
        
        #>

        & $UninstallApp_ScriptPath -AppName $TargetApp -UninstallType "All" -WorkingDirectory $WorkingDirectory -UninstallString_DisplayName $DisplayName -SkipWinGet $True
        
        if ($LASTEXITCODE -ne 0) {
            Write-Log "Uninstall app script failed with exit code: $LASTEXITCODE" "ERROR"
            Exit 1
        } else {
            Write-Log "Application '$TargetApp' uninstalled successfully!" "SUCCESS"
            Exit 0  
        }

    }

    # UNFINISHED
    Function Adobe-zz-search-and-uninstall{

        Write-Log "Adobe application uninstallation is not yet implemented." "ERROR"
        Exit 1

    }

    # TESTED AND WORKING!
    Function AppPackage--search-and-uninstall{

        $Result1 = Get-AppxPackage -AllUsers | Select-Object Name, PackageFullName
        # $Result2 = Get-AppPackage -AllUsers | Select-Object Name, PackageFullName
        $Result3 = Get-AppxProvisionedPackage -Online | Select-Object DisplayName, PackageName
        # $Result4 = Get-AppProvisionedPackage -Online | Select-Object PackageName, PackageFullName

        Write-Log ""
        Write-Log "AppxPackage: Local App Packages found via Get-AppxPackage (all users):"
        Write-Log ""

        ForEach ($app in $Result1) {
            Write-Log "Name: $($app.Name) | PackageFullName: $($app.PackageFullName)" "INFO2"
        }

        # Write-Log ""
        # Write-Log "AppPackage: Local App Packages found via Get-AppPackage (all users):"
        # Write-Log ""

        # ForEach ($app in $Result2) {
        #     Write-Log "Name: $($app.Name) | PackageFullName: $($app.PackageFullName)" "INFO2"
        # }
        

        Write-Log ""
        Write-Log "AppxProvisionedPackage: Local App Packages found via Get-AppxProvisionedPackage (online):"
        Write-Log ""

        ForEach ($app in $Result3) {
            Write-Log "DisplayName: $($app.DisplayName) | PackageName: $($app.PackageName)" "INFO2"
        }
        

        # Write-Log ""
        # Write-Log "AppProvisionedPackage: Local App Packages found via Get-AppProvisionedPackage (online):"
        # Write-Log ""

        # ForEach ($app in $Result4) {
        #     Write-Log "PackageName: $($app.PackageName) | PackageFullName: $($app.PackageFullName)" "INFO2"
        # }
        

        Write-Log ""
        Clear
        Write-Log "Available AppPackage uninstall methods:"

        Write-Log " 1 - AppxPackage - Apps CURRENTLY INSTALLED on this machine (regardless of user)"

        Write-Log " 2 - AppxProvisionedPackage - Apps that WILL BE INSTALLED for new users"


        Write-Log ""

        Write-Log "Enter the uninstall method number of your choice:" "WARNING"

        $Method = Read-Host "Enter a #"

        Write-Log ""

        While( $Method -lt 1 -or $Method -gt 2){

            Write-Log "Invalid choice. Please select a valid method." "WARNING"
            $Method = Read-Host "Enter the uninstall method number of your choice from the options above"

        }
        Write-Log ""

        Write-Log "Please select an app to uninstall based on this list:" 
        Write-Log ""



        if( $Method -eq 1){

            Write-Log "AppxPackage has been selected."
            $UninstallMethod = "Remove-AppxPackage"
            Write-Log ""
            Write-Log "Here are the available AppxPackages to uninstall:"
            Write-Log ""

            $Counter = 1
            $HashTable = @{}
            ForEach ($app in $Result1) {
                
                #Write-host "$Counter | $($app.DisplayName)"

                Write-Log "$Counter - $($app.Name)"

                $HashTable.Add($Counter, $app.Name)

                $Counter++
            }

        } elseif( $Method -eq 2 ){

            Write-Log "AppxProvisionedPackage has been selected."
            $UninstallMethod = "Remove-AppxPackage"
            Write-Log ""
            Write-Log "Here are the available AppxProvisionedPackages to uninstall:"
            Write-Log ""

            $Counter = 1
            $HashTable = @{}
            ForEach ($app in $Result3) {
                
                #Write-host "$Counter | $($app.DisplayName)"

                Write-Log "$Counter - $($app.DisplayName)"

                $HashTable.Add($Counter, $app.DisplayName)

                $Counter++

            }

        }

        
        # if( $Method -eq 1){

        #     $UninstallMethod = "Remove-AppxPackage"

        #     $Result0 = $Result1

        # } elseif( $Method -eq 2 ){

        #     $UninstallMethod = "Remove-AppPackage"

        #     $Result0 = $Result2

        # } elseif( $Method -eq 3 ){

        #     $UninstallMethod = "Remove-AppxPackage"

        #     $Result0 = $Result3

        # } elseif( $Method -eq 4 ){

        #     $UninstallMethod = "Remove-AppPackage"

        #     $Result0 = $Result4

        # }


        # $Counter = 1
        # $HashTable = @{}
        # ForEach ($app in $Result0) {
            
        #     #Write-host "$Counter | $($app.DisplayName)"

        #     Write-Log "$Counter - $($app.Name)"

        #     $HashTable.Add($Counter, $app.Name)

        #     $Counter++
        # }

        # $HashTable = $HashTable.GetEnumerator() | Sort-Object -Property:Name

        # ForEach ($item in $HashTable) {

        #     Write-Log "$($item.Name) | $($item.Value)"

        # }




        # Write-Log ""
        # $Selection = Read-Host "Enter the number of the app you wish to uninstall"

        # While( -not $HashTable.ContainsKey([int]$Selection) ){

        #     Write-Log "Invalid choice. Please select a valid number from the list above." "WARNING"
        #     $Selection = Read-Host "Enter the number of the app you wish to uninstall"

        # }

        # Write-Host "HERE IS THE HASH TABLE:"
        # $HashTable


        $Exit = "n"

        While ($Exit -ne "y") {

            Write-Log ""
            Write-Log "Please enter the # of the application you wish to uninstall from the above list:" "WARNING"
            $numTodisplay = $COUNTER - 1
            [int]$TargetAppNum = Read-Host "Please enter a # between 1 and $numTodisplay "

            While ($TargetAppNum -lt 1 -or $TargetAppNum -ge $COUNTER) {

                Write-Log "Invalid choice. Please select a valid number from the list above." "WARNING"
                [int]$TargetAppNum = Read-Host "Please enter a # between 1 and $numTodisplay "

            }

            $TargetApp = $HashTable.$TargetAppNum

            Write-Log "You selected to uninstall app: $TargetApp using method: $UninstallMethod | Is this acceptable?" "WARNING"
            $exit = Read-Host "(y/n)" 

            if ($exit -eq "y") { break }
            
        }




        
        Write-Log ""
        Write-Log "You selected to uninstall app: $TargetApp using method: $UninstallMethod"
        Write-Log ""

        & $UninstallApp_ScriptPath -AppName $TargetApp -UninstallType $UninstallMethod -WorkingDirectory $WorkingDirectory -SkipWinGet $True

        if ($LASTEXITCODE -ne 0) {
            Write-Log "Uninstall app script failed with exit code: $LASTEXITCODE" "ERROR"
            Exit 1
        } else {
            Write-Log "Application '$TargetApp' uninstalled successfully!" "SUCCESS"
            Exit 0  
        }

    }



    # Suggest using Control panel of open it for them?

    # NOTE: This is actually pretty complex and needs to be thought through well. Perhaps we should develop this out after re-architecting the Uninstall infrastructure.

    # Do you want to uninstall an application from the JSON, winget search -> uninstall, or CIM search -> uninstall?

    Write-Log "These are the uninstall functions currently available through this script:"
    Write-Log ""

    $methods = Get-Command -CommandType Function -Name "*--search-and-uninstall" | Select-Object -ExpandProperty Name

    $AvailableFunctions = @{}

    #Write-Log "Available Functions:" "INFO"
    $COUNTER = 1
    $methods | ForEach-Object { 
        
        Write-Log "$Counter - $_" "INFO"
        $AvailableFunctions.add($Counter,$_)
        $Counter++ 

    }

    Write-Log "================================="
    Write-Log ""

    
    # Write-Log "NOTE: If you are not sure where to begin, start with JSON--search-and-uninstall." "WARNING"
    # Write-Log "NOTE: For All Adobe CC apps, please use Adobe--search-and-uninstall." "WARNING"
    Write-Log "NOTE THE FOLLOWING:"
    Write-Log " - Each of these may offer exclusive applications not found in the others."
    Write-Log " - For most general use cases, try Registry--search-and-uninstall."
    Write-Log " - For the largest selection of apps, try AppPackage--search-and-uninstall."
    Write-Log ""
    Write-Log "Enter the # of your desired uninstall function:" "WARNING"
    [int]$SelectedFunctionNumber = Read-Host "Please enter a #"


    While ($SelectedFunctionNumber -lt 1 -or $SelectedFunctionNumber -ge $COUNTER) {
        Write-Log "No function selected. Please enter a function number from the list above:" "ERROR"
        [int]$SelectedFunctionNumber = Read-Host "Please enter a #"
    }


    $SelectedFunction2 = $AvailableFunctions[$SelectedFunctionNumber]
    Write-Log ""
    Write-Log "You have selected: $SelectedFunction2"
    Write-Log ""
    Write-Log "================================="
    Write-Log ""
    & $SelectedFunction2
    Write-Log "================================="
    Write-Log ""
    Write-Log "SCRIPT: $LocalFileName | END | Function $SelectedFunction2 complete" "SUCCESS"


}

# DONE AND TESTED 1/14/26
Function WindowsApp--Install-Local{

    param(

        $ApplicationName=$null

    )


    if ($ApplicationName -ne $null -or $ApplicationName -ne ""){

        Write-Log "Application name provided as parameter: $ApplicationName" "INFO2"

        $TargetApp = Select-ApplicationFromJSON -AppNameToFind $ApplicationName


    }else{

        Write-Log "To begin we will access the ApplicationData.json files, both public (local repo) and private (Azure Blob) to show you the available applications."
        Write-Log ""

        Pause


        $TargetApp = Select-ApplicationFromJSON
    }

    if ($TargetApp -eq $null) {
        Write-Log "No application selected. Exiting." "ERROR"
        Exit 1
    } else {
        $AppNameToFind = $TargetApp
        Write-Log "Valid application selected for installation: $AppNameToFind"
    }
    
    Write-Log "Installation of requested application will now commence..."
    Write-Log "" 

    #Pause

    & $JSONAppInstaller_ScriptPath -TargetAppName $AppNameToFind

    Write-Log "" 

    if($LASTEXITCODE -ne 0){
        Write-Log "Install app script failed with exit code: $LASTEXITCODE" "ERROR"
        Exit $LASTEXITCODE
    } else {
        Write-Log "Application '$AppNameToFind' installed successfully!" "SUCCESS"
    }   




}

# Org registry keys decision for the Intune app wizard (build plan org-keys-retry section 4.5).
# Neither name contains "--", so neither becomes a menu item.
Function Get-PDAppPrereqCatalogInfo {
    param(
        [AllowNull()][object]$PreRequisites,
        [AllowNull()][object[]]$PublicApps,
        [AllowNull()][object[]]$PrivateApps
    )

    # One entry per prerequisite: Name, Source (Public / Private / NotFound), InstallMethod.
    # Public first, then private: the installer's own lookup order (a public entry shadows a private one).
    # Split on ',' and trimmed, one level deep, exactly like General_JSON-App_Installer.ps1.
    $Info = @()
    foreach ($RawPrereqs in @($PreRequisites)) {
        foreach ($Part in ([string]$RawPrereqs -split ',')) {
            $Name = $Part.Trim()
            if ([string]::IsNullOrWhiteSpace($Name) -or $Name -eq 'N/A') { continue }

            $Source = 'Public'
            $Entry = @($PublicApps | Where-Object { $null -ne $_ -and $_.ApplicationName -eq $Name }) | Select-Object -First 1
            if ($null -eq $Entry) {
                $Source = 'Private'
                $Entry = @($PrivateApps | Where-Object { $null -ne $_ -and $_.ApplicationName -eq $Name }) | Select-Object -First 1
            }
            if ($null -eq $Entry) { $Source = 'NotFound' }

            $Info += [pscustomobject]@{
                Name          = $Name
                Source        = $Source
                InstallMethod = $(if ($null -ne $Entry) { [string]$Entry.InstallMethod } else { '' })
            }
        }
    }

    return $Info
}

Function Get-PDAppOrgKeysDecision {
    param(
        [AllowNull()][string]$CatalogSource,
        [AllowNull()][string]$InstallMethod,
        [AllowNull()][object[]]$PrereqCatalogInfo
    )

    # Required when ANY is true: the app is in the private catalog; it uses a Blob install method; a
    # prerequisite is in the private catalog (or not in the public one, which sends the installer to the
    # private catalog) or uses a Blob install method. Anything unknown counts as required.
    $BlobMethods = @('MSI-Private-AzureBlob', 'EXE-Private-AzureBlob')
    $Reasons = @()

    if ($CatalogSource -eq 'Private') {
        $Reasons += 'app is in the private catalog'
    } elseif ($CatalogSource -ne 'Public') {
        $Reasons += 'app catalog source unknown'
    }

    if ($BlobMethods -contains $InstallMethod) {
        $Reasons += "InstallMethod is $InstallMethod"
    }

    foreach ($Prereq in @($PrereqCatalogInfo)) {
        if ($null -eq $Prereq) { continue }
        if ($Prereq.Source -eq 'Private') {
            $Reasons += "prerequisite '$($Prereq.Name)' is in the private catalog"
        } elseif ($Prereq.Source -ne 'Public') {
            $Reasons += "prerequisite '$($Prereq.Name)' is not in the public catalog"
        } elseif ($BlobMethods -contains [string]$Prereq.InstallMethod) {
            $Reasons += "prerequisite '$($Prereq.Name)' uses $($Prereq.InstallMethod)"
        }
    }

    if ($Reasons.Count -gt 0) {
        return [pscustomobject]@{ Required = $true; Reason = ($Reasons -join '; ') }
    }

    return [pscustomobject]@{ Required = $false; Reason = 'public catalog app, no Blob install method, public prerequisites only' }
}

Function SearchJSONForApp {

        param(
            [string]$AppNameToSearch
        )

        if ($list1 -contains $AppNameToSearch) {

            Write-Log "Confirmed valid application name: $AppNameToSearch" "INFO2"


            Write-Log "Found $AppNameToSearch in public JSON data." "INFO2"
            $AppData = $PublicJSONdata.applications | Where-Object { $_.ApplicationName -eq $AppNameToSearch }
            $Global:PDAppCatalogSource = 'Public'

            Write-log "Application data for $AppNameToSearch retrieved from public JSON:" "INFO2"
            $Output = ($AppData | ConvertTo-Json -Depth 10)
            
            Write-Log (Get-PDLogValue -Name 'ApplicationData' -Value $Output) "INFO2"

            # Record the needed data as variables for use in other functions
            # Convert the JSON values into local variables for access later
            Write-Log "Setting application data values as local variables..." "INFO2"
            foreach ($property in $AppData.PSObject.Properties) {

                $propName = $property.Name
                $propValue = $property.Value
                Set-Variable -Name $propName -Value $propValue -Scope Global
                Write-Log "Should be: $propName = $(Get-PDLogValue -Name $propName -Value $propValue)" "INFO2"
                $targetValue = Get-Variable -Name $propName -Scope Global
                Write-Log "Ended up as: $propName = $(Get-PDLogValue -Name $propName -Value $targetValue.Value)" "INFO2"

            }

            # Return $AppNameToSearch


        } elseif($list2 -contains $AppNameToSearch){

            Write-Log "Confirmed valid application name: $AppNameToSearch" "INFO2"


            Write-Log "Found $AppNameToSearch in private JSON data." "INFO2"
            $AppData = $PrivateJSONdata.applications | Where-Object { $_.ApplicationName -eq $AppNameToSearch }
            $Global:PDAppCatalogSource = 'Private'

            Write-log "Application data for $AppNameToSearch retrieved from private JSON:" "INFO2"
            $Output = ($AppData | ConvertTo-Json -Depth 10)

            Write-Log (Get-PDLogValue -Name 'ApplicationData' -Value $Output) "INFO2"


            # Record the needed data as variables for use in other functions
            # Convert the JSON values into local variables for access later
            Write-Log "Setting application data values as local variables..." "INFO2"
            foreach ($property in $AppData.PSObject.Properties) {

                $propName = $property.Name
                $propValue = $property.Value
                Set-Variable -Name $propName -Value $propValue -Scope Global
                Write-Log "Should be: $propName = $(Get-PDLogValue -Name $propName -Value $propValue)" "INFO2"
                $targetValue = Get-Variable -Name $propName -Scope Global
                Write-Log "Ended up as: $propName = $(Get-PDLogValue -Name $propName -Value $targetValue.Value)" "INFO2"

            }

            # Return $AppNameToSearch


        } else {

            Write-Log "Application $AppNameToSearch not found in either public or private JSON data." "ERROR"
            # Return $null
            Throw

        }

        # Where each prerequisite resolves, captured now because both catalogs only exist inside
        # Select-ApplicationFromJSON. Read by the Intune app wizard's org registry keys decision.
        # A failure here must never look like "app not found" to the caller, so it is caught.
        try {
            $Global:PDAppPrereqCatalogInfo = Get-PDAppPrereqCatalogInfo -PreRequisites $AppData.PreRequisites -PublicApps $PublicJSONdata.applications -PrivateApps $PrivateJSONdata.Applications
        } catch {
            $Global:PDAppPrereqCatalogInfo = @([pscustomobject]@{ Name = '(prerequisites could not be checked)'; Source = 'Unknown'; InstallMethod = '' })
        }

        # Exit without a return cuz it is too messy

}

function Select-ApplicationFromJSON {

    Param (

        $AppNameToFind=$null,
        $DialogueSelection="A"
    )

    # main 

    Write-Log "Parsing Public JSON" "INFO2"

    # $PublicJSONdata = ParseJSON -JSONpath $PublicJSONpath


        Write-Log "Parsing JSON" "INFO2"

        # $LocalJSONpath = "$WorkingDirectory\TEMP\Downloads\$PrinterData_JSON_BlobName"

        if (Test-Path $PublicJSONpath) {Write-Log "Local JSON found. Attempting to get content." "INFO2"} else { Write-Log "Local JSON not found" "ERROR"; throw "Local JSON not found" }
        
        
        
        
        #$jsonData = Get-Content -Raw $LocalJSONpath | ConvertFrom-Json
        try {
            $jsonText = Get-Content -LiteralPath $PublicJSONpath -Raw -Encoding UTF8
            $PublicJSONdata = $jsonText | ConvertFrom-Json -ErrorAction Stop
        } catch {
            Write-Log "ConvertFrom-Json failed: $(Get-PDLogValue -Name 'Error' -Value $_.Exception.Message)" "ERROR"
            throw $_
        }




    $list1 = $PublicJSONdata.applications.ApplicationName | Sort-Object


    # if ($list -contains $AppNameToFind) {

    #     Write-Log "Found $AppNameToFind in public JSON data." "INFO2"
    #     $AppData = $PublicJSONdata.applications | Where-Object { $_.ApplicationName -eq $AppNameToFind }

    #     Write-log "Application data for $AppNameToFind retrieved from JSON:" "INFO2"
    #     Write-Log ($AppData | ConvertTo-Json -Depth 10) "INFO2"

    # } else {

        ### If nothing found, attempt to search the  JSON...

        #Write-Log "Application $AppNameToFind not found in public JSON data." "INFO2"

        ### Download the private JSON file from Azure Blob Storage

        Write-Log "Now constructing URI for accessing private json..." "INFO2"
        

        $parts = $ApplicationDataJSONpath -split '/', 2

        $ApplicationData_JSON_ContainerName = $parts[0]      
        $ApplicationData_JSON_BlobName = $parts[1]

        #$ApplicationContainerSASkey
        $SasToken = $ApplicationContainerSASkey
        #$SasToken

        #pause

        Write-Log "Final values to be used to build ApplicationData.json URI:" "INFO2"
        Write-Log "StorageAccountName: $StorageAccountName" "INFO2"
        Write-Log "SasToken: $(Get-PDLogValue -Name 'SasToken' -Value $SasToken)" "INFO2"
        Write-Log "ApplicationData_JSON_ContainerName: $ApplicationData_JSON_ContainerName" "INFO2"
        Write-Log "ApplicationData_JSON_BlobName: $ApplicationData_JSON_BlobName" "INFO2"
        $applicationJSONUri = "https://$StorageAccountName.blob.core.windows.net/$ApplicationData_JSON_ContainerName/$ApplicationData_JSON_BlobName"+"?"+"$SasToken"


        Write-Log "Attempting to access ApplicationData.json with this URI: $(Get-PDLogValue -Name 'applicationJSONUri' -Value $applicationJSONUri)" "INFO2"

        Try{


            Write-Log "Beginning download..." "INFO2"
            & $DownloadAzureBlobSAS_ScriptPath -WorkingDirectory $WorkingDirectory -BlobName $ApplicationData_JSON_BlobName -StorageAccountName $StorageAccountName -ContainerName $ApplicationData_JSON_ContainerName -SasToken $SasToken
            if($LASTEXITCODE -ne 0){Throw $LASTEXITCODE }

            ### Ingest the private JSON data

            Write-Log "Parsing Private JSON" "INFO2"
            $PrivateJSONpath = "$WorkingDirectory\TEMP\Downloads\$ApplicationData_JSON_BlobName"
            
            
            # $JSONpath = $PrivateJSONpath

            # $PrivateJSONdata = ParseJSON -JSONpath $JSONpath

            if (Test-Path $PrivateJSONpath) {Write-Log "Local JSON found. Attempting to get content." "INFO2"} else { Write-Log "Local JSON not found" "ERROR"; throw "Local JSON not found" }
            
            
            #$jsonData = Get-Content -Raw $LocalJSONpath | ConvertFrom-Json
            try {
                $jsonText = Get-Content -LiteralPath $PrivateJSONpath -Raw -Encoding UTF8
                Write-Log "Json text; $(Get-PDLogValue -Name 'ApplicationData' -Value $jsonText)" "INFO2"
                $PrivateJSONdata = $jsonText | ConvertFrom-Json -ErrorAction Stop
            } catch {
                Write-Log "ConvertFrom-Json failed: $(Get-PDLogValue -Name 'Error' -Value $_.Exception.Message)" "ERROR"
                throw $_
            }

            # Write-Log "Applications count: $($PrivateJSONdata.Applications.Count)" "INFO2"
            # Write-Log "First app name: $($PrivateJSONdata.Applications[0].ApplicationName)" "INFO2"

            $list2 = $PrivateJSONdata.Applications.ApplicationName | Sort-Object

            # Write-Log "Application name count: $($list2.Count)" "INFO2"
            # Write-Log "First app name: $($list2[0])" "INFO2"

            # Pause


        }catch{

            Write-Log "SCRIPT: $LocalFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END | Accessing JSON from private share failed. Exit code returned: $(Get-PDLogValue -Name 'Error' -Value $_)" "ERROR"
            #Exit 1

            Write-Log "Proceeding with only public JSON data." "WARNING"
            
        }

        Clear 
        
        ### Show everything that was found
        Write-Log ""
        Write-Log "----------------------------------------------------------------"
        Write-Log "" 
        Write-Log "Applications found from the public JSON:"
        Write-Log ""
        #$list = $jsonData.applications.ApplicationName 
        $Counter = 1
        $HashTable = @{}
        Foreach ($item in $list1) {
            Write-Log "$Counter - $item"

            $HashTable.Add($Counter,$item)

            $Counter++

            #$HashTable

        }
        Write-Log "" 
        Write-Log "----------------------------------------------------------------"
        Write-Log ""
        Write-Log "Applications found from the private JSON:"
        Write-Log ""
        #$list = $jsonData.applications.ApplicationName 
        if ($list2 -eq $null -or $list2 -eq "") {

            Write-Log "COULD NOT ACCESS"

        } else {

            Foreach ($item in $list2) {
                Write-Log "$Counter - $item"

                $HashTable.Add($Counter,$item)

                $Counter++

                #$HashTable
            }

        }
        Write-Log "" 
        Write-Log "----------------------------------------------------------------"
        Write-Log ""

        if ($AppNameToFind -ne $null) {

            Write-Log "Application name provided as parameter: $AppNameToFind"
            $exit = "y"

        } else {

            $exit = "n"

        }

        # Write-Log "Looking through:"
        # $HashTable[1]
        # Write-Log "But just:"
        # $HashTable.Values


        if ($DialogueSelection -eq "C") {

            # Loop through each application in the JSON and check if it is installed

            Write-Log "Checking installation status of applications listed in JSON..."

            $HashTable2 = @{}
            $HashTable3 = @{}
            $COUNTER=1

            # Write-Log "Looking through:"
            # $HashTable[1]
            # Write-Log "But just:"
            # $HashTable.Values

            ForEach ($appName in $HashTable.Values) {

                Write-Log "" 

                Write-Log "SCRIPT: $LocalFileName | Checking installation status for application in JSON: $appName"
                Write-Log "" 


                $WinGetID = $Null
                $DisplayName = $Null

                $InstallMethod = $null
                $DetectMethod = $null


                SearchJSONForApp -AppNameToSearch $appName


                
                Write-Log "WinGetID: $WinGetID"

                # Check if the application is installed using the values from the JSON

                # Determine the detect method by the install method
                if($InstallMethod -match "MSI") {
                    $detectMethod = "MSI_Registry"
                } elseif ($InstallMethod -match "WinGet") {
                    $detectMethod = "WinGet"
                } else {
                    $detectMethod = "All"
                }

                # if ($WinGetID -eq $null -or $WinGetID -eq "") {
                #     $WinGetID = $Null
                # }

                # if ($DisplayName -eq $null -or $DisplayName -eq "") {
                #     $DisplayName = $Null
                # }
                Write-Log "WinGetID: $WinGetID"

                Write-Log "" 
                Write-Log "Using detect method: $detectMethod"
                Write-Log "" 
                Write-Log "Running command: $AppDetect_ScriptPath -AppToDetect $appName -DetectMethod $detectMethod -WorkingDirectory $WorkingDirectory -AppID $WinGetID -DisplayName $DisplayName"
                Write-Log "" 

                # Call the detect script
                & $AppDetect_ScriptPath -AppToDetect $appName -DetectMethod $detectMethod -WorkingDirectory $WorkingDirectory -AppID $WinGetID -DisplayName $DisplayName


                if ( $LASTEXITCODE -eq 0 ) {

                    Write-Log "" 

                    #Write-Log "$Counter - INSTALLED: $appName"
                    Write-Log "Application '$appName' is already installed on this system." "INFO"
                    $HashTable2.Add($COUNTER, "YES: $appName")
                    $HashTable3.Add($COUNTER, $appName)

                    $Counter++

                } else {

                    Write-Log "" 


                    #Write-Log "N/A - NOT INSTALLED: $appName" "INFO2"

                    Write-Log "Application '$appName' is NOT installed on this system." "INFO"
                    $HashTable2.Add($COUNTER, "NO: $appName")
                    $HashTable3.Add($COUNTER, $appName)

                    $Counter++

                }

                Write-Log "" 


                
            }

            #$HashTable2

            Write-Log ""
            Write-Log "Now showing installed applications from the JSON data for uninstallation selection (marked as YES):"
            Write-Log ""

            $HashTable4 = $HashTable2

            ForEach ($Item in ($HashTable4.GetEnumerator() | Sort-Object -Property:Name)) {

                Write-Log "$($Item.Name) - $($Item.Value)"

            }


            $HashTable = $HashTable3

        }
        Write-Log ""

        While($exit -ne "y") {

            if ($DialogueSelection -eq "B"){

                Write-Log "Enter the # of an app from the above list to add to InTune." "WARNING"
                Write-Log " - NOTE: If you DO NOT SEE the app you want, type 'exit' and you can add your own." "WARNING"
            
            } elseif ($DialogueSelection -eq "A"){

                Write-Log "Enter the # of an app from the list above for installation." "WARNING"

            } elseif ($DialogueSelection -eq "C"){

                Write-Log "Enter the # of an app from the list above for uninstallation." "WARNING"

            } else {

                Write-Log "Enter the # of an app from the list above." "WARNING"

            }
            
            
            $AppNumToFind = Read-Host "Please enter a number between 1 and $($COUNTER - 1)"

            if ($AppNumToFind -eq 'exit') {

                Return $null

            }

            While ( [int]$AppNumToFind -lt 1 -or [int]$AppNumToFind -ge $COUNTER ) {

                Write-Log "Invalid choice. Please select a valid number from the list above." "WARNING"
                $AppNumToFind = Read-Host "Please enter a number between 1 and $($COUNTER - 1)"

                if ($AppNumToFind -eq 'exit') {

                    Return $null

                }

            }

            While ([string]::IsNullOrWhiteSpace($AppNumToFind)) {
            Write-Log "No application name provided. Please enter a # from the list above. If you wish to exit this selection, type 'exit'." "ERROR"
            $AppNumToFind = Read-Host "Please enter a number between 1 and $($COUNTER - 1)"

            if ($AppNumToFind -eq 'exit') {
                Return $null
            }

            }

            [string]$AppNameToFind = $HashTable[[int]$AppNumToFind]

            Write-Log "Application requested: $AppNameToFind | Is this correct?" "WARNING"
            $exit = Read-Host "(y/n)"

        }

        

        #Set $AppNameToFind to global variable for use in other functions
        $Global:AppNameToFind = $AppNameToFind

        ### Search for the target application in the private JSON data
        Write-Log "" "INFO2"

        Try {
            
            SearchJSONForApp -AppNameToSearch $AppNameToFind

            Return $AppNameToFind

        } Catch {

            Return $null

        }

        

        

}

Function Select-PrinterFromJSON {

    Param (

        $PrinterName=$null,
        $DialogueSelection="A"

    )

    Write-Log "Now constructing URI for accessing PrinterData.json..." "INFO2"
    
    ## Show available printers from JSON ##

    # This snippet was taken from the Install-Printer-IP script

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

    Write-Log "Final values to be used to build PrinterData.json URI:" "INFO2"
    Write-Log "StorageAccountName: $StorageAccountName" "INFO2"
    Write-Log "SasToken: $(Get-PDLogValue -Name 'SasToken' -Value $SasToken)" "INFO2"
    Write-Log "PrinterData_JSON_ContainerName: $PrinterData_JSON_ContainerName" "INFO2"
    Write-Log "PrinterData_JSON_BlobName: $PrinterData_JSON_BlobName" "INFO2"

    $printerJSONUri = "https://$StorageAccountName.blob.core.windows.net/$PrinterData_JSON_ContainerName/$PrinterData_JSON_BlobName"+"?"+"$SasToken"


    Write-Log "Attempting to access PrinterData.json with this URI: $(Get-PDLogValue -Name 'printerJSONUri' -Value $printerJSONUri)" "INFO2"

    Try{

        # TODO: Try and create a snippet that can directly parse JSOn from web
        #$data = Invoke-RestMethod "$printerJSONUri"

        #$Result =Invoke-WebRequest -Uri $printerJSONUri -OutFile "$WorkingDirectory\temp\PrinterData.json" -UseBasicParsing

        Write-Log "Beginning download..." "INFO2"
        & $DownloadAzureBlobSAS_ScriptPath -WorkingDirectory $WorkingDirectory -BlobName $PrinterData_JSON_BlobName -StorageAccountName $StorageAccountName -ContainerName $PrinterData_JSON_ContainerName -SasToken $SasToken
        if($LASTEXITCODE -ne 0){Throw $LASTEXITCODE }

        Write-Log "Parsing JSON" "INFO2"
        $LocalJSONpath = "$WorkingDirectory\TEMP\Downloads\$PrinterData_JSON_BlobName"
        if (Test-Path $LocalJSONpath) {Write-Log "Local JSON found. Attempting to get content." "INFO2"} else { Write-Log "Local JSON not found" "ERROR"; throw "Local JSON not found" }
        #$jsonData = Get-Content -Raw $LocalJSONpath | ConvertFrom-Json
        try {
            $jsonText = Get-Content -LiteralPath $LocalJSONpath -Raw -Encoding UTF8
            $jsonData = $jsonText | ConvertFrom-Json -ErrorAction Stop
        } catch {
            Write-Log "ConvertFrom-Json failed: $(Get-PDLogValue -Name 'Error' -Value $_.Exception.Message)" "ERROR"
            throw $_
        }

        # "Printers count: {0}" -f ($jsonData.printers.Count)
        # $jsonData.printers[0] | Format-List *
        Write-Log "" "INFO2"

        Clear 

        # Can comment out
        Write-Log "Here are all the printers we found from the JSON:"
        Write-Log ""
        $list = $jsonData.printers.PrinterName | Sort-Object
 

        $Counter = 1
        $HashTable = @{}
        Foreach ($item in $list) {
            Write-Log "$Counter - $item"

            $HashTable.Add($Counter,$item)

            $Counter++

            #$HashTable

        }


    }catch{

        Write-Log "Accessing JSON failed. Exit code returned: $(Get-PDLogValue -Name 'Error' -Value $_)"
        Exit 1
        
    }

    Write-Log ""

    ## Prompt user to select printer IF one was not provided ##
    # if ($PrinterName -ne $null) {

    #     Write-Log "Printer name provided as parameter: $PrinterName"


    # } else {

    #     Write-Log "Please enter the name of the printer you wish to install from the above list:" "WARNING"
    #     $PrinterName = Read-Host "Printer Name"
    #     While ([string]::IsNullOrWhiteSpace($PrinterName)) {
    #         Write-Log "No printer name provided. Please enter a printer name from the list above:" "ERROR"
    #         $PrinterName = Read-Host "Printer Name"
    #     }

    # }

    if ($PrinterName -ne $null) {

        Write-Log "Printer name provided as parameter: $PrinterName"

    } else {

        While($exit -ne "y") {

            if ($DialogueSelection -eq "B"){

                Write-Log "Enter the # of a printer from the above list to add to InTune." "WARNING"
                Write-Log " - NOTE: If you DO NOT SEE the printer you want, type 'exit' and you can add your own." "WARNING"
            
            } elseif ($DialogueSelection -eq "A"){

                Write-Log "Enter the # of a printer from the list above for installation." "WARNING"

            } elseif ($DialogueSelection -eq "C"){

                Write-Log "Enter the # of a printer from the list above for uninstallation." "WARNING"

            } else {

                Write-Log "Enter the # of a Printer from the list above." "WARNING"

            }
            
            
            $PrinterNumToFind = Read-Host "Please enter a number between 1 and $($COUNTER - 1)"

            if ($PrinterNumToFind -eq 'exit') {

                Return $null

            }

            While ( [int]$PrinterNumToFind -lt 1 -or [int]$PrinterNumToFind -ge $COUNTER ) {

                Write-Log "Invalid choice. Please select a valid number from the list above." "WARNING"
                $PrinterNumToFind = Read-Host "Please enter a number between 1 and $($COUNTER - 1)"

                if ($PrinterNumToFind -eq 'exit') {

                    Return $null

                }

            }

            While ([string]::IsNullOrWhiteSpace($PrinterNumToFind)) {

                Write-Log "No printer name provided. Please enter a # from the list above. If you wish to exit this selection, type 'exit'." "ERROR"
                $PrinterNumToFind = Read-Host "Please enter a number between 1 and $($COUNTER - 1)"

                if ($PrinterNumToFind -eq 'exit') {
                    Return $null
                }

            }

            [string]$PrinterNameToFind = $HashTable[[int]$PrinterNumToFind]


            $PrinterName = $PrinterNameToFind
            Write-Log "" "INFO2"


            #Write-Log "Here is all the data on Printer ($PrinterName):" "INFO2"
            Write-Log "PRINTER INFO:" "INFO2"
            $printer = @($jsonData.printers | Where-Object { $_.PrinterName -eq $PrinterName })
            Write-Log "" "INFO2"

            # Duplicate names would copy an array into every field and blank them; stop this workflow (caller sees $null)
            if ($printer.Count -gt 1) {
                Write-Log "'$PrinterName' appears $($printer.Count) times in PrinterData.json; printer names must be unique." "ERROR"
                # Lets Printer--InTune-Setup tell a duplicate (stop) apart from a cancel (guided setup)
                $script:PrinterSelectionError = "'$PrinterName' appears $($printer.Count) times in PrinterData.json; printer names must be unique."
                Return $null
            }

            if ($printer.Count -eq 1) {
                $printer = $printer[0]
                
                # Write-Log "Formatted list:"
                # $printer | Format-List *

                # Write-Log "This is the IP address"
                # $printer.PrinterIP


                # Write-Log "Attempting to digest data into PowerShell objects..." "INFO2"
                Set-VariablesFromObject -InputObject $printer -Scope Script
                # Write-Log "" "INFO2"
                # Write-Log "These are the obtained values that are now PowerShell objects:" "INFO2"
                Write-Log "Printer Name: $PrinterName" "INFO2"
                Write-Log "Port Name: $PortName" "INFO2"
                Write-Log "Printer IP: $PrinterIP" "INFO2"
                Write-Log "PresetDriver: $PresetDriver" "INFO2"
                Write-Log "Driver Name: $DriverName" "INFO2"
                Write-Log "INF File: $INFFile" "INFO2"
                Write-Log "DriverZip: $DriverZip" "INFO2"
                # Write-Log "" "INFO2"

            } else {

                Write-Log "Printer '$PrinterName' not found. Your spelling may be incorrect." "ERROR"
                Exit 1

            }

            Write-Log "" "INFO2"

            Write-Log "Printer requested: $PrinterNameToFind | Is this correct?" "WARNING"

            $exit = Read-Host "(y/n)"

        }

        Write-Log ""

    }



    ## Install selected printer ##

        

        # Set all vars as global for use in other functions
        $Global:PortName = $PortName
        $Global:PrinterIP = $PrinterIP
        $Global:PrinterName = $PrinterName
        $Global:DriverName = $DriverName
        $Global:INFFile = $INFFile
        $Global:DriverZip = $DriverZip

        Return $PrinterName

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

# DEPRECATED 2/19/26 - imbedded the same logic into the main functions during troubleshooting.
Function ParseJSON {

    param(
        [string]$JSONpath
    )

    Write-Log "SCRIPT: $LocalFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | START" "INFO2"

    if (Test-Path $JSONpath) {
        Write-Log "Local JSON found. Attempting to get content." "INFO2"
    } else { 
        Write-Log "Local JSON not found" "ERROR" "INFO2"; throw "Local JSON not found" 
    }

    try {
        $jsonText = Get-Content -LiteralPath $JSONpath -Raw -Encoding UTF8
        $jsonData = $jsonText | ConvertFrom-Json -ErrorAction Stop

        Write-Log "Successfully parsed JSON data from $JSONpath" "INFO2"

        Write-Log "Perceived JSON data: $jsonData" "INFO2"
    } catch {
        Write-Log "ConvertFrom-Json failed: $(Get-PDLogValue -Name 'Error' -Value $_.Exception.Message)" "ERROR"
        Throw $_
    }


    Write-Log "" "INFO2"

    # Can comment out
    # Write-Log "Here are all the applications we found from the JSON:"
    # Write-Log ""
    # $list = $jsonData.applications.ApplicationName 
    # Foreach ($item in $list) {
    #     Write-Log "$item"
    # }
    # Write-Log "" 

    Write-Log "SCRIPT: $LocalFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END" "INFO2"
    return $jsonData

}

# One organization registry value: show this PC's current value, then keep / replace / CLEAR it.
# Shared by OrganizationRegistryEntries--InTune-Setup and OrganizationRegistryEntries--Local-Setup.
Function Read-OrgRegistryEntryValue {

    param(
        [Parameter(Mandatory = $true)][string]$Title,
        [Parameter(Mandatory = $true)][string]$Label,
        # The registry value name. It decides whether the value itself may be shown and logged.
        [Parameter(Mandatory = $true)][string]$ValueName,
        [AllowNull()][AllowEmptyString()][string]$Current
    )

    Write-Log "==========================================================================================="
    Write-Log $Title
    Write-Log "==========================================================================================="
    Write-Log ""

    $ValueToUse = $Current
    $exit = "n"

    While ($exit -eq "n"){

        Write-Log "Your current organization $Label (read from this PC) is:"
        if ([string]::IsNullOrEmpty($Current)) { Write-Log "(not set)" } else { Write-Log "$(Get-PDLogValue -Name $ValueName -Value $Current)" }
        Write-Log ""
        # Write-Log "If this is acceptable, press Enter to continue or enter the new key now:" "WARNING"
        Write-Log "Options:"
        Write-Log " - Input a new value"
        Write-Log " - Leave blank to keep existing"
        Write-Log " - Type 'CLEAR' to remove existing value"
        Write-Log ""
        $TempValue = Read-Host "Enter your selection"
        Write-Log ""

        if ($TempValue -eq "") {
            $ValueToUse = $Current
            Write-Log "Using existing $($Label): $(Get-PDLogValue -Name $ValueName -Value $ValueToUse)"
        } elseif ($TempValue -eq "CLEAR") {
            $ValueToUse = ""
            Write-Log "Clearing $Label, setting to blank."
        } else {
            $ValueToUse = $TempValue
            Write-Log "Using new $($Label): $(Get-PDLogValue -Name $ValueName -Value $ValueToUse)"
        }

        Write-Log ""
        Write-Log "Is this acceptable?" "WARNING"
        $exit = Read-Host "(y/n)"
        Write-Log ""
    }

    return $ValueToUse
}

# Collects the four organization values an admin enters by hand (the other three are the defaults in
# Generate_Install-Command.ps1 -> OrgRegistryChangesString). -Target only changes the wording: the
# values either go into Intune remediation scripts or straight into this PC's registry.
Function Read-OrgRegistryEntryValues {

    param(
        [ValidateSet('Intune', 'Local')][string]$Target = 'Intune'
    )

    Write-Log ""
    if ($Target -eq 'Local') {
        Write-Log "The values you enter below will be written to THIS PC's registry only (HKLM\SOFTWARE\PowerDeploy)." "WARNING"
    } else {
        Write-Log "The values you enter below will be built into Intune remediation scripts that write them to every device you assign them to." "WARNING"
    }
    Write-Log ""

    Write-Log "Do you need instructions on generating SAS keys for your Azure Blob Storage containers?" "WARNING"
    $NeedInstructions = Read-Host "(y/n)"
    While ($NeedInstructions -ne "y" -and $NeedInstructions -ne "n") {
        Write-Log "Invalid choice. Please enter 'y' or 'n'." "ERROR"
        $NeedInstructions = Read-Host "(y/n)"
    }
    Write-Log ""
    if ($NeedInstructions -eq "y") {

        $StorageAccountToShow = $StorageAccountName
        if ([string]::IsNullOrWhiteSpace($StorageAccountToShow)) { $StorageAccountToShow = "(your PowerDeploy storage account)" }

        Write-Log "Instructions for navigating to your Azure Blob Storage container as follows:"
        Write-Log ""
        Write-Log " 1 - Go to https://portal.azure.com/#view/Microsoft_Azure_StorageHub/StorageHub.MenuView/~/StorageAccountsBrowse"
        Write-Log ""
        Write-Log " 2 - Select this storage account: $StorageAccountToShow"
        Write-Log ""
        Write-Log " 3 - Select 'Data Storage' > 'Containers' from the left menu"
        Write-Log ""
        Write-Log "For each containiner that you need a SAS key for, follow these steps:"
        Write-Log ""
        Write-Log " 4 - Select the container from the list (e.g., applications, printers, etc.)"
        Write-Log ""
        Write-Log " 5 - Click the three dots (...) next to the far right of the container name and select 'Generate SAS...'"
        Write-Log ""
        Write-Log " 6 - In the 'Generate SAS' pane, set the appropriate date range for the key to be valid. No other default options need to be changed."
        Write-Log ""
        Write-Log " 7 - Click the 'Generate SAS token and URL' button at the bottom of the pane."
        Write-Log ""
        Write-Log " 8 - Copy the 'SAS token' value (not the full URL). You will need paste it into the appropriate prompt in the next steps of this script. You can store the SAS keys in a text document if needed."
        Write-Log ""
        Pause

    }

    # Collect input data


    # Write-Log "Currently this function only supports updating SAS keys for Azure Blob, custom Git URL, no custom variables. Will add option for other values in the future." "WARNING"

    # Write-Log ""
    Write-Log ""


    # [hashtable]$HashTable = @{}

    [hashtable]$Values = @{
        CustomRepoURL              = Read-OrgRegistryEntryValue -Title "GIT REPO URL"              -Label "Git Repo URL"            -ValueName "CustomRepoURL" -Current $CustomRepoURL

    # if ($RepoURLtoUse -ne "" -or $null -ne $RepoURLtoUse) {

    #     $HashTable.Add("CustomRepoURL", $RepoURLtoUse)

    # }

        CustomRepoToken            = Read-OrgRegistryEntryValue -Title "GIT REPO TOKEN"            -Label "Git Repo Token"          -ValueName "CustomRepoToken" -Current $CustomRepoToken

    # if ($CustomRepoTokenToUse -ne "" -or $null -ne $CustomRepoTokenToUse) {

    #     $HashTable.Add("CustomRepoToken", $CustomRepoTokenToUse)
    # }


    # Write-Log "Enter your custom PRINTER share SAS key:" "WARNING"

    # $PrinterContainerSASkey = Read-Host "SAS KEY"

        PrinterContainerSASkey     = Read-OrgRegistryEntryValue -Title "PRINTER SHARE SAS KEY"     -Label "PRINTER share SAS key"   -ValueName "PrinterContainerSASkey" -Current $PrinterContainerSASkey

    # if ($PrintSASKeytoUse -ne "" -or $null -ne $PrintSASKeytoUse) {

    #     $HashTable.Add("PrinterContainerSASkey", $PrintSASKeytoUse)
    # }


    # Write-Log "Enter your custom APPLICATION share SAS key:" "WARNING"  

    # $ApplicationContainerSASkey = Read-Host "SAS KEY"

        ApplicationContainerSASkey = Read-OrgRegistryEntryValue -Title "APPLICATION SHARE SAS KEY" -Label "APP share SAS key"       -ValueName "ApplicationContainerSASkey" -Current $ApplicationContainerSASkey

    # if ($ApplicationSASKeytoUse -ne "" -or $null -ne $ApplicationSASKeytoUse) {

    #     $HashTable.Add("ApplicationContainerSASkey", $ApplicationSASKeytoUse)
    # }
    }

    Write-Log ""

    return $Values
}

# ---------------------------------------------------------------------------
# OrganizationRegistryEntries--InTune-Setup helpers. No name here contains "--" (the menu is built
# from functions whose names do). None of them calls exit.
# ---------------------------------------------------------------------------

Function Read-OrgRegistryMenuChoice {
    param([Parameter(Mandatory = $true)][string[]]$Choices)

    $Shown = $Choices -join ', '
    if ($Choices.Count -gt 1) { $Shown = (($Choices[0..($Choices.Count - 2)]) -join ', ') + ' or ' + $Choices[-1] }

    While ($true) {
        $Choice = ([string](Read-Host ($Choices -join '/'))).Trim()
        if ($Choices -contains $Choice) { return $Choice }
        Write-Log "Invalid input. Please enter $Shown." 'ERROR'
    }
}

Function Read-OrgRegistryYesNo {
    # y or n with no default: the create/update questions have no safe default.
    param([Parameter(Mandatory = $true)][string]$Question)

    Write-Log $Question 'WARNING'
    While ($true) {
        $Answer = ([string](Read-Host "(y/n)")).Trim().ToLowerInvariant()
        if ($Answer -eq 'y') { return $true }
        if ($Answer -eq 'n') { return $false }
        Write-Log "Invalid input. Please enter 'y' for yes or 'n' for no." 'ERROR'
    }
}

Function Write-OrgRegistryDescriptionLines {
    param([AllowNull()][string]$Description, [string]$Indent = '        ')
    foreach ($DescriptionLine in ($Description -split "`n")) { Write-Log "$Indent$DescriptionLine" }
}

Function Show-OrgRegistryGuidedRemediation {
    param(
        [Parameter(Mandatory = $true)][string]$DetectScript,
        [Parameter(Mandatory = $true)][string]$RemediationScript,
        [Parameter(Mandatory = $true)][string]$DisplayName,
        [Parameter(Mandatory = $true)][string]$ExistingName,
        [Parameter(Mandatory = $true)][string]$Description,
        [Parameter(Mandatory = $true)][string]$DeployMode
    )

    Clear
    Write-Log ""
    Write-Log "==========================================================================================="
    Write-Log "UPLOAD REGISTRY REMEDIATION TO INTUNE"
    Write-Log "==========================================================================================="
    Write-Log ""
    Write-Log "The Intune Remediation keeps the registry values current on every assigned device. It runs every hour, so new SAS keys reach devices without any other step."
    Write-Log ""
    Write-Log "Detection script file:   $DetectScript"
    Write-Log "Remediation script file: $RemediationScript"
    Write-Log ""
    Write-Log "1. In the Intune admin center, go to Devices > Scripts and remediations, then select the Remediations tab."
    Write-Log "   Direct link: https://intune.microsoft.com/#view/Microsoft_Intune_DeviceSettings/DevicesWindowsMenu/~/powershell"
    Write-Log ""
    Write-Log "2. Look for the Intune Remediation for this deploy mode ($DeployMode): ""$ExistingName"""
    Write-Log "   PowerDeploy only recognizes an Intune Remediation created before this version once it is renamed to that name."
    Write-Log ""
    Write-Log "Keep only one registry Intune Remediation per deploy mode. Once the new one is confirmed working, delete any copy it replaces." 'WARNING'
    Write-Log ""

    if (Read-OrgRegistryYesNo -Question "Do you need to create a new Intune Remediation for this deploy mode ($DeployMode)?") {

        Write-Log ""
        Write-Log "To create the Intune Remediation:"
        Write-Log ""
        Write-Log "   1. Click ""Create""."
        Write-Log ""
        Write-Log "   2. Name: ""$DisplayName"""
        Write-Log ""
        Write-Log "   3. Description (copy all lines):"
        Write-OrgRegistryDescriptionLines -Description $Description
        Write-Log ""
        Write-Log "   4. Publisher: ""PowerDeploy"""
        Write-Log ""
        Write-Log "   5. Click Next."
        Write-Log ""
        Write-Log "   6. For ""Detection script file"", select: $DetectScript"
        Write-Log ""
        Write-Log "   7. For ""Remediation script file"", select: $RemediationScript"
        Write-Log ""
        Write-Log "   8. For ""Run this script using the logged on credentials"", select: No"
        Write-Log ""
        Write-Log "   9. For ""Enforce script signature check"", select: No"
        Write-Log ""
        Write-Log "  10. For ""Run script in 64-bit PowerShell"", select: Yes"
        Write-Log ""
        Write-Log "  11. Click Next to go to the Scope tags page. Add scope tags if the tenant uses them."
        Write-Log ""
        Write-Log "  12. Click Next to go to the Assignments page. Assign the groups that should receive the registry values. Start with a small test group of devices, then add more groups once it is confirmed working."
        Write-Log ""
        Write-Log "  13. For each assigned group, click its schedule (""Daily"" by default) and set Frequency = Hourly, Repeats every = 1 hour. Click Apply."
        Write-Log ""
        Write-Log "  14. Click Next, then ""Create""."
        Write-Log ""

    } else {

        Write-Log ""
        Write-Log "To update the existing Intune Remediation, open it, select Properties, and edit each section:"
        Write-Log ""
        Write-Log "   1. Basics:"
        Write-Log "        Name: ""$DisplayName"""
        Write-Log "        Description (copy all lines):"
        Write-OrgRegistryDescriptionLines -Description $Description -Indent '            '
        Write-Log "        Publisher: ""PowerDeploy"""
        Write-Log ""
        Write-Log "   2. Settings:"
        Write-Log "        Detection script file: $DetectScript"
        Write-Log "        Remediation script file: $RemediationScript"
        Write-Log "        Run this script using the logged on credentials: No"
        Write-Log "        Enforce script signature check: No"
        Write-Log "        Run script in 64-bit PowerShell: Yes"
        Write-Log ""
        Write-Log "   3. Assignments: check that the schedule of each assigned group is Frequency = Hourly, Repeats every = 1 hour."
        Write-Log ""
        Write-Log "   4. Click ""Review + save"", then ""Save""."
        Write-Log ""

    }

    Pause
}

Function Show-OrgRegistryGuidedPlatformScript {
    param(
        [Parameter(Mandatory = $true)][string]$PlatformScript,
        [Parameter(Mandatory = $true)][string]$DisplayName,
        [Parameter(Mandatory = $true)][string]$ExistingName,
        [Parameter(Mandatory = $true)][string]$Description,
        [Parameter(Mandatory = $true)][string]$DeployMode
    )

    Clear
    Write-Log ""
    Write-Log "==========================================================================================="
    Write-Log "UPLOAD REGISTRY PLATFORM SCRIPT TO INTUNE"
    Write-Log "==========================================================================================="
    Write-Log ""
    Write-Log "The Intune Platform Script writes the same registry values as the Intune Remediation. Intune runs Intune Platform Scripts before Win32 apps, so during Autopilot the values are in place before PowerDeploy's apps and printers install. It needs no Git and no network on the device."
    Write-Log "Keep the Intune Remediation as well: it keeps the values current every hour."
    Write-Log ""
    Write-Log "Platform script file: $PlatformScript"
    Write-Log ""
    Write-Log "1. In the Intune admin center, go to Devices > Scripts and remediations, then select the Platform scripts tab."
    Write-Log "   Direct link: https://intune.microsoft.com/#view/Microsoft_Intune_DeviceSettings/DevicesWindowsMenu/~/powershell"
    Write-Log ""
    Write-Log "2. Look for the Intune Platform Script for this deploy mode ($DeployMode): ""$ExistingName"""
    Write-Log "   PowerDeploy only recognizes an Intune Platform Script created before this version once it is renamed to that name."
    Write-Log ""
    Write-Log "Keep only one registry Intune Platform Script per deploy mode. If one already exists, update it instead of adding a second one." 'WARNING'
    Write-Log ""

    if (Read-OrgRegistryYesNo -Question "Do you need to create a new Intune Platform Script for this deploy mode ($DeployMode)?") {

        Write-Log ""
        Write-Log "To create the Intune Platform Script:"
        Write-Log ""
        Write-Log "   1. Click ""Add"", then select ""Windows 10 and later""."
        Write-Log ""
        Write-Log "   2. Name: ""$DisplayName"""
        Write-Log ""
        Write-Log "   3. Description (copy all lines):"
        Write-OrgRegistryDescriptionLines -Description $Description
        Write-Log ""
        Write-Log "   4. Click Next to go to the Script settings page."
        Write-Log ""
        Write-Log "   5. For ""Script location"", select: $PlatformScript"
        Write-Log ""
        Write-Log "   6. For ""Run this script using the logged on credentials"", select: No"
        Write-Log ""
        Write-Log "   7. For ""Enforce script signature check"", select: No"
        Write-Log ""
        Write-Log "   8. For ""Run script in 64-bit PowerShell host"", select: Yes"
        Write-Log ""
        Write-Log "   9. Click Next to go to the Scope tags page. Add scope tags if the tenant uses them."
        Write-Log ""
        Write-Log "  10. Click Next to go to the Assignments page. Use device groups (or All devices) when any PowerDeploy app or printer that needs these values is assigned to device groups: during Autopilot, device groups run the Intune Platform Script in the device setup phase, before those installs. User groups run it only after the user signs in, in the account setup phase, so device-assigned installs that need the values fail, and if one of them blocks device setup, Autopilot fails. User groups are safe only when every app and printer that needs the values is also assigned to user groups (printers always need the values; apps need them when they come from the private catalog or Azure Blob, or have a prerequisite that does). Start with a small test group of devices."
        Write-Log ""
        Write-Log "  11. Click Next, then ""Add""."
        Write-Log ""

    } else {

        Write-Log ""
        Write-Log "To update the existing Intune Platform Script, open it, select Properties, and edit each section:"
        Write-Log ""
        Write-Log "   1. Basics:"
        Write-Log "        Name: ""$DisplayName"""
        Write-Log "        Description (copy all lines):"
        Write-OrgRegistryDescriptionLines -Description $Description -Indent '            '
        Write-Log ""
        Write-Log "   2. Script settings:"
        Write-Log "        Script location: $PlatformScript"
        Write-Log "        Run this script using the logged on credentials: No"
        Write-Log "        Enforce script signature check: No"
        Write-Log "        Run script in 64-bit PowerShell host: Yes"
        Write-Log ""
        Write-Log "   3. Assignments: use device groups (or All devices) when any PowerDeploy app or printer that needs these values is assigned to device groups. During Autopilot, device groups run it in the device setup phase, before those installs. User groups run it only after the user signs in, in the account setup phase, so device-assigned installs that need the values fail, and if one of them blocks device setup, Autopilot fails. User groups are safe only when every app and printer that needs the values is also assigned to user groups."
        Write-Log ""
        Write-Log "   4. Click ""Review + save"", then ""Save""."
        Write-Log ""

    }

    Pause
}

Function Test-OrgRegistryApiReady {
    # Whether the Intune API can be offered, without asking anything or touching the network.
    # { Ready; Reason }.
    if (-not $GraphUploadAvailable) {
        return [pscustomobject]@{ Ready = $false; Reason = "the Intune API is not available on this PC ($GraphUploadLoadError)." }
    }
    if ($OrgRegistryUploadLoadError) {
        return [pscustomobject]@{ Ready = $false; Reason = "$OrgRegistryUploadLoadError" }
    }

    $Stored = $false
    try { $Stored = [bool](Get-PDGraphCredentialSummary).Stored } Catch { $Stored = $false }
    if (-not $Stored) {
        return [pscustomobject]@{ Ready = $false; Reason = "no client secret is stored on this PC. It is set up with InTuneAPI--Setup-and-Manage." }
    }

    return [pscustomobject]@{ Ready = $true; Reason = '' }
}

Function Connect-OrgRegistryApi {
    # The checks before any API call: a stored client secret, the renewal offer
    # (Confirm-GraphUploadSecretFresh), then the token and its application roles. Returns the
    # engine's auth object, or $null after saying why.
    param([Parameter(Mandatory = $true)][string]$Purpose)

    $Ready = Test-OrgRegistryApiReady
    if (-not $Ready.Ready) {
        Write-Log "$Purpose is not available: $($Ready.Reason)" 'WARNING'
        return $null
    }

    if (-not (Confirm-GraphUploadSecretFresh)) {
        Write-Log ""
        Write-Log "$Purpose needs a client secret that has not expired. The client secret is set up and rotated with InTuneAPI--Setup-and-Manage." 'WARNING'
        return $null
    }

    try {
        $Auth = Get-PDOrgRegistryAuthContext
        foreach ($Warning in @($Auth.Warnings)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$Warning)) { Write-Log $Warning 'WARNING' }
        }
        return $Auth
    } Catch {
        Show-GraphUploadError -Failure (Get-PDOrgRegistryErrorText -ErrorRecord $_)
        Write-Log ""
        Write-Log "The client secret is set up and rotated with InTuneAPI--Setup-and-Manage." 'WARNING'
        return $null
    }
}

Function Show-OrgRegistryMaaGuidance {
    # Multi-Admin Approval held a write: the Scripts access policy needs the exclusion. Same steps as
    # InTuneAPI--Setup-and-Manage > MAA Exclusions (Get-PDGraphUploadMaaGuidance).
    $Guidance = Get-PDGraphUploadMaaGuidance

    Write-Log ""
    Write-Log "Multi-Admin Approval (MAA) blocked this change. Add the Azure App Registration to the exclusions of the Scripts access policy, then run this again." 'WARNING'
    Write-Log "In the Intune admin center:" 'WARNING'
    foreach ($Step in @($Guidance.Steps)) { Write-Log "  $Step" }
    Write-Log ""
}

Function Get-OrgRegistryTypeList {
    # "the Intune Remediation and the Intune Platform Script", "the Intune Remediation", ... (the order of the menu)
    param([Parameter(Mandatory = $true)][string[]]$Types)

    $Labels = @()
    foreach ($Type in @('Remediation', 'PlatformScript')) {
        if ($Types -contains $Type) { $Labels += ('the ' + (Get-PDOrgRegistryTypeLabel -Type $Type)) }
    }
    return ($Labels -join ' and ')
}

Function Read-OrgRegistryCopyChoice {
    # Several copies of one object type exist for this deploy mode: the admin picks the one to
    # update. Returns its id, or $null when cancelled.
    param(
        [Parameter(Mandatory = $true)][object]$Entry,
        [Parameter(Mandatory = $true)][string]$DeployMode
    )

    $Candidates = @($Entry.Candidates)

    Write-Log ""
    Write-Log ("There are {0} copies of the {1} for deploy mode {2}. Choose the one to update. The others can be deleted from the list shown after the upload." -f $Candidates.Count, $Entry.TypeLabel, $DeployMode) 'WARNING'
    Write-Log ""
    for ($i = 0; $i -lt $Candidates.Count; $i++) {
        $Candidate = $Candidates[$i]
        Write-Log ("     {0}. {1}" -f ($i + 1), $Candidate.DisplayName)
        Write-Log ("        ID: {0} | Last modified: {1}" -f $Candidate.Id, $Candidate.LastModified)
        Write-Log ("        Groups: {0}" -f (@($Candidate.AssignmentLines) -join '; '))
    }
    Write-Log ""

    While ($true) {
        $Answer = ([string](Read-Host "Number of the copy to update (or exit)")).Trim()
        if ($Answer -ieq 'exit') { return $null }
        $Number = 0
        if ([int]::TryParse($Answer, [ref]$Number) -and $Number -ge 1 -and $Number -le $Candidates.Count) { return [string]$Candidates[$Number - 1].Id }
        Write-Log "Enter a number from the list, or exit." 'ERROR'
    }
}

Function Read-OrgRegistryAssignment {
    # One group prompt for every object in the plan. Returns { Cancelled; Keep; Targets; Lines }.
    param(
        [Parameter(Mandatory = $true)][object]$Plan,
        [Parameter(Mandatory = $true)][object]$KeepOption,
        [AllowNull()][object]$AuthContext
    )

    $Types = @($Plan.Entries | ForEach-Object { [string]$_.Type })
    $FirstType = $Types[0]

    While ($true) {

        Write-Log ""
        if ($KeepOption.Available) {
            Write-Log "Current assignments:"
            foreach ($Line in @(Get-PDOrgRegistryAssignmentLines -Type $FirstType -Assignments @($KeepOption.Assignments) -AuthContext $AuthContext)) { Write-Log "     $Line" }
            Write-Log ""
        } elseif (-not [string]::IsNullOrWhiteSpace([string]$KeepOption.Reason) -and @($Plan.Entries | Where-Object { $_.Action -eq 'Update' }).Count -gt 0) {
            Write-Log $KeepOption.Reason
        }

        $Note = @()
        if ($Types -contains 'PlatformScript') { $Note += "NOTE: Device groups (or /AllDevices) are required when any PowerDeploy app or printer that needs the organization registry values is assigned to device groups. During Autopilot, scripts assigned to device groups run in the device setup phase, before those installs. Scripts assigned to user groups run later, in the account setup phase, after the user signs in: device-assigned installs that need the values then fail, and if one of them blocks device setup, Autopilot fails. User groups are safe only when every app and printer that needs the values is also assigned to user groups. Printers always need the values; apps need them when they come from the private catalog or Azure Blob, or have a prerequisite that does." }
        if ($KeepOption.Available) { $Note += "Press Enter to keep the current assignments, or type exit to cancel." }
        else { $Note += "Type exit to cancel." }

        $Prompt = ("Enter the groups to assign {0} to, separated by ';' (for example: Test Devices; Lab Devices). Use exact group names or object IDs, or /AllDevices or /AllUsers for Intune's built-in targets." -f (Get-OrgRegistryTypeList -Types $Types))
        [string[]]$Terms = @(Read-IntuneGroupList -Intent 'Groups' -Prompt $Prompt -Note $Note)

        if ($Terms.Count -eq 1 -and $Terms[0] -ieq 'exit') {
            return [pscustomobject]@{ Cancelled = $true; Keep = $false; Targets = @(); Lines = @() }
        }

        if ($Terms.Count -eq 0) {
            if ($KeepOption.Available) {
                $Lines = @(Get-PDOrgRegistryAssignmentLines -Type $FirstType -Assignments @($KeepOption.Assignments) -AuthContext $AuthContext)
                $Targets = @(@($KeepOption.Assignments) | ForEach-Object { Get-PDGraphPropertyValue -Object $_ -Name 'target' })
                return [pscustomobject]@{ Cancelled = $false; Keep = $true; Targets = $Targets; Lines = $Lines }
            }
            Write-Log "Enter at least one group." 'ERROR'
            continue
        }

        try {
            $Resolved = @(Resolve-PDGraphGroups -RequiredGroups $Terms -AuthContext $AuthContext -Stage 'Groups')
            $Targets = @(ConvertTo-PDOrgRegistryTargets -ResolvedGroups $Resolved)
        } Catch {
            Show-GraphUploadError -Failure (Get-PDOrgRegistryErrorText -ErrorRecord $_)
            continue
        }

        $Lines = @()
        foreach ($Group in $Resolved) {
            if (([string]$Group.Id).StartsWith('/')) { $Lines += [string]$Group.DisplayName } else { $Lines += ('{0} ({1})' -f $Group.DisplayName, $Group.Id) }
        }
        return [pscustomobject]@{ Cancelled = $false; Keep = $false; Targets = $Targets; Lines = $Lines }
    }
}

Function Show-OrgRegistryUploadReview {
    param(
        [Parameter(Mandatory = $true)][object]$Plan,
        [Parameter(Mandatory = $true)][hashtable]$Metadata,
        [Parameter(Mandatory = $true)][object]$Assignment,
        [AllowNull()][object]$Auth
    )

    Write-Log ""
    Write-Log "==========================================================================================="
    Write-Log "REVIEW - nothing has been changed in Intune yet"
    Write-Log "==========================================================================================="

    foreach ($Entry in @($Plan.Entries)) {
        $Meta = $Metadata[$Entry.Type]

        Write-Log ""
        Write-Log ($Entry.TypeLabel.ToUpperInvariant())
        if ($Entry.Action -eq 'Create') {
            Write-Log ("     Action:    Create a new {0}" -f $Entry.TypeLabel)
            Write-Log "     ID:        (assigned by Intune when it is created)"
        } else {
            Write-Log ("     Action:    Update the existing {0}" -f $Entry.TypeLabel)
            Write-Log ("     ID:        {0}" -f $Entry.Target.Id)
            if ([string]$Entry.Target.DisplayName -cne [string]$Meta.DisplayName) { Write-Log ("     Old name:  {0}" -f $Entry.Target.DisplayName) }
        }
        Write-Log ("     Name:      {0}" -f $Meta.DisplayName)
        if ($Entry.Type -eq 'PlatformScript') {
            Write-Log ("     File name: {0}" -f $Meta.FileName)
        } else {
            Write-Log ("     Publisher: {0}" -f $script:PDOrgRegistryGraph.Publisher)
        }

        if ($Assignment.Keep) {
            $Lines = @(Get-PDOrgRegistryAssignmentLines -Type $Entry.Type -Assignments @($Entry.Target.Assignments) -AuthContext $Auth.AuthContext)
        } else {
            $Lines = @($Assignment.Lines)
        }
        Write-Log ("     Groups:    {0}" -f $Lines[0])
        foreach ($Line in @($Lines | Select-Object -Skip 1)) { Write-Log ("                {0}" -f $Line) }

        if ($Entry.Type -eq 'Remediation') {
            if ($Assignment.Keep) { Write-Log "     Schedule:  unchanged (shown with each group)" }
            else { Write-Log ("     Schedule:  Hourly, every {0} hour, for each group" -f $script:PDOrgRegistryGraph.HourlyInterval) }
        }
        Write-Log "     Settings:  runs as System (logged on credentials: No), signature check: No, 64-bit PowerShell: Yes"
    }

    Write-Log ""
    if ($null -ne $Auth -and $null -ne $Auth.SecretExpiresOn) {
        Write-Log ("Client secret expires: {0} ({1} left)" -f (Format-PDGraphExpiry -ExpiresOn $Auth.SecretExpiresOn), (Format-PDGraphTimeRemaining -ExpiresOn $Auth.SecretExpiresOn)) 'INFO2'
    }
    Write-Log ""
}

Function Invoke-OrgRegistryIntuneDeletionList {
    # The deletion list (every registry script in Intune, all deploy modes). Objects just uploaded
    # are listed and cannot be selected. Nothing is pre-selected and no backup file is written: each
    # object's name, ID and assignments go to the Setup log before it is deleted.
    param(
        [AllowNull()][object]$AuthContext,
        [AllowEmptyCollection()][string[]]$JustUploadedIds = @()
    )

    $EngineLog = { param($Message, $Level) Write-Log $Message $Level -LogOnly }

    Write-Log ""
    Write-Log "==========================================================================================="
    Write-Log "REGISTRY SCRIPTS IN INTUNE"
    Write-Log "==========================================================================================="
    Write-Log ""
    Write-Log "Reading the registry scripts in Intune..."

    try {
        $Inventory = @(Get-PDOrgRegistryIntuneObjects -AuthContext $AuthContext)
    } Catch {
        Show-GraphUploadError -Failure (Get-PDOrgRegistryErrorText -ErrorRecord $_)
        Write-Log "Nothing was deleted." 'WARNING'
        return
    }

    $List = @(Get-PDOrgRegistryDeletionList -Inventory $Inventory -JustUploadedIds $JustUploadedIds)

    Write-Log ""
    Write-Log "Every Intune Remediation and Intune Platform Script whose name starts with ""POWERDEPLOY ORG REGISTRY:"", in all deploy modes."
    Write-Log "Objects created before this version of PowerDeploy are only listed once they are renamed to the PowerDeploy name."
    Write-Log ""

    if ($List.Count -eq 0) {
        Write-Log "There are none in Intune." 'WARNING'
        return
    }

    foreach ($Item in $List) {
        $Mark = ''
        if ($Item.JustUploaded) { $Mark = ' (just uploaded)' }
        Write-Log ("{0,3}. {1}: {2}{3}" -f $Item.Number, $Item.TypeLabel, $Item.DisplayName, $Mark)
        Write-Log ("     Deploy mode: {0} | Commit: {1} | Last modified: {2}" -f $Item.DeployMode, $Item.Commit, $Item.LastModified)
        Write-Log ("     ID: {0}" -f $Item.Id)
        Write-Log ("     Groups: {0}" -f (@($Item.AssignmentLines) -join '; '))
    }
    Write-Log ""

    if (@($List | Where-Object { $_.Selectable }).Count -eq 0) {
        Write-Log "Only the objects just uploaded are in Intune, so there is nothing to delete."
        return
    }

    While ($true) {
        Write-Log "Enter the numbers to delete, separated by commas, or press Enter to delete nothing." 'WARNING'
        $Answer = [string](Read-Host "Numbers")
        $Selection = ConvertFrom-PDOrgRegistryDeletionSelection -Text $Answer -List $List
        if (@($Selection.Errors).Count -gt 0) {
            foreach ($Problem in @($Selection.Errors)) { Write-Log $Problem 'ERROR' }
            continue
        }
        break
    }

    $Selected = @($Selection.Selected)
    if ($Selected.Count -eq 0) {
        Write-Log "Nothing was deleted."
        return
    }

    Write-Log ""
    Write-Log "These will be deleted from Intune:" 'WARNING'
    foreach ($Item in $Selected) { Write-Log ("     {0}. {1}: {2} ({3})" -f $Item.Number, $Item.TypeLabel, $Item.DisplayName, $Item.Id) }
    Write-Log "Deleting them does not remove the registry values from devices."
    Write-Log ""

    if (-not (Read-GraphUploadYesNo -Question ("Delete {0} object(s) from Intune now?" -f $Selected.Count) -Default $false)) {
        Write-Log "Nothing was deleted."
        return
    }

    Write-Log ""
    $Blocked = $false
    $Deleted = 0
    foreach ($Item in $Selected) {
        $Outcome = Remove-PDOrgRegistryIntuneObject -AuthContext $AuthContext -Entry $Item -Log $EngineLog
        switch ([string]$Outcome.Result) {
            'Deleted'     { Write-Log ("Deleted: {0} ({1})" -f $Item.DisplayName, $Item.Id) 'SUCCESS'; $Deleted++ }
            'AlreadyGone' { Write-Log ("Already gone from Intune: {0} ({1})" -f $Item.DisplayName, $Item.Id) 'WARNING' }
            default {
                Write-Log ("Not deleted: {0} ({1}). {2}" -f $Item.DisplayName, $Item.Id, $Outcome.Message) 'ERROR'
                if ($Outcome.ApprovalRequired) { $Blocked = $true }
            }
        }
    }
    if ($Blocked) { Show-OrgRegistryMaaGuidance }
    if ($Deleted -gt 0) { Write-Log "The Setup log records the name, ID and assignments of each object before it was deleted: $LogPath" }
}

Function Invoke-OrgRegistryIntuneDeletion {
    # The first question's "View and delete existing registry scripts in Intune": no deploy mode
    # and no values, only the deletion list.
    Clear

    $Auth = Connect-OrgRegistryApi -Purpose 'Viewing and deleting registry scripts in Intune'
    if ($null -eq $Auth) { Pause; return }

    Invoke-OrgRegistryIntuneDeletionList -AuthContext $Auth.AuthContext -JustUploadedIds @()
    Write-Log ""
    Pause
}

Function Invoke-OrgRegistryIntuneAutoUpload {
    <#
        Automatic setup via API for the objects in scope (Other_Tools\Upload-InTuneOrgRegistryScripts.ps1
        does the Graph work). Returns { Reason; Pending }: Pending lists the object types that were not
        set up and verified. Reason is NotReady when the API could not be used at all (the caller then
        goes straight to the guided manual steps); otherwise the caller offers them.
    #>
    param(
        [Parameter(Mandatory = $true)][string[]]$Types,
        [Parameter(Mandatory = $true)][string]$DeployMode,
        [Parameter(Mandatory = $true)][hashtable]$Files,
        [Parameter(Mandatory = $true)][hashtable]$Metadata,
        # The exact secret values the scripts were generated from. Removed from every message and log
        # line of the engine for this run (Set-PDOrgRegistryRedactValues); never logged.
        [AllowEmptyCollection()][object[]]$RedactValues = @()
    )

    $Outcome = [pscustomobject]@{ Reason = 'NotReady'; Pending = @($Types) }
    $EngineLog = { param($Message, $Level) Write-Log $Message $Level -LogOnly }

    Clear
    Write-Log "==========================================================================================="
    Write-Log "AUTOMATIC SETUP VIA API"
    Write-Log "==========================================================================================="
    Write-Log ""

    $Auth = Connect-OrgRegistryApi -Purpose 'Automatic setup via API'
    if ($null -eq $Auth) { return $Outcome }

    $Outcome.Reason = 'Stopped'
    $Writing = $false
    Set-PDOrgRegistryRedactValues -Values $RedactValues

    try {

        Write-Log "Reading the registry scripts in Intune..."
        $Inventory = @(Get-PDOrgRegistryIntuneObjects -AuthContext $Auth.AuthContext)
        $Plan = New-PDOrgRegistryUploadPlan -Inventory $Inventory -Types $Types -DeployMode $DeployMode

        if ($Plan.NeedsChoice) {
            $SelectedIds = @{}
            foreach ($Entry in @($Plan.Entries | Where-Object { $_.Action -eq 'Choose' })) {
                $Pick = Read-OrgRegistryCopyChoice -Entry $Entry -DeployMode $DeployMode
                if ([string]::IsNullOrWhiteSpace($Pick)) {
                    Write-Log "Cancelled. Nothing was changed in Intune." 'WARNING'
                    return $Outcome
                }
                $SelectedIds[$Entry.Type] = $Pick
            }
            $Plan = New-PDOrgRegistryUploadPlan -Inventory $Inventory -Types $Types -DeployMode $DeployMode -SelectedIds $SelectedIds
        }

        Write-Log ""
        foreach ($Entry in @($Plan.Entries)) {
            if ($Entry.Action -eq 'Create') {
                Write-Log ("{0}: none exists for deploy mode {1}, so a new one will be created." -f $Entry.TypeLabel, $DeployMode)
            } else {
                Write-Log ("{0}: the existing one will be updated: {1} ({2})" -f $Entry.TypeLabel, $Entry.Target.DisplayName, $Entry.Target.Id)
            }
        }

        $KeepOption = Get-PDOrgRegistryKeepOption -Plan $Plan

        # Groups, then the overlap check. Declining the overlap goes back to the groups.
        While ($true) {
            $Assignment = Read-OrgRegistryAssignment -Plan $Plan -KeepOption $KeepOption -AuthContext $Auth.AuthContext
            if ($Assignment.Cancelled) {
                Write-Log "Cancelled. Nothing was changed in Intune." 'WARNING'
                return $Outcome
            }

            $Overlaps = @(Find-PDOrgRegistryAssignmentOverlap -Inventory $Inventory -Plan $Plan -Targets @($Assignment.Targets) -AuthContext $Auth.AuthContext)
            if ($Overlaps.Count -eq 0) { break }

            Write-Log ""
            Write-Log "Other registry scripts in Intune are already assigned to a group this upload uses:" 'WARNING'
            foreach ($Overlap in $Overlaps) {
                Write-Log ("     {0}: {1}" -f $Overlap.TypeLabel, $Overlap.DisplayName) 'WARNING'
                Write-Log ("        ID: {0} | Shared group: {1}" -f $Overlap.Id, $Overlap.SharedTarget) 'WARNING'
            }
            Write-Log "A device in both groups gets the registry values of whichever script runs last."
            Write-Log ""
            if (Read-GraphUploadYesNo -Question 'Continue with these groups?' -Default $false -Note 'Answer n to enter the groups again.') { break }
        }

        # Fingerprints of the files the review covers; the engine refuses a file that changes after this.
        $Content = @{}
        if ($Types -contains 'PlatformScript') { $Content['PlatformScript'] = @{ Script = (Get-PDOrgRegistryFileFingerprint -Path $Files.PlatformScript) } }
        if ($Types -contains 'Remediation') {
            $Content['Remediation'] = @{ Detection = (Get-PDOrgRegistryFileFingerprint -Path $Files.DetectScript); Remediation = (Get-PDOrgRegistryFileFingerprint -Path $Files.RemediationScript) }
        }

        Show-OrgRegistryUploadReview -Plan $Plan -Metadata $Metadata -Assignment $Assignment -Auth $Auth

        if (-not (Read-GraphUploadYesNo -Question 'Make these changes in Intune now?' -Default $false)) {
            Write-Log "Cancelled. Nothing was changed in Intune." 'WARNING'
            return $Outcome
        }

        Write-Log ""
        Write-Log "Writing to Intune, then reading everything back to check it..."
        Write-Log ""

        $UploadArguments = @{ AuthContext = $Auth.AuthContext; Plan = $Plan; Metadata = $Metadata; Content = $Content; Log = $EngineLog }
        if ($Assignment.Keep) { $UploadArguments['KeepAssignments'] = $true } else { $UploadArguments['Targets'] = @($Assignment.Targets) }
        $Writing = $true
        $Result = Invoke-PDOrgRegistryUpload @UploadArguments

        foreach ($Object in @($Result.Objects)) {
            if ($Object.Status -eq 'Verified') {
                $Done = 'updated'
                if ($Object.Action -eq 'Create') { $Done = 'created' }
                Write-Log ("{0} {1}, assigned and verified." -f $Object.TypeLabel, $Done) 'SUCCESS'
                Write-Log ("     Name: {0}" -f $Object.DisplayName)
                Write-Log ("     ID: {0}" -f $Object.Id)
                Write-Log ("     Intune admin center: {0}" -f $Object.PortalUrl)
            } elseif ($Object.Status -eq 'Failed') {
                Write-Log ("{0}: the automatic setup failed." -f $Object.TypeLabel) 'ERROR'
                Show-GraphUploadError -Failure $Object.Message
            } else {
                Write-Log ("{0}: {1}" -f $Object.TypeLabel, $Object.Message) 'WARNING'
            }
            Write-Log ""
        }

        if ($Result.ApprovalRequired) { Show-OrgRegistryMaaGuidance }

        $Outcome.Pending = @(@($Result.Objects) | Where-Object { $_.Status -ne 'Verified' } | ForEach-Object { [string]$_.Type })

        if ($Result.Success) {
            $Outcome.Reason = 'Done'
            Pause
            $JustUploaded = @(@($Result.Objects) | ForEach-Object { [string]$_.Id })
            Invoke-OrgRegistryIntuneDeletionList -AuthContext $Auth.AuthContext -JustUploadedIds $JustUploaded
            Write-Log ""
        } else {
            $Outcome.Reason = 'Failed'
        }

        return $Outcome

    } Catch {

        Show-GraphUploadError -Failure (Get-PDOrgRegistryErrorText -ErrorRecord $_)
        if ($Writing) { Write-Log "The results above show what was changed in Intune." 'WARNING' }
        else { Write-Log "Nothing was changed in Intune." 'WARNING' }
        return $Outcome

    } Finally {

        Set-PDOrgRegistryRedactValues -Values @()

    }
}

# DONE 1/14/26 - Thoroughly tested (guided steps). Automatic setup via API and the deletion list added 2026-11.
Function OrganizationRegistryEntries--InTune-Setup{

    # The Intune Remediation and Intune Platform Script names come from Other_Tools\OrgRegistry-Intune_Helpers.ps1
    if ($OrgRegistryIntuneHelpersLoadError) {
        Write-Log "OrganizationRegistryEntries--InTune-Setup cannot run: $OrgRegistryIntuneHelpersLoadError" "ERROR"
        return
    }

    Write-Log "==========================================================================================="
    Write-Log "SCRIPT: $LocalFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | START"
    Write-Log "==========================================================================================="
    Write-Log ""
    Write-Log "ORGANIZATION REGISTRY ENTRIES - INTUNE SETUP"
    Write-Log ""
    Write-Log "What do you want to do?" 'WARNING'
    Write-Log ""
    Write-Log "     1 - Generate the registry scripts and set them up (or replace them) in Intune"
    Write-Log "     2 - View and delete existing registry scripts in Intune"
    Write-Log ""

    if ((Read-OrgRegistryMenuChoice -Choices @('1', '2')) -eq '2') {
        Invoke-OrgRegistryIntuneDeletion
        return
    }

    # Determine if this is a test or production deployment
    $RepoUrl = Set-URL

    # NOTE: Not currently used - kept for the planned "only pass non-blank values" feature (see the commented
    # $HashTable lines in Read-OrgRegistryEntryValues). $HashTable is never set today, so this would only assign
    # $null before the real assignment below. When enabling it, have Read-OrgRegistryEntryValues return the
    # filtered table (its $HashTable is local to that function), and keep this ABOVE the real assignment.
    # [hashtable]$FunctionParams = $HashTable

    [hashtable]$FunctionParams = Read-OrgRegistryEntryValues -Target 'Intune'

    Write-Log ""
    Write-Log "Generating the registry script files for the Intune Remediation..."
    Write-Log ""

        [hashtable]$ReturnHash = @{}

        $ReturnHash = & $GenerateInstallCommand_ScriptPath `
        -DesiredFunction "RegRemediationScript" `
        -RepoURL $RepoURL `
        -RepoNickName $Global:TargetRepoNickName `
        -RepoBranch $Global:RepoBranch `
        -TargetWorkingDirectory $Global:TargetWorkingDirectory `
        -FunctionParams $FunctionParams

        # Check the returned hashtable
        if(($ReturnHash -eq $null) -or ($ReturnHash.Count -eq 0)){
            Write-Log "No data returned!" "ERROR"
            Exit 1
        }

        Write-Log "Values retrieved:" "INFO2"

        foreach ($key in $ReturnHash.Keys) {

            $value = $ReturnHash[$key]
            Write-Log "   $key : $(Get-PDLogValue -Name $key -Value $value)" "INFO2"

        }

        Write-Log "Setting values as local variables..." "INFO2"
        foreach ($key in $ReturnHash.Keys) {
            Set-Variable -Name $key -Value $ReturnHash[$key] -Scope Local
            # Write-Log "Should be: $key = $($ReturnHash[$key])"
            $targetValue = Get-Variable -Name $key -Scope Local
            Write-Log "Ended up as: $key = $(Get-PDLogValue -Name $key -Value $targetValue.Value)" "INFO2"

        }

    # The same values as a self-contained Intune Platform Script (no Git, no network on the device), so
    # they are in place before PowerDeploy's Win32 apps install during Autopilot. Intune Remediations do
    # not run during the Enrollment Status Page; Intune Platform Scripts run before Win32 apps.
    Write-Log ""
    Write-Log "Generating the registry script file for the Intune Platform Script..."
    Write-Log ""

        # Same values as the remediation scripts, plus the deploy mode for the script's header.
        [hashtable]$PlatformScriptParams = @{} + $FunctionParams
        $PlatformScriptParams['DeployMode'] = $Global:DeployMode

        $PlatformReturn = @(& $GenerateInstallCommand_ScriptPath `
        -DesiredFunction "OrgRegistryPlatformScript" `
        -RepoURL $RepoURL `
        -RepoNickName $Global:TargetRepoNickName `
        -RepoBranch $Global:RepoBranch `
        -TargetWorkingDirectory $Global:TargetWorkingDirectory `
        -FunctionParams $PlatformScriptParams) | Select-Object -Last 1

        if ((-not ($PlatformReturn -is [hashtable])) -or [string]::IsNullOrWhiteSpace($PlatformReturn.PlatformScript) -or (-not (Test-Path -LiteralPath $PlatformReturn.PlatformScript))) {
            Write-Log "The Intune Platform Script file could not be generated. See the Generator_Logs folder for details." "ERROR"
            return
        }

        $PlatformScript = $PlatformReturn.PlatformScript
        $PlatformScriptSourceCommit = $PlatformReturn.PlatformScriptSourceCommit
        $PlatformScriptGeneratedAt = $PlatformReturn.PlatformScriptGeneratedAt

    # Names and description (Other_Tools\OrgRegistry-Intune_Helpers.ps1). The Remediation's scripts are
    # stamped Git-Runners, so its [VER: x] marker follows the Git-Runner template, as in the app wizard.
    $RemediationSourceCommit = Get-PDOrgRegistrySourceCommit -RepoRoot $RepoRoot -TemplateRelativePath 'Templates/Git-Runner_TEMPLATE.ps1'
    $RemediationDisplayName = Get-PDOrgRegistryIntuneDisplayName -Type Remediation -DeployMode $Global:DeployMode -SourceCommit $RemediationSourceCommit
    $RemediationDescription = Get-PDOrgRegistryIntuneDescription -Type Remediation -DeployMode $Global:DeployMode -SourceCommit $RemediationSourceCommit -GeneratedAt $PlatformScriptGeneratedAt
    $PlatformScriptDisplayName = Get-PDOrgRegistryIntuneDisplayName -Type PlatformScript -DeployMode $Global:DeployMode -SourceCommit $PlatformScriptSourceCommit
    $PlatformScriptDescription = Get-PDOrgRegistryIntuneDescription -Type PlatformScript -DeployMode $Global:DeployMode -SourceCommit $PlatformScriptSourceCommit -GeneratedAt $PlatformScriptGeneratedAt
    $PlatformScriptFileName = Get-PDOrgRegistryPlatformScriptFileName -SourceCommit $PlatformScriptSourceCommit
    # How an existing copy for this deploy mode is named, whatever its [VER: ...]
    $PlatformScriptExistingName = Get-PDOrgRegistryIntuneDisplayName -Type PlatformScript -DeployMode $Global:DeployMode -SourceCommit '...'
    $RemediationExistingName = Get-PDOrgRegistryIntuneDisplayName -Type Remediation -DeployMode $Global:DeployMode -SourceCommit '...'

    Clear
    Write-Log ""
    Write-Log "The registry script files have been created." "SUCCESS"
    Write-Log ""
    Write-Log "Detection script file:   $DetectScript"
    Write-Log "Remediation script file: $RemediationScript"
    Write-Log "Platform script file:    $PlatformScript"
    Write-Log ""
    Write-Log "The Intune Remediation keeps the registry values current every hour. The Intune Platform Script writes them before Win32 apps install, including during Autopilot."
    Write-Log ""
    Write-Log "What do you want to set up in Intune?" 'WARNING'
    Write-Log ""
    Write-Log "     1 - Intune Remediation and Intune Platform Script (both)"
    Write-Log "     2 - Intune Remediation only"
    Write-Log "     3 - Intune Platform Script only"
    Write-Log ""

    switch (Read-OrgRegistryMenuChoice -Choices @('1', '2', '3')) {
        '1' { $Types = @('Remediation', 'PlatformScript') }
        '2' { $Types = @('Remediation') }
        '3' { $Types = @('PlatformScript') }
    }

    # Automatic setup via API is offered only when this PC has a client secret stored.
    $Pending = @($Types)
    $Api = Test-OrgRegistryApiReady

    if ($Api.Ready) {

        Write-Log ""
        Write-Log "How do you want to set it up?" 'WARNING'
        Write-Log ""
        Write-Log "     1 - Guided manual steps"
        Write-Log "     2 - Automatic via API"
        Write-Log ""

        if ((Read-OrgRegistryMenuChoice -Choices @('1', '2')) -eq '2') {

            $Metadata = @{
                PlatformScript = @{ DisplayName = $PlatformScriptDisplayName; Description = $PlatformScriptDescription; FileName = $PlatformScriptFileName }
                Remediation    = @{ DisplayName = $RemediationDisplayName; Description = $RemediationDescription }
            }
            $Files = @{ PlatformScript = $PlatformScript; DetectScript = $DetectScript; RemediationScript = $RemediationScript }

            # The secret values the scripts carry, so no engine message or log line can show them.
            $RedactValues = @($FunctionParams.CustomRepoToken, $FunctionParams.PrinterContainerSASkey, $FunctionParams.ApplicationContainerSASkey,
                               $CustomRepoToken, $PrinterContainerSASkey, $ApplicationContainerSASkey)
            foreach ($Url in @($FunctionParams.CustomRepoURL, $CustomRepoURL, $RepoUrl)) { if ([string]$Url -match '@') { $RedactValues += [string]$Url } }

            $Outcome = Invoke-OrgRegistryIntuneAutoUpload -Types $Types -DeployMode $Global:DeployMode -Files $Files -Metadata $Metadata -RedactValues $RedactValues
            $Pending = @($Outcome.Pending)

            if ($Pending.Count -gt 0) {
                Write-Log ""
                if ($Outcome.Reason -eq 'NotReady') {
                    Write-Log "Continuing with the guided manual steps." 'WARNING'
                    Pause
                } elseif (-not (Read-GraphUploadYesNo -Question ("Show the guided manual steps for {0}?" -f (Get-OrgRegistryTypeList -Types $Pending)) -Default $true)) {
                    $Pending = @()
                }
            }
        }

    } else {

        Write-Log ""
        Write-Log "Automatic setup via API is not available: $($Api.Reason)" 'WARNING'
        Write-Log "Continuing with the guided manual steps." 'WARNING'
        Write-Log ""
        Pause

    }

    if ($Pending -contains 'Remediation') {
        Show-OrgRegistryGuidedRemediation -DetectScript $DetectScript -RemediationScript $RemediationScript -DisplayName $RemediationDisplayName `
            -ExistingName $RemediationExistingName -Description $RemediationDescription -DeployMode $Global:DeployMode
    }

    if ($Pending -contains 'PlatformScript') {
        Show-OrgRegistryGuidedPlatformScript -PlatformScript $PlatformScript -DisplayName $PlatformScriptDisplayName `
            -ExistingName $PlatformScriptExistingName -Description $PlatformScriptDescription -DeployMode $Global:DeployMode
    }

    # >>> MARKED FOR FUTURE DELETION (org registry Intune Platform Script, 2026-11) >>>
    # Packaging the remediation script as an InTuneWin Win32 app was the old way to get the org registry
    # values onto devices during Autopilot. The Intune Platform Script replaces it. Asked only with the
    # guided manual steps for the Intune Remediation. Kept until the Intune Platform Script is proven in
    # production; then delete from this line to the matching "<<< END MARKED FOR FUTURE DELETION" line below.
    if ($Pending -contains 'Remediation') {

        Write-Log ""
        Write-Log "Do you need the .intunewin package of the remediation script? This is a legacy option; the Intune Platform Script replaces it." "WARNING"
        $Answer = Read-Host "(y/n)"
        if ($Answer -eq "y"){

            Write-Log "Packaging the remediation script as an .intunewin package..."

            Make-InTuneWin -SourceFile $RemediationScript
            $RemediationIntuneWinPath = $Global:intunewinpath

            Write-Log ""
            Write-Log "The .intunewin package has been created at: $RemediationIntuneWinPath"
            # Write-Log ""

            # Write-Log "Next we will automatically create the install/uninstall commands. Keep in mind the uninstall command is dummy, it won't do anything by design in this scenario."


            Write-Log ""

            $RemediationScriptName = Split-Path -Path $RemediationScript -Leaf

            $InstallCommand = '%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& ''.\'+"$RemediationScriptName"+'''"'

            Write-Log "InstallCommand: $InstallCommand"
            Write-Log ""

            Write-Log "UninstallCommand (dummy): $InstallCommand"

            Write-Log ""

            Write-Log "Detection script file: $DetectScript"

            Write-Log ""


        }

    }
    # <<< END MARKED FOR FUTURE DELETION (org registry Intune Platform Script, 2026-11) <<<

    Write-Log ""
    Write-Log "Done. Give the assigned devices time to receive the changes, and check their status in the Intune admin center." "SUCCESS"
    Write-Log ""
    Pause

}

# ---------------------------------------------------------------------------
# EspKeepAwake--InTune-Setup helpers. No name here contains "--" (the menu is built from functions
# whose names do). None of them calls exit. The org registry wizard's generic helpers are reused:
# Read-OrgRegistryMenuChoice, Read-OrgRegistryYesNo, Write-OrgRegistryDescriptionLines,
# Read-OrgRegistryCopyChoice, Show-OrgRegistryUploadReview and Show-OrgRegistryMaaGuidance.
# ---------------------------------------------------------------------------

Function Test-EspKeepAwakeApiReady {
    # Whether the Intune API can be offered, without asking anything or touching the network.
    # { Ready; Reason }. The ESP keep-awake upload is built on the org registry upload, so that one's
    # readiness (Intune API loaded, a client secret stored) applies too.
    if ($EspKeepAwakeUploadLoadError) {
        return [pscustomobject]@{ Ready = $false; Reason = "$EspKeepAwakeUploadLoadError" }
    }
    return (Test-OrgRegistryApiReady)
}

Function Connect-EspKeepAwakeApi {
    # The checks before any API call: a stored client secret, the renewal offer
    # (Confirm-GraphUploadSecretFresh), then the token and its application roles
    # (Get-PDOrgRegistryAuthContext). Returns the engine's auth object, or $null after saying why.
    param([Parameter(Mandatory = $true)][string]$Purpose)

    $Ready = Test-EspKeepAwakeApiReady
    if (-not $Ready.Ready) {
        Write-Log "$Purpose is not available: $($Ready.Reason)" 'WARNING'
        return $null
    }

    if (-not (Confirm-GraphUploadSecretFresh)) {
        Write-Log ""
        Write-Log "$Purpose needs a client secret that has not expired. The client secret is set up and rotated with InTuneAPI--Setup-and-Manage." 'WARNING'
        return $null
    }

    try {
        $Auth = Get-PDOrgRegistryAuthContext
        foreach ($Warning in @($Auth.Warnings)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$Warning)) { Write-Log $Warning 'WARNING' }
        }
        return $Auth
    } Catch {
        Show-GraphUploadError -Failure (Get-PDOrgRegistryErrorText -ErrorRecord $_)
        Write-Log ""
        Write-Log "The client secret is set up and rotated with InTuneAPI--Setup-and-Manage." 'WARNING'
        return $null
    }
}

Function Show-EspKeepAwakeGuidedPlatformScript {
    param(
        [Parameter(Mandatory = $true)][string]$PlatformScript,
        [Parameter(Mandatory = $true)][string]$DisplayName,
        [Parameter(Mandatory = $true)][string]$ExistingName,
        [Parameter(Mandatory = $true)][string]$Description,
        [Parameter(Mandatory = $true)][string]$DeployMode
    )

    Clear
    Write-Log ""
    Write-Log "==========================================================================================="
    Write-Log "UPLOAD ESP KEEP-AWAKE PLATFORM SCRIPT TO INTUNE"
    Write-Log "==========================================================================================="
    Write-Log ""
    Write-Log "The Intune Platform Script keeps devices awake during the Autopilot account setup phase, then restores the normal power plan and removes itself. It needs no Git and no network on the device, and it holds no secrets."
    Write-Log ""
    Write-Log "Platform script file: $PlatformScript"
    Write-Log ""
    Write-Log "1. In the Intune admin center, go to Devices > Scripts and remediations, then select the Platform scripts tab."
    Write-Log "   Direct link: https://intune.microsoft.com/#view/Microsoft_Intune_DeviceSettings/DevicesWindowsMenu/~/powershell"
    Write-Log ""
    Write-Log "2. Look for the ESP keep-awake Intune Platform Script for this deploy mode ($DeployMode): ""$ExistingName"""
    Write-Log ""
    Write-Log "Keep only one ESP keep-awake Intune Platform Script per deploy mode. If one already exists, update it instead of adding a second one. A device that receives two copies is not harmed: the second copy finds keep-awake already active." 'WARNING'
    Write-Log ""

    if (Read-OrgRegistryYesNo -Question "Do you need to create a new ESP keep-awake Intune Platform Script for this deploy mode ($DeployMode)?") {

        Write-Log ""
        Write-Log "To create the Intune Platform Script:"
        Write-Log ""
        Write-Log "   1. Click ""Add"", then select ""Windows 10 and later""."
        Write-Log ""
        Write-Log "   2. Name: ""$DisplayName"""
        Write-Log ""
        Write-Log "   3. Description (copy all lines):"
        Write-OrgRegistryDescriptionLines -Description $Description
        Write-Log ""
        Write-Log "   4. Click Next to go to the Script settings page."
        Write-Log ""
        Write-Log "   5. For ""Script location"", select: $PlatformScript"
        Write-Log ""
        Write-Log "   6. For ""Run this script using the logged on credentials"", select: No"
        Write-Log ""
        Write-Log "   7. For ""Enforce script signature check"", select: No"
        Write-Log ""
        Write-Log "   8. For ""Run script in 64-bit PowerShell host"", select: Yes"
        Write-Log ""
        Write-Log "   9. Click Next to go to the Scope tags page. Add scope tags if the tenant uses them."
        Write-Log ""
        Write-Log "  10. Click Next to go to the Assignments page. Assign device groups or user groups (or All devices / All users). Device groups run the Intune Platform Script in the device setup phase, so the device is already kept awake when account setup starts. User groups run it when the user signs in, early in account setup, which is normally well before the device would go to sleep. Either way it runs as SYSTEM, changes nothing on devices that have already finished setup, and a second run (another user, another copy) is harmless. Start with a small test group."
        Write-Log ""
        Write-Log "  11. Click Next, then ""Add""."
        Write-Log ""

    } else {

        Write-Log ""
        Write-Log "To update the existing Intune Platform Script, open it, select Properties, and edit each section:"
        Write-Log ""
        Write-Log "   1. Basics:"
        Write-Log "        Name: ""$DisplayName"""
        Write-Log "        Description (copy all lines):"
        Write-OrgRegistryDescriptionLines -Description $Description -Indent '            '
        Write-Log ""
        Write-Log "   2. Script settings:"
        Write-Log "        Script location: $PlatformScript"
        Write-Log "        Run this script using the logged on credentials: No"
        Write-Log "        Enforce script signature check: No"
        Write-Log "        Run script in 64-bit PowerShell host: Yes"
        Write-Log ""
        Write-Log "   3. Assignments: device groups or user groups (or All devices / All users). Device groups run it in the device setup phase, so the device is already kept awake when account setup starts. User groups run it when the user signs in, early in account setup."
        Write-Log ""
        Write-Log "   4. Click ""Review + save"", then ""Save""."
        Write-Log ""

    }

    Pause
}

Function Read-EspKeepAwakeAssignment {
    # The group prompt for the ESP keep-awake Intune Platform Script. Returns { Cancelled; Keep; Targets; Lines }.
    param(
        [Parameter(Mandatory = $true)][object]$Plan,
        [Parameter(Mandatory = $true)][object]$KeepOption,
        [AllowNull()][object]$AuthContext
    )

    $Type = [string]@($Plan.Entries)[0].Type

    While ($true) {

        Write-Log ""
        if ($KeepOption.Available) {
            Write-Log "Current assignments:"
            foreach ($Line in @(Get-PDOrgRegistryAssignmentLines -Type $Type -Assignments @($KeepOption.Assignments) -AuthContext $AuthContext)) { Write-Log "     $Line" }
            Write-Log ""
        } elseif (-not [string]::IsNullOrWhiteSpace([string]$KeepOption.Reason) -and @($Plan.Entries | Where-Object { $_.Action -eq 'Update' }).Count -gt 0) {
            Write-Log $KeepOption.Reason
        }

        $Note = @("NOTE: Device groups and user groups both work (or /AllDevices, /AllUsers). Device groups run the Intune Platform Script in the device setup phase, so the device is already kept awake when account setup starts. User groups run it when the user signs in, early in account setup, which is normally well before the device would go to sleep. It runs as SYSTEM either way and changes nothing on devices that have already finished setup.")
        if ($KeepOption.Available) { $Note += "Press Enter to keep the current assignments, or type exit to cancel." }
        else { $Note += "Type exit to cancel." }

        $Prompt = "Enter the groups to assign the ESP keep-awake Intune Platform Script to, separated by ';' (for example: Test Devices; Lab Devices). Use exact group names or object IDs, or /AllDevices or /AllUsers for Intune's built-in targets."
        [string[]]$Terms = @(Read-IntuneGroupList -Intent 'Groups' -Prompt $Prompt -Note $Note)

        if ($Terms.Count -eq 1 -and $Terms[0] -ieq 'exit') {
            return [pscustomobject]@{ Cancelled = $true; Keep = $false; Targets = @(); Lines = @() }
        }

        if ($Terms.Count -eq 0) {
            if ($KeepOption.Available) {
                $Lines = @(Get-PDOrgRegistryAssignmentLines -Type $Type -Assignments @($KeepOption.Assignments) -AuthContext $AuthContext)
                $Targets = @(@($KeepOption.Assignments) | ForEach-Object { Get-PDGraphPropertyValue -Object $_ -Name 'target' })
                return [pscustomobject]@{ Cancelled = $false; Keep = $true; Targets = $Targets; Lines = $Lines }
            }
            Write-Log "Enter at least one group." 'ERROR'
            continue
        }

        try {
            $Resolved = @(Resolve-PDGraphGroups -RequiredGroups $Terms -AuthContext $AuthContext -Stage 'Groups')
            $Targets = @(ConvertTo-PDOrgRegistryTargets -ResolvedGroups $Resolved)
        } Catch {
            Show-GraphUploadError -Failure (Get-PDOrgRegistryErrorText -ErrorRecord $_)
            continue
        }

        $Lines = @()
        foreach ($Group in $Resolved) {
            if (([string]$Group.Id).StartsWith('/')) { $Lines += [string]$Group.DisplayName } else { $Lines += ('{0} ({1})' -f $Group.DisplayName, $Group.Id) }
        }
        return [pscustomobject]@{ Cancelled = $false; Keep = $false; Targets = $Targets; Lines = $Lines }
    }
}

Function Invoke-EspKeepAwakeIntuneDeletionList {
    # The deletion list (every ESP keep-awake Intune Platform Script, all deploy modes). Objects just
    # uploaded are listed and cannot be selected. Nothing is pre-selected and no backup file is
    # written: each object's name, ID and assignments go to the Setup log before it is deleted.
    param(
        [AllowNull()][object]$AuthContext,
        [AllowEmptyCollection()][string[]]$JustUploadedIds = @()
    )

    $EngineLog = { param($Message, $Level) Write-Log $Message $Level -LogOnly }
    $AfterUpload = (@($JustUploadedIds).Count -gt 0)

    Write-Log ""
    Write-Log "==========================================================================================="
    if ($AfterUpload) {
        Write-Log "OPTIONAL CLEANUP: DELETE OLD ESP KEEP-AWAKE COPIES FROM INTUNE"
    } else {
        Write-Log "VIEW AND DELETE ESP KEEP-AWAKE COPIES IN INTUNE"
    }
    Write-Log "==========================================================================================="
    Write-Log ""
    if ($AfterUpload) {
        Write-Log "The upload is finished. This last step is optional cleanup: it lists every ESP keep-awake Intune Platform Script in Intune, in all deploy modes, so old or duplicate copies (earlier versions, other deploy modes) can be deleted. The copy just uploaded is marked and cannot be deleted here."
    } else {
        Write-Log "This lists every ESP keep-awake Intune Platform Script in Intune, in all deploy modes, so old or duplicate copies (earlier versions, other deploy modes) can be deleted."
    }
    Write-Log ""
    Write-Log "Reading the ESP keep-awake Intune Platform Scripts in Intune..."

    try {
        $Inventory = @(Get-PDEspKeepAwakeIntuneObjects -AuthContext $AuthContext)
    } Catch {
        Show-GraphUploadError -Failure (Get-PDOrgRegistryErrorText -ErrorRecord $_)
        Write-Log "Nothing was deleted." 'WARNING'
        return
    }

    $List = @(Get-PDOrgRegistryDeletionList -Inventory $Inventory -JustUploadedIds $JustUploadedIds)

    Write-Log ""
    Write-Log "Copies found (every Intune Platform Script whose name starts with ""POWERDEPLOY ESP KEEP-AWAKE:""):"
    Write-Log ""

    if ($List.Count -eq 0) {
        Write-Log "There are no ESP keep-awake Intune Platform Scripts in Intune, so there is nothing to delete." 'WARNING'
        return
    }

    foreach ($Item in $List) {
        $Mark = ''
        if ($Item.JustUploaded) { $Mark = ' (just uploaded)' }
        Write-Log ("{0,3}. {1}{2}" -f $Item.Number, $Item.DisplayName, $Mark)
        Write-Log ("     Deploy mode: {0} | Commit: {1} | Last modified: {2}" -f $Item.DeployMode, $Item.Commit, $Item.LastModified)
        Write-Log ("     ID: {0}" -f $Item.Id)
        Write-Log ("     Groups: {0}" -f (@($Item.AssignmentLines) -join '; '))
    }
    Write-Log ""

    if (@($List | Where-Object { $_.Selectable }).Count -eq 0) {
        Write-Log "No cleanup needed: the copy just uploaded is the only ESP keep-awake Intune Platform Script in Intune. Nothing was deleted."
        return
    }

    While ($true) {
        Write-Log "To delete old copies, enter their numbers, separated by commas. Press Enter to keep them all and delete nothing." 'WARNING'
        $Answer = [string](Read-Host "Numbers")
        $Selection = ConvertFrom-PDOrgRegistryDeletionSelection -Text $Answer -List $List
        if (@($Selection.Errors).Count -gt 0) {
            foreach ($Problem in @($Selection.Errors)) { Write-Log $Problem 'ERROR' }
            continue
        }
        break
    }

    $Selected = @($Selection.Selected)
    if ($Selected.Count -eq 0) {
        Write-Log "Nothing was deleted."
        return
    }

    Write-Log ""
    Write-Log "These will be deleted from Intune:" 'WARNING'
    foreach ($Item in $Selected) { Write-Log ("     {0}. {1} ({2})" -f $Item.Number, $Item.DisplayName, $Item.Id) }
    Write-Log "Deleting them changes nothing on devices: a device that is still kept awake restores its normal power plan on its own when account setup finishes or its time limit passes. Devices that have not run the script yet no longer receive it."
    Write-Log ""

    if (-not (Read-GraphUploadYesNo -Question ("Delete {0} object(s) from Intune now?" -f $Selected.Count) -Default $false)) {
        Write-Log "Nothing was deleted."
        return
    }

    Write-Log ""
    $Blocked = $false
    $Deleted = 0
    foreach ($Item in $Selected) {
        $Outcome = Remove-PDEspKeepAwakeIntuneObject -AuthContext $AuthContext -Entry $Item -Log $EngineLog
        switch ([string]$Outcome.Result) {
            'Deleted'     { Write-Log ("Deleted: {0} ({1})" -f $Item.DisplayName, $Item.Id) 'SUCCESS'; $Deleted++ }
            'AlreadyGone' { Write-Log ("Already gone from Intune: {0} ({1})" -f $Item.DisplayName, $Item.Id) 'WARNING' }
            default {
                Write-Log ("Not deleted: {0} ({1}). {2}" -f $Item.DisplayName, $Item.Id, $Outcome.Message) 'ERROR'
                if ($Outcome.ApprovalRequired) { $Blocked = $true }
            }
        }
    }
    if ($Blocked) { Show-OrgRegistryMaaGuidance }
    if ($Deleted -gt 0) { Write-Log "The Setup log records the name, ID and assignments of each object before it was deleted: $LogPath" }
}

Function Invoke-EspKeepAwakeIntuneDeletion {
    # The first question's "View and delete": no deploy mode and no script, only the deletion list.
    Clear

    $Auth = Connect-EspKeepAwakeApi -Purpose 'Viewing and deleting ESP keep-awake Intune Platform Scripts'
    if ($null -eq $Auth) { Pause; return }

    Invoke-EspKeepAwakeIntuneDeletionList -AuthContext $Auth.AuthContext -JustUploadedIds @()
    Write-Log ""
    Pause
}

Function Invoke-EspKeepAwakeIntuneAutoUpload {
    <#
        Automatic setup via API for the ESP keep-awake Intune Platform Script
        (Other_Tools\Upload-InTuneEspKeepAwakeScript.ps1 does the Graph work). Returns { Reason;
        Pending }: Pending is $true when it was not set up and verified. Reason is NotReady when the
        API could not be used at all (the caller then goes straight to the guided manual steps);
        otherwise the caller offers them.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$DeployMode,
        [Parameter(Mandatory = $true)][string]$PlatformScript,
        [Parameter(Mandatory = $true)][hashtable]$Metadata,
        # SHA256 of the script file taken right after it was generated. When given, a file that no
        # longer matches is not uploaded (Reason = Changed), and no guided steps are offered for it.
        [AllowEmptyString()][string]$ExpectedSha256 = ''
    )

    $Outcome = [pscustomobject]@{ Reason = 'NotReady'; Pending = $true }
    $EngineLog = { param($Message, $Level) Write-Log $Message $Level -LogOnly }

    Clear
    Write-Log "==========================================================================================="
    Write-Log "AUTOMATIC SETUP VIA API"
    Write-Log "==========================================================================================="
    Write-Log ""

    $Auth = Connect-EspKeepAwakeApi -Purpose 'Automatic setup via API'
    if ($null -eq $Auth) { return $Outcome }

    $Outcome.Reason = 'Stopped'
    $Writing = $false

    try {

        Write-Log "Reading the ESP keep-awake Intune Platform Scripts in Intune..."
        $Inventory = @(Get-PDEspKeepAwakeIntuneObjects -AuthContext $Auth.AuthContext)
        $Plan = New-PDEspKeepAwakeUploadPlan -Inventory $Inventory -DeployMode $DeployMode

        if ($Plan.NeedsChoice) {
            $Pick = Read-OrgRegistryCopyChoice -Entry @($Plan.Entries)[0] -DeployMode $DeployMode
            if ([string]::IsNullOrWhiteSpace($Pick)) {
                Write-Log "Cancelled. Nothing was changed in Intune." 'WARNING'
                return $Outcome
            }
            $Plan = New-PDEspKeepAwakeUploadPlan -Inventory $Inventory -DeployMode $DeployMode -SelectedId $Pick
        }

        $Entry = @($Plan.Entries)[0]
        Write-Log ""
        if ($Entry.Action -eq 'Create') {
            Write-Log ("{0}: none exists for deploy mode {1}, so a new one will be created." -f $Entry.TypeLabel, $DeployMode)
        } else {
            Write-Log ("{0}: the existing one will be updated: {1} ({2})" -f $Entry.TypeLabel, $Entry.Target.DisplayName, $Entry.Target.Id)
        }

        $KeepOption = Get-PDOrgRegistryKeepOption -Plan $Plan

        # Groups, then the overlap check. A shared group is only a warning (a second copy on a device
        # is harmless); answering n goes back to the groups.
        While ($true) {
            $Assignment = Read-EspKeepAwakeAssignment -Plan $Plan -KeepOption $KeepOption -AuthContext $Auth.AuthContext
            if ($Assignment.Cancelled) {
                Write-Log "Cancelled. Nothing was changed in Intune." 'WARNING'
                return $Outcome
            }

            $Overlaps = @(Find-PDOrgRegistryAssignmentOverlap -Inventory $Inventory -Plan $Plan -Targets @($Assignment.Targets) -AuthContext $Auth.AuthContext)
            if ($Overlaps.Count -eq 0) { break }

            Write-Log ""
            Write-Log "Other ESP keep-awake Intune Platform Scripts are already assigned to a group this upload uses:" 'WARNING'
            foreach ($Overlap in $Overlaps) {
                Write-Log ("     {0} (deploy mode: {1})" -f $Overlap.DisplayName, $(if ([string]::IsNullOrWhiteSpace([string]$Overlap.DeployMode)) { '(name not recognized)' } else { $Overlap.DeployMode })) 'WARNING'
                Write-Log ("        ID: {0} | Shared group: {1}" -f $Overlap.Id, $Overlap.SharedTarget) 'WARNING'
            }
            Write-Log "A device in both groups runs both copies. That is harmless (the second copy finds keep-awake already active), but one copy per device is enough."
            Write-Log ""
            if (Read-GraphUploadYesNo -Question 'Continue with these groups?' -Default $true -Note 'Answer n to enter the groups again.') { break }
        }

        # Fingerprint of the file the review covers; the engine refuses it if it changes after this.
        # It must still be the file the generator wrote: it runs as SYSTEM on every assigned device.
        $ScriptFile = Get-PDOrgRegistryFileFingerprint -Path $PlatformScript
        if (-not [string]::IsNullOrWhiteSpace($ExpectedSha256) -and ([string]$ScriptFile.Sha256 -ne $ExpectedSha256.Trim().ToUpperInvariant())) {
            Write-Log "The ESP keep-awake script file changed after it was generated, so it was not uploaded. Nothing was changed in Intune. Run EspKeepAwake--InTune-Setup again to generate a new one: $PlatformScript" 'ERROR'
            $Outcome.Reason = 'Changed'
            $Outcome.Pending = $false
            return $Outcome
        }

        Show-OrgRegistryUploadReview -Plan $Plan -Metadata @{ PlatformScript = $Metadata } -Assignment $Assignment -Auth $Auth

        if (-not (Read-GraphUploadYesNo -Question 'Make these changes in Intune now?' -Default $false)) {
            Write-Log "Cancelled. Nothing was changed in Intune." 'WARNING'
            return $Outcome
        }

        Write-Log ""
        Write-Log "Writing to Intune, then reading everything back to check it..."
        Write-Log ""

        $UploadArguments = @{ AuthContext = $Auth.AuthContext; Plan = $Plan; Metadata = $Metadata; ScriptFile = $ScriptFile; Log = $EngineLog }
        if ($Assignment.Keep) { $UploadArguments['KeepAssignments'] = $true } else { $UploadArguments['Targets'] = @($Assignment.Targets) }
        $Writing = $true
        $Result = Invoke-PDEspKeepAwakeUpload @UploadArguments

        foreach ($Object in @($Result.Objects)) {
            if ($Object.Status -eq 'Verified') {
                $Done = 'updated'
                if ($Object.Action -eq 'Create') { $Done = 'created' }
                Write-Log ("{0} {1}, assigned and verified." -f $Object.TypeLabel, $Done) 'SUCCESS'
                Write-Log ("     Name: {0}" -f $Object.DisplayName)
                Write-Log ("     ID: {0}" -f $Object.Id)
                Write-Log ("     Intune admin center: {0}" -f $Object.PortalUrl)
            } elseif ($Object.Status -eq 'Failed') {
                Write-Log ("{0}: the automatic setup failed." -f $Object.TypeLabel) 'ERROR'
                Show-GraphUploadError -Failure $Object.Message
            } else {
                Write-Log ("{0}: {1}" -f $Object.TypeLabel, $Object.Message) 'WARNING'
            }
            Write-Log ""
        }

        if ($Result.ApprovalRequired) { Show-OrgRegistryMaaGuidance }

        if ($Result.Success) {
            $Outcome.Reason = 'Done'
            $Outcome.Pending = $false
            Write-Log "Next: an optional cleanup step lists any older ESP keep-awake copies in Intune so they can be deleted. Nothing is deleted without confirmation."
            Pause
            $JustUploaded = @(@($Result.Objects) | ForEach-Object { [string]$_.Id })
            Invoke-EspKeepAwakeIntuneDeletionList -AuthContext $Auth.AuthContext -JustUploadedIds $JustUploaded
            Write-Log ""
        } else {
            $Outcome.Reason = 'Failed'
        }

        return $Outcome

    } Catch {

        Show-GraphUploadError -Failure (Get-PDOrgRegistryErrorText -ErrorRecord $_)
        if ($Writing) { Write-Log "The results above show what was changed in Intune." 'WARNING' }
        else { Write-Log "Nothing was changed in Intune." 'WARNING' }
        return $Outcome

    }
}

# Keeps devices awake during the Autopilot ESP account setup phase (Templates\EspKeepAwake-PlatformScript_TEMPLATE.ps1,
# generated by Other_Tools\Generate_Install-Command.ps1 EspKeepAwakePlatformScript) and sets it up in Intune.
Function EspKeepAwake--InTune-Setup {

    # The Intune Platform Script's name and description come from Other_Tools\EspKeepAwake-Intune_Helpers.ps1
    if ($EspKeepAwakeIntuneHelpersLoadError) {
        Write-Log "EspKeepAwake--InTune-Setup cannot run: $EspKeepAwakeIntuneHelpersLoadError" "ERROR"
        return
    }

    Write-Log "==========================================================================================="
    Write-Log "SCRIPT: $LocalFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | START"
    Write-Log "==========================================================================================="
    Write-Log ""
    Write-Log "ESP KEEP-AWAKE - INTUNE SETUP"
    Write-Log ""
    Write-Log "Keeps devices awake during the account setup phase of the Windows Autopilot Enrollment Status Page (ESP)."
    Write-Log ""
    Write-Log "Why: account setup follows the device's normal power plan. Once the display turns off and a Modern Standby device goes to sleep, the network drops and app installs stall or fail."
    Write-Log "What: an Intune Platform Script switches a device that is still in Autopilot setup to a temporary power plan (display off, sleep and hibernate: never). A scheduled task restores the normal power plan and removes itself when account setup finishes or a time limit passes."
    Write-Log "It changes nothing on devices that have already finished setup. It holds no secrets and needs no Git and no network on the device."
    Write-Log ""
    Write-Log "What do you want to do?" 'WARNING'
    Write-Log ""
    Write-Log "     1 - Generate the ESP keep-awake Intune Platform Script and set it up"
    Write-Log "     2 - View and delete existing ESP keep-awake Intune Platform Scripts"
    Write-Log ""

    if ((Read-OrgRegistryMenuChoice -Choices @('1', '2')) -eq '2') {
        Invoke-EspKeepAwakeIntuneDeletion
        return
    }

    # The deploy mode names the Intune Platform Script and is stamped into it.
    $RepoUrl = Set-URL

    Write-Log ""
    Write-Log "Generating the ESP keep-awake script file for the Intune Platform Script..."
    Write-Log ""

        # Only DeployMode: the generator refuses anything else, and it logs every value it receives.
        # The repository URL goes without credentials: this script does not use it, and the generator
        # logs it (Get-PDEspKeepAwakeGeneratorRepoUrl).
        $PlatformReturn = @(& $GenerateInstallCommand_ScriptPath `
        -DesiredFunction "EspKeepAwakePlatformScript" `
        -RepoURL (Get-PDEspKeepAwakeGeneratorRepoUrl -Url $RepoUrl) `
        -RepoNickName $Global:TargetRepoNickName `
        -RepoBranch $Global:RepoBranch `
        -TargetWorkingDirectory $Global:TargetWorkingDirectory `
        -FunctionParams @{ DeployMode = $Global:DeployMode }) | Select-Object -Last 1

        if ((-not ($PlatformReturn -is [hashtable])) -or [string]::IsNullOrWhiteSpace($PlatformReturn.PlatformScript) -or (-not (Test-Path -LiteralPath $PlatformReturn.PlatformScript))) {
            Write-Log "The ESP keep-awake script file could not be generated. See the Generator_Logs folder for details." "ERROR"
            return
        }
        if ([string]$PlatformReturn.PlatformScriptDeployMode -cne [string]$Global:DeployMode) {
            Write-Log "The ESP keep-awake script file was generated for a different deploy mode ($($PlatformReturn.PlatformScriptDeployMode), not $Global:DeployMode). Nothing was set up." "ERROR"
            return
        }

        $PlatformScript = $PlatformReturn.PlatformScript
        # Pinned now, so the API upload can refuse a file that changed while the questions were asked.
        $PlatformScriptSha256 = ''
        try { $PlatformScriptSha256 = [string](Get-FileHash -LiteralPath $PlatformScript -Algorithm SHA256 -ErrorAction Stop).Hash } Catch { $PlatformScriptSha256 = '' }
        if ([string]::IsNullOrWhiteSpace($PlatformScriptSha256)) {
            Write-Log "The ESP keep-awake script file could not be read after it was generated: $PlatformScript" "ERROR"
            return
        }
        $PlatformScriptSourceCommit = $PlatformReturn.PlatformScriptSourceCommit
        if ([string]::IsNullOrWhiteSpace($PlatformScriptSourceCommit)) { $PlatformScriptSourceCommit = Get-PDEspKeepAwakeSourceCommit -RepoRoot $RepoRoot }
        $PlatformScriptGeneratedAt = $PlatformReturn.PlatformScriptGeneratedAt

    # Name, description and file name (Other_Tools\EspKeepAwake-Intune_Helpers.ps1)
    $DisplayName = Get-PDEspKeepAwakeIntuneDisplayName -DeployMode $Global:DeployMode -SourceCommit $PlatformScriptSourceCommit
    $Description = Get-PDEspKeepAwakeIntuneDescription -DeployMode $Global:DeployMode -SourceCommit $PlatformScriptSourceCommit -GeneratedAt $PlatformScriptGeneratedAt
    $FileName = Get-PDEspKeepAwakePlatformScriptFileName -SourceCommit $PlatformScriptSourceCommit
    # How an existing copy for this deploy mode is named, whatever its [VER: ...]
    $ExistingName = Get-PDEspKeepAwakeIntuneDisplayName -DeployMode $Global:DeployMode -SourceCommit '...'

    Clear
    Write-Log ""
    Write-Log "The ESP keep-awake script file has been created." "SUCCESS"
    Write-Log ""
    Write-Log "Platform script file: $PlatformScript"
    Write-Log ""

    # Automatic setup via API is offered only when this PC has a client secret stored.
    $Pending = $true
    $Api = Test-EspKeepAwakeApiReady

    if ($Api.Ready) {

        Write-Log "How do you want to set it up?" 'WARNING'
        Write-Log ""
        Write-Log "     1 - Guided manual steps"
        Write-Log "     2 - Automatic via API"
        Write-Log ""

        if ((Read-OrgRegistryMenuChoice -Choices @('1', '2')) -eq '2') {

            $Metadata = @{ DisplayName = $DisplayName; Description = $Description; FileName = $FileName }
            $Outcome = Invoke-EspKeepAwakeIntuneAutoUpload -DeployMode $Global:DeployMode -PlatformScript $PlatformScript -Metadata $Metadata -ExpectedSha256 $PlatformScriptSha256
            $Pending = [bool]$Outcome.Pending

            # A script file that changed after it was generated is never offered for upload by hand either.
            if ($Outcome.Reason -eq 'Changed') {
                Write-Log ""
                Pause
                return
            }

            if ($Pending) {
                Write-Log ""
                if ($Outcome.Reason -eq 'NotReady') {
                    Write-Log "Continuing with the guided manual steps." 'WARNING'
                    Pause
                } elseif (-not (Read-GraphUploadYesNo -Question "Show the guided manual steps for the ESP keep-awake Intune Platform Script?" -Default $true)) {
                    $Pending = $false
                }
            }
        }

    } else {

        Write-Log "Automatic setup via API is not available: $($Api.Reason)" 'WARNING'
        Write-Log "Continuing with the guided manual steps." 'WARNING'
        Write-Log ""
        Pause

    }

    if ($Pending) {
        Show-EspKeepAwakeGuidedPlatformScript -PlatformScript $PlatformScript -DisplayName $DisplayName `
            -ExistingName $ExistingName -Description $Description -DeployMode $Global:DeployMode
    }

    Write-Log ""
    Write-Log "Done. Give the assigned devices time to receive the changes, and check their status in the Intune admin center." "SUCCESS"
    Write-Log ""
    Pause

}

# Writes the organization registry values straight to THIS PC, for a machine that no PowerDeploy
# registry remediation targets yet. Same prompts as OrganizationRegistryEntries--InTune-Setup, the same
# value layout and defaults (Generate_Install-Command.ps1 -> OrgRegistryChangesString), and the same
# write / lock down / read back script the Intune remediation runs on endpoints.
Function OrganizationRegistryEntries--Local-Setup {

    Write-Log "==========================================================================================="
    Write-Log "SCRIPT: $LocalFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | START"
    Write-Log "==========================================================================================="
    Write-Log ""
    Write-Log "ORGANIZATION REGISTRY ENTRIES - LOCAL SETUP"
    Write-Log ""
    Write-Log "This function is used to set up the custom Organization Registry Entries manually."
    Write-log "This is useful on a fresh PC or when no PowerDeploy registry remediation from Intune targets this PC yet." "INFO2"
    Write-Log "In the future if an automated remediation does target this PC, the remediation's values will replace the local values you have set up manually." "INFO2"

    [hashtable]$FunctionParams = Read-OrgRegistryEntryValues -Target 'Local'

    Write-Log "Building the registry values..." "INFO2"
    Write-Log ""

    $RegistryChanges = [string](@(& $GenerateInstallCommand_ScriptPath `
        -DesiredFunction "OrgRegistryChangesString" `
        -TargetWorkingDirectory $WorkingDirectory `
        -FunctionParams $FunctionParams) | Select-Object -Last 1)

    $Entries = @([regex]::Matches($RegistryChanges, '-KeyPath "(?<k>(?:[^"]|"")*)" -ValueName "(?<n>(?:[^"]|"")*)" -ValueType "(?:[^"]|"")*" -Value "(?<v>(?:[^"]|"")*)"'))

    if ($Entries.Count -eq 0) {
        Write-Log "Could not build the registry values; nothing was written. See the Generator_Logs folder for details." "ERROR"
        return
    }

    Write-Log ""
    Write-Log "==========================================================================================="
    Write-Log "REVIEW"
    Write-Log "==========================================================================================="
    Write-Log ""
    Write-Log "These values will be written to this PC's registry:"
    Write-Log ""
    foreach ($Entry in $Entries) {
        $ShownValue = $Entry.Groups['v'].Value -replace '""', '"'
        if ([string]::IsNullOrEmpty($ShownValue)) { $ShownValue = "(blank)" } else { $ShownValue = Get-PDLogValue -Name $Entry.Groups['n'].Value -Value $ShownValue }
        Write-Log ("   {0}\{1} = {2}" -f $Entry.Groups['k'].Value, $Entry.Groups['n'].Value, $ShownValue) "INFO2"
    }
    Write-Log ""
    Write-Log "StorageAccountName and the two JSON paths are the defaults in Other_Tools\Generate_Install-Command.ps1 (OrgRegistryChangesString)." "INFO2"
    Write-Log ""

    Write-Log "Write these values to this PC's registry now?" "WARNING"
    $Answer = Read-Host "(y/n)"
    While ($Answer -ne "y" -and $Answer -ne "n") {
        Write-Log "Invalid choice. Please enter 'y' or 'n'." "ERROR"
        $Answer = Read-Host "(y/n)"
    }
    Write-Log ""

    if ($Answer -ne "y") {
        Write-Log "Cancelled; nothing was written." "WARNING"
        return
    }

    Write-Log "Writing the values, locking down the key, and reading them back..." "INFO2"
    Write-Log ""

    # Guarded like Git-Runner guards the same call: a terminating error inside the template must not
    # escape into the menu, and a stale exit code from earlier must not read as success.
    $global:LASTEXITCODE = 1
    try {
        & $General_RemediationScript_Registry_TEMPLATE `
            -RegistryChanges $RegistryChanges `
            -WorkingDirectory $WorkingDirectory `
            -RepoNickName $ThisRepoNickName `
            -function 'Remediate' `
            -AlsoLockDown $True
        $ExitCode = $global:LASTEXITCODE
    } catch {
        # Only the kind of error: its message can repeat a value that was being written
        Write-Log "The registry write stopped with an error: $($_.Exception.GetType().Name)" "ERROR"
        $ExitCode = 1
    }

    Write-Log ""

    if ($ExitCode -ne 0) {
        Write-Log "The registry values could not all be written and confirmed (exit code $ExitCode). See the output above and the Detection_Logs folder." "ERROR"
        return
    }

    # On endpoints, Git-Runner's Security_Manager.ps1 also locks the parent key (the template only
    # locks keys it creates). Same call, so this PC ends up with the same ACLs as a managed endpoint.
    $global:LASTEXITCODE = 1
    try {
        & "$RepoRoot\Configurators\Configure-Registry.ps1" -KeyOnly $true -KeyPath 'HKLM:\SOFTWARE\PowerDeploy' -Function "Lockdown" -WorkingDirectory $WorkingDirectory
        $LockExitCode = $global:LASTEXITCODE
    } catch {
        Write-Log "Locking down HKLM\SOFTWARE\PowerDeploy stopped with an error: $_" "ERROR"
        $LockExitCode = 1
    }

    Write-Log ""

    if ($LockExitCode -ne 0) {
        Write-Log "The values were written and confirmed, but HKLM\SOFTWARE\PowerDeploy could not be locked down to SYSTEM and Administrators (exit code $LockExitCode). See the Config_Logs folder." "ERROR"
        return
    }

    Write-Log "All values were written to this PC's registry and confirmed." "SUCCESS"
    Write-Log "Close and reopen Setup so it picks up the new values." "WARNING"
    Write-Log ""

}

# DONE 2/19/26 - Keeping simple for now
Function Adobe-Apps-FullCleanup--Uninstall-Local{

    Clear 

    & $AdobeUninstallCleanup_ScriptPath -WorkingDirectory $WorkingDirectory


}


#region Intune API upload (Graph) - menu, its helpers, and the wizards' publishing helpers

# ---------------------------------------------------------------------------
# Intune upload: credential provisioning menu (spec 7.2)
#
# Only InTuneAPI--Setup-and-Manage has '--' in its name, because the reflection menu at the end
# of this script lists every function whose name contains '--'. Everything else here is a helper it
# calls. None of these functions prompt for metadata or publish anything: they create, test, rotate
# and remove ONE thing, the credential the uploader uses. Publishing stays with the upload entry
# point, and the guided walkthrough is always still available.
#
# No function here calls exit, and every failure is reported and returns to this menu, because an
# error in this menu must never close Setup for the technician.
# ---------------------------------------------------------------------------

Function Show-GraphUploadMenu {

    Clear

    Write-Log "==========================================================================================="
    Write-Log "============== Intune API upload: setup ==================================================================="
    Write-Log "==========================================================================================="
    Write-Log ""
    Write-Log "This menu manages the credential that PowerDeploy uses to publish apps through Microsoft Graph."
    Write-Log "It is stored only on this Windows account, protected by Windows DPAPI. It is never stored in the fleet registry, in this repo, or in any log."
    Write-Log ""
    Write-Log "1 - Azure App Registration - Setup/Config (prerequisite for API uploads)"
    Write-Log "2 - Azure App Registration - Test config"
    Write-Log "3 - Azure App Registration - Rotate local PC secret"
    Write-Log "4 - Azure App Registration - Remove local PC secret"
    Write-Log "5 - MAA Exclusions - Setup/Config manually (not prerequisite, useful if your tenant has MAA enabled)"
    Write-Log "0 - Return"
    Write-Log ""

}

Function Show-GraphUploadError {
    param(
        [Parameter(Mandatory = $true)][AllowNull()][object]$Failure
    )

    # Errors from the Graph helper library arrive already sanitized. Anything else (a .NET fault,
    # an unexpected cmdlet error) is shown through Remove-UrlCredential as well, so a URL carrying
    # credentials can never reach the console or the log from here (spec 11.1).
    $message = 'Unknown error.'

    try {
        if ($null -ne $Failure.Exception -and -not [string]::IsNullOrWhiteSpace($Failure.Exception.Message)) {
            $message = [string]$Failure.Exception.Message
        } elseif ($null -ne $Failure) {
            $message = [string]($Failure | Out-String).Trim()
        }
    } Catch {
        $message = 'Unknown error.'
    }

    if (Get-Command -Name 'Remove-UrlCredential' -CommandType Function -ErrorAction SilentlyContinue) {
        $message = Remove-UrlCredential -Url $message
    }

    foreach ($line in ($message -split "`r?`n")) {
        if (-not [string]::IsNullOrWhiteSpace($line)) { Write-Log $line.Trim() 'ERROR' }
    }
}

Function Read-GraphUploadYesNo {
    param(
        [Parameter(Mandatory = $true)][string]$Question,
        [bool]$Default = $true,
        [string]$Note = ''
    )

    Write-Log $Question 'WARNING'

    if (-not [string]::IsNullOrWhiteSpace($Note)) {
        foreach ($line in ($Note -split "`r?`n")) {
            if (-not [string]::IsNullOrWhiteSpace($line)) { Write-Log ("     " + $line.Trim()) 'INFO2' }
        }
    }

    $hint = '(y/n) [n]'
    if ($Default) { $hint = '(y/n) [y]' }

    While ($true) {

        $Answer = ([string](Read-Host $hint)).Trim().ToLowerInvariant()

        if ([string]::IsNullOrWhiteSpace($Answer)) { return $Default }
        if ($Answer -eq 'y') { return $true }
        if ($Answer -eq 'n') { return $false }

        Write-Log "Invalid input. Please enter 'y' for yes or 'n' for no." 'ERROR'

    }
}

Function Read-GraphUploadTenantId {

    # Spec 7.2 step 1: collect the tenant ID, then sign in. A value that is not a GUID is refused
    # rather than sent to the sign-in, and Enter is allowed to mean "accept whichever tenant the
    # account signs in to" - the session is still verified before anything is written.
    While ($true) {

        Write-Log "Enter your Tenant ID (Entra admin center > Overview > Tenant ID)." 'WARNING'
        Write-Log "     Or press Enter to use the tenant of the account you sign in with." 'INFO2'

        $Answer = ([string](Read-Host "Tenant ID")).Trim()

        if ([string]::IsNullOrWhiteSpace($Answer)) {
            if (-not (Read-GraphUploadYesNo -Question "Continue without naming the tenant?" -Default $false)) { return $null }
            return ''
        }

        $Parsed = [guid]::Empty
        if ([guid]::TryParse($Answer, [ref]$Parsed)) { return $Parsed.ToString() }

        Write-Log "That is not a Tenant ID GUID, so it was not used." 'ERROR'

    }
}

Function Read-GraphUploadSecretLifetime {

    param([int]$Default = 1)

    # Spec 7.2 step 7: 1 day (24 hours) by default ($PDGraph.DefaultSecretLifetimeDays), because the
    # secret can change Intune apps and scripts fleet-wide; a different lifetime consistent with
    # tenant policy is accepted. The service still decides what the tenant really allows.
    While ($true) {

        Write-Log "How many days should this PC's secret last before it has to be rotated?" 'WARNING'
        Write-Log "     Press Enter for $Default day(s) ($($Default * 24) hours). A short lifetime limits how long a copied secret could be used; uploads offer to sign in and create a new one when it has expired or is about to." 'INFO2'

        $Answer = ([string](Read-Host "Days")).Trim()

        if ([string]::IsNullOrWhiteSpace($Answer)) { return $Default }

        $Days = 0
        if (-not [int]::TryParse($Answer, [ref]$Days)) {
            Write-Log "Please enter a whole number of days." 'ERROR'
            continue
        }

        if ($Days -lt 1 -or $Days -gt ([int]$PDGraph.MaxSecretLifetimeDays)) {
            Write-Log "Please enter between 1 and $([int]$PDGraph.MaxSecretLifetimeDays) days." 'ERROR'
            continue
        }

        return $Days

    }
}

Function Confirm-GraphUploadAdminModule {

    param([string]$Purpose = 'automatic API setup')

    # The administrator sign-in needs Microsoft.Graph.Authentication. The library only reports it
    # missing (it must never install anything as a side effect of loading - spec 7.1), so the offer
    # to install it lives here, behind an explicit yes. Returns $true when the module is usable.
    $Prerequisite = Get-PDGraphProvisioningPrerequisite

    if ($Prerequisite.Available) { return $true }

    Write-Log "The administrator sign-in function (which is required for $Purpose) needs the Microsoft Graph PowerShell module ($([string]$PDGraph.MgModuleName)), which is not installed for this Windows account." 'WARNING'
    Write-Log ""
    Write-Log "Installation can take place automatically right now, or you can manually install with this command: $([string]$PDGraph.MgModuleInstallHint)"
    Write-Log ""

    $Install = Read-GraphUploadYesNo -Question "Would you like this script to automatically install the Microsoft Graph PowerShell module right now?" -Default $true

    if (-not $Install) {
        Write-Log "Not installed; nothing was changed. Uploads, the Manual setup choice and guided publishing work without it." 'WARNING'
        return $false
    }

    Write-Log ""
    Write-Log "Installing $([string]$PDGraph.MgModuleName) for this Windows account. This can take a minute..." 'INFO2'

    try {

        # Older .NET defaults can refuse the Gallery's TLS 1.2. Only this process is affected.
        $Protocol = [Net.ServicePointManager]::SecurityProtocol
        if ($Protocol -ne [Net.SecurityProtocolType]::SystemDefault -and -not ($Protocol -band [Net.SecurityProtocolType]::Tls12)) {
            [Net.ServicePointManager]::SecurityProtocol = $Protocol -bor [Net.SecurityProtocolType]::Tls12
        }

        # Stock Windows PowerShell 5.1 has no NuGet provider, and Install-Module would otherwise stop
        # to ask for it. -Force on both calls also skips the "untrusted repository" prompt for this
        # one install, without marking PSGallery as trusted.
        $NuGet = Get-PackageProvider -ListAvailable -Name 'NuGet' -ErrorAction SilentlyContinue |
                 Where-Object { $_.Version -ge [version]'2.8.5.201' } | Select-Object -First 1
        if ($null -eq $NuGet) {
            Write-Log "     Installing the NuGet package provider (needed by Install-Module)..." 'INFO2'
            Install-PackageProvider -Name 'NuGet' -MinimumVersion '2.8.5.201' -Scope CurrentUser -Force -ErrorAction Stop | Out-Null
        }

        Install-Module -Name ([string]$PDGraph.MgModuleName) -Repository 'PSGallery' -Scope CurrentUser -Force -ErrorAction Stop

    } Catch {

        Write-Log "The install did not complete:" 'ERROR'
        Show-GraphUploadError $_
        Write-Log "You can retry, or install it yourself with: $([string]$PDGraph.MgModuleInstallHint)" 'WARNING'
        return $false

    }

    $Prerequisite = Get-PDGraphProvisioningPrerequisite

    if (-not $Prerequisite.Available) {
        Write-Log "The install reported no error, but the module still cannot be found. Close and reopen Setup, then try again." 'ERROR'
        return $false
    }

    Write-Log "Installed $([string]$PDGraph.MgModuleName) $($Prerequisite.Version)." 'SUCCESS'
    Write-Log ""
    return $true
}

Function Connect-GraphUploadAdminSession {

    param(
        [switch]$IncludeConsent,
        [string]$Purpose = 'make this change',
        # Known already (the stored credential's tenant, when renewing before an upload): used as
        # it is instead of asking. Anything that is not a GUID is ignored and the question is asked.
        [AllowNull()][string]$TenantId
    )

    # The upload identity is never allowed to manage applications (spec 7.1), so anything here that
    # touches Entra is done by a temporary sign-in as an administrator. This function owns the
    # prompts; the library owns the connection and its verification.
    if (-not (Confirm-GraphUploadAdminModule)) { return $null }

    # A separate variable: the [string] parameter would turn Read-GraphUploadTenantId's $null
    # ("cancelled") into '' ("use the account's tenant").
    $SignInTenant = $null
    $KnownTenant  = [guid]::Empty
    if ((-not [string]::IsNullOrWhiteSpace($TenantId)) -and [guid]::TryParse($TenantId.Trim(), [ref]$KnownTenant)) {
        $SignInTenant = $KnownTenant.ToString()
        Write-Log "Signing in to tenant $SignInTenant (the tenant of the stored credential)." 'INFO2'
    } else {
        $SignInTenant = Read-GraphUploadTenantId
        if ($null -eq $SignInTenant) {
            Write-Log "Cancelled; no sign-in was attempted." 'WARNING'
            return $null
        }
    }

    Write-Log ""
    Write-Log "Opening sign in window to $Purpose." 'WARNING'
    Write-Log ""
    Write-Log "About the permissions requested:"
    Write-Log "  - Read and write applications: finds or creates the PowerDeploy Azure App Registration and adds or removes its secrets."
    if ($IncludeConsent) {
        Write-Log "  - Manage app permission grants and app role assignments: gives that application its three permissions (manage Intune apps; manage Intune scripts - platform scripts and remediations; read groups)."
    }
    Write-Log "  - View users' basic profile: tells Setup which account signed in, so it can check you are in the right tenant."
    Write-Log "  - Maintain access to data you have given it access to: lets the sign-in renew itself so you are not asked again every hour."
    Write-Log "The Microsoft screen may also list permissions your organization approved earlier for Microsoft Graph PowerShell. PowerDeploy only requests the ones above."
    Write-Log "Leave 'Consent on behalf of your organization' unchecked." 'WARNING'
    Write-Log ""

    $Connect = Connect-PDGraphInteractive -TenantId $SignInTenant -IncludeConsent:$IncludeConsent

    if ($Connect.Reason -eq 'ExistingContext') {

        Write-Log $Connect.Message 'WARNING'
        Write-Log "     r - reuse that sign-in" 'INFO2'
        Write-Log "     s - sign in again instead" 'INFO2'
        Write-Log "     anything else - go back" 'INFO2'

        $Answer = ([string](Read-Host "r/s")).Trim().ToLowerInvariant()

        if ($Answer -eq 'r') {
            $Connect = Connect-PDGraphInteractive -TenantId $SignInTenant -ReuseExistingContext
        } elseif ($Answer -eq 's') {
            $Connect = Connect-PDGraphInteractive -TenantId $SignInTenant -IncludeConsent:$IncludeConsent -ReplaceExistingContext
        } else {
            Write-Log "Cancelled; the existing sign-in was left as it was." 'WARNING'
            return $null
        }

    }

    if (-not $Connect.Success) {
        Write-Log $Connect.Message 'ERROR'
        return $null
    }

    Write-Log $Connect.Message 'SUCCESS'
    return $Connect.Session
}

Function Show-GraphUploadSteps {

    param([AllowNull()][object]$Steps)

    foreach ($step in @(Get-PDGraphItems -Payload $Steps)) {
        if ($null -eq $step) { continue }

        $name    = [string](Get-PDGraphPropertyValue -Object $step -Name 'Step')
        $ok      = [bool](Get-PDGraphPropertyValue -Object $step -Name 'Success')
        $message = [string](Get-PDGraphPropertyValue -Object $step -Name 'Message')
        $status  = 'OK   '
        if (-not $ok) { $status = 'FAILED' }

        Write-Log ("     {0} {1,-22} {2}" -f $status, $name, $message) 'INFO2'
    }
}

Function Show-GraphUploadCredentialState {

    $summary = Get-PDGraphCredentialSummary

    Write-Log ""

    if (-not $summary.Stored) {
        Write-Log "No credential is stored for this Windows account yet." 'WARNING'
        Write-Log "     Expected at: $($summary.Path)" 'INFO2'
        return $summary
    }

    # The summary goes through the upload loader, which refuses an expired secret and so returns no
    # details for one. An expired secret is the normal case with a 24-hour lifetime and rotation fixes
    # it, so read the details with the administration loader instead of reporting a broken file.
    $details = $summary
    $expired = $false
    if (-not $summary.Usable) {
        try {
            $details = Get-PDGraphCredentialMetadata
            $expired = ((Get-PDGraphSecretRenewalNeed -ExpiresOn $details.SecretExpiresOn) -eq 'Expired')
        } Catch {
            $details = $summary
        }
    }

    $keyIdText = 'not recorded (at rotation the old secret is not deleted from Entra; you delete it there yourself)'
    if (-not [string]::IsNullOrWhiteSpace([string]$details.SecretKeyId)) { $keyIdText = [string]$details.SecretKeyId }

    Write-Log "Stored credential for this Windows account:" 'WARNING'
    Write-Log ("     Application: {0}" -f [string]$details.AppDisplayName) 'INFO2'
    Write-Log ("     Tenant ID:   {0}" -f [string]$details.TenantId) 'INFO2'
    Write-Log ("     Client ID:   {0}" -f [string]$details.ClientId) 'INFO2'

    if ($summary.Usable) {
        Write-Log ("     Secret expires: {0} ({1} left)" -f (Format-PDGraphExpiry -ExpiresOn $summary.SecretExpiresOn), (Format-PDGraphTimeRemaining -ExpiresOn $summary.SecretExpiresOn)) 'INFO2'
        Write-Log ("     Secret ID:      {0}" -f $keyIdText) 'INFO2'
    } elseif ($expired) {
        Write-Log ("Secret expired: {0}." -f (Format-PDGraphExpiry -ExpiresOn $details.SecretExpiresOn)) 'ERROR'
        Write-Log ("     Secret ID:      {0}" -f $keyIdText) 'INFO2'
    } else {
        Write-Log "     The file exists but is not usable: $($summary.Message)" 'ERROR'
    }

    foreach ($warning in @($summary.Warnings)) {
        if (-not [string]::IsNullOrWhiteSpace($warning)) { Write-Log "     WARNING: $warning" 'WARNING' }
    }

    Write-Log "     (The secret value itself is never shown.)" 'INFO2'

    return $summary
}

Function Show-GraphUploadAppReview {
    param([Parameter(Mandatory = $true)][object]$Review)

    foreach ($Finding in @($Review.Lines)) { Write-Log ("     " + $Finding) 'INFO2' }
}

Function Read-GraphUploadAppChoice {
    # What to do with an existing registration that needs a closer look (Get-PDEntraAppReview). Returns
    # 'Back', 'CreateNew' or 'UseExisting'. Enter goes back; anything unknown asks again.
    param([Parameter(Mandatory = $true)][object]$Review)

    Write-Log ""
    Write-Log "This existing app registration needs a closer look:" 'WARNING'
    foreach ($Reason in @($Review.Reasons)) { Write-Log ("     - " + $Reason) 'WARNING' }
    Write-Log ""
    foreach ($Sentence in @($Review.Explanation)) { Write-Log $Sentence }
    Write-Log ""
    Write-Log "     1 - Go back without changing anything (default)"
    Write-Log "     2 - Create a new app registration and leave this one alone"
    Write-Log "     3 - Use this existing app registration"
    Write-Log ""

    While ($true) {

        $Answer = ([string](Read-Host "1/2/3 [1]")).Trim()

        if ($Answer -eq '' -or $Answer -eq '1') { return 'Back' }
        if ($Answer -eq '2') { return 'CreateNew' }
        if ($Answer -eq '3') { return 'UseExisting' }

        Write-Log "Invalid input. Please enter 1, 2 or 3, or press Enter to go back." 'ERROR'

    }
}

Function Invoke-GraphUploadProvisionApplication {

    # Spec 7.2 "Create/configure". The prompts and the confirmation are here; every tenant write is
    # done by Start-PDGraphUploadProvisioning, which is where the step-by-step behaviour lives and is
    # tested. An existing sign-in is never reused without asking, and one opened here is closed here.

    Write-Log ""
    Write-Log "-------------------------------------------------------------------------------------------"
    Write-Log "AZURE APP REGISTRATION - SETUP/CONFIG (AUTOMATIC)"
    Write-Log "-------------------------------------------------------------------------------------------"
    Write-Log ""

    if (-not (Confirm-GraphUploadAdminModule)) { return }

    $LifetimeDays = Read-GraphUploadSecretLifetime -Default ([int]$PDGraph.DefaultSecretLifetimeDays)

    $Session = Connect-GraphUploadAdminSession -IncludeConsent -Purpose 'automatically create or configure the Azure App Registration'
    if ($null -eq $Session) { return }

    $NewApp = @{}   # filled in once a registration was created next to an existing one

    try {

        Write-Log ""
        Write-Log "Checking whether the PowerDeploy Azure App Registration already exists in your tenant..." 'INFO2'

        $Found         = Find-PDEntraUploadApp
        $ApplicationId = ''
        $AppName       = [string]$PDGraph.AppDisplayName

        # Say what was found before saying what happens next.
        if (-not $Found.Found) {
            Write-Log "     Not found: no Azure App Registration named '$AppName' exists yet." 'INFO2'
        } elseif (-not $Found.Multiple) {
            $Existing = @($Found.Apps)[0]
            Write-Log "     Found: '$AppName' already exists (id $(ConvertTo-PDEntraDisplayText -Value $Existing.ApplicationId), created $(ConvertTo-PDEntraDisplayText -Value $Existing.Created))." 'INFO2'
        }

        if ($Found.Multiple) {

            Write-Log ""
            Write-Log "More than one Azure App Registration is named '$AppName'. Pick the one PowerDeploy should use:" 'WARNING'

            foreach ($Candidate in @($Found.Apps)) {
                Write-Log ("     {0}   (created {1})" -f (ConvertTo-PDEntraDisplayText -Value $Candidate.ApplicationId), (ConvertTo-PDEntraDisplayText -Value $Candidate.Created)) 'INFO2'
            }

            While ($true) {

                $Answer = ([string](Read-Host "Paste the id to use, or press Enter to go back")).Trim()

                if ([string]::IsNullOrWhiteSpace($Answer)) {
                    Write-Log "Cancelled; nothing was changed." 'WARNING'
                    return
                }

                foreach ($Candidate in @($Found.Apps)) {
                    if (([string]$Candidate.ApplicationId) -ieq $Answer) { $ApplicationId = $Answer; break }
                }

                if (-not [string]::IsNullOrWhiteSpace($ApplicationId)) { break }

                Write-Log "That id is not one of the ones listed above." 'ERROR'

            }

        }

        # An existing registration was found by its name only, and anyone who may create one can type
        # that name. So show who can act as it before it is given anything, and from here on use
        # exactly the one that was shown. A new registration has nothing to review.
        $Choice = ''
        if ($Found.Found) {

            if (-not $Found.Multiple) { $ApplicationId = [string]$Existing.ApplicationId }
            $Picked = @(@($Found.Apps) | Where-Object { ([string]$_.ApplicationId) -ieq $ApplicationId })[0]

            Write-Log ""
            Write-Log "Checking who can act as this app registration and what it may already do (nothing is changed)..." 'INFO2'

            $Review = Get-PDEntraAppReview -ApplicationId $ApplicationId -ClientId ([string]$Picked.ClientId) -Session $Session
            Show-GraphUploadAppReview -Review $Review

            if ($Review.NeedsChoice) {
                $Choice = Read-GraphUploadAppChoice -Review $Review
                if ($Choice -ne 'CreateNew' -and $Choice -ne 'UseExisting') {
                    Write-Log "Cancelled; nothing was changed." 'WARNING'
                    return
                }
            }

        }
        $CreateNew = ($Choice -eq 'CreateNew')

        # One plain list of what is about to happen, then one question (the choice above already was one).
        Write-Log ""
        Write-Log "PowerDeploy will now:" 'WARNING'
        if ($CreateNew) {
            Write-Log "     1 - Create another Azure App Registration named '$AppName' and leave the existing one ($ApplicationId) alone"
        } elseif ($Found.Found) {
            Write-Log "     1 - Use the existing Azure App Registration '$AppName'"
        } else {
            Write-Log "     1 - Create an Azure App Registration named '$AppName' (none exists yet)"
        }
        Write-Log "     2 - Make sure it has its three permissions: manage Intune apps; manage Intune scripts (platform scripts and remediations); read groups"
        Write-Log "     3 - Create a secret for this PC (valid $LifetimeDays day(s)), test it, and save it encrypted for your Windows account"
        Write-Log ""

        if (-not $Choice -and -not (Read-GraphUploadYesNo -Question "Go ahead?" -Default $true)) {
            Write-Log "Cancelled; nothing was changed." 'WARNING'
            return
        }

        Write-Log ""
        Write-Log "Setting up the Azure App Registration. A brand-new secret can take a few minutes to start working; Setup waits for it (up to 5 minutes)..." 'INFO2'

        if ($CreateNew) {
            $Result = Start-PDGraphUploadProvisioning -Session $Session -CreateNew -CreatedApp $NewApp -SecretLifetimeDays $LifetimeDays
        } elseif (-not $Found.Found) {
            # "None exists yet" was said above, so one that turns up now must be reviewed first.
            $Result = Start-PDGraphUploadProvisioning -Session $Session -RefuseExisting -SecretLifetimeDays $LifetimeDays
        } else {
            $Result = Start-PDGraphUploadProvisioning -Session $Session -ApplicationId $ApplicationId -SecretLifetimeDays $LifetimeDays
        }

        Show-GraphUploadSteps -Steps $Result.Steps

        foreach ($Warning in @($Result.Warnings)) {
            if (-not [string]::IsNullOrWhiteSpace($Warning)) { Write-Log "     $Warning" 'WARNING' }
        }

        Write-Log ""

        if ($Result.Success) {

            Write-Log $Result.Message 'SUCCESS'
            Write-Log "     Automatic publishing is now offered in the printer and app wizards." 'INFO2'

        } else {

            Write-Log $Result.Message 'ERROR'
            Write-Log ""

            if ($Result.Reason -eq 'NeedsSelection') {
                Write-Log "Run this option again and choose one of the application ids it listed." 'WARNING'
            }

            Write-Log "Nothing was saved to this machine unless the steps above say it was. Guided manual publishing is still available from the printer and app wizards." 'WARNING'

        }

    } Catch {

        Show-GraphUploadError $_
        Write-Log "Guided manual publishing is still available from the printer and app wizards." 'WARNING'

    } Finally {

        # Also after a failure in a later step: the new registration exists by then.
        if ($NewApp.ApplicationId) {
            Write-Log ""
            Write-Log "Write down the ID of the new app registration: $($NewApp.ApplicationId)" 'WARNING'
            Write-Log "     In Entra this is its object ID. Its application (client) ID is $($NewApp.ClientId)." 'INFO2'
            Write-Log "     The next time Setup looks for '$AppName', it lists $(if ($Found.Multiple) { 'all of them' } else { 'both apps' }) and asks which one to use: pick the one with this ID." 'INFO2'
            Write-Log "     The existing app ($ApplicationId) was not changed. Remove it in Entra once you are sure nobody uses it." 'INFO2'
        }

        $Closed = Disconnect-PDGraphInteractive -Session $Session
        Write-Log "     $($Closed.Message)" 'INFO2'

    }

}

Function Invoke-GraphUploadEnterCredential {

    # Spec 7.2 "Manual entry": TenantId, ClientId, expiry and secret (Read-Host -AsSecureString),
    # tested against the tenant BEFORE the local configuration is replaced. AppObjectId and
    # SecretKeyId (Entra's "Secret ID") may be absent and are never invented; without a Secret ID,
    # rotation does not delete the old secret from Entra and says so - it never guesses at it.

    Write-Log ""
    Write-Log "-------------------------------------------------------------------------------------------"
    Write-Log "AZURE APP REGISTRATION - SETUP/CONFIG (MANUAL)"
    Write-Log "-------------------------------------------------------------------------------------------"
    Write-Log ""
    Write-Log "Use this when the application already exists in your tenant and its secret was created somewhere"
    Write-Log "else. No browser sign-in is needed: the secret is tested with the same client-credentials call the"
    Write-Log "upload itself uses. Nothing is saved unless that test passes." 'WARNING'
    Write-Log ""

    Show-GraphUploadCredentialState | Out-Null
    Write-Log ""

    While ($true) {

        $Answer = ([string](Read-Host "Tenant ID (GUID)")).Trim()
        $Parsed = [guid]::Empty
        if ([guid]::TryParse($Answer, [ref]$Parsed)) { $TenantId = $Parsed.ToString(); break }
        Write-Log "A tenant ID GUID is required, because it is stored with the credential." 'ERROR'

    }

    While ($true) {

        $Answer = ([string](Read-Host "Client ID / application ID (GUID)")).Trim()
        $Parsed = [guid]::Empty
        if ([guid]::TryParse($Answer, [ref]$Parsed)) { $ClientId = $Parsed.ToString(); break }
        Write-Log "A client ID GUID is required." 'ERROR'

    }

    Write-Log ""
    Write-Log "Type the secret below. It is not echoed, it is not written to the log, and it is stored only as a"
    Write-Log "DPAPI-protected value for this Windows account." 'WARNING'

    try {
        $ClientSecret = Read-Host "Secret value" -AsSecureString
    } Catch {
        Write-Log "The secret could not be entered, so nothing was changed." 'ERROR'
        return
    }

    # The default is only a guess at what was created in Entra (now + the default lifetime); the
    # Expires value Entra shows for the secret is the right answer. Uploads stop at the time
    # entered here, so an earlier time than the real one only means renewing sooner.
    $DefaultExpiry = [System.DateTimeOffset]::UtcNow.AddDays([double]$PDGraph.DefaultSecretLifetimeDays)
    $DefaultText   = Format-PDGraphExpiry -ExpiresOn $DefaultExpiry

    While ($true) {

        Write-Log "When does this secret expire (the Expires value Entra shows for it)? Enter a date and time in this PC's local time, or press Enter for $DefaultText (now + $([int]$PDGraph.DefaultSecretLifetimeDays) day(s))." 'WARNING'
        $Answer = ([string](Read-Host "Secret expiry")).Trim()

        if ([string]::IsNullOrWhiteSpace($Answer)) { $ExpiresOn = $DefaultExpiry; break }

        $Parsed = [System.DateTimeOffset]::UtcNow
        if ([System.DateTimeOffset]::TryParse($Answer, [System.Globalization.DateTimeFormatInfo]::InvariantInfo, [System.Globalization.DateTimeStyles]::None, [ref]$Parsed)) {
            $ExpiresOn = $Parsed
            break
        }

        Write-Log "That date could not be read. Try a date and time like 2026-04-09 14:30, or a date like 2026-04-09." 'ERROR'

    }

    Write-Log ""
    Write-Log "If you give this client secret's Secret ID, Setup can delete it from Entra automatically when it is next renewed. Entra"
    Write-Log "shows it in the app registration > Certificates & secrets > Client secrets, in the 'Secret ID' column (a GUID - not the Value)." 'WARNING'
    Write-Log "     Press Enter to skip: the credential still works, but when it is renewed you delete this client secret from Entra by hand." 'INFO2'

    $SecretKeyId = ''
    $KeyAnswer   = ([string](Read-Host "Secret ID (GUID, or Enter to skip)")).Trim()

    if (-not [string]::IsNullOrWhiteSpace($KeyAnswer)) {
        $ParsedKey = [guid]::Empty
        if ([guid]::TryParse($KeyAnswer, [ref]$ParsedKey)) {
            $SecretKeyId = $ParsedKey.ToString()
        } else {
            Write-Log "That is not a GUID, so it was left out. The credential will work; when it is renewed you delete this client secret from Entra by hand." 'WARNING'
            $SecretKeyId = ''
        }
    }

    $DisplayName = ([string](Read-Host "Application display name (Enter for $($PDGraph.AppDisplayName))")).Trim()
    if ([string]::IsNullOrWhiteSpace($DisplayName)) { $DisplayName = [string]$PDGraph.AppDisplayName }

    Write-Log ""
    Write-Log "Testing those credentials against your tenant (nothing is saved yet)..." 'INFO2'

    try {

        $Check = Test-PDGraphUploadCandidateCredential -TenantId $TenantId -ClientId $ClientId -ClientSecret $ClientSecret `
                        -SecretExpiresOn $ExpiresOn -SecretKeyId $SecretKeyId -AppDisplayName $DisplayName

        foreach ($Warning in @($Check.Warnings)) {
            if (-not [string]::IsNullOrWhiteSpace($Warning)) { Write-Log "     $Warning" 'WARNING' }
        }

        if (-not $Check.Valid) {
            Write-Log ""
            Write-Log $Check.Message 'ERROR'
            Write-Log "Your stored credential was not changed." 'WARNING'
            return
        }

        Write-Log "     $($Check.Message)" 'SUCCESS'

        $Saved = Save-PDGraphCredential -Credential $Check.Credential

        Write-Log ""
        Write-Log "Saved for this Windows account: $($Saved.Path)" 'SUCCESS'
        Write-Log "     Expires: $(Format-PDGraphExpiry -ExpiresOn $Saved.SecretExpiresOn)" 'INFO2'
        Write-Log "     Azure App Registration - Test config re-tests this at any time; Rotate local PC secret replaces it." 'WARNING'

    } Catch {

        Show-GraphUploadError $_

    }

}

Function Invoke-GraphUploadTestConnection {

    # Spec 7.2 "Test": token, the required roles, and two small Intune reads (apps, then scripts),
    # each reported on its own line. It reports permissions and expiry, and says plainly that a read
    # cannot prove the Multi-Admin Approval exclusions exist.

    Write-Log ""
    Write-Log "-------------------------------------------------------------------------------------------"
    Write-Log "AZURE APP REGISTRATION - TEST CONFIG"
    Write-Log "-------------------------------------------------------------------------------------------"
    Write-Log ""

    try {

        $Result = Test-PDGraphUploadConnection

        Write-Log ("     Roles in the token: {0}" -f (@($Result.Roles) -join ', ')) 'INFO2'

        if (@($Result.MissingRoles).Count -gt 0) {
            Write-Log "     Missing roles: $((@($Result.MissingRoles)) -join ', ')" 'ERROR'
        }

        if ($null -ne $Result.TokenExpiresOn) {
            Write-Log "     Token expires: $($Result.TokenExpiresOn)" 'INFO2'
        }

        # One line per read, so a failing scripts read never hides how the apps read went.
        foreach ($Read in @(@{ Label = 'Intune apps read';    Answer = $Result.AppsRead },
                            @{ Label = 'Intune scripts read'; Answer = $Result.ScriptsRead })) {
            if ($null -eq $Read.Answer -or -not $Read.Answer.Requested) {
                Write-Log ("     {0}: not run (the token or roles check above did not pass)" -f $Read.Label) 'INFO2'
            } elseif ($Read.Answer.Success) {
                Write-Log ("     {0}: OK" -f $Read.Label) 'SUCCESS'
            } else {
                Write-Log ("     {0}: failed - {1}" -f $Read.Label, [string]$Read.Answer.Message) 'ERROR'
            }
        }

        Write-Log ""

        if ($Result.Success) {
            Write-Log $Result.Message 'SUCCESS'
        } else {
            Write-Log $Result.Message 'ERROR'
        }

        foreach ($Warning in @($Result.Warnings)) {
            if (-not [string]::IsNullOrWhiteSpace($Warning)) { Write-Log "     $Warning" 'WARNING' }
        }

    } Catch {

        Show-GraphUploadError $_
        Write-Log "If no credential is stored yet, use Azure App Registration - Setup/Config first." 'WARNING'

    }

}

Function Invoke-GraphUploadRotateSecret {

    # Spec 7.4, in order: add the replacement while the old one still works, test it, save it, and
    # only then revoke the OLD secret by its recorded Secret ID. With no recorded Secret ID nothing is
    # revoked, and Setup says it assumes a hand-entered secret (Manual option) and leaves it for you
    # to delete. After a successful rotation exactly one line reports the old secret (deleted /
    # could not be deleted / no Secret ID). If the test or the save fails the old credential is still
    # in place. Nothing is ever revoked by display name.
    #
    # -LifetimeDays skips the lifetime question (Confirm-GraphUploadSecretFresh renews with the
    # default lifetime right before an upload). Returns $true only when the new secret was saved and
    # works; the menu discards the answer.

    param([int]$LifetimeDays = 0)

    Write-Log ""
    Write-Log "-------------------------------------------------------------------------------------------"
    Write-Log "AZURE APP REGISTRATION - ROTATE LOCAL PC SECRET"
    Write-Log "-------------------------------------------------------------------------------------------"
    Write-Log ""

    if (-not (Confirm-GraphUploadAdminModule -Purpose "rotating this PC's secret")) { return $false }

    $StoredTenant = $null

    if ($LifetimeDays -le 0) {

        # The menu's Rotate option: show what is stored and ask for the lifetime. The tenant is the
        # stored credential's own; it is asked for only when it cannot be read.
        $Summary = Show-GraphUploadCredentialState

        if (-not $Summary.Stored) {
            Write-Log "There is nothing to rotate yet. Use Azure App Registration - Setup/Config first." 'WARNING'
            return $false
        }

        try { $StoredTenant = [string](Get-PDGraphCredentialMetadata).TenantId } Catch { $StoredTenant = $null }

        Write-Log ""
        Write-Log "We will now update and replace the secret."
        $LifetimeDays = Read-GraphUploadSecretLifetime -Default ([int]$PDGraph.DefaultSecretLifetimeDays)

    } else {

        # Renewing right before an upload: an expired secret is the expected case here, not an
        # error, so it gets one plain line; and the tenant is the stored credential's own.
        try {
            $Stored = Get-PDGraphCredentialMetadata
        } Catch {
            Show-GraphUploadError $_
            return $false
        }

        $State = 'expires'
        if ((Get-PDGraphSecretRenewalNeed -ExpiresOn $Stored.SecretExpiresOn) -eq 'Expired') { $State = 'expired' }

        Write-Log ("Renewing this PC's client secret ({0} at {1}). The new one will last {2} day(s) ({3} hours)." -f $State, (Format-PDGraphExpiry -ExpiresOn $Stored.SecretExpiresOn), $LifetimeDays, ($LifetimeDays * 24)) 'INFO2'
        $StoredTenant = [string]$Stored.TenantId

    }

    # Say "remove the old one" only when it can be: without a recorded Secret ID it is not deleted,
    # and the single line after the rotation says so. Expired matters only if the rotation fails.
    $OldHasId   = $false
    $OldExpired = $false
    try {
        $Known      = Get-PDGraphCredentialMetadata
        $OldHasId   = -not [string]::IsNullOrWhiteSpace([string]$Known.SecretKeyId)
        $OldExpired = ((Get-PDGraphSecretRenewalNeed -ExpiresOn $Known.SecretExpiresOn) -eq 'Expired')
    } Catch { }

    $Purpose  = 'add a new secret for this PC'
    $Progress = 'Adding a new secret for this PC and testing it.'
    if ($OldHasId) {
        $Purpose  = 'add a new secret for this PC and remove the old one'
        $Progress = 'Adding a new secret for this PC, testing it, then removing the old one.'
    }

    $Session = Connect-GraphUploadAdminSession -Purpose $Purpose -TenantId $StoredTenant
    if ($null -eq $Session) { return $false }

    $Rotated = $false

    try {

        Write-Log ""
        Write-Log "$Progress A brand-new secret can take a few minutes to start working; Setup waits for it (up to 5 minutes)..." 'INFO2'

        $Result = Start-PDGraphSecretRotation -Session $Session -SecretLifetimeDays $LifetimeDays

        Write-Log ""

        if ($Result.Success) {
            Write-Log $Result.Message 'SUCCESS'
            $Rotated = $true
        } else {
            Write-Log $Result.Message 'ERROR'
            # An expired one keeps nothing working; the library's warning below says so instead.
            if (-not $OldExpired) {
                Write-Log "Your previous credential is still in place, so uploads keep working as they did before." 'WARNING'
            }
        }

        foreach ($Warning in @($Result.Warnings)) {
            if (-not [string]::IsNullOrWhiteSpace($Warning)) { Write-Log "     $Warning" 'WARNING' }
        }

        # Exactly one line about the previous secret after every successful rotation: deleted,
        # could not be deleted, or no Secret ID recorded (assumed hand-entered, left in Entra).
        if ($Rotated -and -not [string]::IsNullOrWhiteSpace([string]$Result.OldKeyMessage)) {
            $OldLevel = 'WARNING'
            if (([string]$Result.OldKeyOutcome) -eq 'Deleted') { $OldLevel = 'SUCCESS' }
            Write-Log $Result.OldKeyMessage $OldLevel
            if (-not [string]::IsNullOrWhiteSpace([string]$Result.OldKeyRequestId)) {
                Write-Log ("     For support: Microsoft Graph request id {0}" -f [string]$Result.OldKeyRequestId) 'INFO2'
            }
        }

    } Catch {

        Show-GraphUploadError $_
        $Rotated = $false

    } Finally {

        $Closed = Disconnect-PDGraphInteractive -Session $Session
        Write-Log "     $($Closed.Message)" 'INFO2'

    }

    return $Rotated

}

Function Confirm-GraphUploadSecretFresh {

    # Called right before an API upload starts (Invoke-InTuneAutoUpload; Test-PrinterBulkReady for
    # the bulk tools). With the 24-hour default the stored secret is often expired or about to run
    # out, so rather than let the upload fail on it - or stop part way through a long run - this
    # offers to sign in and replace it now, with the default lifetime and no lifetime question.
    #
    # Returns $true when the caller should carry on exactly as before: the secret has more than
    # RenewOfferHours left, it was just renewed, the operator declined renewing a secret that has
    # not expired yet (the upload then uses it as it is), or there is nothing usable to judge (no
    # file, or a file the caller's own credential check will report). Returns $false when an
    # EXPIRED secret was not renewed (declined), or when renewal was attempted and did not succeed;
    # the caller then takes its "no usable credential" path.
    # The expiry is read without the expiry rule (Get-PDGraphCredential refuses an expired secret,
    # which is exactly the case to handle here); the secret itself is never read or shown.

    $Stored = $null
    try {
        if (-not [System.IO.File]::Exists((Get-PDGraphCredentialPath))) { return $true }
        $Stored = Get-PDGraphCredentialMetadata
    } Catch {
        return $true
    }

    $Need = Get-PDGraphSecretRenewalNeed -ExpiresOn $Stored.SecretExpiresOn
    if ($Need -ne 'Expired' -and $Need -ne 'Soon') { return $true }

    $LifetimeDays = [int]$PDGraph.DefaultSecretLifetimeDays
    $Expiry       = Format-PDGraphExpiry -ExpiresOn $Stored.SecretExpiresOn

    Write-Log ""
    if ($Need -eq 'Expired') {
        Write-Log "This PC's Intune upload secret expired at $Expiry, so API uploads cannot use it." 'WARNING'
    } else {
        Write-Log ("This PC's Intune upload secret runs out in {0} (at {1}), which may be before this upload finishes." -f (Format-PDGraphTimeRemaining -ExpiresOn $Stored.SecretExpiresOn), $Expiry) 'WARNING'
    }

    $Renew = Read-GraphUploadYesNo -Question ("Sign in now and create a new {0}-hour client secret?" -f ($LifetimeDays * 24)) -Default $true `
                -Note "An administrator sign-in adds the new secret, tests it and saves it for your Windows account. The previous secret is then deleted from Entra by its recorded Secret ID; if none is recorded, Setup assumes it was entered by hand and leaves it for you to delete."

    if (-not $Renew) {
        if ($Need -eq 'Soon') {
            Write-Log ("No new secret was created. Continuing with the current secret, which has {0} left." -f (Format-PDGraphTimeRemaining -ExpiresOn $Stored.SecretExpiresOn)) 'WARNING'
            return $true
        }
        Write-Log "No new secret was created." 'WARNING'
        return $false
    }

    if (Invoke-GraphUploadRotateSecret -LifetimeDays $LifetimeDays) {
        Write-Log ""
        Write-Log "Continuing with the new secret." 'SUCCESS'
        Write-Log ""
        return $true
    }

    Write-Log "A new secret was not saved." 'WARNING'
    return $false

}

Function Show-GraphUploadMaaInstructions {

    # Spec 7.5: displays the configured name and client ID plus the portal path, and performs no
    # Graph reads or writes about MAA - this has to work when the connection is the broken part.

    Write-Log ""
    Write-Log "-------------------------------------------------------------------------------------------"
    Write-Log "MAA EXCLUSIONS - SETUP/CONFIG MANUALLY"
    Write-Log "-------------------------------------------------------------------------------------------"
    Write-Log ""

    $Guidance = Get-PDGraphUploadMaaGuidance

    Write-Log $Guidance.Message
    Write-Log ""
    Write-Log "Add the exclusion to each of these access policies (skip any your tenant doesn't have):" 'WARNING'

    foreach ($Policy in @($Guidance.Policies)) {
        Write-Log "  - $Policy"
    }

    Write-Log ""
    Write-Log "In the Intune admin center, for each policy:" 'WARNING'

    foreach ($Step in @($Guidance.Steps)) {
        Write-Log "  $Step"
    }

    Write-Log ""
    Write-Log "Good to know:"

    foreach ($Note in @($Guidance.Notes)) {
        Write-Log "  - $Note"
    }

    Write-Log ""

}

Function Invoke-GraphUploadRemoveCredential {

    # Spec 7.4 "Removal": the local file, and optionally its own Entra key. Never the shared
    # application, never its service principal, and never another administrator's secret.

    Write-Log ""
    Write-Log "-------------------------------------------------------------------------------------------"
    Write-Log "AZURE APP REGISTRATION - REMOVE LOCAL PC SECRET"
    Write-Log "-------------------------------------------------------------------------------------------"
    Write-Log ""

    $Summary = Show-GraphUploadCredentialState

    if (-not $Summary.Stored) {
        Write-Log "There is no stored credential to remove." 'WARNING'
        return
    }

    Write-Log ""
    Write-Log "Removal only affects this PC's stored credential. It never deletes the shared application,"
    Write-Log "never removes its service principal, and never touches another administrator's secret. The Entra secret"
    Write-Log "itself stays active unless you also revoke it below." 'WARNING'
    Write-Log ""

    $Revoke = Read-GraphUploadYesNo -Question "Also revoke this credential's own secret in Entra?" -Default $false `
                                        -Note "Revoking needs a temporary administrator sign-in, and only revokes the secret whose Secret ID is recorded here ($($(if ([string]::IsNullOrWhiteSpace($Summary.SecretKeyId)) { 'none recorded - it cannot be revoked from here' } else { [string]$Summary.SecretKeyId }))). Choosing no leaves that secret active until someone revokes it in Entra."

    $Session = $null

    if ($Revoke) {

        if (-not (Confirm-GraphUploadAdminModule -Purpose "revoking this PC's secret in Entra")) { return }

        $Session = Connect-GraphUploadAdminSession -Purpose "remove this PC's secret from the Azure App Registration"
        if ($null -eq $Session) { return }

    }

    try {

        $Result = Remove-PDGraphUploadCredential -RevokeEntraKey:$Revoke -Session $Session

        Write-Log ""

        if ($Result.Success) {
            Write-Log $Result.Message 'SUCCESS'
        } else {
            Write-Log $Result.Message 'ERROR'
        }

        foreach ($Warning in @($Result.Warnings)) {
            if (-not [string]::IsNullOrWhiteSpace($Warning)) { Write-Log "     $Warning" 'WARNING' }
        }

        if ($Result.Removed) {
            Write-Log ""
            Write-Log "Publishing through the API is unavailable again until a credential exists; the wizards fall back to guided manual publishing." 'WARNING'
        }

    } Catch {

        Show-GraphUploadError $_

    } Finally {

        if ($null -ne $Session) {
            $Closed = Disconnect-PDGraphInteractive -Session $Session
            Write-Log "     $($Closed.Message)" 'INFO2'
        }

    }

}

# ---------------------------------------------------------------------------
# Intune publishing from the printer and app wizards (spec 4 and 5.1)
# ---------------------------------------------------------------------------
# The wizards build one metadata hashtable and hand it to Invoke-InTuneAutoUpload. Everything these
# functions use arrives as a parameter (no wizard variables are read), none of them calls exit, and
# every failure returns $false so the caller falls through to the guided walkthrough.

# Test-IntuneFieldMissing, ConvertTo-IntuneFieldText, Get-IntuneDisplayUrl, New-IntunePrinterDescription
# and New-IntuneTechnicalNotes live in Other_Tools\Printer-Intune_Helpers.ps1 (dot-sourced above), shared
# with the bulk printer tools.

Function Complete-IntuneManualNotes {
    param([AllowNull()][string]$Notes)

    # Manual mode stamps the technical block once, the same way the uploader does (spec 4.4).
    $Now = [System.DateTimeOffset]::Now

    if (Get-Command -Name 'Complete-PDIntuneNotes' -CommandType Function -ErrorAction SilentlyContinue) {
        return (Complete-PDIntuneNotes -Notes $Notes -CreatedAt $Now)
    }

    return (([string]$Notes).TrimEnd() + "`r`n" + 'Created: ' + $Now.ToString('yyyy-MM-ddTHH:mm:sszzz', [System.Globalization.CultureInfo]::InvariantCulture))
}

Function Invoke-IntuneWinGetLookup {
    param([AllowNull()][string]$WinGetID)

    # One read-only 'winget show' per app selection, shared by the description and the publisher.
    # Always returns an object with Found / Description / Publisher / Status / Message.
    $Failed = { param($Status, $Message) [pscustomobject]@{ Found = $false; Description = $null; Publisher = $null; Source = $null; Status = $Status; Message = $Message } }

    if (-not (Get-Command -Name 'Get-WinGetAppDescription' -CommandType Function -ErrorAction SilentlyContinue)) {
        return (& $Failed 'Unavailable' "The WinGet lookup is not available ($WinGetDescriptionLoadError).")
    }

    Write-Log "Looking up '$WinGetID' with WinGet for its description and publisher (read-only, up to a minute)..." 'INFO2'

    try {
        $Lookup = @(Get-WinGetAppDescription -WinGetId $WinGetID) | Select-Object -Last 1
        if ($null -eq $Lookup) { return (& $Failed 'Unavailable' 'The WinGet lookup returned nothing.') }
        return $Lookup
    } Catch {
        return (& $Failed 'Unavailable' "The WinGet lookup failed: $($_.Exception.Message)")
    }
}

Function Get-IntuneAppDescriptionText {
    param(
        [AllowNull()][string]$AppDescription,
        [AllowNull()][string]$InstallMethod,
        [AllowNull()][string]$WinGetID,
        # A lookup already made for this selection; when absent and needed, one is made here.
        [AllowNull()][object]$Lookup
    )

    # Spec 4.3 decision sequence. The JSON is never written back and the app name is never used
    # as a fallback. A failed lookup is a warning plus N/A, never a reason to stop publishing.
    if (-not (Test-IntuneFieldMissing -Value $AppDescription)) {
        return @{ Text = $AppDescription; Source = 'JSON AppDescription'; Warning = $null }
    }

    if ([string]$InstallMethod -ne 'WinGet') {
        return @{ Text = 'N/A'; Source = 'none'; Warning = $null }
    }

    if (Test-IntuneFieldMissing -Value $WinGetID) {
        return @{ Text = 'N/A'; Source = 'none'; Warning = 'The app installs with WinGet but has no WinGetID, so no description could be looked up. Using N/A.' }
    }

    if ($null -eq $Lookup) { $Lookup = Invoke-IntuneWinGetLookup -WinGetID $WinGetID }

    if ($Lookup.Found -and -not (Test-IntuneFieldMissing -Value $Lookup.Description)) {
        return @{ Text = [string]$Lookup.Description; Source = "WinGet ($($Lookup.Source))"; Warning = $null }
    }

    return @{ Text = 'N/A'; Source = 'none'; Warning = ("No WinGet description was found for '{0}' ({1}: {2}). Using N/A." -f $WinGetID, [string]$Lookup.Status, [string]$Lookup.Message) }
}

Function Get-IntuneAppLinks {
    param(
        [AllowNull()][string]$CatalogInformationUrl,
        [AllowNull()][string]$CatalogPrivacyUrl,
        [AllowNull()][string]$InstallMethod,
        [AllowNull()][object]$Lookup
    )

    # Catalog values win; for WinGet apps the gaps are filled from the same winget show lookup.
    $Result = @{ InformationUrl = ''; InformationSource = 'none'; PrivacyUrl = ''; PrivacySource = 'none' }
    $FromWinGet = ([string]$InstallMethod -eq 'WinGet') -and ($null -ne $Lookup)

    if (-not (Test-IntuneFieldMissing -Value $CatalogInformationUrl)) { $Result.InformationUrl = $CatalogInformationUrl; $Result.InformationSource = 'JSON InformationUrl' }
    elseif ($FromWinGet -and -not (Test-IntuneFieldMissing -Value $Lookup.Homepage)) { $Result.InformationUrl = [string]$Lookup.Homepage; $Result.InformationSource = 'WinGet' }

    if (-not (Test-IntuneFieldMissing -Value $CatalogPrivacyUrl)) { $Result.PrivacyUrl = $CatalogPrivacyUrl; $Result.PrivacySource = 'JSON PrivacyUrl' }
    elseif ($FromWinGet -and -not (Test-IntuneFieldMissing -Value $Lookup.PrivacyUrl)) { $Result.PrivacyUrl = [string]$Lookup.PrivacyUrl; $Result.PrivacySource = 'WinGet' }

    return $Result
}

Function Test-IntuneIconBytes {
    param([AllowNull()][byte[]]$Bytes)

    # 'png' | 'jpeg' | $null, from the file's own signature (never from its name or the server).
    if ($null -eq $Bytes -or $Bytes.Length -lt 8) { return $null }
    if (($Bytes[0] -eq 0x89) -and ($Bytes[1] -eq 0x50) -and ($Bytes[2] -eq 0x4E) -and ($Bytes[3] -eq 0x47) -and
        ($Bytes[4] -eq 0x0D) -and ($Bytes[5] -eq 0x0A) -and ($Bytes[6] -eq 0x1A) -and ($Bytes[7] -eq 0x0A)) { return 'png' }
    if (($Bytes[0] -eq 0xFF) -and ($Bytes[1] -eq 0xD8) -and ($Bytes[2] -eq 0xFF)) { return 'jpeg' }
    return $null
}

Function Test-IntuneIconIsSvg {
    param([AllowNull()][byte[]]$Bytes)

    # $true when the content is SVG text: markup from the first character (after an optional UTF-8
    # BOM and whitespace) with an <svg element near the top. resvg makes the final call.
    if ($null -eq $Bytes -or $Bytes.Length -lt 5) { return $false }
    $Text = [System.Text.Encoding]::UTF8.GetString($Bytes, 0, [Math]::Min($Bytes.Length, 4096)).TrimStart([char]0xFEFF).TrimStart()
    return ($Text.StartsWith('<') -and ($Text -match '<svg[\s>]'))
}

Function Get-IntuneSvgConverterStartFailure {
    param([AllowNull()][System.Exception]$Exception)

    # Why Windows would not start resvg.exe, in words that say what to fix. Application control
    # and antivirus are named outright: resvg.exe is not code-signed, so policies that only allow
    # signed programs block it.
    $Native = $null
    $Current = $Exception
    while ($null -ne $Current) {
        if ($Current -is [System.ComponentModel.Win32Exception]) { $Native = $Current.NativeErrorCode; break }
        $Current = $Current.InnerException
    }

    switch ($Native) {
        1260 { return "Windows blocked the SVG icon converter (Other_Tools\resvg\resvg.exe) from running: an AppLocker or software restriction policy on this PC does not allow it (resvg.exe is not code-signed)." }
        4551 { return "Windows blocked the SVG icon converter (Other_Tools\resvg\resvg.exe) from running: an App Control (WDAC) policy on this PC does not allow it (resvg.exe is not code-signed)." }
        225  { return "Antivirus blocked the SVG icon converter (Other_Tools\resvg\resvg.exe) from running." }
    }
    $Reason = if ($null -ne $Exception) { $Exception.Message } else { 'unknown error' }
    return "The SVG icon converter (Other_Tools\resvg\resvg.exe) could not be started: $Reason"
}

Function ConvertTo-IntuneIconPng {
    param(
        [Parameter(Mandatory = $true)][string]$SvgPath,
        # Where icon.png is written; created when missing, and removed again on failure if it was.
        [Parameter(Mandatory = $true)][string]$Directory,
        # How the icon is named in warnings (the catalog's IconUrl or IconFile); default: the file name.
        [string]$Label,
        [int]$Size = 512,
        [int]$TimeoutSec = 30,
        [int]$MaxBytes = 1048576,
        [string]$ExePath = $SvgConverterExePath,
        [string]$ExpectedSha256 = $SvgConverterExeSha256
    )

    # SVG -> PNG with the pinned resvg build, fitted inside Size x Size with its shape kept.
    # Returns @{ Path; Warning } like Save-IntuneIconFromUrl: Path is empty on any failure and
    # Warning says exactly why, because an icon must never stop an app being published.
    if ([string]::IsNullOrWhiteSpace($Label)) { $Label = Split-Path -Leaf $SvgPath }
    $NoIcon = "The SVG icon '$Label' was not converted, so no icon will be used. To use this logo, convert it to PNG yourself and set IconFile."

    if ([string]::IsNullOrWhiteSpace($ExePath) -or -not (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
        return @{ Path = ''; Warning = "The SVG icon converter is missing (expected at $ExePath). $NoIcon" }
    }
    $ActualSha256 = (Get-FileHash -LiteralPath $ExePath -Algorithm SHA256).Hash
    if ($ActualSha256 -ne $ExpectedSha256) {
        return @{ Path = ''; Warning = "The SVG icon converter $ExePath is not the pinned resvg build (SHA256 $ActualSha256, expected $ExpectedSha256), so it was not run. Restore it from the repository. $NoIcon" }
    }

    $CreatedDirectory = -not (Test-Path -LiteralPath $Directory)
    # The SVG is rendered from a folder of its own, which is also where its relative links resolve.
    $Work = Join-Path $Directory ('svg_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    $Png = Join-Path $Directory 'icon.png'
    $Warning = $null
    try {
        New-Item -ItemType Directory -Path $Work -Force | Out-Null
        $Source = Join-Path $Work 'source.svg'
        Copy-Item -LiteralPath $SvgPath -Destination $Source -Force

        $StartInfo = New-Object System.Diagnostics.ProcessStartInfo
        $StartInfo.FileName = $ExePath
        $StartInfo.Arguments = ('-w {0} -h {0} --resources-dir "{1}" "{2}" "{3}"' -f $Size, $Work, $Source, $Png)
        $StartInfo.UseShellExecute = $false
        $StartInfo.CreateNoWindow = $true
        $StartInfo.RedirectStandardOutput = $true
        $StartInfo.RedirectStandardError = $true

        $Process = $null
        try { $Process = [System.Diagnostics.Process]::Start($StartInfo) } Catch { $Warning = (Get-IntuneSvgConverterStartFailure -Exception $_.Exception) + " $NoIcon" }

        if ($null -ne $Process) {
            $ErrorText = $Process.StandardError.ReadToEndAsync()
            $null = $Process.StandardOutput.ReadToEndAsync()
            if (-not $Process.WaitForExit($TimeoutSec * 1000)) {
                try { $Process.Kill() } Catch { }
                $Warning = "The SVG icon converter did not finish within $TimeoutSec seconds. $NoIcon"
            } elseif (($Process.ExitCode -ne 0) -or -not (Test-Path -LiteralPath $Png)) {
                $Detail = @(([string]$ErrorText.Result) -split "`r?`n" | Where-Object { $_.Trim() }) | Select-Object -First 1
                if ([string]::IsNullOrWhiteSpace($Detail)) { $Detail = "exit code $($Process.ExitCode)" }
                $Warning = "The SVG icon converter could not read the SVG ($($Detail.Trim())). $NoIcon"
            } elseif ((Get-Item -LiteralPath $Png).Length -gt $MaxBytes) {
                $Warning = ("The PNG converted from the SVG icon is {0:N0} KB, larger than the {1:N0} KB limit. {2}" -f ((Get-Item -LiteralPath $Png).Length / 1KB), ($MaxBytes / 1KB), $NoIcon)
            } elseif ((Test-IntuneIconBytes -Bytes ([System.IO.File]::ReadAllBytes($Png))) -ne 'png') {
                $Warning = "The SVG icon converter did not produce a PNG. $NoIcon"
            }
            $Process.Dispose()
        }
    } Catch {
        $Warning = "The SVG icon could not be converted ($($_.Exception.Message)). $NoIcon"
    } finally {
        Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue
    }

    if ($Warning) {
        Remove-Item -LiteralPath $Png -Force -ErrorAction SilentlyContinue
        if ($CreatedDirectory) { Remove-Item -LiteralPath $Directory -Recurse -Force -ErrorAction SilentlyContinue }
        return @{ Path = ''; Warning = $Warning }
    }
    return @{ Path = $Png; Warning = $null }
}

Function Resolve-IntuneSvgIconFile {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        # Same meaning as Save-IntuneIconFromUrl's -Directory.
        [string]$Directory
    )

    # A catalog IconFile that is SVG becomes a PNG copy; any other file comes back as it is (the
    # uploader and the operator check PNG/JPEG themselves). Returns @{ Path; Warning; Converted }.
    $Bytes = $null
    try { $Bytes = [System.IO.File]::ReadAllBytes($Path) } Catch { }
    if ((Test-IntuneIconBytes -Bytes $Bytes) -or -not (Test-IntuneIconIsSvg -Bytes $Bytes)) {
        return @{ Path = $Path; Warning = $null; Converted = $false }
    }

    $Folder = Join-Path ([System.IO.Path]::GetTempPath()) ('PowerDeploy-Icon-' + [guid]::NewGuid().ToString('N'))
    if (-not [string]::IsNullOrWhiteSpace($Directory)) { $Folder = Join-Path $Directory ((Get-Date -Format 'yyyyMMdd_HHmmss') + '_' + [guid]::NewGuid().ToString('N').Substring(0, 8)) }
    $Result = ConvertTo-IntuneIconPng -SvgPath $Path -Directory $Folder -Label $Path
    return @{ Path = [string]$Result.Path; Warning = $Result.Warning; Converted = [bool]$Result.Path }
}

Function Save-IntuneIconFromUrl {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [int]$MaxBytes = 1048576,
        [int]$TimeoutSec = 30,
        # Where to keep the download. Default: a throwaway folder in the system temp (automatic
        # mode deletes it). Guided mode passes Setup's own Temp folder, beside - never inside - the repo.
        [string]$Directory
    )

    # HTTPS only, bounded, no credentials sent, and the content must really be a PNG or JPEG
    # (an SVG is converted to a PNG).
    # Returns @{ Path; Warning } - Path is empty when no usable icon was downloaded.
    $Parsed = $null
    if (-not ([System.Uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$Parsed)) -or ($Parsed.Scheme -ne 'https')) {
        return @{ Path = ''; Warning = "The catalog IconUrl '$Url' is not an https link, so no icon will be used." }
    }

    $Folder = Join-Path ([System.IO.Path]::GetTempPath()) ('PowerDeploy-Icon-' + [guid]::NewGuid().ToString('N'))
    if (-not [string]::IsNullOrWhiteSpace($Directory)) { $Folder = Join-Path $Directory ((Get-Date -Format 'yyyyMMdd_HHmmss') + '_' + [guid]::NewGuid().ToString('N').Substring(0, 8)) }
    try {
        New-Item -ItemType Directory -Path $Folder -Force | Out-Null
        $Download = Join-Path $Folder 'download.bin'
        $ProgressPreference = 'SilentlyContinue'
        # A named User-Agent: some logo hosts (Wikimedia) answer PowerShell's default one with 429.
        $UserAgent = 'PowerDeploy/1.0 (Intune app icon download; +https://github.com/Santa-Cruz-COE/PowerDeploy)'
        Invoke-WebRequest -Uri $Url -OutFile $Download -UseBasicParsing -TimeoutSec $TimeoutSec -MaximumRedirection 5 -UserAgent $UserAgent -ErrorAction Stop

        $Length = (Get-Item -LiteralPath $Download).Length
        if ($Length -gt $MaxBytes) {
            Remove-Item -LiteralPath $Folder -Recurse -Force -ErrorAction SilentlyContinue
            return @{ Path = ''; Warning = ("The icon at '{0}' is {1:N0} KB, larger than the {2:N0} KB limit, so no icon will be used." -f $Url, ($Length / 1KB), ($MaxBytes / 1KB)) }
        }

        $Bytes = [System.IO.File]::ReadAllBytes($Download)
        $Kind = Test-IntuneIconBytes -Bytes $Bytes
        if (-not $Kind -and (Test-IntuneIconIsSvg -Bytes $Bytes)) {
            # Many official logos are only published as SVG; Intune takes PNG/JPEG, so convert it.
            $Converted = ConvertTo-IntuneIconPng -SvgPath $Download -Directory $Folder -Label $Url
            if (-not $Converted.Path) { Remove-Item -LiteralPath $Folder -Recurse -Force -ErrorAction SilentlyContinue; return $Converted }
            Remove-Item -LiteralPath $Download -Force -ErrorAction SilentlyContinue
            return $Converted
        }
        if (-not $Kind) {
            Remove-Item -LiteralPath $Folder -Recurse -Force -ErrorAction SilentlyContinue
            return @{ Path = ''; Warning = "The file at '$Url' is not a PNG, JPEG or SVG image, so no icon will be used." }
        }

        $Final = Join-Path $Folder ('icon.' + $Kind)
        Move-Item -LiteralPath $Download -Destination $Final -Force
        return @{ Path = $Final; Warning = $null }
    } Catch {
        Remove-Item -LiteralPath $Folder -Recurse -Force -ErrorAction SilentlyContinue
        return @{ Path = ''; Warning = "The icon could not be downloaded from '$Url' ($($_.Exception.Message)), so no icon will be used." }
    }
}

Function Get-IntuneAppPublisherText {
    param(
        [AllowNull()][string]$CatalogPublisher,
        [AllowNull()][string]$InstallMethod,
        [AllowNull()][object]$Lookup
    )

    # Catalog Publisher, else the publisher WinGet reports (WinGet apps only), else PowerDeploy.
    if (-not (Test-IntuneFieldMissing -Value $CatalogPublisher)) {
        return @{ Text = $CatalogPublisher; Source = 'JSON Publisher' }
    }

    if (([string]$InstallMethod -eq 'WinGet') -and ($null -ne $Lookup) -and -not (Test-IntuneFieldMissing -Value $Lookup.Publisher)) {
        return @{ Text = [string]$Lookup.Publisher; Source = 'WinGet' }
    }

    return @{ Text = 'PowerDeploy'; Source = 'default' }
}

Function Read-IntunePublishChoice {

    Write-Log "How would you like to create this app in Intune?" 'WARNING'
    Write-Log ""
    Write-Log "     1 - Guided manual setup (step-by-step walkthrough of the Intune portal)"
    Write-Log "     2 - Automatic setup via the API (creates, uploads, and assigns the app for you)"
    Write-Log ""

    While ($true) {
        $Choice = ([string](Read-Host "1/2")).Trim()
        if ($Choice -eq '1' -or $Choice -eq '2') { return $Choice }
        Write-Log "Invalid input. Please enter 1 or 2." 'ERROR'
    }
}

Function Read-IntuneGroupList {
    param(
        [Parameter(Mandatory = $true)][string]$Intent,
        # Replaces the app wizard's question (OrganizationRegistryEntries--InTune-Setup asks its own).
        [string]$Prompt,
        # Lines shown under the question, before the answer is read.
        [string[]]$Note = @()
    )

    if ([string]::IsNullOrWhiteSpace($Prompt)) {
        $Prompt = ("Enter the {0} assignment groups, separated by ';' (e.g. Test Devices; Lab Devices). Use exact group names or object IDs, or /AllDevices or /AllUsers for Intune's built-in targets. Leave blank for none." -f $Intent.ToUpperInvariant())
    }
    Write-Log $Prompt 'WARNING'
    foreach ($Line in @($Note)) {
        if (-not [string]::IsNullOrWhiteSpace($Line)) { Write-Log ("     " + $Line.Trim()) 'INFO2' }
    }
    $Raw = [string](Read-Host $Intent)

    # Spec 5.2: split on semicolons, trim, discard empty pieces. Returned as plain pipeline items:
    # wrapping the array (return ,$x) and then @() at the caller made a one-item list holding the
    # whole array, which [string[]] turned into "IT PCs Techs" - the separator vanished.
    return @($Raw -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
}

Function Get-IntuneUploadFileHashes {
    param([string[]]$Paths)

    # Fingerprint of everything the review covered, so a file that changes between review and
    # submission forces a fresh review (spec 5.1).
    $Parts = foreach ($Path in $Paths) {
        try { (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash } Catch { 'missing' }
    }
    return ($Parts -join '|')
}

Function Show-IntuneUploadReview {
    param([Parameter(Mandatory = $true)][object]$Review)

    $Meta = $Review.ReviewMetadata

    Write-Log "==========================================================================================="
    Write-Log "REVIEW - nothing has been created in Intune yet"
    Write-Log "==========================================================================================="
    Write-Log ""

    if ($null -ne $Meta) {
        $Version = [string]$Meta.AppVersion
        if ([string]::IsNullOrWhiteSpace($Version)) { $Version = '(none)' }

        Write-Log "NAME:      $($Meta.DisplayName)"
        Write-Log "PUBLISHER: $($Meta.Publisher)"
        Write-Log "VERSION:   $Version"
        Write-Log "PACKAGE:   $($Meta.PackageFileName) (setup file: $($Meta.SetupFilePath))"
        Write-Log "ALLOW AVAILABLE UNINSTALL: $($Meta.AllowAvailableUninstall)"
        if (-not [string]::IsNullOrWhiteSpace([string]$Meta.IconFile)) { Write-Log "ICON:      $($Meta.IconFile)" }
        if (-not [string]::IsNullOrWhiteSpace([string]$Meta.InformationUrl)) { Write-Log "INFO URL:  $($Meta.InformationUrl)" }
        if (-not [string]::IsNullOrWhiteSpace([string]$Meta.PrivacyUrl)) { Write-Log "PRIVACY:   $($Meta.PrivacyUrl)" }
        Write-Log ""
        Write-Log "DESCRIPTION (shown to users in the Company Portal):"
        Write-Host ""
        Write-LogBlock $Meta.Description
        Write-Host ""
        Write-Log "NOTES (admins only):"
        Write-Host ""
        Write-LogBlock $Meta.Notes
        # The Created line is added by the uploader at creation time; show where it will go
        # instead of a separate explanation line.
        if (-not [string]::IsNullOrWhiteSpace([string]$Meta.NotesTimestampNote)) { Write-LogBlock "Created: (added automatically when the app is created)" }
        Write-Host ""
        Write-Log ""
    }

    $CategoryResult = $Review.CategoryResult
    if ($null -ne $CategoryResult) {
        switch ([string]$CategoryResult.Status) {
            'Resolved'    { Write-Log "CATEGORY:  $($CategoryResult.RequestedName) ($($CategoryResult.Id))" }
            'Missing'     { Write-Log "CATEGORY:  '$($CategoryResult.RequestedName)' does not exist in Intune - the app will be created without a category." 'WARNING' }
            'Ambiguous'   { Write-Log "CATEGORY:  '$($CategoryResult.RequestedName)' matches more than one Intune category - the app will be created without a category." 'WARNING' }
            default       { Write-Log "CATEGORY:  (none requested)" }
        }
    }

    $Groups = @($Review.ResolvedGroups)
    if ($Groups.Count -eq 0) {
        Write-Log "ASSIGNMENTS: No assignments"
    } else {
        Write-Log "ASSIGNMENTS:"
        foreach ($Group in $Groups) {
            if (([string]$Group.Id).StartsWith('/')) {
                Write-Log ("     [{0}] {1}" -f $Group.Intent, $Group.DisplayName)
            } else {
                Write-Log ("     [{0}] {1} ({2})" -f $Group.Intent, $Group.DisplayName, $Group.Id)
            }
        }
    }

    $Duplicates = @($Review.DuplicateApps)
    if ($Duplicates.Count -gt 0) {
        Write-Log ""
        Write-Log "AN APP WITH THIS NAME ALREADY EXISTS IN INTUNE:" 'WARNING'
        foreach ($Duplicate in $Duplicates) {
            Write-Log ("     {0} ({1})" -f $Duplicate.DisplayName, $Duplicate.Id) 'WARNING'
        }
    }

    if ($null -ne $Review.CommandLengths) {
        Write-Log ""
        Write-Log ("Command lengths: install {0}, uninstall {1} characters" -f $Review.CommandLengths.Install, $Review.CommandLengths.Uninstall) 'INFO2'
    }

    if ($null -ne $Review.SecretExpiresOn) {
        Write-Log ("Upload credential expires: {0} ({1} left)" -f (Format-PDGraphExpiry -ExpiresOn $Review.SecretExpiresOn), (Format-PDGraphTimeRemaining -ExpiresOn $Review.SecretExpiresOn)) 'INFO2'
    }

    foreach ($Warning in @($Review.Warnings)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$Warning)) { Write-Log $Warning 'WARNING' }
    }

    Write-Log ""
}

Function Invoke-InTuneAutoUpload {
    <#
        Spec 5.1 steps 5-13. Returns $true only when the app was published and verified; any other
        outcome (no credential, failed check, declined duplicate or confirmation, failed upload)
        returns $false and the calling wizard continues with the guided walkthrough.

        -ExistingAppLookup (optional) finds earlier apps for the same thing in the current deploy
        mode, whatever their exact name (a printer app from an older commit has a different
        "[VER: x]"). It is called as & $ExistingAppLookup $AuthContext after the dry run succeeds
        and returns { SameMode; OtherMode }, rows with AppId and DisplayName. SameMode apps can be
        replaced: the new app is created first, and ONLY after that succeeds is each old app backed
        up and deleted. OtherMode apps are shown and never touched. A lookup that fails stops the
        automatic setup (it never creates without knowing). Callers that do not pass it behave as
        before.

        The replace text and targets come from the caller: -ExistingAppNoun names what the app
        installs in the messages ("printer", "app"), -ExistingAppBulkDeleteTool is the main menu tool
        named when an old app could not be removed (none named when empty), and the backups go to
        TEMP\<ReplaceBackupFolderName>\Replace_<timestamp>\backups under the working directory.
    #>
    param(
        [Parameter(Mandatory = $true)][hashtable]$Metadata,
        [AllowNull()][scriptblock]$ExistingAppLookup = $null,
        [ValidateNotNullOrEmpty()][string]$ExistingAppNoun = 'app',
        [AllowEmptyString()][string]$ExistingAppBulkDeleteTool = '',
        [ValidatePattern('^[A-Za-z0-9_-]+$')][string]$ReplaceBackupFolderName = 'AppSingle'
    )

    $DownloadedIconPath = $null

    try {

        Clear
        Write-Log "==========================================================================================="
        Write-Log "AUTOMATIC SETUP VIA THE API"
        Write-Log "==========================================================================================="
        Write-Log ""

        if (-not $GraphUploadAvailable) {
            Write-Log "Automatic setup is not available on this PC: $GraphUploadLoadError" 'WARNING'
            Write-Log "Continuing with the guided manual setup." 'WARNING'
            Pause
            return $false
        }

        # Before step 5: an expired or nearly expired secret gets an offer to renew it first. Declined
        # or failed renewal is the same as having no usable credential.
        if (-not (Confirm-GraphUploadSecretFresh)) {
            Write-Log ""
            Write-Log "The upload credential is set up from the main menu with InTuneAPI--Setup-and-Manage." 'WARNING'
            Write-Log "Continuing with the guided manual setup." 'WARNING'
            Pause
            return $false
        }

        # Step 5: is there a usable credential? Loaded only to check it; the uploader loads its own.
        try {
            $Credential = Get-PDGraphCredential
            foreach ($Warning in @($Credential.Warnings)) {
                if (-not [string]::IsNullOrWhiteSpace([string]$Warning)) { Write-Log $Warning 'WARNING' }
            }
            $Credential = $null
        } Catch {
            Show-GraphUploadError -Failure $_
            Write-Log ""
            Write-Log "The upload credential is set up from the main menu with InTuneAPI--Setup-and-Manage." 'WARNING'
            Write-Log "Continuing with the guided manual setup." 'WARNING'
            Pause
            return $false
        }

        $Common = @{
            IntuneWinPath           = [string]$Metadata.IntuneWinPath
            DisplayName             = [string]$Metadata.DisplayName
            Description             = [string]$Metadata.Description
            Publisher               = [string]$Metadata.Publisher
            InstallCommandFile      = [string]$Metadata.InstallCommandFile
            UninstallCommandFile    = [string]$Metadata.UninstallCommandFile
            DetectionScriptFile     = [string]$Metadata.DetectionScriptFile
            AppVersion              = [string]$Metadata.AppVersion
            Category                = [string]$Metadata.Category
            Notes                   = [string]$Metadata.Notes
            AllowAvailableUninstall = [bool]$Metadata.AllowAvailableUninstall
            IconFile                = [string]$Metadata.IconFile
            InformationUrl          = [string]$Metadata.InformationUrl
            PrivacyUrl              = [string]$Metadata.PrivacyUrl
        }

        # A catalog IconFile that is SVG is converted to a PNG copy here, deleted when this function
        # finishes like a downloaded icon. A failed conversion just means no icon.
        if (-not [string]::IsNullOrWhiteSpace($Common.IconFile)) {
            $ResolvedIcon = Resolve-IntuneSvgIconFile -Path $Common.IconFile
            if ($ResolvedIcon.Warning) {
                Write-Log $ResolvedIcon.Warning "WARNING"
                $Common.IconFile = ''
            } elseif ($ResolvedIcon.Converted) {
                $Common.IconFile = $ResolvedIcon.Path
                $DownloadedIconPath = $ResolvedIcon.Path
                Write-Log "Converted the SVG app icon $($Metadata.IconFile) to PNG" "INFO2"
            }
        }

        # An icon given as a link is downloaded here, on this PC, only for automatic mode, and the
        # copy is deleted when this function finishes. A failed download just means no icon.
        if ([string]::IsNullOrWhiteSpace($Common.IconFile) -and -not [string]::IsNullOrWhiteSpace([string]$Metadata.IconUrl)) {
            $Downloaded = Save-IntuneIconFromUrl -Url ([string]$Metadata.IconUrl)
            if ($Downloaded.Path) {
                $Common.IconFile = $Downloaded.Path
                $DownloadedIconPath = $Downloaded.Path
                Write-Log "Downloaded the app icon from $($Metadata.IconUrl)" "INFO2"
            } else {
                Write-Log $Downloaded.Warning "WARNING"
            }
        }

        $HashedFiles = @($Common.IntuneWinPath, $Common.InstallCommandFile, $Common.UninstallCommandFile, $Common.DetectionScriptFile)

        $AllowDuplicate = $false

        # Apps to replace (set only with -ExistingAppLookup and an explicit yes) and the Graph
        # context they were found with, which is also used to delete them.
        $ReplaceApps = @()
        $LookupAuthContext = $null

        $AskGroups = $true

        While ($true) {

            # Step 6: groups, Required first. Asked again after a failed check, so a mistyped group
            # name means retyping the list, not starting over or falling back to manual setup.
            if ($AskGroups) {
                Write-Log ""
                [string[]]$RequiredGroups  = @(Read-IntuneGroupList -Intent 'Required')
                Write-Log ""
                [string[]]$AvailableGroups = @(Read-IntuneGroupList -Intent 'Available')
                Write-Log ""
                $AskGroups = $false
            }

            # Step 7: dry run - reads only, zero writes.
            Write-Log "Checking the package, credential, groups, and category against the tenant (dry run, nothing is created)..."
            Write-Log ""

            $ReviewedHashes = Get-IntuneUploadFileHashes -Paths $HashedFiles
            $Review = Invoke-PDIntuneUpload @Common -RequiredGroups $RequiredGroups -AvailableGroups $AvailableGroups -DryRun

            if ($null -eq $Review) {
                Write-Log "The uploader returned nothing. Nothing was created. Continuing with the guided manual setup." 'ERROR'
                Pause
                return $false
            }

            # Step 8. A failed check shows only the problem: a half-filled review ("No assignments")
            # would describe something that is not going to happen.
            if (-not $Review.Success) {
                Write-Log "The check failed, so nothing was created in Intune:" 'ERROR'
                Show-GraphUploadError -Failure $Review.Message
                Write-Log ""
                if (Read-GraphUploadYesNo -Question 'Re-enter the assignment groups and check again?' -Default $true -Note 'Answer n to continue with the guided manual setup instead.') {
                    $AskGroups = $true
                    continue
                }
                Write-Log "Continuing with the guided manual setup." 'WARNING'
                Pause
                return $false
            }

            # Earlier apps for the same thing in this deploy mode, whatever their exact name. Looked up
            # again on every pass, after the dry run, and a failed lookup never falls through to
            # creating: without it, a second app for the same thing could be created unnoticed.
            $ExistingSameMode  = @()
            $ExistingOtherMode = @()
            if ($null -ne $ExistingAppLookup) {
                try {
                    $LookupAuthContext = @{ Credential = (Get-PDGraphCredential) }
                    $Existing = & $ExistingAppLookup $LookupAuthContext
                    if ($null -eq $Existing) { throw "The check for existing apps returned nothing." }
                    $ExistingSameMode  = @(@($Existing.SameMode)  | Where-Object { $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_.AppId) })
                    $ExistingOtherMode = @(@($Existing.OtherMode) | Where-Object { $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_.AppId) })
                } Catch {
                    Write-Log ("Could not check Intune for existing apps for this {0}, so nothing was created:" -f $ExistingAppNoun) 'ERROR'
                    Show-GraphUploadError -Failure $_
                    Write-Log ""
                    if (Read-GraphUploadYesNo -Question 'Check Intune for existing apps again?' -Default $true -Note 'Answer n to continue with the guided manual setup instead.') {
                        continue
                    }
                    Write-Log "Continuing with the guided manual setup." 'WARNING'
                    Pause
                    return $false
                }
            }

            Show-IntuneUploadReview -Review $Review

            if ($ExistingSameMode.Count -gt 0) {
                Write-Log ("THIS {0} ALREADY EXISTS IN INTUNE IN {1} MODE:" -f $ExistingAppNoun.ToUpperInvariant(), ([string]$Global:DeployMode).ToUpperInvariant()) 'WARNING'
                foreach ($App in $ExistingSameMode) {
                    Write-Log ("     {0} ({1})" -f $App.DisplayName, $App.AppId) 'WARNING'
                }
                Write-Log ""
            }
            if ($ExistingOtherMode.Count -gt 0) {
                Write-Log ("The same {0} in other deploy modes (never touched):" -f $ExistingAppNoun) 'INFO2'
                foreach ($App in $ExistingOtherMode) {
                    Write-Log ("     {0} ({1})" -f $App.DisplayName, $App.AppId) 'INFO2'
                }
                Write-Log ""
            }

            # The new app gets only the groups typed above: exclusions, assignment filters and settings of
            # the old app(s) are not carried over. Losing an exclusion or a filter, or not being able to
            # tell, needs its own yes before the replace question.
            if ($ExistingSameMode.Count -gt 0) {
                $Replacement = Get-PDIntuneReplacementReview -Apps $ExistingSameMode -NewGroups @($Review.ResolvedGroups) -AuthContext $LookupAuthContext -AllGroupNames

                Write-Log "ASSIGNED TODAY:"
                foreach ($App in $ExistingSameMode) {
                    Write-Log ("     {0} ({1})" -f $App.DisplayName, $App.AppId)
                    $AppRows = @(@($Replacement.Assignments) | Where-Object { [string]$_.AppId -eq [string]$App.AppId })
                    if (@($Replacement.UnreadAppIds) -contains [string]$App.AppId) {
                        Write-Log "          COULD NOT BE READ. It is not known who has this app today." 'WARNING'
                    } elseif ($AppRows.Count -eq 0) {
                        Write-Log "          No assignments"
                    }
                    foreach ($AppRow in $AppRows) { Write-Log ("          {0}" -f (Get-PDIntuneAssignmentText -Row $AppRow)) }
                }
                Write-Log ""
                Write-Log "ASSIGNED AFTER REPLACING:"
                foreach ($Group in @($Review.ResolvedGroups)) {
                    Write-Log ("     {0}: {1}" -f $Group.Intent, (Get-PDIntuneGroupLabel -Id $Group.Id -Name $Group.DisplayName))
                }
                if (@($Review.ResolvedGroups).Count -eq 0) { Write-Log "     No assignments" }
                Write-Log ""

                $ChangeLines = @($Replacement.BlockingLines) + @($Replacement.NoticeLines)
                if ($ChangeLines.Count -gt 0) {
                    Write-Log "WHAT REPLACING CHANGES:" 'WARNING'
                    foreach ($ChangeLine in $ChangeLines) { Write-Log ("     {0}" -f $ChangeLine) 'WARNING' }
                } else {
                    Write-Log "Replacing does not change who gets this app." 'INFO2'
                }
                Write-Log ""

                if ($Replacement.NeedsConfirmation) {
                    $LossQuestion = 'Continue and lose the exclusions or assignment filters listed above?'
                    if (@($Replacement.CannotTell).Count -gt 0) {
                        $LossQuestion = 'The current assignments could not be fully read, so exclusions or assignment filters may be lost without being listed. Continue anyway?'
                    }
                    $LossNote = "Exclusions and assignment filters are not carried over to the new app.`n" +
                                "Without them, it can install on devices or for users that are left out today.`n" +
                                "Answer n to continue with the guided manual setup instead. Nothing is created."
                    if (-not (Read-GraphUploadYesNo -Question $LossQuestion -Default $false -Note $LossNote)) {
                        Write-Log "Not replacing the existing app(s); nothing was created. Continuing with the guided manual setup." 'WARNING'
                        Pause
                        return $false
                    }
                    Write-Log ""
                }
            }

            # Replacing needs its own explicit yes. Declining stops here: creating a second app for
            # the same thing in the same mode is what the lookup exists to prevent.
            $ReplaceApps = @()
            if ($ExistingSameMode.Count -gt 0) {
                $ReplaceNote = "The new app is created first. Only after it is created and verified is each app listed above backed up and deleted.`n" +
                               "The install history of a deleted app in Intune is lost.`n" +
                               "Answer n to continue with the guided manual setup instead."
                if (-not (Read-GraphUploadYesNo -Question 'Replace the existing app(s) listed above with this new one?' -Default $false -Note $ReplaceNote)) {
                    Write-Log "Not replacing the existing app(s); nothing was created. Continuing with the guided manual setup." 'WARNING'
                    Pause
                    return $false
                }
                $ReplaceApps = $ExistingSameMode
            }
            $ReplaceIds = @($ReplaceApps | ForEach-Object { ([string]$_.AppId).ToLowerInvariant() })

            # Step 9: a duplicate name needs its own explicit yes, unless that app is one being replaced.
            $AllowDuplicate = ($ReplaceApps.Count -gt 0)
            $OtherDuplicates = @(@($Review.DuplicateApps) | Where-Object { $ReplaceIds -notcontains ([string]$_.Id).ToLowerInvariant() })
            if ($OtherDuplicates.Count -gt 0) {
                if (-not (Read-GraphUploadYesNo -Question 'Create ANOTHER app with the same name anyway?' -Default $false)) {
                    Write-Log "Not creating a duplicate. Continuing with the guided manual setup." 'WARNING'
                    Pause
                    return $false
                }
                $AllowDuplicate = $true
            }

            # Step 10.
            $Confirmed = Read-GraphUploadYesNo -Question 'Create this app in Intune now?' -Default $false
            if (-not $Confirmed) {
                Write-Log "Cancelled. Nothing was created. Continuing with the guided manual setup." 'WARNING'
                Pause
                return $false
            }

            if ((Get-IntuneUploadFileHashes -Paths $HashedFiles) -eq $ReviewedHashes) { break }

            Write-Log "The package, a command file, or the detection script changed after the review. Reviewing again..." 'WARNING'
            Write-Log ""
        }

        # Step 11: submit the RESOLVED ids, so a renamed or newly ambiguous group can't swap in.
        $ResolvedRequired  = [string[]]@(@($Review.ResolvedGroups) | Where-Object { [string]$_.Intent -eq 'required' }  | ForEach-Object { [string]$_.Id })
        $ResolvedAvailable = [string[]]@(@($Review.ResolvedGroups) | Where-Object { [string]$_.Intent -eq 'available' } | ForEach-Object { [string]$_.Id })

        Write-Log ""
        Write-Log "Creating the app, uploading the package, and assigning it. Large packages can take several minutes..."
        Write-Log ""

        $Result = Invoke-PDIntuneUpload @Common -RequiredGroups $ResolvedRequired -AvailableGroups $ResolvedAvailable -AllowDuplicateName:$AllowDuplicate

        # The downloaded icon has done its job; remove it now rather than after the final prompt,
        # so closing the window at that prompt cannot leave it behind (Finally stays as a backstop).
        if ($DownloadedIconPath -and (Test-Path -LiteralPath $DownloadedIconPath)) {
            Remove-Item -LiteralPath (Split-Path -Parent $DownloadedIconPath) -Recurse -Force -ErrorAction SilentlyContinue
        }

        if ($null -ne $Result -and $Result.Success) {
            # Step 12.
            Write-Log "The app was created in Intune and verified!" 'SUCCESS'
            Write-Log ""
            Write-Log "App ID: $($Result.AppId)"
            Write-Log "Portal: $($Result.PortalUrl)"
            foreach ($Warning in @($Result.Warnings)) {
                if (-not [string]::IsNullOrWhiteSpace([string]$Warning)) { Write-Log $Warning 'WARNING' }
            }

            # Replace: ONLY now that the new app exists, back up and delete each old one. A failure
            # here leaves the new app in place and the old one with it; the app was still published.
            $ReplaceTargets = @($ReplaceApps | Where-Object { [string]$_.AppId -ne [string]$Result.AppId })
            if ($ReplaceTargets.Count -gt 0) {
                $ReplaceBackupFolder = Join-Path $WorkingDirectory ("TEMP\" + $ReplaceBackupFolderName + "\Replace_" + (Get-Date -Format 'yyyyMMdd_HHmmss') + "\backups")
                $StillThereHint = "     The new app {0} was created, but the old app {1} is still in Intune."
                if (-not [string]::IsNullOrWhiteSpace($ExistingAppBulkDeleteTool)) { $StillThereHint += " $ExistingAppBulkDeleteTool can remove it." }
                Write-Log ""
                Write-Log "Removing the replaced app(s), each backed up first..."
                foreach ($Old in $ReplaceTargets) {
                    $Outcome = Remove-PDIntuneAppWithBackup -AppId ([string]$Old.AppId) -BackupFolder $ReplaceBackupFolder -AuthContext $LookupAuthContext
                    switch ([string]$Outcome.Result) {
                        'Deleted'     { Write-Log ("     Deleted {0} ({1}). Backup: {2}" -f $Old.DisplayName, $Old.AppId, $Outcome.BackupFile) 'SUCCESS' }
                        'AlreadyGone' { Write-Log ("     {0} ({1}) was already gone from Intune." -f $Old.DisplayName, $Old.AppId) 'INFO2' }
                        default {
                            Write-Log ("     {0} ({1}) was NOT removed: {2}" -f $Old.DisplayName, $Old.AppId, $Outcome.Error) 'ERROR'
                            Write-Log ($StillThereHint -f $Result.AppId, $Old.AppId) 'WARNING'
                        }
                    }
                }
                Write-Log ("Backups of the replaced apps: {0}" -f $ReplaceBackupFolder) 'INFO2'
            }

            Write-Log ""
            Write-Log "Please verify installation, detection, and uninstall on a test device." 'WARNING'
            Write-Log ""
            Pause
            return $true
        }

        # Step 13.
        if ($null -eq $Result) {
            Write-Log "The uploader returned nothing; the outcome is unknown. Check Intune for '$($Common.DisplayName)' before creating it again." 'ERROR'
        } else {
            Write-Log "Automatic setup failed (stage: $($Result.Stage), cleanup: $($Result.CleanupStatus)):" 'ERROR'
            Show-GraphUploadError -Failure $Result.Message

            $Cleanup = [string]$Result.CleanupStatus
            if ($Cleanup -ne 'Deleted' -and $Cleanup -ne 'NotNeeded') {
                Write-Log ""
                if (-not [string]::IsNullOrWhiteSpace([string]$Result.AppId)) {
                    Write-Log "An app was left in Intune: $($Result.AppId)" 'WARNING'
                    if (-not [string]::IsNullOrWhiteSpace([string]$Result.PortalUrl)) { Write-Log "Portal: $($Result.PortalUrl)" 'WARNING' }
                } else {
                    Write-Log "An app named '$($Common.DisplayName)' may have been created. Check Intune before creating it again." 'WARNING'
                }
                Write-Log "Delete or finish that app before creating another one in the guided setup." 'WARNING'
            }
        }

        if (@($ReplaceApps).Count -gt 0) {
            Write-Log ""
            Write-Log ("The existing app(s) were not touched: {0}" -f (@($ReplaceApps | ForEach-Object { [string]$_.AppId }) -join ', ')) 'WARNING'
        }

        Write-Log ""
        Write-Log "Continuing with the guided manual setup." 'WARNING'
        Pause
        return $false

    } Catch {

        Show-GraphUploadError -Failure $_
        # Old apps are deleted only after a successful upload, so with no upload result they are
        # still there; say so, as the failed-result path above does.
        $UntouchedIds = @(@($ReplaceApps) | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_.AppId })
        if ($null -eq $Result -and $UntouchedIds.Count -gt 0) {
            Write-Log ("The existing app(s) were not touched: {0}" -f ($UntouchedIds -join ', ')) 'WARNING'
        }
        Write-Log "Continuing with the guided manual setup." 'WARNING'
        Pause
        return $false

    } Finally {

        if ($DownloadedIconPath -and (Test-Path -LiteralPath $DownloadedIconPath)) {
            Remove-Item -LiteralPath (Split-Path -Parent $DownloadedIconPath) -Recurse -Force -ErrorAction SilentlyContinue
        }

    }
}

Function InTuneAPI--Setup-and-Manage {

    <#
        .SYNOPSIS
        Provisioning menu for publishing apps through Microsoft Graph (spec 7.2).

        .DESCRIPTION
        Creates/configures the single-tenant upload application, takes hand-entered credentials, tests
        them, rotates this workstation's secret, shows the Multi-Admin Approval exclusion steps, and
        removes stored credentials. Everything else (metadata, groups, publishing) happens in the
        printer and application wizards; this menu only makes the credential exist and stay healthy.

        Publishing through the API stays optional: with no credential here, the wizards print the
        guided manual walkthrough exactly as before.
    #>

    Write-Log ""
    Write-Log "==========================================================================================="
    Write-Log "SCRIPT: $LocalFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | START"
    Write-Log "==========================================================================================="
    Write-Log ""

    if (-not $GraphUploadAvailable) {

        Write-Log "The Intune upload feature is not available on this machine, so this menu cannot run." 'ERROR'
        Write-Log ""
        Write-Log "Reason: $GraphUploadLoadError" 'ERROR'
        Write-Log ""
        Write-Log "Guided manual publishing is unaffected and still works from the printer and app wizards." 'WARNING'
        Write-Log ""
        Pause
        return

    }

    While ($true) {

        Show-GraphUploadMenu

        $Choice = ([string](Read-Host "Enter the # of your desired option")).Trim()

        if ($Choice -eq '0') { break }

        if ($Choice -eq '1') {

            # Two ways to end up with a working credential on this PC: let Setup create/configure the
            # Azure App Registration with an admin sign-in, or type in one that already exists.
            Write-Log ""
            Write-Log "How do you want to set up the Azure App Registration for this PC?" 'WARNING'
            Write-Log ""
            Write-Log "     1 - Automatic: sign in as an admin, and Setup creates or reuses the application, grants its permissions, and makes and saves a secret for this PC (recommended)"
            Write-Log ""
            Write-Log "     2 - Manual: enter the tenant ID, client ID and secret of an application that already exists (use this if you cannot sign in with the admin roles needed for option 1)"
            Write-Log ""
            Write-Log "     0 - Back"
            Write-Log ""

            $SetupChoice = ([string](Read-Host "Enter the # of your desired option")).Trim()

            if ($SetupChoice -eq '1') {
                Invoke-GraphUploadProvisionApplication
            } elseif ($SetupChoice -eq '2') {
                Invoke-GraphUploadEnterCredential
            } elseif ($SetupChoice -ne '0') {
                Write-Log "That is not one of the options above." 'ERROR'
            }

        } elseif ($Choice -eq '2') {
            Invoke-GraphUploadTestConnection
        } elseif ($Choice -eq '3') {
            $null = Invoke-GraphUploadRotateSecret
        } elseif ($Choice -eq '4') {
            Invoke-GraphUploadRemoveCredential
        } elseif ($Choice -eq '5') {
            Show-GraphUploadMaaInstructions
        } else {
            Write-Log "That is not one of the options above." 'ERROR'
        }

        Write-Log ""
        Pause

    }

    Write-Log "==========================================================================================="
    Write-Log "SCRIPT: $LocalFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END"
    Write-Log "==========================================================================================="
    Write-Log ""

}

#endregion Intune API upload (Graph)


# Setup 
# Write-Log "SCRIPT: $LocalFileName | START" "INFO2"
# Write-Log "NOTE: Progess feed and non required info will be in white. Feel free to ignore these lines." "INFO2"
# Write-Log "NOTE: Instructions and required info will be in Cyan. Please note these lines."
# Write-Log ""
Write-Log ""
Write-Log "=================================="
Write-Log "========== Set Up Asset =========="
Write-Log "=================================="
Write-Log ""
Write-Log "Welcome! This script can be used to:"
Write-Log " - Install a printer/app on your local machine"
Write-Log " - Make a printer/app available for deployment via Azure/Intune."
Write-Log ""
# Write-Log ""
# Write-Log "When you are ready we will begin by checking pre-requisites..."
# Write-Log ""
# Write-Log "NOTE: Instructions and required info will be in Cyan. Please note these lines."
# Write-Log "NOTE: Progess feed and non required info will be in white. Feel free to ignore these lines." "INFO2"

# Pause

# Warnings
Write-Log ""
# If this script is not being ran against C:ProgramData\PowerDeploy, it is going to lock down files in the root of the repo parent folder. Give a big fat warning. 
# $WorkingDirectory = "C:\ProgramData\PowerDeploy"
if ($WorkingDirectory -notlike "C:\ProgramData\PowerDeploy*"){

    Write-Log "You are running this script from a non-standard location: $WorkingDirectory" "WARNING"
    Write-Log "This may cause permission issues with files created in the this folder. It is recommended to run this script from C:\ProgramData\PowerDeploy" "WARNING"
    Write-Log "" "WARNING"
    Write-Log "ATTENTION: The following folders will be locked down:" "WARNING"
    Write-Log " - $WorkingDirectory\Temp" "WARNING"
    Write-Log " - $WorkingDirectory\Logs" "WARNING"
    Write-Log " - $RepoRoot" "WARNING"
    Write-Log "" "WARNING"
    Write-Log "If that is acceptable, press enter to continue." "WARNING"
    Pause
    Write-Log ""

}

# If this script is not being ran as an admin that is also the logged in user, OR SYSTEM, then WinGet will not work properly. You must be running as the logged in user and also be admin. Otherwise set up the app in compay portal using this script. 
If( (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or `
    -not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::User))`
    -and !(([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq 'S-1-5-18'))){ # skip block if user is System

    Write-Log "You are either not running this script as an administrator or as the logged in user." "ERROR"
    Write-Log "" "WARNING"
    Write-Log "WinGet WILL NOT WORK PROPERLY." "WARNING"
    Write-Log "" "WARNING"
    Write-Log "WinGet requires you to be running as the logged in user who is also an administrator." "WARNING"
    Write-Log "" "WARNING"
    Write-Log "If this is not possible, you can still use this script to set up applications for deployment via InTune." "WARNING"
    Write-Log "" "WARNING"
    Write-Log "App installs from InTune/CompanyPortal do not require the user to be an admin." "WARNING"
    Write-Log "" "WARNING"
    Pause
    Write-Log ""

} 
Clear
# Grab organization custom registry values and set as local variables
Try{

# Grab organization custom registry values
    Write-Log "Retrieving organization custom registry values..." "INFO2"
    $ReturnHash = & $OrgRegReader_ScriptPath #| Out-Null
    Write-Log ""

    # Check the returned hashtable
    if(($ReturnHash -eq $null) -or ($ReturnHash.Count -eq 0)){

        Clear 

        Write-Log "No data returned from Organization Registry Entries reader script!" "ERROR"
        Write-Log ""
        Write-Log "If this is a new environment, this is expected." "WARNING"
        Write-Log "However, this is a serious error in a fully developed PowerDeploy environment." "WARNING"
        Write-Log ""
        Write-Log "You can continue with setup with just public data from here if you wish." "WARNING"
        Write-Log "If you want to exit now, press Ctrl+C to stop the script. Otherwise, press Enter to continue at your own risk." "INFO"
        Write-Log ""

        # Exit 1
        Pause

    } else {

        #Write-Log "Organization custom registry values retrieved:"
        foreach ($key in $ReturnHash.Keys) {
            $value = $ReturnHash[$key]
            Write-Log "   $key : $(Get-PDLogValue -Name $key -Value $value)" "INFO2"
        }    

        # Turn the returned hashtable into variables
        Write-Log "Setting organization custom registry values as local variables..." "INFO2"
        foreach ($key in $ReturnHash.Keys) {
            Set-Variable -Name $key -Value $ReturnHash[$key] -Scope Local
            Write-Log "Should be: $key = $(Get-PDLogValue -Name $key -Value $ReturnHash[$key])" "INFO2"
            $targetValue = Get-Variable -Name $key -Scope Local
            Write-Log "Ended up as: $key = $(Get-PDLogValue -Name $key -Value $targetValue.Value)" "INFO2"

        }

    }

} Catch {
    Write-Log "Error retrieving organization custom registry values: $_" "ERROR"
    Exit 1
}

# Update this repo
# TODO: This isn't working quite yet. Need to add auth too.
$answer = "y"

Push-Location $RepoRoot


    if (!(Test-Path "$RepoRoot/.git")) {
        
        Write-Log "No local git repo initialized"
        Write-Log "Would you like to connect this local repo to the official public repo at $OfficialPublicRepoURL and pull the latest changes?" "WARNING"
        $answer = Read-Host "y/n"

        if ($answer -eq "y") {
            Write-Log "If there are any pending changes, they will be discarded. Is that okay?" "WARNING"; 

            $Answer = Read-Host "y/n"

        } else {
            Write-Log "Skipping git repo update." "WARNING"
        }

    } else {

        $TempURL = "ZZ" # Dummy value to avoid errors if repo is not yet cloned. TODO: I should probably add the ability to select the DEV env too.
    
    } 

    if ($answer -ne "n") {

        Write-Log "Dot sourcing Git Runner template script located at: $GitRunnerTemplate_ScriptPath" "INFO2"

        if ($answer -eq "y") {

            Write-Log "Attempting to connect and update local repo." "WARNING"

            $TempURL = $OfficialPublicRepoURL

            & { # Run in a script block to avoid scope issues. Using ZZ as a dummy value for RepoURL since we are only updating local repo. Not the cleanest way to do this but it works for now. TODO: Clean up this method in the future.

                . $GitRunnerTemplate_ScriptPath -RepoURL "$TempURL" -RepoNickName $ThisRepoNickName -WorkingDirectory $WorkingDirectory -StashChanges $False -InitOnly $True

            }

        } else {

            Write-Log "Checking/Installing Git and confirming safe directory for current repo." "WARNING"


            & { # Run in a script block to avoid scope issues. Using ZZ as a dummy value for RepoURL since we are only updating local repo. Not the cleanest way to do this but it works for now. TODO: Clean up this method in the future.
                
                . $GitRunnerTemplate_ScriptPath -RepoURL "$TempURL" -RepoNickName $ThisRepoNickName -WorkingDirectory $WorkingDirectory -StashChanges $False -DotSourceOnly $True

                # Not sure if these actually need to be ran here since the GitRunnerTemplate can handle it, but just in case, I'll leave them here for now. TODO: Clean up in the future.
                CheckAndInstall-Git
                Set-GitSafeDirectory

            }
   
        }

        Write-Log "Running Git pre-reqs" "INFO2"
        Write-Log "" "INFO2"

        Write-Log "RUNNING GIT: git fetch"
        $gitOutput = git fetch 2>&1
        ForEach ($line in $gitOutput) { Write-Log "GIT: $line" } ; if ($LASTEXITCODE -ne 0) {Write-Log "++++++++++++++++++++++"; Write-Log "SCRIPT: $LocalFileName | END | Failed" "ERROR"; Exit 1 }

        Write-Log "RUNNING GIT: " "INFO2"
        $gitBranch = git rev-parse --abbrev-ref HEAD 2>&1
        ForEach ($line in $gitBranch) { Write-Log "GIT: $line" } ; if ($LASTEXITCODE -ne 0) {Write-Log "++++++++++++++++++++++"; Write-Log "SCRIPT: $LocalFileName | END | Failed" "ERROR"; Exit 1 }

        Write-Log "RUNNING GIT: git rev-parse HEAD"
        $gitCommit = git rev-parse HEAD 2>&1
        ForEach ($line in $gitCommit) { Write-Log "GIT: $line" } ; if ($LASTEXITCODE -ne 0) {Write-Log "++++++++++++++++++++++"; Write-Log "SCRIPT: $LocalFileName | END | Failed" "ERROR"; Exit 1 }

        Write-Log "RUNNING GIT: git remote get-url origin"
        $gitURL = git remote get-url origin 2>&1
        ForEach ($line in $gitURL) { Write-Log "GIT: $line" } ; if ($LASTEXITCODE -ne 0) {Write-Log "++++++++++++++++++++++"; Write-Log "SCRIPT: $LocalFileName | END | Failed" "ERROR"; Exit 1 }

        Write-Log "RUNNING GIT: git ls-remote origin $gitBranch"
        $gitCommitRemote = git ls-remote origin $gitBranch | ForEach-Object { $_.Split("`t")[0] } 2>&1
        ForEach ($line in $gitCommitRemote) { Write-Log "GIT: $line" } ; if ($LASTEXITCODE -ne 0) {Write-Log "++++++++++++++++++++++"; Write-Log "SCRIPT: $LocalFileName | END | Failed" "ERROR"; Exit 1 }
        
        Write-Log "" "INFO2"

    } elseif ($answer -eq "n") {

        Write-Log "Skipping connecting and updating local git repo." "WARNING"

        # Write-Log ""

        # Write-Log "Now installing git using git-runner script..."

        # & {

        #     . $GitRunnerTemplate_ScriptPath -RepoURL "N/A" -RepoNickName $ThisRepoNickName -WorkingDirectory $WorkingDirectory -installGitOnly $True
        
        # }

    }


    Clear

    if ($answer -ne "n"){
        # Determine the deploy mode
        Try{

            $GitURL_FORMATTED = ($GitURL -split 'github')[1]
            $CustomRepoURL_FORMATTED = ($CustomRepoURL -split 'github')[1]

        } catch {

            Write-Log "Error attempted to format URL's for analyzing: $_" "ERROR"

        }
        # if $gitURL contains the CustomRepoURL, then this is a custom org deployment
        if ($GitURL_FORMATTED -like "*$CustomRepoURL_FORMATTED*" -and $CustomRepoURL_FORMATTED -ne "" -and $CustomRepoURL_FORMATTED -ne $null) {

            if ($gitBranch -eq "Dev"){

                $PerceivedMode = "PRIVATE-DEVELOPMENT"
            } elseif ($gitBranch -eq "Main" -or $gitBranch -eq "Master") {
                $PerceivedMode = "PRODUCTION"
            } else {
                $PerceivedMode = "???"
            }

        } elseif ($gitURL -like "*$OfficialPublicRepoURL*") {

            if ($gitBranch -eq "Dev"){

                $PerceivedMode = "PUBLIC-DEVELOPMENT"
            } elseif ($gitBranch -eq "Main" -or $gitBranch -eq "Master") {
                $PerceivedMode = "PUBLIC-TESTING"
            } else {
                $PerceivedMode = "???"
            }

        } else {

            $PerceivedMode = "???"

        }


        Write-Log "=================================="
        Write-Log "============ UPDATES ============="
        Write-Log "=================================="
        Write-Log ""
        Write-Log "Current Git Repo info:"
        Write-Log ""
        Write-Log "Operational Mode:                 $PerceivedMode"
        Write-Log "Details:"
        Write-Log "     URL:                         $gitURL"
        Write-Log "     Branch:                      $gitBranch"
        Write-Log "     Latest Commit on Remote:     $($gitCommitRemote)"
        Write-Log "     Local Commit:                $gitCommit"
        Write-Log "=================================="


        if ($gitCommit -eq $gitCommitRemote) {

            Write-Log ""
            Write-Log "Your local repo is already up to date with the latest version." "SUCCESS"
            Write-Log ""

        } elseif ($gitURL -eq "" -or $gitURL -eq $null -or $gitURL -eq "N/A") {

            Write-Log ""
            Write-Log "Skipping update work."
            Write-Log ""

            # Write-Log "No local commits found. This likely means you have not yet connected this local repo to the official public repo or a custom org repo." "WARNING"
            # Write-Log "If you have not connected to a repo, it is recommended to connect to the official public repo at $OfficialPublicRepoURL to receive updates and contribute if desired." "WARNING"
            # Write-Log ""
            # Write-Log "Would you like to connect this local repo to the official public repo at $OfficialPublicRepoURL and pull the latest changes?" "WARNING"
            # $answer = Read-Host "y/n"

        } else {

            Write-Log ""
            Write-Log "A newer version of this repo is available." "WARNING"


            # Write-Log "NOTE: Operational mode indicates which version of the code this currently repo is using."
            Write-Log "NOTE: If you have made local changes to any files in the repo, they will be stashed prior to updating." "WARNING"
            Write-Log ""
            Write-Log "Would you like to update the repo to the latest version?" "WARNING"

            $Answer = Read-Host "y/n"
            if ($Answer -ne "y" -and $Answer -ne "n") {
                Write-Log "Invalid input. Please type 'y' to update or 'n' to skip." "ERROR"
                $Answer = Read-Host "y/n"
            }

            If ($Answer -eq "y"){

                

                Write-Log "Updating local repo located at: $RepoRoot" "INFO2"

                Write-Log "" "INFO2"


                # Write-Log "Running Git Pull to update the repo..." "INFO2"

                $Gitouput = git stash 2>&1
                ForEach ($line in $gitOutput) { Write-Log "GIT: $line" } ; if ($LASTEXITCODE -ne 0) {Write-Log "++++++++++++++++++++++"; Write-Log "SCRIPT: $LocalFileName | END | Failed" "ERROR"; Exit 1 }

                $gitOutput = git pull 2>&1
                ForEach ($line in $gitOutput) { Write-Log "GIT: $line" } ; if ($LASTEXITCODE -ne 0) {Write-Log "++++++++++++++++++++++"; Write-Log "SCRIPT: $LocalFileName | END | Failed" "ERROR"; Exit 1 }
                
                Write-Log "" "INFO2"
            
                Write-Log "Repo updated to the latest version."
                #Pause

                $Updated = $True
                
            } 

        }

        if ($Updated -eq $True) {

            Write-Log ""
            Write-Log "Since the repo was updated, it is recommended to re-run this setup script to ensure all components are up to date." "WARNING"
            Write-Log ""
            Write-Log "Exiting now. Please re-run the Setup.ps1 script." "WARNING"
            Pause
            Exit 0

        }

    } else {

        Write-Log "Skipped git repo update." "WARNING"

    }

Pop-Location 

Write-Log ""
Write-Log "Pre-reqs check complete."
Write-Log ""

clear
Write-Log "==============================================="
Write-Log "============== PowerDeploy Setup =============="
Write-Log "==============================================="
Write-Log ""
Write-Log "Info:"
Write-Log ""
Write-Log " - Operational Mode: $PerceivedMode"
Write-Log " - Commit Version: $gitCommit"
Write-Log ""
Write-Log "==============================================="
Write-Log ""
#Write-Log "These are the functions currently available through this script:"
Write-Log "Available Functions:"
Write-Log ""

$methods = Get-Command -CommandType Function -Name "*--*" | Select-Object -ExpandProperty Name

$AvailableFunctions = @{}

#Write-Log "Available Functions:" "INFO"
$COUNTER = 1
$methods | ForEach-Object { 
    
    Write-Log "$Counter - $_" "INFO"
    $AvailableFunctions.add($Counter,$_)
    $Counter++ 

}
Write-Log ""
Write-Log "==============================================="
Write-Log ""

Write-Log "Enter the # of your desired function:" "WARNING"
[int]$SelectedFunctionNumber = Read-Host "Please enter a #"


While ($SelectedFunctionNumber -lt 1 -or $SelectedFunctionNumber -ge $COUNTER) {
    Write-Log "No function selected. Please enter a function number from the list above:" "ERROR"
    [int]$SelectedFunctionNumber = Read-Host "Please enter a #"
}

Clear

$SelectedFunction = $AvailableFunctions[$SelectedFunctionNumber]
Write-Log ""
Write-Log "You have selected: $SelectedFunction"
Write-Log ""
Write-Log "==============================================="
Write-Log ""
& $SelectedFunction
Write-Log "==============================================="
Write-Log ""
Write-Log "SCRIPT: $LocalFileName | END | Function $SelectedFunction complete" "SUCCESS"
Exit 0
