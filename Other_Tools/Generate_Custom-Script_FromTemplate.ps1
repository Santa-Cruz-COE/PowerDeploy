<#

.SYNOPSIS
Custom script maker, makes scripts from templates


.DESCRIPTION
Run Generate_Install-Command.ps1 to call this script
It can technically create custom scripts from any template script, but it's primarily designed to create custom Git-Runner scripts. Almost every command can be passed as a parameter to the Git-Runner script.

#>



param(
    [string]$RepoNickName,
    [string]$RepoUrl,
    [string]$RepoBranch,
    [string]$WorkingDirectory,
    [string]$ScriptPath,
    #[hashtable]$ScriptParams,
    [string]$ScriptParamsBase64,
    [string]$CustomNameModifier,
    [string]$RequireOrgKeys='', # '' (no check), 'Printers' or 'Applications'. Always injected so the stamped script never inherits a leftover value.
    [string]$TemplateScript="GitRunnerScript"
)

# $RepoNickName = 'TEST'
# $RepoUrl = 'TEST'
# $WorkingDirectory = 'TEST'
# $ScriptPath = 'TEST'
# $ScriptParams

# Fix the params
$OldRepoNickName = $RepoNickName

$RepoNickName = "'" +    $RepoNickName + "'"
$RepoUrl = "'" +    $RepoUrl + "'"
$RepoBranch = "'" +    $RepoBranch + "'"
$WorkingDirectory = "'" +    $WorkingDirectory + "'"
$ScriptPath = "'" +    $ScriptPath + "'"
$ScriptParamsBase64 = "'" +    $ScriptParamsBase64 + "'"
$RequireOrgKeys = "'" +    $RequireOrgKeys + "'"

    # $RepoNickName
    # $RepoUrl
    # $WorkingDirectory
    # $ScriptPath
    # $ScriptParams

$ThisFileName = $MyInvocation.MyCommand.Name
$RepoRoot = Split-Path -Path $PSScriptRoot -Parent
$ThisWorkingDirectory = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent

$LogRoot = "$ThisWorkingDirectory\Logs\Other_Logs"
$LogPath = "$LogRoot\$ThisFileName._Log_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"

$DestinationPath = "$ThisWorkingDirectory\TEMP\Custom_Scripts_Output"

$GitRunnerScript = "$RepoRoot\Templates\Git-Runner_TEMPLATE.ps1"
$PrinterDetectionScript = "$RepoRoot\Templates\Detection-Script-Printer_TEMPLATE.ps1"
$WinGetDetectionScript = "$RepoRoot\Templates\Detection-Script-WinGetApp_TEMPLATE.ps1"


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

Write-Host "SCRIPT: $ThisFileName | START" -ForegroundColor Yellow
Write-Host ""
# Output all vars to command line for debugging (secrets as a state only)
Write-Host "`n--- Input Parameters ---`n"
Foreach ($var in $PSBoundParameters.GetEnumerator()) {
    Write-Host "$($var.Key): $(Get-PDLogValue -Name $var.Key -Value $var.Value)"
}
Write-Host "`n--- End Input Parameters ---`n"
Write-Host ""

# Main 

if ($TemplateScript -eq "GitRunnerScript"){
    
    #$GitRunnerScript = "$RepoRoot\Templates\Git-Runner_TEMPLATE.ps1"
    $EndScriptNameTemplate = "Git-Runner_Custom"
    $TargetScript = $GitRunnerScript   # original script
    # ---

    $RepoNickName_DEC = '$RepoNickName = '+$RepoNickName
    $RepoUrl_DEC = '$RepoUrl = '+$RepoUrl
    $RepoBranch_DEC = '$RepoBranch = '+$RepoBranch
    $WorkingDirectory_DEC = '$WorkingDirectory = '+$WorkingDirectory
    $ScriptPath_DEC = '$ScriptPath = '+$ScriptPath
    $ScriptParamsBase64_DEC = '$ScriptParamsBase64 = '+$ScriptParamsBase64
    $StashChanges_DEC = '$StashChanges = $true'
    # The template's param() block gets stripped below, so explicitly clear $ScriptParams
    # to keep the script from inheriting a leftover session variable via dynamic scoping
    $ScriptParamsReset_DEC = '$ScriptParams = $null'
    # Same reason: a leftover $RepoToken must not end up in the repo URL
    $RepoTokenReset_DEC = '$RepoToken = $null'
    # Same reason: always declare $RequireOrgKeys (empty = no org registry check)
    $RequireOrgKeys_DEC = '$RequireOrgKeys = '+$RequireOrgKeys


# --- config for GitRunnerScript ---
$KeyPhrase    = "#####" # the marker/keyphrase
$NewCode      = @"
# --- injected code start ---

    $RepoNickName_DEC
    $RepoUrl_DEC
    $RepoBranch_DEC
    $WorkingDirectory_DEC
    $ScriptPath_DEC
    $StashChanges_DEC
    $ScriptParamsReset_DEC
    $RepoTokenReset_DEC
    $ScriptParamsBase64_DEC
    $RequireOrgKeys_DEC

# --- injected code end ---
"@

} elseif( $TemplateScript -eq "PrinterDetectionScript"){ # If you want to add more templates, copy this block and modify accordingly

    # $EndScriptNameTemplate = "Detect-Printer_Custom"
    # Write-Log "this functionality is not yet implemented" "ERROR"
    # Exit 1
    
}else {
    Write-Host "ERROR: Unknown TemplateScript value: $TemplateScript"
    #return
    Exit 1
}


# $BaseName = [System.IO.Path]::GetFileNameWithoutExtension($TargetScript)
$Ext      = [System.IO.Path]::GetExtension($TargetScript)

if($CustomNameModifier){
    $EndScript ="$EndScriptNameTemplate.$OldRepoNickName.$CustomNameModifier.$(Get-Date -Format 'yyyyMMdd_HHmmss')$Ext"
}
else {
    $EndScript ="$EndScriptNameTemplate.$OldRepoNickName.$(Get-Date -Format 'yyyyMMdd_HHmmss')$Ext"
}


TRY{


    # --- 1. Make a copy of the target script ---

    $CopyPath = Join-Path $DestinationPath $EndScript

    if(!(Test-Path -Path $DestinationPath)){
        New-Item -Path $DestinationPath -ItemType Directory -Force | Out-Null
    }

    Copy-Item -Path $TargetScript -Destination $CopyPath -Force

    # --- 2. Load the copied script as a single string ---
    $content = Get-Content -Path $CopyPath -Raw

    # Find the keyphrase position
    $index = $content.IndexOf($KeyPhrase)
    if ($index -lt 0) {
        throw "Key phrase '$KeyPhrase' not found in script '$CopyPath'."
    }

    # Erase everything *before* the keyphrase, keep from keyphrase onward
    $restOfScript = $content.Substring($index)

    # Build new content: injected code + newline + original from keyphrase down
    $updatedContent = $NewCode + "`r`n" + $restOfScript

    # Overwrite the copied script (original remains untouched)
    $updatedContent | Set-Content -Path $CopyPath -Encoding UTF8

    Write-Host "Custom Git-Runner script written to: $CopyPath"

    Return $CopyPath

}CATCH{

    $ErrorMessage = $_.Exception.Message
    $FailedItem   = $_.Exception.ItemName
    Write-Host "Error: $(Protect-PDLogText -Text $ErrorMessage)"
    Write-Host "Failed Item: $(Protect-PDLogText -Text $FailedItem)"
    Exit 1

}