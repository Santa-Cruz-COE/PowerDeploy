# General Remediation Script Suite - Registry
# This script can do both detection and remediation



Param(

    # $RegistryChanges = '`
    # -KeyPath "" -ValueName "" -Value "" -ValueType "",`
    # -KeyPath "" -ValueName "" -Value "" -ValueType "",`
    # -KeyPath "" -ValueName "" -Value "" -ValueType ""',

    $RegistryChanges,
    $WorkingDirectory,
    $RepoNickName,
    $AlsoLockDown = $False,
    [ValidateSet("Detect", "Remediate")]
    [String]$function

)

# $WorkingDirectory = "C:\ProgramData\PowerDeploy",
# $RepoNickName = "PowerDeploy-Repo"

if ($WorkingDirectory -eq "" -or $WorkingDirectory -eq $null -or $RepoNickName -eq "" -or $RepoNickName -eq $null){

    $LocalRepoPath = Split-Path -Path $PSScriptRoot -Parent
    $WorkingDirectory = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent

} else {

    $LocalRepoPath = "$WorkingDirectory\$RepoNickName"

}




$LogRoot = "$WorkingDirectory\Logs\Detection_Logs"
$LogPath = "$LogRoot\General_Remediation_.$function._Log_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"
$ThisFileName = $MyInvocation.MyCommand.Name

$RegEditScriptPath = "$LocalRepoPath\Configurators\Configure-Registry.ps1"


# if(    $RegistryChanges -eq '`
#     -KeyPath "" -ValueName "" -Value "" -ValueType "",`
#     -KeyPath "" -ValueName "" -Value "" -ValueType "",`
#     -KeyPath "" -ValueName "" -Value "" -ValueType ""') {$RegistryChanges = ""}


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

Function Get-EntryLabel {

    # Names one entry of RegistryChanges for the log, without its value: KeyPath\ValueName

    Param([string]$Entry)

    $keyMatch = [regex]::Match($Entry, '-KeyPath\s+"((?:[^"]|"")*)"')
    $nameMatch = [regex]::Match($Entry, '-ValueName\s+"((?:[^"]|"")*)"')
    if (-not ($keyMatch.Success -and $nameMatch.Success)) { return '(an entry whose KeyPath and ValueName could not be read)' }
    return (Protect-PDLogText -Text "$($keyMatch.Groups[1].Value)\$($nameMatch.Groups[1].Value)")
}

Function Get-ReadValueText {

    # What the log may say about the value read from the registry: the value itself, or for a secret
    # only how it compares to the expected value.

    Param([string]$Name, [string]$Expected, [string]$Actual)

    if (-not (Test-PDSecretName -Name $Name)) { return (Get-PDLogValue -Name $Name -Value $Actual) }
    if ([string]::IsNullOrWhiteSpace($Actual)) { return 'blank' }
    if (@('KeyPath exists, but ValueName does not exist', 'KeyPath exists, but could not read value', 'KeyPath does not exist') -contains $Actual) { return 'missing' }
    if ($Actual -eq $Expected) { return 'matches the expected value' }
    return 'differs from the expected value'
}

Function CheckReg {

    Write-Log "SCRIPT: $ThisFileName | FUNCTION: CheckReg | START | Attemping to call reg read script"
    Write-Log ""

    if ($Value -eq "" -or $Value -eq $null){

        $EndValue = & $RegEditScriptPath -KeyPath $KeyPath -ValueName $ValueName -ValueType $ValueType -WorkingDirectory $WorkingDirectory -Function "Read"

    } else {

        $EndValue = & $RegEditScriptPath -KeyPath $KeyPath -ValueName $ValueName -ValueType $ValueType -WorkingDirectory $WorkingDirectory -Function "Read"

    }

    Write-Log "SCRIPT: $ThisFileName | Value read from registry: $(Get-ReadValueText -Name $ValueName -Expected $Value -Actual $EndValue)"
    Write-Log "SCRIPT: $ThisFileName | Target Value to match: $(Get-PDLogValue -Name $ValueName -Value $Value)"

    if(($EndValue -eq $Value) -or (([string]::IsNullOrEmpty($Value)) -and ([string]::IsNullOrEmpty($EndValue)))) {

        Write-Log "SCRIPT: $ThisFileName | Registry values match for: $(Get-EntryLabel $line)" "SUCCESS"
        # Exit 0

    } elseif(($EndValue -eq "KeyPath exists, but could not read value" -or $EndValue -eq "KeyPath does not exist")) {
 
        Write-Log "SCRIPT: $ThisFileName | END | Could not read target registry value: $EndValue" "WARNING"
        Exit 1

    } else {

        Write-Log "SCRIPT: $ThisFileName | END | Local Registry Values do not match to $(Get-EntryLabel $line)!" "WARNING"
        Exit 1

    }
    Write-Log ""
    Write-Log "SCRIPT: $ThisFileName | FUNCTION: CheckReg | END"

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

    $pathsToValidate = @{
        'WorkingDirectory' = $WorkingDirectory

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
    # Write-Host, not Write-Error: Write-Error also prints the line that called this script, and that line holds the values
    Write-Host "ERROR: Could not collect user context info. Error: $(Protect-PDLogText -Text $_)" -ForegroundColor Red
    Exit 1
}

# Format string into array for reg
Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX Formatting input string into an array. If this fails the RegistryChanges param was likely not formatted correctly."
Try{ 

    Write-host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX Current value of RegistryChanges:"
    Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX $(Get-PDLogValue -Name 'RegistryChanges' -Value $RegistryChanges)"

    # Split on commas that are NOT inside quotes
    #Write-Log "Split on commas that are NOT inside quotes"
    # $TotalRegistryChangesArray = [regex]::Split(
    #     $RegistryChanges,
    #     ',(?=(?:[^"]*"[^"]*")*[^"]*$)'
    # ) | Where-Object { $_.Trim() }

    Write-host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX Split on commas that are NOT inside brackets"
    $TotalRegistryChangesArray = $RegistryChanges -split '(?<=\])\s*,\s*(?=\[)'

    Write-host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX Entries in TotalRegistryChangesArray:"
    foreach ($entry in $TotalRegistryChangesArray) { Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX $(Get-EntryLabel $entry)" }


    # Take out the brackets
    Write-host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX Taking out the brackets..."
    # Foreach ($line in $TotalRegistryChangesArray){
    #     $Line
    #     $line = $line -replace "[\[\]]", ""
    #     $line
    # }

    #$TotalRegistryChangesArray -replace "[\[\]]", ""

    # for ($i = 0; $i -lt $TotalRegistryChangesArray.Length; $i++) {
    # $TotalRegistryChangesArray[$i] = $TotalRegistryChangesArray[$i] -replace "[\[\]]", ""

    # Create a new array without brackets
    $cleaned = $TotalRegistryChangesArray | ForEach-Object {
        $_ -replace "[\[\]]", ""
    }

    $TotalRegistryChangesArray = $cleaned

    Write-host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX Entries in TotalRegistryChangesArray:"
    foreach ($entry in $TotalRegistryChangesArray) { Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXX $(Get-EntryLabel $entry)" }


} catch {

    # Only the kind of error: its message can repeat the values
    Write-Host "ERROR: Could not format registry change string into array: $($_.Exception.GetType().Name)" -ForegroundColor Red
    Exit 1
}


Write-Host "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"
Write-Log ""
Write-Log "===== SCRIPT: $ThisFileName | START ====="
Write-Log ""
Write-Log "Requested Function: $Function"
Write-Log ""
Write-Log "Registry Changes:"
Write-Log ""
Foreach($line in $TotalRegistryChangesArray) {Write-Log "   $(Get-EntryLabel $line)"; Write-Log ""}
Write-Log "========================================================"
Write-Log ""

# Registry changes

if ($RegistryChanges -ne "" -and $RegistryChanges -ne $null){

    Write-Log "SCRIPT: $ThisFileName | Registry changes requested. Beginning check work..."
    $counter = 1
    Foreach($line in $TotalRegistryChangesArray){

        Write-Log "SCRIPT: $ThisFileName | Processing line: $counter"

        # Build a key/value map from -Param "value" pairs (order doesn't matter)
        $pairs = @{}
        foreach ($m in [regex]::Matches($line, '-(?<k>KeyPath|ValueName|Value|ValueType)\s+"(?<v>(?:[^"]|"")*)"')) {
            $name = $m.Groups['k'].Value
            # Unescape doubled quotes inside values (e.g., "" -> ")
            $val  = $m.Groups['v'].Value -replace '""','"'
            $pairs[$name] = $val
        }

    
        [string]$KeyPath = $pairs['KeyPath']
        [string]$ValueName = $pairs['ValueName']
        [string]$Value   = $pairs['Value']
        [string]$ValueType = $pairs['ValueType']

        Write-Log ""


        Write-Log "Target values:"

        
        Write-Log "   KeyPath: $keypath"

        Write-log "   ValueName: $ValueName"

        Write-log "   Value: $(Get-PDLogValue -Name $ValueName -Value $Value)"

        Write-Log "   ValueType: $ValueType"
        Write-Log ""



        if ($Function -eq "Detect"){

            Write-Log "SCRIPT: $ThisFileName | Now attempting to check the registry for these values..."

            CheckReg


        } elseif($Function -eq "Remediate") {

            Write-Log "SCRIPT: $ThisFileName | Now attempting to apply these values to the registry..."

            Try {

                if ($Value -eq "" -or $Value -eq $null){

                    $EndValue = & $RegEditScriptPath -KeyPath $KeyPath -ValueName $ValueName -ValueType $ValueType -Value $Value -WorkingDirectory $WorkingDirectory -Function 'Modify' -AlsoLockDown $AlsoLockDown -ValueNameOnly $True

                } else {

                    $EndValue = & $RegEditScriptPath -KeyPath $KeyPath -ValueName $ValueName -ValueType $ValueType -Value $Value -WorkingDirectory $WorkingDirectory -Function 'Modify' -AlsoLockDown $AlsoLockDown

                }

            } catch {


                # An error message can repeat the value it was given, so for a secret only the kind of error is shown
                $ErrorText = "$_"
                if (Test-PDSecretName -Name $ValueName) { $ErrorText = $_.Exception.GetType().Name }
                Write-Log "SCRIPT: $ThisFileName | Failed to run the registry modification script. Error: $ErrorText" "ERROR"

                Write-Log "SCRIPT: $ThisFileName | Attempted command: $RegEditScriptPath -KeyPath $KeyPath -ValueName $ValueName -ValueType $ValueType -Value $(Get-PDLogValue -Name $ValueName -Value $Value) -WorkingDirectory $WorkingDirectory -Function 'Modify' -AlsoLockDown $AlsoLockDown" "ERROR"

                Write-Log "SCRIPT: $ThisFileName | END | Failed to write these values to the registry: $(Get-EntryLabel $line)" "ERROR"


                Exit 1
            }

            Write-Log "SCRIPT: $ThisFileName | Now final checking..."

            CheckReg

            Write-Log "SCRIPT: $ThisFileName | Moving on the next line if there is one"

        }

        $counter++

        Write-Log ""

    }

    Write-Log "SCRIPT: $ThisFileName | END | All values confirmed exist!!!" "SUCCESS"
    Exit 0

}
