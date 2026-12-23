<#

.SYNOPSIS
    Offline tests that no script prints or logs a secret: SAS keys, repo tokens, URLs with a SAS token or a
    sign-in part, and texts that hold them.

.DESCRIPTION
    Same dependency-free harness as Tests\GitRunnerGitTimeout.Tests.ps1. Parts:

      A  The marked block (# PD-LOGMASK-BEGIN / END) is the same in every script that has it, and every
         Write-Log next to it uses it first.
      M  Protect-PDLogText hides what it should and leaves ordinary text alone.
      N  Get-PDLogValue and the other display functions decide by name.
      S  A syntax-tree scan of every script for secrets that reach a log command. Each accepted place is
         listed below with a reason. The scan is checked against planted samples, so it can fail.
      R  Runs with made-up secrets in one child process: the made-up values must be nowhere in its output or
         in any log file.

    The R cases run copies of the scripts in a temp folder. The registry script, web requests and the
    clipboard are stand-ins there. Of Git-Runner only the part up to its parameter lines and the part that
    runs the target script are used, never the parts that install Git, use the repo or change permissions.
    No network, no HKLM, no elevation. One N case uses a test key under HKCU, removed afterwards.

    Token-shaped test values are put together from parts, so that none stands in this file.

        powershell -NoProfile -ExecutionPolicy Bypass -File Tests\LogRedaction.Tests.ps1
        pwsh       -NoProfile -ExecutionPolicy Bypass -File Tests\LogRedaction.Tests.ps1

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

function Assert-Contains {
    param([string]$Text, [string]$Part, [string]$Message)
    if (-not $Text.Contains($Part)) { throw "Expected to find '$Part'. $Message" }
}

function Assert-NotContains {
    param([string]$Text, [string]$Part, [string]$Message)
    if ($Text.Contains($Part)) { throw "Expected NOT to find '$Part'. $Message" }
}

# ---------------------------------------------------------------------------
# Code under test
# ---------------------------------------------------------------------------

$repoRoot = Split-Path $PSScriptRoot -Parent

# The scripts that handle secrets. Each has its own copy of the marked block.
$script:ListedFiles = @(
    'Templates/Git-Runner_TEMPLATE.ps1'
    'Templates/General_RemediationScript-Registry_TEMPLATE.ps1'
    'Templates/OrganizationCustomRegistryValues-Reader_TEMPLATE.ps1'
    'Configurators/Configure-Registry.ps1'
    'Downloaders/DownloadFrom-AzureBlob-SAS.ps1'
    'Installers/General_JSON-App_Installer.ps1'
    'Installers/General_IP-Printer_Installer.ps1'
    'Installers/General_URL_DL_Installer.ps1'
    'Other_Tools/Generate_Install-Command.ps1'
    'Other_Tools/Generate_Custom-Script_FromTemplate.ps1'
    'Other_Tools/Printer-Intune_Helpers.ps1'
    'Setup.ps1'
)

function Get-RepoScriptPath {
    # Every script of the repo. Only its own folders: a repo folder can also hold private or tool folders.
    $files = @(Get-ChildItem -LiteralPath $repoRoot -Filter '*.ps1' -File)
    foreach ($folder in @('Configurators', 'Downloaders', 'Installers', 'Other_Tools', 'Templates', 'Tests', 'Uninstallers')) {
        $files += @(Get-ChildItem -LiteralPath (Join-Path $repoRoot $folder) -Filter '*.ps1' -File -Recurse)
    }
    foreach ($file in $files) { $file.FullName.Substring($repoRoot.Length + 1).Replace('\', '/') }
}

function Read-RepoText { param([string]$File) return [System.IO.File]::ReadAllText((Join-Path $repoRoot $File)) }

function Get-MarkedBlock {
    param([string]$Text)
    $found = [regex]::Matches($Text.Replace("`r`n", "`n"), '(?m)^# PD-LOGMASK-BEGIN\n[\s\S]*?^# PD-LOGMASK-END$')
    if ($found.Count -ne 1) { throw "expected one marked block, found $($found.Count)" }
    return $found[0].Value
}

function Get-FunctionText {
    param([string]$File, [string]$Name)
    $ast = [System.Management.Automation.Language.Parser]::ParseInput((Read-RepoText $File), [ref]$null, [ref]$null)
    $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }, $true)
    if (-not $fn) { throw "Function $Name not found in $File" }
    return $fn.Extent.Text
}

. ([scriptblock]::Create((Get-MarkedBlock (Read-RepoText $script:ListedFiles[0]))))

$script:TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('PowerDeploy-LogRedactionTests-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $script:TempRoot -Force | Out-Null

# Made-up secrets. The keys without "sig=" and the plain token have no shape the mask knows, so only hiding
# by name can keep them out of the logs.
$script:Letters = 'Zq7Rk2Wm9Xb4Tn6Yc3Vd8Hf5Jg1Lp0Ks'
$sigName = 'si' + 'g'
$script:Fake = @{
    Signature  = 'Aa1%2BZz9%2F' + $script:Letters + '%3D'
    Shaped     = ('gh' + 'p_') + $script:Letters + 'Ab12'
    PrinterKey = 'PRNKEY-' + $script:Letters
    AppKey     = 'APPKEY-' + $script:Letters
    Token      = 'PLAINTOKEN-' + $script:Letters
    Leftover   = 'LEFTOVER-' + $script:Letters
    Typed      = 'TYPED-' + $script:Letters
    UrlUser    = 'URLUSER-' + $script:Letters
}
$script:FakeSas = "sv=2024-11-04&sr=c&sp=r&$sigName=$($script:Fake.Signature)"

Write-Host "================================================================"
Write-Host " LogRedaction tests"
Write-Host " Engine : PowerShell $($PSVersionTable.PSVersion)"
Write-Host " Temp   : $script:TempRoot"
Write-Host "================================================================"
Write-Host ""

# ---------------------------------------------------------------------------
# A: the marked block
# ---------------------------------------------------------------------------

Add-TestCase 'A1' 'the marked block is in exactly the listed scripts and the same in all of them' {
    $withBlock = @(Get-RepoScriptPath | Where-Object { ($_ -ne 'Tests/LogRedaction.Tests.ps1') -and (Read-RepoText $_).Contains('# PD-LOGMASK-BEGIN') } | Sort-Object)
    Assert-Equal ((@($script:ListedFiles) | Sort-Object) -join "`n") ($withBlock -join "`n") 'scripts with the block'
    $first = Get-MarkedBlock (Read-RepoText $script:ListedFiles[0])
    foreach ($file in $script:ListedFiles) { Assert-True ((Get-MarkedBlock (Read-RepoText $file)) -ceq $first) "$file has the same block as $($script:ListedFiles[0])" }
    Assert-True ($first -cnotmatch '[^\x0A\x20-\x7E]') 'the block is plain ASCII'
}

Add-TestCase 'A2' 'every Write-Log in the listed scripts masks its text first' {
    $count = 0
    foreach ($file in $script:ListedFiles) {
        $ast = [System.Management.Automation.Language.Parser]::ParseInput((Read-RepoText $file), [ref]$null, [ref]$null)
        foreach ($fn in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Write-Log' }, $true)) {
            $count++
            Assert-Equal '$Message = Protect-PDLogText -Text $Message' $fn.Body.EndBlock.Statements[0].Extent.Text "first statement of Write-Log in $file"
        }
    }
    Assert-Equal 10 $count 'scripts with their own Write-Log'
}

Add-TestCase 'A3' 'Git-Runner: the block is below the first banner and above the decoder, so stamping keeps it' {
    $text = Read-RepoText 'Templates/Git-Runner_TEMPLATE.ps1'
    $banner  = $text.IndexOf('#####')
    $block   = $text.IndexOf('# PD-LOGMASK-BEGIN')
    $decoder = $text.IndexOf('if ($ScriptParamsBase64)')
    Assert-True (($banner -ge 0) -and ($banner -lt $block) -and ($block -lt $decoder)) "banner $banner, block $block, decoder $decoder"
}

# ---------------------------------------------------------------------------
# M: Protect-PDLogText
# ---------------------------------------------------------------------------

Add-TestCase 'M1' 'signature of a SAS URL and of a bare SAS token; the rest of the text stays' {
    $safe = Protect-PDLogText -Text "GET https://acct.blob.core.windows.net/printers/P.json?$($script:FakeSas)&se=2027-01-01 failed (403)"
    Assert-Equal "GET https://acct.blob.core.windows.net/printers/P.json?sv=2024-11-04&sr=c&sp=r&$sigName=***&se=2027-01-01 failed (403)" $safe ''
    Assert-Equal "sv=2024-11-04&sr=c&sp=r&$sigName=***" (Protect-PDLogText -Text $script:FakeSas) 'bare'
    Assert-Equal "$sigName=***" (Protect-PDLogText -Text "$sigName=abc+def/ghi=") 'signature that is not encoded'
    Assert-Equal "?$($sigName.ToUpper())=***" (Protect-PDLogText -Text "?$($sigName.ToUpper())=$($script:Letters)") 'any case'
}

Add-TestCase 'M2' 'URL-encoded signatures: %3D, %253D, and "&" written as \u0026' {
    foreach ($text in @("sr%3Dc%26$sigName%3D$($script:Letters)%26se%3D2027", "u=x%2526$sigName%253D$($script:Letters)%252B%2526se%253D2027", "%3F$sigName%3D$($script:Letters)", "sr=c\u0026$sigName=$($script:Letters)\u0026se=2027")) {
        $safe = Protect-PDLogText -Text $text
        Assert-NotContains $safe $script:Letters $text
        Assert-Contains $safe '***' $text
        if ($text -match '2027$') { Assert-True ($safe -match '2027$') "what follows the signature stays: $safe" }
    }
}

Add-TestCase 'M3' 'user part of a URL' {
    Assert-Equal "fatal: unable to access 'https://***@github.com/org/repo.git/': 403" (Protect-PDLogText -Text "fatal: unable to access 'https://oauth2:$($script:Fake.Token)@github.com/org/repo.git/': 403") ''
    Assert-Equal 'http://***@host/x' (Protect-PDLogText -Text "http://$($script:Fake.Token)@host/x") 'user only'
    Assert-Equal 'https://***@host/x' (Protect-PDLogText -Text "https://user:p@ss$($script:Letters)@host/x") 'an @ inside the password'
}

Add-TestCase 'M4' 'GitHub and GitLab token shapes, also inside other text' {
    foreach ($prefix in @(('gh' + 'p_'), ('gh' + 'o_'), ('gh' + 's_'), ('gh' + 'u_'), ('gh' + 'r_'), ('github' + '_pat_'), ('gl' + 'pat-'))) {
        foreach ($text in @("$prefix$($script:Letters)Ab12", "new: $prefix$($script:Letters)Ab12;", "a%3A$prefix$($script:Letters)Ab12", "'my_$prefix$($script:Letters)Ab12'")) {
            $safe = Protect-PDLogText -Text $text
            Assert-NotContains $safe $script:Letters $text
            Assert-Contains $safe "$prefix***" $text
        }
    }
}

Add-TestCase 'M5' 'ordinary text is not changed' {
    foreach ($text in @(
        'C:\ProgramData\PowerDeploy--PRODUCTION\Logs\Git_Logs\x.log', 'HKLM:\SOFTWARE\PowerDeploy\Printers', '{3f2504e0-4f89-11d3-9a0c-0305e82c3301}',
        '61db079c1e0cc93a26b0877d0f597651d75e00aa', 'https://github.com/org/repo.git', 'https://host.example/a?design=blue&config=3&assign=x@y',
        'Signature check = No; design=blue; sig is a word; signed=1; significant', 'Microsoft.VisualStudioCode 1.2.3', 'Highs_Temperature_Sensors and Laughs_and_giggles_all_day',
        'HP Universal Printing PCL 6 (v7.0.1)', 'user@example.org', '100% sure, 50%25', '-AppName "7-zip" -UninstallType "All"', "line 1`r`nline 2", ' ',
        'https://h.example/@scope/pkg', 'https://h.example:8080/@scope/pkg', 'git@github.com:o/r.git', 'signature=abc', 'config=abc', 'mailto:x@y.example', 'https://login.example/x/oauth2/v2.0/token',
        'RepoToken: set (hidden)', 'SasToken = blank', '-UseToken -Name x', 'Get-PDToken failed here', 'x, Culture=neutral, PublicKeyToken=31bf3856ad364e35', '{"TokenCount":"5","u":"https://h.example","m":"x@y.example"}', '-Path "C:\Token Files" -TokenPath C:\x'
    )) { Assert-Equal $text (Protect-PDLogText -Text $text) '' }
}

Add-TestCase 'M6' 'null and empty text; a text that cannot be handled is replaced as a whole; never throws' {
    Assert-Equal '' (Protect-PDLogText -Text $null) 'null'
    Assert-Equal '' (Protect-PDLogText -Text '') 'empty'
    $bad = New-Object PSObject
    $bad | Add-Member -MemberType ScriptMethod -Name ToString -Value { throw 'no text' } -Force
    Assert-Equal 'This log text could not be checked for secrets, so it is not shown.' (Protect-PDLogText -Text $bad) 'failure'
}

Add-TestCase 'M7' 'very long and repetitive text is handled quickly' {
    foreach ($part in @('a', '-a', ' ', '\', "$sigName", "$sigName=", "$sigName=""", '%', '%25', '%2525', 'https://', 'https://a', '://a:', '%3A%2F%2Fa%3A', 'oauth2:', 'oauth2: ', ('gh' + 'p_'), 'gl', '@', ('gh' + 'p_a'), "%25$sigName%25", '-Token ', '-Token "', '"Token":"', '""')) {
        $long = $part * [int](512KB / $part.Length)
        foreach ($text in @($long, "https://u:$long", "-Token ""$long")) {
            $watch = [System.Diagnostics.Stopwatch]::StartNew()
            $null = Protect-PDLogText -Text $text
            if ($watch.Elapsed.TotalSeconds -gt 15) { throw "too slow at '$part': $($watch.Elapsed.TotalSeconds) s" }
        }
    }
    $safe = Protect-PDLogText -Text (('x ' * 500000) + $script:FakeSas)
    Assert-NotContains $safe $script:Letters 'signature at the end of a long text'
}

Add-TestCase 'M8' 'oauth2:<token>@host is hidden whatever the token holds, with any scheme or none' {
    $l = $script:Letters
    foreach ($token in @($l, "$l ", " $l", "ab/$l", "ab?$l", "a b c $l", "ab'$l", "ab""$l", "p@$l", "a:b@c/$l ")) {
        foreach ($scheme in @('https://', 'http://', '', 'https:\/\/')) {
            foreach ($safe in @((Protect-PDLogText -Text "to '${scheme}oauth2:$token@github.com/o/r.git' now"), (Get-PDLogValue -Name 'RepoUrl' -Value "to '${scheme}oauth2:$token@github.com/o/r.git' now"))) {
                Assert-Equal $(if ($scheme) { "to '$scheme***@github.com/o/r.git' now" } else { "to 'oauth2:***@github.com/o/r.git' now" }) $safe "$scheme and '$token'"
            }
        }
    }
    foreach ($text in @("https%3A%2F%2Foauth2%3A$l%20%40github.com", "'https://oauth2:$l", "https://oauth2:$l`r`n@github.com")) { Assert-NotContains (Protect-PDLogText -Text $text) $l $text }
}

Add-TestCase 'M9' 'other written forms of a signature and of the user part of a URL' {
    $l = $script:Letters
    foreach ($text in @(
        "$sigName\u003d$l", "line\n$sigName=$l", "line\r$sigName=$l", "line\t$sigName=$l", "$sigName=""$l""", "$sigName='$l'", "$sigName=\""$l\""", "$sigName=ab\u002B$l", "$sigName=ab\/$l",
        "ssh://u:$l@h/x", "ftp://$l@h/x", "https:\/\/u:$l@h\/x", "https%3A%2F%2Fu%3A$l%40h", "https%3a%2f%2fu%3aab%2f$l%40h", "https%253A%252F%252Fu%253A$l%2540h", "https%3A%2F%2F$l%40h", "https://u:ab/$l@h/x", "https://u:p@ab/$l@h/x"
    )) {
        $safe = Protect-PDLogText -Text $text
        Assert-NotContains $safe $l $text
        Assert-Contains $safe '***' $text
        Assert-Equal $safe (Protect-PDLogText -Text $safe) 'a second pass changes nothing'
    }
}

Add-TestCase 'M10' 'values of arguments, properties and JSON names that end in SASkey or Token; the rest of the text stays' {
    $l = $script:Letters
    foreach ($pair in @(
        @("-ApiToken $l -Mode x", '-ApiToken *** -Mode x'), @("-SomeSASkey ""abc $l"" -Mode x", '-SomeSASkey "***" -Mode x'), @("-X_Token:$l", '-X_Token:***'), @("-X_Token: '$l' -A", "-X_Token: '***' -A"),
        @("-Mode x -ApiToken ""a""""b $l"" -A", '-Mode x -ApiToken "***" -A'), @("--api-token=$l", '--api-token=***'), @("/q APITOKEN=$l /n", '/q APITOKEN=*** /n'), @("a\n-ApiToken $l", 'a\n-ApiToken ***'),
        @("{""CustomScriptArgs"":""-ApiToken \""abc $l\"" -Mode x"",""B"":1}", '{"CustomScriptArgs":"-ApiToken \"***\" -Mode x","B":1}'),
        @("""-SomeSASkey \u0027abc $l\u0027 -Mode x""", '"-SomeSASkey \u0027***\u0027 -Mode x"'),
        @("{""ApiToken"":  ""abc $l"",""B"":1}", '{"ApiToken":  "***","B":1}'), @("{\""ApiToken\"":\""$l\""}", '{\"ApiToken\":\"***\"}')
    )) {
        $safe = Protect-PDLogText -Text $pair[0]
        Assert-Equal $pair[1] $safe $pair[0]
        Assert-Equal $safe (Protect-PDLogText -Text $safe) 'a second pass changes nothing'
    }
}

# ---------------------------------------------------------------------------
# N: display functions
# ---------------------------------------------------------------------------

Add-TestCase 'N1' 'Get-PDLogValue: secret names give a state only, in any case' {
    foreach ($name in @('PrinterContainerSASkey', 'ApplicationContainerSASkey', 'SasToken', 'BlobSASurl', 'BlobSAStoken', 'CustomRepoToken', 'RepoToken', 'RegistryChanges', 'ScriptParams', 'ScriptParamsBase64', 'sastoken', 'REPOTOKEN', 'SomeOtherSASkey', 'SomeOtherToken', ' RepoToken ', '"RepoToken"', '', $null)) {
        Assert-Equal 'set (hidden)' (Get-PDLogValue -Name $name -Value $script:Fake.Token) "name '$name'"
        foreach ($empty in @($null, '', '  ')) { Assert-Equal 'blank' (Get-PDLogValue -Name $name -Value $empty) "name '$name', no value" }
    }
    Assert-Equal 'set (hidden)' (Get-PDLogValue -Name 'RegistryChanges' -Value @('one', 'two')) 'array'
}

Add-TestCase 'N2' 'Get-PDLogValue: other names show the value, without the query string of a URL' {
    foreach ($name in @('StorageAccountName', 'CustomRepoURL', 'PrinterDataJSONpath', 'ContainerName', 'BlobName', 'TokenCount', 'MSITokenPath')) { Assert-Equal 'some value' (Get-PDLogValue -Name $name -Value 'some value') $name }
    Assert-Equal '' (Get-PDLogValue -Name 'CustomRepoURL' -Value $null) 'no value'
    Assert-Equal '1618' (Get-PDLogValue -Name 'ExitCode' -Value 1618) 'number'
    Assert-Equal 'https://h.example/a/b.zip' (Get-PDLogValue -Name 'DownloadURL' -Value "https://h.example/a/b.zip?key=$($script:Letters)") 'URL'
    Assert-Equal '{"u":"https://h.example/b","n":"why?"}' (Get-PDLogValue -Name 'ApplicationData' -Value "{""u"":""https://h.example/b?key=$($script:Letters)"",""n"":""why?""}") 'URL inside JSON'
    Assert-Equal 'https://***@h.example/x.git' (Get-PDLogValue -Name 'RepoUrl' -Value "https://me:$($script:Letters)@h.example/x.git") 'user part'
    Assert-Equal '(details not shown)' (Get-PDLogValue -Name 'Detection' -Value ([pscustomobject]@{ RepoToken = $script:Letters })) 'object with names of its own'
}

Add-TestCase 'N3' 'registry scripts: states of a value read from the registry' {
    $missing = 'KeyPath exists, but ValueName does not exist'
    . ([scriptblock]::Create((Get-FunctionText 'Templates/General_RemediationScript-Registry_TEMPLATE.ps1' 'Get-ReadValueText')))
    Assert-Equal 'matches the expected value' (Get-ReadValueText -Name 'RepoToken' -Expected 'a' -Actual 'a') ''
    Assert-Equal 'differs from the expected value' (Get-ReadValueText -Name 'RepoToken' -Expected 'a' -Actual 'b') ''
    Assert-Equal 'blank' (Get-ReadValueText -Name 'RepoToken' -Expected 'a' -Actual '') ''
    Assert-Equal 'missing' (Get-ReadValueText -Name 'RepoToken' -Expected 'a' -Actual $missing) ''
    Assert-Equal 'b' (Get-ReadValueText -Name 'StorageAccountName' -Expected 'a' -Actual 'b') ''
    . ([scriptblock]::Create((Get-FunctionText 'Configurators/Configure-Registry.ps1' 'Get-ReadValueText')))
    Assert-Equal 'matches the expected value' (Get-ReadValueText -Name 'RepoToken' -Expected 'a' -Actual 'a' -Compare) ''
    Assert-Equal 'differs from the expected value' (Get-ReadValueText -Name 'RepoToken' -Expected 'a' -Actual 'b' -Compare) ''
    Assert-Equal 'set (hidden)' (Get-ReadValueText -Name 'RepoToken' -Expected 'a' -Actual 'a') 'nothing to compare with'
    Assert-Equal 'missing' (Get-ReadValueText -Name 'RepoToken' -Expected 'a' -Actual $missing -Compare) ''
    Assert-Equal 'blank' (Get-ReadValueText -Name 'RepoToken' -Expected 'a' -Actual '' -Compare) ''
    Assert-Equal 'Path found only' (Get-ReadValueText -Name '' -Actual 'Path found only') ''
    Assert-Equal 'b' (Get-ReadValueText -Name 'StorageAccountName' -Expected 'a' -Actual 'b' -Compare) ''
}

Add-TestCase 'N4' 'remediation script: an entry is named by key and value name only' {
    . ([scriptblock]::Create((Get-FunctionText 'Templates/General_RemediationScript-Registry_TEMPLATE.ps1' 'Get-EntryLabel')))
    Assert-Equal 'HKLM\SOFTWARE\X\RepoToken' (Get-EntryLabel "-KeyPath ""HKLM\SOFTWARE\X"" -ValueName ""RepoToken"" -ValueType ""String"" -Value ""$($script:Letters)""") ''
    foreach ($broken in @("-Value ""$($script:Letters)""", $script:Letters, "-KeyPath HKLM\X -ValueName RepoToken -Value $($script:Letters)", '', $null)) { Assert-NotContains (Get-EntryLabel $broken) $script:Letters 'entry that cannot be read' }
}

Add-TestCase 'N5' 'install command: a command with a secret loses its encoded parameters, another keeps them' {
    . ([scriptblock]::Create((Get-FunctionText 'Other_Tools/Generate_Install-Command.ps1' 'Get-PDCommandLogText')))
    $make = { param($Json) "powershell.exe -Command ""& '.\Git-Runner_TEMPLATE.ps1' -RepoUrl 'https://me:$($script:Letters)@github.com/o/r.git' -ScriptParamsBase64 '$([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Json)))'; exit 1""" }
    foreach ($json in @('{"RegistryChanges":["x"]}', '{"A":"1","someToken":"x"}', "{""U"":""https://h/x?$sigName=abcdefghij""}", 'not json')) {
        $shown = Get-PDCommandLogText (& $make $json)
        Assert-Equal "powershell.exe -Command ""& '.\Git-Runner_TEMPLATE.ps1' -RepoUrl 'https://***@github.com/o/r.git' -ScriptParamsBase64 '<parameters hidden>'; exit 1""" $shown $json
    }
    $plain = & $make '{"PrinterName":"Lobby","Location":"","Color":true}'
    Assert-Equal ($plain.Replace("me:$($script:Letters)@", '***@')) (Get-PDCommandLogText $plain) 'no secret among the parameters'
    Assert-Equal 'C:\x\y.txt' (Get-PDCommandLogText 'C:\x\y.txt') 'not a command'
}

Add-TestCase 'N6' 'Configure-Registry: Reg-Read and Reg-Modify return the value and log only its state' {
    $script:RegLines = @()
    function Write-Log { param([string]$Message, [string]$Level) $script:RegLines += $Message }
    foreach ($name in @('Get-ReadValueText', 'Reg-Read', 'Reg-Modify')) { . ([scriptblock]::Create((Get-FunctionText 'Configurators/Configure-Registry.ps1' $name))) }
    $KeyPath = 'HKCU:\Software\PowerDeploy-LogRedactionTest-' + [guid]::NewGuid().ToString('N')
    $ValueName = 'TestSASkey'; $Value = $script:Fake.PrinterKey; $ValueType = 'String'; $KeyOnly = $false; $AlsoLockDown = $false; $Function = 'Modify'
    try {
        Assert-Equal $true (Reg-Modify) 'write'
        Assert-Equal $Value (Reg-Read) 'the value itself is still returned'
        Assert-Contains ($script:RegLines -join "`n") 'Value: set (hidden)' ''
        Assert-Contains ($script:RegLines -join "`n") 'Current value: matches the expected value' ''
        foreach ($Function in @('Read', 'Modify')) {
            $before = $script:RegLines.Count
            Assert-Equal 'KeyPath exists, but ValueName does not exist' (Reg-Read -ValueNameToRead 'OtherSASkey') 'status text of a missing value'
            Assert-Contains ($script:RegLines[$before..($script:RegLines.Count - 1)] -join "`n") 'Current value: missing' "$Function, a secret that does not exist"
        }
        New-ItemProperty -LiteralPath $KeyPath -Name 'EmptyToken' -Value '' | Out-Null
        $null = Reg-Read -ValueNameToRead 'EmptyToken'
        Assert-Contains ($script:RegLines -join "`n") 'Current value: blank' 'a secret that exists and is empty'
        $ValueType = 'NoSuchType'
        Assert-Equal $false (Reg-Modify) 'a failed write is still reported as before'
        # PowerShell's own message for a text that is not a number repeats the text
        $ValueType = 'DWord'; $before = $script:RegLines.Count
        Assert-Equal $false (Reg-Modify) 'a value of the wrong type is not written'
        Assert-True (($script:RegLines[$before..($script:RegLines.Count - 1)] -join "`n") -match 'Error: \w+(\r?\n|$)') 'only the kind of error is logged'
        $errors = $null; $tokens = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput((Read-RepoText 'Configurators/Configure-Registry.ps1'), [ref]$tokens, [ref]$errors)
        $check = @($ast.FindAll({ param($n) ($n -is [System.Management.Automation.Language.TryStatementAst]) -and $n.CatchClauses[0].Extent.Text.Contains('Issue with ValueType') }, $true))
        Assert-Equal 1 $check.Count 'the check of the value type'
        $text = (& ([scriptblock]::Create(($check[0].Extent.Text -replace '(?im)^\s*Exit 1\s*$', ''))) 6>&1 | Out-String)
        Assert-Contains $text 'ERROR: Issue with ValueType: ' ''
        Assert-NotContains $text $script:Letters 'the made-up key'
        Assert-NotContains ($script:RegLines -join "`n") $script:Letters 'the made-up key'
    } finally {
        if (Test-Path -LiteralPath $KeyPath) { Remove-Item -LiteralPath $KeyPath -Recurse -Force }
    }
}

Add-TestCase 'N7' 'Git-Runner and Setup: Write-Log hides the token of the run also where it stands on its own' {
    foreach ($pair in @(@('Templates/Git-Runner_TEMPLATE.ps1', 'RepoToken'), @('Setup.ps1', 'CustomRepoToken'))) {
        . ([scriptblock]::Create((Get-FunctionText $pair[0] 'Write-Log')))
        $LogPath = Join-Path $script:TempRoot "writelog\$($pair[1]).log"
        Set-Variable -Name $pair[1] -Value "$($script:Fake.Token) "
        $shown = (Write-Log "bad credentials: $($script:Fake.Token), try again" 6>&1 | Out-String) + [System.IO.File]::ReadAllText($LogPath)
        Assert-NotContains $shown $script:Letters $pair[0]
        Assert-Equal 2 ([regex]::Matches($shown, 'bad credentials: \*\*\*, try again').Count) "$($pair[0]): console and file"
        Set-Variable -Name $pair[1] -Value ' '
        Assert-Contains (Write-Log 'some text stays' 6>&1 | Out-String) 'some text stays' 'a blank token'
    }
}

Add-TestCase 'N8' 'app installer: the script arguments from the catalog reach the script in full and the log without the secret' {
    $script:AppLines = @()
    function Write-Log { param([string]$Message, [string]$Level) $script:AppLines += $Message }
    . ([scriptblock]::Create((Get-FunctionText 'Installers/General_JSON-App_Installer.ps1' 'InstallApp-via-CustomScript')))
    $RepoRoot = $script:TempRoot; $ScriptPathFromRepoRoot = 'custom.ps1'; $WorkingDirectory = $script:TempRoot
    [System.IO.File]::WriteAllText((Join-Path $script:TempRoot 'custom.ps1'), 'param($WorkingDirectory, $ApiToken, $Mode) "$ApiToken|$Mode"')
    $CustomScriptArgs = "-ApiToken 'a $($script:Fake.Token)' -Mode x"
    Assert-Equal "a $($script:Fake.Token)|x" (InstallApp-via-CustomScript) 'what the script got'
    $log = $script:AppLines -join "`n"
    Assert-NotContains $log $script:Letters 'the made-up token'
    Assert-Equal 2 ([regex]::Matches($log, "-ApiToken '\*\*\*' -Mode x").Count) 'both lines with the arguments'
}

# ---------------------------------------------------------------------------
# S: syntax-tree scan
# ---------------------------------------------------------------------------

# Commands that print or save text. Matched by name, in any case. "& $PDLog" and "& $Log" are the
# script blocks the shared builders log through.
$script:LogCommands = @(
    'Write-Log', 'Write-LogBlock', 'Write-Host', 'Write-Output', 'Write-Warning', 'Write-Error', 'Write-Verbose',
    'Write-Information', 'Write-Debug', 'Out-Host', 'Out-File', 'Out-Default', 'Out-String', 'Add-Content', 'Tee-Object', 'echo', 'write'
)
$script:LogBlockVariables = @('PDLog', 'Log')

# The secret names, as variables, properties or quoted keys: written here on their own, not taken from the
# scripts, so a script that loses a name is noticed.
$script:SecretNamePattern = '(?i)^(?:.*SASkey|.*Token|BlobSASurl|RegistryChanges|ScriptParams|ScriptParamsBase64)$'

# General-purpose variables that carry secrets. Only checked in the files on the list.
$script:CarrierNames = @(
    'value', 'targetValue', 'line', 'RegistryChanges', 'TotalRegistryChangesArray', 'EndValue', 'ReturnValue', 'FinalValue',
    'ScriptParams', 'command', 'installCommand', 'BlobUri', 'applicationJSONUri', 'printerJSONUri', '_',
    # The same kind of values under the other names the listed files use
    'detectCommand', 'UninstallCommand', 'GI_MainInstallCommand', 'GI_MainDetectCommand', 'GI_UninstallCommand',
    'DownloadURL', 'jsonText', 'propValue', 'paramsJson', 'paramsBase64', 'decodedJson', 'ErrorText', 'FailMessage'
)

# Functions in the listed files that turn one of those variables into text for the log. Each has its own test.
$script:DisplayFunctions = @('Get-ReadValueText', 'Get-EntryLabel', 'Get-PDCommandLogText')

function Test-PDLogCommand {
    # True when a command prints or saves what it is given.
    param($Node)
    if ($Node -isnot [System.Management.Automation.Language.CommandAst]) { return $false }
    $name = $Node.GetCommandName()
    if ($name) { return ($script:LogCommands -contains ($name -replace '^.*\\', '')) }
    $first = $Node.CommandElements[0]
    return (($first -is [System.Management.Automation.Language.VariableExpressionAst]) -and ($script:LogBlockVariables -contains $first.VariablePath.UserPath))
}

function Test-PDHidden {
    # True when $Node reaches the log only through a function that decides what may be shown:
    #   - Get-PDLogValue with a -Name that hides the value, or a -Name read from the data itself
    #   - for a carrier variable: Get-PDLogValue -Name 'Error' or a URL or command name (drops the query
    #     string of a URL), or one of the display functions
    param($Node, [string]$Variable, [bool]$IsSecretName, $Stop)
    for ($at = $Node.Parent; $at -and ($at -ne $Stop.Parent); $at = $at.Parent) {
        if ($at -isnot [System.Management.Automation.Language.CommandAst]) { continue }
        $commandName = $at.GetCommandName()
        if ((-not $IsSecretName) -and ($script:DisplayFunctions -contains $commandName)) { return $true }
        if ($commandName -ne 'Get-PDLogValue') { continue }
        $elements = @($at.CommandElements)
        for ($i = 1; $i -lt ($elements.Count - 1); $i++) {
            if (($elements[$i] -isnot [System.Management.Automation.Language.CommandParameterAst]) -or ($elements[$i].ParameterName -ne 'Name')) { continue }
            $nameElement = $elements[$i + 1]
            if ($nameElement -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) { return $true }
            if ($nameElement.Value -match $script:SecretNamePattern) { return $true }
            if ($IsSecretName) { return $false }
            if (($Variable -match '^(_|ErrorText)$') -and ($nameElement.Value -eq 'Error')) { return $true }
            if (($Variable -match 'Ur[il]$|^command$') -and ($nameElement.Value -eq $Variable)) { return $true }
            if (($Variable -eq 'jsonText') -and ($nameElement.Value -eq 'ApplicationData')) { return $true }
            return $false
        }
    }
    return $false
}

function Find-PDSecretInLog {
    <# Every place in $Text where a secret name (and with -Carriers a carrier variable) reaches a log command. #>
    param([Parameter(Mandatory = $true)][string]$Text, [switch]$Carriers)

    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$null, [ref]$errors)
    if (@($errors).Count -gt 0) { throw "does not parse: $($errors[0].Message)" }

    # What each sink is given: the command's own arguments, plus everything piped into it.
    $sources = New-Object System.Collections.ArrayList
    foreach ($pipeline in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.PipelineAst] }, $true)) {
        $elements = @($pipeline.PipelineElements)
        for ($i = 0; $i -lt $elements.Count; $i++) {
            $isSink = Test-PDLogCommand $elements[$i]
            if (-not $isSink) {
                # "> file" and ">> file" save text too
                $isSink = @($elements[$i].Redirections | Where-Object { ($_ -is [System.Management.Automation.Language.FileRedirectionAst]) -and ($_.Location.Extent.Text -ne '$null') }).Count -gt 0
            }
            # A bare "$SasToken" line prints the value
            if ((-not $isSink) -and ($elements.Count -eq 1) -and ($elements[0] -is [System.Management.Automation.Language.CommandExpressionAst]) -and
                (-not (($pipeline.Parent.Parent -is [System.Management.Automation.Language.ArrayExpressionAst]) -or ($pipeline.Parent.Parent -is [System.Management.Automation.Language.SubExpressionAst]))) -and
                (($pipeline.Parent -is [System.Management.Automation.Language.StatementBlockAst]) -or ($pipeline.Parent -is [System.Management.Automation.Language.NamedBlockAst])) -and
                (($elements[0].Expression -is [System.Management.Automation.Language.VariableExpressionAst]) -or ($elements[0].Expression -is [System.Management.Automation.Language.ExpandableStringExpressionAst]))) { $isSink = $true }
            if ($isSink) { [void]$sources.Add(@{ Root = $pipeline; Nodes = @($elements[0..$i]) }) }
        }
    }
    # [Console]::Write..., [IO.File]::AppendAllText and WriteAllText
    foreach ($call in $ast.FindAll({ param($n) ($n -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) -and ($n.Member.Extent.Text -match '^(Write|WriteLine|AppendAllText|WriteAllText)$') -and ($n.Expression.Extent.Text -match 'Console|IO\.File') }, $true)) {
        [void]$sources.Add(@{ Root = $call; Nodes = @($call.Arguments) })
    }

    $found = @{}
    foreach ($source in $sources) {
        foreach ($node in $source.Nodes) {
            if ($null -eq $node) { continue }
            foreach ($hit in $node.FindAll({ param($n) ($n -is [System.Management.Automation.Language.VariableExpressionAst]) -or ($n -is [System.Management.Automation.Language.MemberExpressionAst]) -or ($n -is [System.Management.Automation.Language.IndexExpressionAst]) }, $true)) {
                $name = $null; $isCarrier = $false
                if ($hit -is [System.Management.Automation.Language.VariableExpressionAst]) {
                    $name = $hit.VariablePath.UserPath -replace '^[A-Za-z]+:', ''
                    $isCarrier = $script:CarrierNames -contains $name
                    # The type of an error is not its text
                    if ($isCarrier -and $hit.Parent.Extent.Text -eq ($hit.Extent.Text + '.Exception') -and $hit.Parent.Parent.Extent.Text -eq ($hit.Extent.Text + '.Exception.GetType()')) { $isCarrier = $false }
                } elseif ($hit -is [System.Management.Automation.Language.MemberExpressionAst]) {
                    if ($hit.Member -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $name = $hit.Member.Value }
                } elseif ($hit.Index -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $name = $hit.Index.Value }
                if (-not $name) { continue }
                if (-not (($name -match $script:SecretNamePattern) -or ($Carriers -and $isCarrier))) { continue }
                if (Test-PDHidden -Node $hit -Variable $name -IsSecretName ($name -match $script:SecretNamePattern) -Stop $source.Root) { continue }

                # Report the smallest logging statement around the hit once per name
                $key = '{0}|{1}' -f $hit.Extent.StartOffset, $name
                $statement = $source.Root.Extent.Text
                if ((-not $found.ContainsKey($key)) -or ($statement.Length -lt $found[$key].Statement.Length)) {
                    $found[$key] = [pscustomobject]@{ Line = $hit.Extent.StartLineNumber; Name = $name; Statement = $statement }
                }
            }
        }
    }
    return @($found.Values | Sort-Object Line, Name)
}

# Places the scan finds that are fine as they are. Text is the statement with its white space collapsed.
$script:AllowedPlaces = @(
    # Configurators/Configure-Registry.ps1
    @{ File = 'Configurators/Configure-Registry.ps1'; Text = 'Write-Host " $($_.Key) = $(Get-PDLogValue -Name $_.Key -Value $_.Value)"'
       Reason = '$_.Key is the value name; the value goes through Get-PDLogValue.' }
    @{ File = 'Configurators/Configure-Registry.ps1'; Text = 'Write-Host "ERROR: Issue with ValueType: $(Protect-PDLogText -Text $ErrorText)" -ForegroundColor Red'
       Reason = '$ErrorText is only the kind of error when the value name is a secret (set just above).' }
    @{ File = 'Configurators/Configure-Registry.ps1'; Text = 'Write-Log "Could not do backup. Error code/message: $_"'
       Reason = 'Error of an ACL or backup step; these handle keys and files, never a value.' }
    @{ File = 'Configurators/Configure-Registry.ps1'; Text = 'Write-Log "Error: $ErrorText" "ERROR"'
       Reason = '$ErrorText is only the kind of error when the value name is a secret (set just above).' }
    @{ File = 'Configurators/Configure-Registry.ps1'; Text = 'Write-Log "Failed to get registry ACL: $($_.Exception.Message)" "ERROR"'
       Reason = 'Error of an ACL or backup step; these handle keys and files, never a value.' }
    @{ File = 'Configurators/Configure-Registry.ps1'; Text = 'Write-Log "Failed to set registry ACL: $($_.Exception.Message)" "ERROR"'
       Reason = 'Error of an ACL or backup step; these handle keys and files, never a value.' }
    @{ File = 'Configurators/Configure-Registry.ps1'; Text = 'Write-Log "reg export: $line"'
       Reason = 'Status text of reg.exe export; it names no value.' }
    @{ File = 'Configurators/Configure-Registry.ps1'; Text = 'Write-Log "SCRIPT: $ThisFileName | ERROR updating permissions on $regPath : $_" "ERROR"'
       Reason = 'Error of an ACL or backup step; these handle keys and files, never a value.' }
    @{ File = 'Configurators/Configure-Registry.ps1'; Text = 'Write-Log "SCRIPT: $ThisFileName | No returnable value at ($KeyPath\$ValueName): $ReturnValue" "WARNING"'
       Reason = 'In this branch the variable is one of the fixed status texts, not a value.' }
    # Downloaders/DownloadFrom-AzureBlob-SAS.ps1
    @{ File = 'Downloaders/DownloadFrom-AzureBlob-SAS.ps1'; Text = 'Write-Log "Invoke-WebRequest: $Line"'
       Reason = 'Always empty: the response goes to a file (-OutFile).' }
    # Installers/General_IP-Printer_Installer.ps1
    @{ File = 'Installers/General_IP-Printer_Installer.ps1'; Text = 'Write-Log " - $($_.Name) [$(if($_.PSIsContainer){''DIR''}else{''FILE''})]"'
       Reason = 'File names in the extracted driver folder.' }
    @{ File = 'Installers/General_IP-Printer_Installer.ps1'; Text = 'Write-Log "$($_.Exception.Message)" "ERROR"'
       Reason = 'Error of adding a driver, port or printer; these are given names and addresses only.' }
    @{ File = 'Installers/General_IP-Printer_Installer.ps1'; Text = 'Write-Log "Add-PrinterDriver : $Line"'
       Reason = 'Output of pnputil or Add-PrinterDriver, which are given driver names and paths only.' }
    @{ File = 'Installers/General_IP-Printer_Installer.ps1'; Text = 'Write-Log "PNPUTIL (fallback): $line"'
       Reason = 'Output of pnputil or Add-PrinterDriver, which are given driver names and paths only.' }
    @{ File = 'Installers/General_IP-Printer_Installer.ps1'; Text = 'Write-Log "PNPUTIL ERROR: $line" "ERROR"'
       Reason = 'Output of pnputil or Add-PrinterDriver, which are given driver names and paths only.' }
    @{ File = 'Installers/General_IP-Printer_Installer.ps1'; Text = 'Write-Log "PNPUTIL: $line"'
       Reason = 'Output of pnputil or Add-PrinterDriver, which are given driver names and paths only.' }
    # Installers/General_JSON-App_Installer.ps1
    @{ File = 'Installers/General_JSON-App_Installer.ps1'; Text = 'Write-Log "Error retrieving organization custom registry values: $_" "ERROR"'
       Reason = 'Error of the reader script or Set-Variable; both name the script or variable, not a value.' }
    @{ File = 'Installers/General_JSON-App_Installer.ps1'; Text = 'Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END | EXE installation failed: $_" "ERROR"'
       Reason = 'Exit code or error of an installer script, which is given no SAS key or token.' }
    @{ File = 'Installers/General_JSON-App_Installer.ps1'; Text = 'Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END | MSI installation failed: $_" "ERROR"'
       Reason = 'Exit code or error of an installer script, which is given no SAS key or token.' }
    @{ File = 'Installers/General_JSON-App_Installer.ps1'; Text = 'Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END |WinGet installation failed: $_" "ERROR"'
       Reason = 'Exit code or error of an installer script, which is given no SAS key or token.' }
    # Installers/General_URL_DL_Installer.ps1
    @{ File = 'Installers/General_URL_DL_Installer.ps1'; Text = 'Write-Log "SCRIPT: $ThisFileName | END | EXE installation failed: $_" "ERROR"'
       Reason = 'Exit code or error of an installer script, which is given no SAS key or token.' }
    @{ File = 'Installers/General_URL_DL_Installer.ps1'; Text = 'Write-Log "SCRIPT: $ThisFileName | END | MSI installation failed: $_" "ERROR"'
       Reason = 'Exit code or error of an installer script, which is given no SAS key or token.' }
    # Other_Tools/Generate_Install-Command.ps1
    @{ File = 'Other_Tools/Generate_Install-Command.ps1'; Text = 'Write-Log "SCRIPT: $ThisFileName | FUNCTION: $($MyInvocation.MyCommand.Name) | END | The Intune command for ''$commandName'' is $($command.Length) characters; Intune allows at most $Win32CommandLineMaxLength. Shorten the name or other values that go into this command (for example the app or printer name) and generate it again." "ERROR"'
       Reason = 'Only the length of the command.' }
    # Setup.ps1
    @{ File = 'Setup.ps1'; Text = 'Write-Log " | $Line" "INFO2" -LogOnly'
       Reason = 'Write-LogBlock: shows description and notes text, never a command.' }
    @{ File = 'Setup.ps1'; Text = 'Write-Log " $Line"'
       Reason = 'Assignment lines: group names from Intune.' }
    @{ File = 'Setup.ps1'; Text = 'Write-Log "$($_.Exception.Message)" "ERROR"'
       Reason = 'Error of the printer app builder: a fixed text or a missing file.' }
    @{ File = 'Setup.ps1'; Text = 'Write-Log "$Counter - $_" "INFO"'
       Reason = 'Names of the menu functions.' }
    @{ File = 'Setup.ps1'; Text = 'Write-Log "An error occurred while attempting to search Winget. Please ensure Winget is installed and accessible from this script. Error: $_" "ERROR"'
       Reason = 'Error of a WinGet search for a typed app name.' }
    @{ File = 'Setup.ps1'; Text = 'Write-Log "An error occurred while attempting to uninstall the printer: $_" "ERROR"'
       Reason = 'Error of the printer uninstall script, which is given no secret.' }
    @{ File = 'Setup.ps1'; Text = 'Write-Log "Error attempted to format URL''s for analyzing: $_" "ERROR"'
       Reason = 'Error of a string split; it does not hold the URL.' }
    @{ File = 'Setup.ps1'; Text = 'Write-Log "Error retrieving organization custom registry values: $_" "ERROR"'
       Reason = 'Error of the reader script or Set-Variable; both name the script or variable, not a value.' }
    @{ File = 'Setup.ps1'; Text = 'Write-Log "GIT: $line"'
       Reason = 'Output of git. Can only name the repo URL, whose user part the mask in Write-Log hides.' }
    @{ File = 'Setup.ps1'; Text = 'Write-Log "InstallCommand: $InstallCommand"'
       Reason = 'A fixed command that only runs a script file by name.' }
    @{ File = 'Setup.ps1'; Text = 'Write-Log "LibreOffice could not be started: $($_.Exception.Message). Using the built-in editor instead." ''WARNING'''
       Reason = 'Error about starting a program or building a package.' }
    @{ File = 'Setup.ps1'; Text = 'Write-Log "Locking down HKLM\SOFTWARE\PowerDeploy stopped with an error: $_" "ERROR"'
       Reason = 'Error of the ACL step; no value is passed to it.' }
    @{ File = 'Setup.ps1'; Text = 'Write-Log "The Intune package could not be built: $($_.Exception.Message)" ''ERROR'''
       Reason = 'Error about starting a program or building a package.' }
    @{ File = 'Setup.ps1'; Text = 'Write-Log "UninstallCommand (dummy): $InstallCommand"'
       Reason = 'A fixed command that only runs a script file by name.' }
    @{ File = 'Setup.ps1'; Text = 'Write-Log (" " + $line.Trim()) ''INFO2'''
       Reason = 'Fixed note text shown under a question.' }
    @{ File = 'Setup.ps1'; Text = 'Write-Log (" {0}" -f $Line)'
       Reason = 'Assignment lines: group names from Intune.' }
    @{ File = 'Setup.ps1'; Text = 'Write-Log ("The existing app(s) were not touched: {0}" -f (@($ReplaceApps | ForEach-Object { [string]$_.AppId }) -join '', '')) ''WARNING'''
       Reason = 'Intune app IDs.' }
    @{ File = 'Setup.ps1'; Text = 'Write-Log $_.Exception.Message ''ERROR'''
       Reason = 'Error of reading a bulk sheet: names the file, row or column.' }
    @{ File = 'Setup.ps1'; Text = 'Write-Log $Line'
       Reason = 'Fixed introduction text of the bulk delete screens.' }
    @{ File = 'Setup.ps1'; Text = 'Write-Log $line.Trim() ''ERROR'''
       Reason = 'Error text of an Intune upload, after Remove-UrlCredential.' }
    # Templates/General_RemediationScript-Registry_TEMPLATE.ps1
    @{ File = 'Templates/General_RemediationScript-Registry_TEMPLATE.ps1'; Text = 'Write-Host "ERROR: Could not collect user context info. Error: $(Protect-PDLogText -Text $_)" -ForegroundColor Red'
       Reason = 'Error of reading the user name; no value is involved.' }
    @{ File = 'Templates/General_RemediationScript-Registry_TEMPLATE.ps1'; Text = 'Write-Log "SCRIPT: $ThisFileName | END | Could not read target registry value: $EndValue" "WARNING"'
       Reason = 'In this branch the variable is one of the fixed status texts, not a value.' }
    @{ File = 'Templates/General_RemediationScript-Registry_TEMPLATE.ps1'; Text = 'Write-Log "SCRIPT: $ThisFileName | Failed to run the registry modification script. Error: $ErrorText" "ERROR"'
       Reason = '$ErrorText is only the kind of error when the value name is a secret (set just above).' }
    # Templates/Git-Runner_TEMPLATE.ps1
    @{ File = 'Templates/Git-Runner_TEMPLATE.ps1'; Text = 'Write-Log "$gitName could not be started ($GitPath): $($_.Exception.Message)" "ERROR"'
       Reason = 'Error of starting, stopping or cleaning up after a program; it can hold a path, not the parameters.' }
    @{ File = 'Templates/Git-Runner_TEMPLATE.ps1'; Text = 'Write-Log "A Git installer from an earlier attempt is still running (process ID: $(($runningInstallers | ForEach-Object { $_.Id }) -join '', '')). It is left running." "WARNING"'
       Reason = 'Process IDs.' }
    @{ File = 'Templates/Git-Runner_TEMPLATE.ps1'; Text = 'Write-Log "Could not remove $indexLock, left by the stopped ${gitName}: $($_.Exception.Message)" "ERROR"'
       Reason = 'Error of starting, stopping or cleaning up after a program; it can hold a path, not the parameters.' }
    @{ File = 'Templates/Git-Runner_TEMPLATE.ps1'; Text = 'Write-Log "Could not remove the incomplete clone at: $LocalRepoPath ($($_.Exception.Message))" "ERROR"'
       Reason = 'Error of starting, stopping or cleaning up after a program; it can hold a path, not the parameters.' }
    @{ File = 'Templates/Git-Runner_TEMPLATE.ps1'; Text = 'Write-Log "Downloading Git $releaseTag from: $downloadUrl (time limit: $($GitDownloadTimeoutSec)s)"'
       Reason = 'Public Git for Windows download address.' }
    @{ File = 'Templates/Git-Runner_TEMPLATE.ps1'; Text = 'Write-Log "GIT: $line"'
       Reason = 'Output of git. Can only name the repo URL, whose user part the mask in Write-Log hides.' }
    @{ File = 'Templates/Git-Runner_TEMPLATE.ps1'; Text = 'Write-Log "Note: Could not configure safe directory (non-critical): $_" "WARNING"'
       Reason = 'Error of starting, stopping or cleaning up after a program; it can hold a path, not the parameters.' }
    @{ File = 'Templates/Git-Runner_TEMPLATE.ps1'; Text = 'Write-Log "SCRIPT: $ThisFileName | END | ERROR: Failed to install Git: $_" "ERROR"'
       Reason = 'Error of starting, stopping or cleaning up after a program; it can hold a path, not the parameters.' }
    @{ File = 'Templates/Git-Runner_TEMPLATE.ps1'; Text = 'Write-Log "SCRIPT: $ThisFileName | END | Script failed: $FullScriptPath | Error Code/Message: $FailMessage" "ERROR"'
       Reason = 'Only an exit code or the kind of error when the parameters hold a secret (set just above).' }
    @{ File = 'Templates/Git-Runner_TEMPLATE.ps1'; Text = 'Write-Log "SCRIPT: $ThisFileName | ERROR: Script execution failed with exit code/message: $FailMessage" "ERROR"'
       Reason = 'Only an exit code or the kind of error when the parameters hold a secret (set just above).' }
    @{ File = 'Templates/Git-Runner_TEMPLATE.ps1'; Text = 'Write-Log "SCRIPT: $ThisFileName | Failed to ensure working registry path exists: $_" "ERROR"'
       Reason = 'Error or exit code of a script that is given no secret.' }
    @{ File = 'Templates/Git-Runner_TEMPLATE.ps1'; Text = 'Write-Log "SCRIPT: $ThisFileName | Failed to run Security Manager: $_" "ERROR"'
       Reason = 'Error or exit code of a script that is given no secret.' }
    @{ File = 'Templates/Git-Runner_TEMPLATE.ps1'; Text = 'Write-Log "taskkill could not be run: $($_.Exception.Message)" "WARNING"'
       Reason = 'Error of starting, stopping or cleaning up after a program; it can hold a path, not the parameters.' }
    @{ File = 'Templates/Git-Runner_TEMPLATE.ps1'; Text = 'Write-Log "The output of $gitName could not be read: $($_.Exception.Message)" "WARNING"'
       Reason = 'Error of starting, stopping or cleaning up after a program; it can hold a path, not the parameters.' }
    # Tests/General_Tester.ps1
    @{ File = 'Tests/General_Tester.ps1'; Text = 'Write-Log "SCRIPT: $ThisFileName | Attempting to detect: $RegistryChanges"'
       Reason = 'Manual tester with fixed sample registry values.' }
)

function Get-ScanName { param([string]$Text, [switch]$Carriers) return (@(Find-PDSecretInLog -Text $Text -Carriers:$Carriers | ForEach-Object { $_.Name }) -join ',') }

Add-TestCase 'S1' 'the scan finds planted secrets, given directly and piped' {
    foreach ($sample in @(
        'Write-Log "SasToken: $SasToken"', 'write-log $SasToken', 'Write-Log -Message ("x {0}" -f $SasToken)', '$SasToken | Write-Host', '$SasToken | Format-List | Out-Host',
        'Write-Host "a $($x.SasToken) b"', 'Write-Host $x["SasToken"]', '@{ A = $SasToken } | Out-String | Out-File x.txt', '$SasToken | Add-Content x.txt', 'Add-Content -Path x.txt -Value $SasToken',
        '"$SasToken" > x.txt', 'Write-Output $global:SasToken', 'if ($a) { Write-Warning "$SasToken" }', 'Write-Error $SasToken', 'Write-Verbose $SasToken', '$SasToken', '"value: $SasToken"',
        '[Console]::WriteLine($SasToken)', '[System.IO.File]::AppendAllText($p, $SasToken)', '& $PDLog "x $SasToken" "INFO"', 'Microsoft.PowerShell.Utility\Write-Host $SasToken',
        'Write-Log "x: $(Protect-PDLogText -Text $SasToken)"', 'Write-Log "x: $(Get-PDLogValue -Name ''Harmless'' -Value $SasToken)"', 'Write-Log "x: $(Get-EntryLabel $SasToken)"'
    )) { Assert-Equal 'SasToken' (Get-ScanName $sample) $sample }
    foreach ($name in @('PrinterContainerSASkey', 'ApplicationContainerSASkey', 'BlobSASurl', 'BlobSAStoken', 'CustomRepoToken', 'RepoToken', 'RegistryChanges', 'NewSASkey', 'ScriptParams', 'ScriptParamsBase64')) {
        Assert-Equal $name (Get-ScanName "Write-Log `"x `$$name`"") 'direct'
        Assert-Equal $name (Get-ScanName "`$$name | Out-Host") 'piped'
    }
}

Add-TestCase 'S2' 'the scan finds planted carrier variables in a listed script only' {
    foreach ($name in @('value', 'targetValue', 'line', 'TotalRegistryChangesArray', 'EndValue', 'ReturnValue', 'FinalValue', 'command', 'installCommand', 'BlobUri', 'applicationJSONUri', 'printerJSONUri', '_', 'DownloadURL')) {
        foreach ($sample in @("Write-Log `"x `$$name`"", "`$$name | Format-List | Out-Host", "`$a | ForEach-Object { Write-Host `$$name }")) {
            Assert-Equal $name (Get-ScanName $sample -Carriers) $sample
            Assert-Equal '' (Get-ScanName $sample) "$sample (other scripts)"
        }
    }
    Assert-Equal 'value' (Get-ScanName 'Write-Log "$(Get-PDLogValue -Name ''Error'' -Value $value)"' -Carriers) 'a harmless name given for a value'
    Assert-Equal '_' (Get-ScanName 'try { x } catch { Write-Host "failed: $_" }' -Carriers) 'error text'
}

Add-TestCase 'S3' 'the scan accepts the safe forms' {
    foreach ($sample in @(
        '# Write-Log $SasToken', '$x = $SasToken', '$SasToken = $null', '& $script -SasToken $SasToken', '$null = Get-Thing $SasToken', 'Write-Log "SasToken: $(Get-PDLogValue -Name ''SasToken'' -Value $SasToken)"',
        'foreach ($key in $h.Keys) { $value = $h[$key]; Write-Log "$key : $(Get-PDLogValue -Name $key -Value $value)" }', 'Write-Log "$(Get-PDLogValue -Name ''BlobUri'' -Value $BlobUri)"',
        'try { x } catch { Write-Log "failed: $($_.Exception.GetType().Name)" }', 'try { x } catch { Write-Log "failed: $(Get-PDLogValue -Name ''Error'' -Value $_)" }', 'Write-Log (Get-PDCommandLogText $command)', 'foreach ($item in @($value)) { $item.Length }'
    )) { Assert-Equal '' (Get-ScanName $sample -Carriers) $sample }
}

Add-TestCase 'S4' 'no script prints or logs a secret, apart from the places accepted with a reason' {
    $used = @{}
    $problems = @()
    $files = @(Get-RepoScriptPath | Where-Object { $_ -notlike 'Tests/*.Tests.ps1' })
    foreach ($file in $script:ListedFiles) { Assert-True ($files -contains $file) "$file is scanned" }
    foreach ($file in $files) {
        foreach ($hit in @(Find-PDSecretInLog -Text (Read-RepoText $file) -Carriers:($script:ListedFiles -contains $file))) {
            $text = ($hit.Statement -replace '\s+', ' ').Trim()
            $accepted = $false
            for ($i = 0; $i -lt $script:AllowedPlaces.Count; $i++) {
                if (($script:AllowedPlaces[$i].File -eq $file) -and ($script:AllowedPlaces[$i].Text -eq $text)) { $used[$i] = $true; $accepted = $true; break }
            }
            if (-not $accepted) { $problems += "${file}:$($hit.Line) [$($hit.Name)] $text" }
        }
    }
    for ($i = 0; $i -lt $script:AllowedPlaces.Count; $i++) {
        if (-not $script:AllowedPlaces[$i].Reason) { $problems += "accepted without a reason: $($script:AllowedPlaces[$i].File) $($script:AllowedPlaces[$i].Text)" }
        if (-not $used.ContainsKey($i)) { $problems += "accepted but no longer there: $($script:AllowedPlaces[$i].File) $($script:AllowedPlaces[$i].Text)" }
    }
    if ($problems.Count -gt 0) { throw ($problems -join "`n") }
}

# ---------------------------------------------------------------------------
# R: runs with made-up secrets
# ---------------------------------------------------------------------------

# One child process runs every scenario; "=== <name> ===" starts each one's output. Values the cases check
# (and that do hold the made-up secrets) go to artifacts.json, outside the log folder.
$driverText = @'
param([string]$ConfigPath)
$ErrorActionPreference = 'Continue'
$cfg = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
$work = $cfg.Work
$repo = "$work\repo"
$art = @{}

# Stand-ins. A function wins over a cmdlet of the same name, also in the scripts called from here.
function Set-Clipboard { param([Parameter(ValueFromPipeline = $true)]$Value) process { $global:PDClipboard = [string]$Value } }
function Start-Sleep { }
function Get-WmiObject { [pscustomobject]@{ UserName = 'TESTPC\user' } }
$global:PDWeb = 'fail'
$global:PDSecrets = @{ PrinterContainerSASkey = $cfg.PrinterKey; ApplicationContainerSASkey = $cfg.AppKey; CustomRepoToken = $cfg.Token }
function Invoke-WebRequest {
    [CmdletBinding()]
    param($Uri, $OutFile, $Method, [switch]$UseBasicParsing)
    # Fails the way the real cmdlet does: with an error that ends the statement, not the script
    if ($Method -and ($global:PDWeb -like 'head-*')) {
        $text = if ($global:PDWeb -eq 'head-url') { "Cannot convert value `"$Uri`" to type System.Uri. Query $(([string]$Uri -split '\?', 2)[1])" } else { 'The remote server returned an error: (405) Method Not Allowed.' }
        $PSCmdlet.ThrowTerminatingError((New-Object System.Management.Automation.ErrorRecord ((New-Object System.Net.WebException $text), 'HeadFailed', 'InvalidOperation', $Uri)))
    }
    if ($global:PDWeb -eq 'head-405') { [System.IO.File]::WriteAllText($OutFile, 'content'); return }
    if ($global:PDWeb -eq 'save') { [System.IO.File]::WriteAllText($OutFile, 'content'); return }
    if ($Method -and ($global:PDWeb -eq 'headonly')) { return @{ Headers = @{} } }
    if ($Method -and ($global:PDWeb -eq 'nohead')) { return }
    throw "Cannot bind parameter 'Uri'. Cannot convert value `"$Uri`" to type System.Uri. OutFile $OutFile, query $(([string]$Uri -split '\?', 2)[1])"
}

# The part of Git-Runner up to its parameter lines, then the part that runs the target script.
function New-CutGitRunner {
    param([string]$SourcePath, [string]$Name)
    $text = [System.IO.File]::ReadAllText($SourcePath).Replace("`r`n", "`n")
    $endOfHead = 'foreach ($logLine in $ScriptParamsLogLines) { Write-Log "ScriptParams: $logLine" }' + "`n"
    $startOfRun = "# Build full script path`n"
    $endOfRun = '# Run the Security Manager to ensure strict ACLs on key folders # TODO'
    foreach ($anchor in @($endOfHead, $startOfRun, $endOfRun)) { if (($text.Split([string[]]@($anchor), 'None')).Count -ne 2) { Write-Host "FATAL: not exactly once: $anchor"; exit 99 } }
    $lastLine = [regex]::Match($text, '(?m)^\s*(Write-Log "SCRIPT: \$ThisFileName \| END \| Script failed: .*)$').Groups[1].Value
    if (-not $lastLine) { Write-Host 'FATAL: last line not found'; exit 99 }
    $head = $text.Substring(0, $text.IndexOf($endOfHead) + $endOfHead.Length)
    $run = $text.Substring($text.IndexOf($startOfRun), $text.IndexOf($endOfRun) - $text.IndexOf($startOfRun))
    $path = "$work\$Name.ps1"
    [System.IO.File]::WriteAllText($path, $head + "`n" + '$global:PDRepoUrl = $RepoUrl' + "`n" + $run + "`nif (`$RunFail) { $lastLine }`n")
    return $path
}
function ConvertTo-Blob { param([string]$Text) [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Text)) }

# The org registry values, built and packed the way Setup does it
Write-Host '=== generate ==='
$params = @{ CustomRepoURL = 'https://github.com/org/repo.git'; CustomRepoToken = $cfg.Token; PrinterContainerSASkey = $cfg.PrinterKey; ApplicationContainerSASkey = $cfg.AppKey }
$url = "https://me:$($cfg.UrlUser)@github.com/org/repo.git"
$made = & "$repo\Other_Tools\Generate_Install-Command.ps1" -DesiredFunction 'RegRemediationScript' -FunctionParams $params -RepoURL $url -RepoNickName 'repo' -TargetWorkingDirectory $work | Select-Object -Last 1
$art.DetectScript = [System.IO.File]::ReadAllText($made.DetectScript)
$art.DetectCommand = [System.IO.File]::ReadAllText($made.DetectScriptCommandTXT)
$art.Clipboard = $global:PDClipboard

Write-Host '=== generate-printer ==='
$printer = & "$repo\Other_Tools\Generate_Install-Command.ps1" -DesiredFunction 'InstallPrinterByIP' -FunctionParams @{ PrinterName = 'Lobby Printer' } -RepoURL $url -RepoNickName 'repo' -TargetWorkingDirectory $work | Select-Object -Last 1
$art.PrinterCommand = [string]$printer.MainInstallCommand
$art.PrinterCommandFile = [System.IO.File]::ReadAllText($printer.MainInstallCommandTXT)

Write-Host '=== generate-odd-token ==='
$art.OddCommands = @(foreach ($token in $cfg.OddTokens) { foreach ($scheme in @('https://', '')) {
    (& "$repo\Other_Tools\Generate_Install-Command.ps1" -DesiredFunction 'InstallPrinterByIP' -FunctionParams @{ PrinterName = 'Lobby Printer' } -RepoURL "${scheme}oauth2:$token@github.com/org/repo.git" -RepoNickName 'repo' -TargetWorkingDirectory $work | Select-Object -Last 1).MainInstallCommand
} })
$oddMade = & "$repo\Other_Tools\Generate_Install-Command.ps1" -DesiredFunction 'RegRemediationScript' -FunctionParams $params -RepoURL "https://oauth2:$($cfg.OddTokens[0])@github.com/org/repo.git" -RepoNickName 'repo' -TargetWorkingDirectory $work | Select-Object -Last 1
$art.OddDetectScript = [System.IO.File]::ReadAllText($oddMade.DetectScript)
Write-Host '=== stamped-odd-token ==='
$global:PDRepoUrl = ''
& (New-CutGitRunner -SourcePath $oddMade.DetectScript -Name 'stamped-odd')
$art.StampedOddUrl = $global:PDRepoUrl

# The stamped detection script with values left over in the session: neither may be used
Write-Host '=== stamped-detect ==='
$RepoToken = $cfg.Leftover
$global:PDRepoUrl = ''
$detect = New-CutGitRunner -SourcePath $made.DetectScript -Name 'stamped-detect'
& $detect
$art.StampedUrl = $global:PDRepoUrl
$RepoToken = $null

Write-Host '=== remediate-error ==='
$changes = "[-KeyPath `"HKEY_LOCAL_MACHINE\SOFTWARE\PowerDeploy\Printers`" -ValueName `"PrinterContainerSASkey`" -ValueType `"String`" -Value `"$($cfg.PrinterKey)`"]"
& "$repo\Templates\General_RemediationScript-Registry_TEMPLATE.ps1" -RegistryChanges $changes -WorkingDirectory $work -RepoNickName 'repo' -function 'Remediate'

$template = New-CutGitRunner -SourcePath "$repo\Templates\Git-Runner_TEMPLATE.ps1" -Name 'packaged'
$common = @{ RepoNickName = 'repo'; RepoUrl = 'https://github.com/org/repo.git'; WorkingDirectory = $work; ScriptPath = 'Other_Tools\target.ps1' }

Write-Host '=== repotoken ==='
& $template @common -RepoToken $cfg.Shaped
$art.UrlWithToken = $global:PDRepoUrl
# A pasted token can hold a space or a slash. The URL is still built from it as it is.
Write-Host '=== repotoken-odd ==='
$art.OddUrls = @(foreach ($token in $cfg.OddTokens) { & $template @common -RepoToken $token | Out-Null; $global:PDRepoUrl })
Write-Host '=== repotoken-blank ==='
& $template @common -RepoToken ''
$art.UrlBlankToken = $global:PDRepoUrl
& $template @common
$art.UrlNoToken = $global:PDRepoUrl

# The target script takes numbers, so PowerShell's own error message quotes the value it was given
Write-Host '=== typed ==='
& $template @common -ScriptParams "-SasToken `"$($cfg.Typed)`""
Write-Host '=== blob-error ==='
& $template @common -ScriptParamsBase64 (ConvertTo-Blob "{`"SasToken`":`"$($cfg.Typed)`",`"Count`":`"5`"}")
Write-Host '=== blob-parse-error ==='
& $template @common -ScriptParamsBase64 (ConvertTo-Blob "{`"SasToken`":`"a\`" ) $($cfg.Typed)`"}")
Write-Host '=== blob-plain-error ==='
& $template @common -ScriptParamsBase64 (ConvertTo-Blob '{"Count":"twelve","SasUnused":""}')
Write-Host '=== blob-broken ==='
& $template @common -ScriptParamsBase64 (ConvertTo-Blob "{`"SasToken`":`"$($cfg.Typed)`" oops")
& $template @common -ScriptParamsBase64 "$($cfg.Typed)!"

Write-Host '=== download-url ==='
& "$repo\Downloaders\DownloadFrom-AzureBlob-SAS.ps1" -WorkingDirectory $work -BlobName 'a.json' -BlobSASurl "https://acct.blob.core.windows.net/printers/a.json?$($cfg.Sas)"
Write-Host '=== download-parts ==='
& "$repo\Downloaders\DownloadFrom-AzureBlob-SAS.ps1" -WorkingDirectory $work -BlobName 'a.json' -StorageAccountName 'acct' -ContainerName 'printers' -SasToken $cfg.PrinterKey
Write-Host '=== download-ok ==='
$global:PDWeb = 'save'
& "$repo\Downloaders\DownloadFrom-AzureBlob-SAS.ps1" -WorkingDirectory $work -BlobName 'a.json' -StorageAccountName 'acct' -ContainerName 'printers' -SasToken $cfg.Sas
$art.DownloadExit = $LASTEXITCODE
$global:PDWeb = 'fail'

# The signature holds a plain "/", so the file name taken from the URL is the end of the signature
Write-Host '=== web-download ==='
foreach ($mode in @('nohead', 'headonly')) {
    $global:PDWeb = $mode
    & "$repo\Installers\General_URL_DL_Installer.ps1" -TargetAppName 'Test App' -DownloadURL "https://files.example/x/setup.exe?$($cfg.SasWithSlash)" -DownloadType 'EXE' -InstallType 'EXE'
}

# A failing HEAD request, next to the same script with the plain request in place of Get-PDUrlHead
Write-Host '=== web-head ==='
$installer = "$repo\Installers\General_URL_DL_Installer.ps1"
$plainText = [System.IO.File]::ReadAllText($installer)
$call = '$Response = Get-PDUrlHead -Url $DownloadURL'
if (($plainText.Split([string[]]@($call), 'None')).Count -ne 2) { Write-Host "FATAL: not exactly once: $call"; exit 99 }
$plain = "$repo\Installers\Plain_URL_DL_Installer.ps1"
[System.IO.File]::WriteAllText($plain, $plainText.Replace($call, '$Response = Invoke-WebRequest -Uri $DownloadURL -Method Head -UseBasicParsing'))
$art.Head = @{}
foreach ($mode in @('head-url', 'head-405')) {
    $global:PDWeb = $mode
    foreach ($script in @($plain, $installer)) {
        $name = "$mode $(if ($script -eq $plain) { 'plain' } else { 'new' })"
        $webParams = @{ TargetAppName = 'Test App'; DownloadURL = "https://files.example/x/setup.exe$(if ($mode -eq 'head-url') { "?$($cfg.Sas)" })"; DownloadType = 'EXE'; InstallType = 'EXE' }
        $global:LASTEXITCODE = 77
        # The output of the plain script holds the made-up secret, so it does not go to the console
        if ($script -eq $plain) { & $script @webParams *> $null } else { & $script @webParams }
        $art.Head["$name direct"] = "exit $LASTEXITCODE"
        $art.Head["$name in try"] = try { & $script @webParams *> $null; 'went on' } catch { "caught $($_.Exception.GetType().Name): $_" }
    }
}
$global:PDWeb = 'fail'

Write-Host '=== reader ==='
$values = & "$repo\Templates\OrganizationCustomRegistryValues-Reader_TEMPLATE.ps1"
$art.ReaderKey = [string]$values['PrinterContainerSASkey']
$art.ReaderToken = [string]$values['CustomRepoToken']
Write-Host '=== app-installer ==='
& "$repo\Installers\General_JSON-App_Installer.ps1" -TargetAppName 'No Such App'
Write-Host '=== printer-installer ==='
& "$repo\Installers\General_IP-Printer_Installer.ps1" -PrinterName 'No Such Printer' -WorkingDirectory $work
Write-Host '=== end ==='
[System.IO.File]::WriteAllText($cfg.Artifacts, ($art | ConvertTo-Json))
exit 0
'@

# Stand-in for Configure-Registry.ps1. "Modify" fails with a message that quotes the value.
$registryStandIn = @'
param($KeyPath, $ValueName, $ValueType, $Value, $WorkingDirectory, $Function, $AlsoLockDown, $ValueNameOnly)
$root = 'HKLM:\Software\PowerDeploy'
if ($Function -eq 'Read-All') {
    return @{
        "$root\Applications" = @{ ApplicationContainerSASkey = $global:PDSecrets.ApplicationContainerSASkey; ApplicationDataJSONpath = 'applications/ApplicationData.json' }
        "$root\Printers" = @{ PrinterContainerSASkey = $global:PDSecrets.PrinterContainerSASkey; PrinterDataJSONpath = 'printers/PrinterData.json' }
        "$root\General" = @{ StorageAccountName = 'acct'; CustomRepoURL = 'https://github.com/org/repo.git'; CustomRepoToken = $global:PDSecrets.CustomRepoToken }
    }
}
if ($Function -eq 'Modify') { throw "The value '$Value' could not be written" }
switch ($ValueName) {
    'StorageAccountName'     { return 'powerdeploy' }
    'CustomRepoURL'          { return 'https://github.com/org/repo.git' }
    'CustomRepoToken'        { return $global:PDSecrets.CustomRepoToken }
    'PrinterDataJSONpath'    { return 'printers/PrinterData.json' }
    'PrinterContainerSASkey' { return ($global:PDSecrets.PrinterContainerSASkey + 'old') }
}
'@

$script:OddTokens = @("$($script:Fake.Token) ", "ab/$($script:Fake.Token)", "a b/c $($script:Fake.Token)")

function Start-Scenarios {
    $work = Join-Path $script:TempRoot 'work'
    foreach ($file in @($script:ListedFiles | Where-Object { ($_ -ne 'Setup.ps1') -and ($_ -notlike '*Configure-Registry.ps1') -and ($_ -notlike '*Printer-Intune_Helpers.ps1') })) {
        $target = Join-Path "$work\repo" $file
        if (-not (Test-Path -LiteralPath (Split-Path $target -Parent))) { New-Item -ItemType Directory -Path (Split-Path $target -Parent) -Force | Out-Null }
        Copy-Item -LiteralPath (Join-Path $repoRoot $file) -Destination $target
    }
    New-Item -ItemType Directory -Path "$work\repo\Configurators", "$work\TEMP\Downloads" -Force | Out-Null
    [System.IO.File]::WriteAllText("$work\repo\Configurators\Configure-Registry.ps1", $registryStandIn)
    [System.IO.File]::WriteAllText("$work\repo\Templates\Detection-Script-Application_TEMPLATE.ps1", 'exit 1')
    [System.IO.File]::WriteAllText("$work\repo\Templates\ApplicationData_TEMPLATE.json", '{"applications":[]}')
    [System.IO.File]::WriteAllText("$work\repo\Other_Tools\target.ps1", "param([int]`$SasToken, [int]`$Count, `$SasUnused)`nWrite-Host 'target ran'`nexit 0")
    [System.IO.File]::WriteAllText("$work\repo\Installers\General_EXE_Installer.ps1", "Write-Host 'installer ran'`nexit 0")

    $driver = Join-Path $script:TempRoot 'driver.ps1'
    [System.IO.File]::WriteAllText($driver, $driverText)
    $config = @{
        Work = $work; Artifacts = (Join-Path $script:TempRoot 'artifacts.json'); Sas = $script:FakeSas; SasWithSlash = "sv=1&$sigName=Aa1/$($script:Letters)%3D"
        PrinterKey = $script:Fake.PrinterKey; AppKey = $script:Fake.AppKey; Token = $script:Fake.Token; Shaped = $script:Fake.Shaped
        Leftover = $script:Fake.Leftover; Typed = $script:Fake.Typed; UrlUser = $script:Fake.UrlUser
        OddTokens = $script:OddTokens
    }
    $configPath = Join-Path $script:TempRoot 'config.json'
    [System.IO.File]::WriteAllText($configPath, ($config | ConvertTo-Json))

    $exe = Join-Path $PSHOME $(if ($PSVersionTable.PSVersion.Major -ge 6) { 'pwsh.exe' } else { 'powershell.exe' })
    $outPath = Join-Path $script:TempRoot 'out.txt'
    $errPath = Join-Path $script:TempRoot 'err.txt'
    $process = Start-Process -FilePath $exe -ArgumentList "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$driver`" -ConfigPath `"$configPath`"" -RedirectStandardOutput $outPath -RedirectStandardError $errPath -PassThru -WindowStyle Hidden
    $null = $process.Handle   # keeps ExitCode readable
    if (-not $process.WaitForExit(240000)) { $process.Kill(); throw 'the scenarios did not finish in time' }

    $script:Run = @{ ExitCode = $process.ExitCode; Out = [System.IO.File]::ReadAllText($outPath); Err = [System.IO.File]::ReadAllText($errPath); Sections = @{}; Artifacts = $null; Logs = '' }
    foreach ($part in [regex]::Matches($script:Run.Out, '(?s)=== (?<name>[a-z-]+) ===(?<text>.*?)(?==== [a-z-]+ ===|\z)')) { $script:Run.Sections[$part.Groups['name'].Value] = $part.Groups['text'].Value }
    if (Test-Path -LiteralPath $config.Artifacts) { $script:Run.Artifacts = [System.IO.File]::ReadAllText($config.Artifacts) | ConvertFrom-Json }
    foreach ($log in Get-ChildItem -LiteralPath "$work\Logs" -File -Recurse) { $script:Run.Logs += "`n--- $($log.Name)`n" + [System.IO.File]::ReadAllText($log.FullName) }
}

function Get-Run {
    if (-not $script:Run) { Start-Scenarios }
    return $script:Run
}
function Get-Section { param([string]$Name) $run = Get-Run; if (-not $run.Sections.ContainsKey($Name)) { throw "scenario '$Name' did not run. Exit code $($run.ExitCode). $($run.Err)" } return $run.Sections[$Name] }

Add-TestCase 'R1' 'all scenarios ran to the end' {
    $run = Get-Run
    Assert-Equal 0 $run.ExitCode "exit code. $($run.Err)"
    $null = Get-Section 'end'
    Assert-True ($null -ne $run.Artifacts) 'artifacts'
    foreach ($log in @('General_Remediation_', 'Git_Log', 'DownloadFrom-AzureBlob-SAS', 'General_URL_DL_Installer', 'General_JSON-App_Installer', 'General_IP-Printer_Installer', 'Generate_Install-Command')) { Assert-Contains $run.Logs $log 'log file' }
}

Add-TestCase 'R2' 'no made-up secret, no part of one and no encoded copy is in the output or in a log file' {
    $run = Get-Run
    $parts = @()
    # Base64 has three forms, by where the secret starts; the first and last characters depend on what is around it
    foreach ($secret in $script:Fake.Values) { foreach ($shift in 0..2) { $parts += [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(('x' * $shift) + $secret)).Substring(4, 24) } }
    Assert-True (@($parts | Where-Object { $run.Artifacts.DetectCommand.Contains($_) }).Count -ge 3) 'the saved command does hold the encoded secrets, so this check can find them'
    foreach ($secret in $script:Fake.Values) { for ($i = 0; $i -le ($secret.Length - 10); $i += 3) { $parts += $secret.Substring($i, 10) } }
    foreach ($where in @('Out', 'Err', 'Logs')) {
        # Also with line breaks taken out: the console wraps an error message anywhere
        foreach ($text in @($run[$where], [regex]::Replace($run[$where], '\r?\n *', ''))) {
            foreach ($part in $parts) {
                $at = $text.IndexOf($part, [System.StringComparison]::Ordinal)
                if ($at -ge 0) { $from = [Math]::Max(0, $at - 200); throw "part of a made-up secret in ${where}: $($text.Substring($from, [Math]::Min(300, $text.Length - $from)))" }
            }
        }
    }
}

Add-TestCase 'R3' 'generator: states in the log, the real values in the saved command, the script and the clipboard' {
    $run = Get-Run
    $text = Get-Section 'generate'
    foreach ($name in @('CustomRepoToken', 'PrinterContainerSASkey', 'ApplicationContainerSASkey')) { Assert-True ($text -match "${name}:\s+set \(hidden\)") "$name state" }
    Assert-Contains $text "-ScriptParamsBase64 '<parameters hidden>'" ''
    Assert-Contains $text "-RepoUrl 'https://***@github.com/org/repo.git'" ''
    Assert-Contains $text 'StorageAccountName:         powerdeploy' 'other values stay readable'
    $decoded = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([regex]::Match($run.Artifacts.DetectCommand, "-ScriptParamsBase64 '([^']+)'").Groups[1].Value))
    foreach ($secret in @('Token', 'PrinterKey', 'AppKey')) { Assert-Contains $decoded $script:Fake[$secret] 'saved command' }
    Assert-Contains $run.Artifacts.DetectCommand $script:Fake.UrlUser 'the URL in the saved command is complete'
    Assert-Contains $run.Artifacts.Clipboard $script:Fake.UrlUser 'the URL on the clipboard is complete'
}

Add-TestCase 'R4' 'generator: a printer command is logged in full, apart from the user part of the URL' {
    $run = Get-Run
    Assert-Contains $run.Artifacts.PrinterCommand $script:Fake.UrlUser 'returned command'
    Assert-Equal $run.Artifacts.PrinterCommand $run.Artifacts.PrinterCommandFile.Trim() 'saved command'
    Assert-Contains (Get-Section 'generate-printer') $run.Artifacts.PrinterCommand.Replace("me:$($script:Fake.UrlUser)@", '***@') 'logged command'
}

Add-TestCase 'R5' 'stamped script: keeps the mask, declares $RepoToken, ignores a left-over token' {
    $run = Get-Run
    $stamped = $run.Artifacts.DetectScript
    Assert-True ((Get-MarkedBlock $stamped) -ceq (Get-MarkedBlock (Read-RepoText 'Templates/Git-Runner_TEMPLATE.ps1'))) 'the marked block is in the stamped script'
    Assert-True ($stamped.IndexOf('$RepoToken = $null') -lt $stamped.IndexOf('#####')) '$RepoToken = $null is in the injected part'
    Assert-Equal "https://me:$($script:Fake.UrlUser)@github.com/org/repo.git" $run.Artifacts.StampedUrl 'repo URL'
    Assert-Contains (Get-Section 'stamped-detect') 'RepoToken: blank' ''
}

Add-TestCase 'R6' 'stamped detection: one line per parameter, then states from the registry check' {
    $text = Get-Section 'stamped-detect'
    foreach ($part in @(
        'RegistryChanges = set (hidden)', 'Function = Detect', 'RepoNickName = repo', 'ScriptParams: RegistryChanges = set (hidden)', 'With parameter: RegistryChanges = set (hidden)',
        'Registry values match for: HKEY_LOCAL_MACHINE\SOFTWARE\PowerDeploy\General\StorageAccountName', 'Value read from registry: powerdeploy',
        'Value read from registry: matches the expected value', 'Target Value to match: set (hidden)', 'Value read from registry: differs from the expected value',
        'do not match to HKEY_LOCAL_MACHINE\SOFTWARE\PowerDeploy\Printers\PrinterContainerSASkey', 'Script execution failed with exit code/message: 1'
    )) { Assert-Contains $text $part '' }
}

Add-TestCase 'R7' 'remediation: an error that quotes the value is reduced to its kind' {
    $text = Get-Section 'remediate-error'
    Assert-Contains $text 'Failed to run the registry modification script. Error: RuntimeException' ''
    Assert-Contains $text '-ValueName PrinterContainerSASkey -ValueType String -Value set (hidden)' ''
    Assert-Contains $text 'Failed to write these values to the registry: HKEY_LOCAL_MACHINE\SOFTWARE\PowerDeploy\Printers\PrinterContainerSASkey' ''
}

Add-TestCase 'R8' 'packaged Git-Runner: a real -RepoToken goes into the URL, a blank or missing one does not' {
    $run = Get-Run
    Assert-Equal "https://oauth2:$($script:Fake.Shaped)@github.com/org/repo.git" $run.Artifacts.UrlWithToken 'token'
    Assert-Equal 'https://github.com/org/repo.git' $run.Artifacts.UrlBlankToken 'blank'
    Assert-Equal 'https://github.com/org/repo.git' $run.Artifacts.UrlNoToken 'not given'
    Assert-Contains (Get-Section 'repotoken') 'RepoToken: set (hidden)' ''
    Assert-Contains (Get-Section 'repotoken') 'RepoUrl: https://***@github.com/org/repo.git' ''
    Assert-Contains (Get-Section 'repotoken-blank') 'RepoToken: blank' ''
    Assert-Contains (Get-Section 'repotoken-blank') 'ScriptParams: blank' ''
}

Add-TestCase 'R9' 'Git-Runner errors: hidden when they can repeat a secret, complete when they cannot' {
    Assert-Contains (Get-Section 'typed') 'ScriptParams: hand-typed parameters (hidden)' ''
    Assert-Contains (Get-Section 'blob-error') 'SasToken = set (hidden)' ''
    Assert-Contains (Get-Section 'blob-error') 'Count = 5' ''
    foreach ($name in @('typed', 'blob-error', 'blob-parse-error')) {
        Assert-Contains (Get-Section $name) '(message hidden, it can repeat the parameters)' $name
        Assert-NotContains (Get-Section $name) 'target ran' "$name is about a script that could not start"
    }
    Assert-Contains (Get-Section 'blob-plain-error') 'Count = twelve' ''
    Assert-True ((Get-Section 'blob-plain-error') -match 'exit code/message: .*twelve') 'the message of an ordinary error stays'
    Assert-Equal 2 ([regex]::Matches((Get-Section 'blob-broken'), 'Failed to decode base64 parameters: \w+').Count) 'both decoder errors are named'
}

Add-TestCase 'R10' 'blob download: states, and URLs without their query string' {
    Assert-Contains (Get-Section 'download-url') 'BlobSASurl = set (hidden)' ''
    Assert-Contains (Get-Section 'download-url') 'SasToken = blank' ''
    Assert-Contains (Get-Section 'download-url') 'Target URL: https://acct.blob.core.windows.net/printers/a.json' ''
    Assert-Contains (Get-Section 'download-url') 'Script failed: Cannot bind parameter' 'the message itself stays'
    Assert-Contains (Get-Section 'download-parts') 'SasToken = set (hidden)' ''
    Assert-Contains (Get-Section 'download-parts') 'query (hidden)' 'a key without a known shape is replaced too'
    Assert-Contains (Get-Section 'download-ok') 'Download of a.json successful!' ''
    Assert-Equal 0 (Get-Run).Artifacts.DownloadExit 'exit code'
}

Add-TestCase 'R11' 'web download: URL without its query string, file name without the signature' {
    $text = Get-Section 'web-download'
    Assert-Contains $text 'DownloadURL: https://files.example/x/setup.exe' ''
    Assert-Contains $text 'Detected Filename: setup.exe' ''
    Assert-Equal 2 ([regex]::Matches($text, 'Failed to download application from URL: Cannot bind parameter').Count) 'both runs go on to the download'
}

Add-TestCase 'R12' 'org registry values: returned in full, logged as states by the reader and both installers' {
    $run = Get-Run
    Assert-Equal $script:Fake.PrinterKey $run.Artifacts.ReaderKey 'returned key'
    Assert-Equal $script:Fake.Token $run.Artifacts.ReaderToken 'returned token'
    foreach ($name in @('reader', 'app-installer', 'printer-installer')) {
        foreach ($part in @('PrinterContainerSASkey : set (hidden)', 'CustomRepoToken : set (hidden)', 'StorageAccountName : acct')) { Assert-Contains (Get-Section $name) $part $name }
    }
    Assert-Contains (Get-Section 'app-installer') 'this URI: https://acct.blob.core.windows.net/applications/ApplicationData.json' ''
    Assert-Contains (Get-Section 'printer-installer') 'this URI: https://acct.blob.core.windows.net/printers/PrinterData.json' ''
}

Add-TestCase 'R13' 'a repo token with a space or a slash: used as it is, hidden in every line of Git-Runner and the generator' {
    $run = Get-Run
    for ($i = 0; $i -lt $script:OddTokens.Count; $i++) {
        Assert-Equal "https://oauth2:$($script:OddTokens[$i])@github.com/org/repo.git" $run.Artifacts.OddUrls[$i] 'Git-Runner: repo URL'
        Assert-Contains $run.Artifacts.OddCommands[2 * $i] "-RepoUrl 'https://oauth2:$($script:OddTokens[$i])@github.com/org/repo.git'" 'generator: command'
        Assert-Contains $run.Artifacts.OddCommands[2 * $i + 1] "-RepoUrl 'oauth2:$($script:OddTokens[$i])@github.com/org/repo.git'" 'generator: command, URL without https'
    }
    Assert-Contains $run.Artifacts.OddDetectScript $script:OddTokens[0] 'stamped script'
    Assert-Equal "https://oauth2:$($script:OddTokens[0])@github.com/org/repo.git" $run.Artifacts.StampedOddUrl 'stamped script: repo URL'
    foreach ($name in @('repotoken-odd', 'generate-odd-token', 'stamped-odd-token')) {
        $text = Get-Section $name
        foreach ($at in 0..5) { Assert-NotContains $text $script:Fake.Token.Substring($at * 5, 10) $name }
        Assert-Contains $text '***@github.com/org/repo.git' $name
    }
    Assert-Equal $script:OddTokens.Count ([regex]::Matches((Get-Section 'repotoken-odd'), 'RepoUrl: https://\*\*\*@github\.com/org/repo\.git').Count) 'Git-Runner: one URL line per run'
}

Add-TestCase 'R14' 'web download: a failing HEAD request reaches the caller as before, without the query string' {
    $head = (Get-Run).Artifacts.Head
    foreach ($mode in @('head-url', 'head-405')) { Assert-Equal $head."$mode plain direct" $head."$mode new direct" "$mode, called directly" }
    Assert-Equal 'exit 0' $head.'head-405 new direct' 'called directly: the script goes on to the installer'
    Assert-Contains (Get-Section 'web-head') 'installer ran' 'called directly: the script goes on to the installer'
    Assert-Contains (Get-Section 'web-head') 'Failed to download application from URL' 'called directly: the script goes on to the download'
    Assert-Equal 'caught WebException: The remote server returned an error: (405) Method Not Allowed.' $head.'head-405 plain in try' 'reference'
    Assert-Equal $head.'head-405 plain in try' $head.'head-405 new in try' 'an error without a secret is the same error'
    Assert-Contains $head.'head-url plain in try' $script:Letters 'reference: the plain request does repeat the URL'
    Assert-Equal 'caught Exception: Cannot convert value "https://files.example/x/setup.exe" to type System.Uri. Query (hidden)' $head.'head-url new in try' ''
    $printed = [regex]::Replace((Get-Run).Err, '\s+', '')
    Assert-Contains $printed 'Cannotconvertvalue"https://files.example/x/setup.exe"' 'called directly: the error is printed'
    Assert-Contains $printed '(405)MethodNotAllowed' 'called directly: the error is printed'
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
