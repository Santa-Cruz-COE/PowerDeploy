<#

.SYNOPSIS
    Offline tests that a downloaded program is only started after its signature was checked: the Git installer
    (Templates\Git-Runner_TEMPLATE.ps1), the Office Deployment Tool
    (Installers\InstallApp-MS_Office-FullClean.ps1) and IntuneWinAppUtil.exe (Setup.ps1).

.DESCRIPTION
    Same dependency-free harness as Tests\GitRunnerGitTimeout.Tests.ps1. Parts:

      A  The marked block (# PD-SIGCHECK-BEGIN / END) is the same in every script that has it, and the check
         stands right before every start of the three programs.
      P  Get-PDSubjectValue reads the name and the organization from a certificate subject.
      T  Test-PDInstallerSignature: every signature status, with and without a signer certificate, and every
         way the check itself can fail. The signature results are stand-ins.
      R  The same with real signatures: two programs that may be on this PC (read only, skipped if absent) and
         small text files signed with a throwaway certificate that is never put into a certificate store.
      G  Git-Runner: what CheckAndInstall-Git does for every result. The exit code and the mutex are also
         tested in child processes, in Tests\GitRunnerGitInstall.Tests.ps1.
      O  Office: the part of the script around the start of the tool.
      S  Setup: Make-InTuneWin, and what its callers do when it stops.

    The G, O and S cases run code taken out of the scripts, with stand-ins for the programs, the download and
    the log. Nothing is downloaded, installed or started. No network, no HKLM, no elevation.

        powershell -NoProfile -ExecutionPolicy Bypass -File Tests\InstallerSignature.Tests.ps1
        pwsh       -NoProfile -ExecutionPolicy Bypass -File Tests\InstallerSignature.Tests.ps1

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
$script:Failures = @()
$script:Skipped  = @()

function Add-TestCase {
    param([Parameter(Mandatory = $true)][string]$Id, [Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][scriptblock]$Body)
    $script:Cases += @{ Id = $Id; Name = $Name; Body = $Body }
}
function Skip-Test { param([string]$Reason) throw "SKIP: $Reason" }
function Assert-True { param([object]$Condition, [string]$Message) if (-not $Condition) { throw "Expected true: $Message" } }
function Assert-Equal {
    param([object]$Expected, [object]$Actual, [string]$Message)
    if ($Expected -cne $Actual) { throw "Expected '$Expected' but got '$Actual'. $Message" }
}
function Assert-Contains {
    param([string]$Text, [string]$Part, [string]$Message)
    if ($Text.IndexOf($Part, [System.StringComparison]::Ordinal) -lt 0) { throw "Expected '$Part' in '$Text'. $Message" }
}

# ---------------------------------------------------------------------------
# Code under test
# ---------------------------------------------------------------------------

$repoRoot      = Split-Path $PSScriptRoot -Parent
$gitRunnerPath = Join-Path $repoRoot 'Templates\Git-Runner_TEMPLATE.ps1'
$officePath    = Join-Path $repoRoot 'Installers\InstallApp-MS_Office-FullClean.ps1'
$setupPath     = Join-Path $repoRoot 'Setup.ps1'

$script:Asts = @{}
function Get-ScriptAst {
    param([string]$Path)
    if (-not $script:Asts.ContainsKey($Path)) {
        $parseErrors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$parseErrors)
        if (@($parseErrors).Count -gt 0) { throw "$Path does not parse: $($parseErrors[0].Message)" }
        $script:Asts[$Path] = $ast
    }
    return $script:Asts[$Path]
}
function Get-FunctionText {
    param([string]$Path, [string]$Name)
    $fn = (Get-ScriptAst $Path).Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }, $true)
    if (-not $fn) { throw "Function $Name not found in $Path" }
    return $fn.Extent.Text
}
function Get-SignatureBlock {
    param([string]$Path)
    $text = [System.IO.File]::ReadAllText($Path) -replace "`r`n", "`n"
    $found = [regex]::Matches($text, '(?ms)^# PD-SIGCHECK-BEGIN$.*?^# PD-SIGCHECK-END$')
    if ($found.Count -ne 1) { throw "$($found.Count) marked blocks in $Path" }
    return $found[0].Value
}

$script:BlockText = Get-SignatureBlock $gitRunnerPath
. ([scriptblock]::Create($script:BlockText))

$script:GitSigner = [regex]::Match([System.IO.File]::ReadAllText($gitRunnerPath), '(?m)^\$GitInstallerSigner = "([^"]*)"').Groups[1].Value
$script:Microsoft = 'Microsoft Corporation'

$script:TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('PowerDeploy-SignatureTests-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $script:TempRoot -Force | Out-Null
$script:AnyFile = Join-Path $script:TempRoot 'any.exe'
[System.IO.File]::WriteAllText($script:AnyFile, '<html>not a program</html>')

Write-Host "================================================================"
Write-Host " InstallerSignature tests"
Write-Host " Engine : PowerShell $($PSVersionTable.PSVersion)"
Write-Host " Temp   : $script:TempRoot"
Write-Host "================================================================"
Write-Host ""

# ---------------------------------------------------------------------------
# The table: every status Windows can report, times the signer certificate
# ---------------------------------------------------------------------------

$script:AllStatuses = [enum]::GetNames([System.Management.Automation.SignatureStatus])
$script:Subjects = @{
    None      = $null
    Git       = 'CN=Johannes Schindelin, O=Johannes Schindelin, L=Bruehl, C=DE'
    Microsoft = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'
    Other     = 'CN=Microsoft Corporation Support, OU=Microsoft Corporation, O="Example, Inc.", C=US'
}

function New-FakeSignature {
    param([object]$Status, [AllowNull()][object]$Subject, [string]$StatusMessage = 'made-up status text')
    $certificate = $null
    if ($null -ne $Subject) { $certificate = [pscustomobject]@{ Subject = $Subject } }
    return [pscustomobject]@{ Status = $Status; StatusMessage = $StatusMessage; SignerCertificate = $certificate }
}

function Get-ExpectedResult {
    # The rule, written here on its own
    param([string]$Status, [bool]$HasSigner, [bool]$IsExpectedSigner)
    if (-not $HasSigner -or $Status -eq 'NotSigned' -or $Status -eq 'HashMismatch') { return 'Rejected' }
    if ($Status -eq 'Valid' -and $IsExpectedSigner) { return 'Trusted' }
    return 'Unverified'
}

function Get-TableRows {
    # Every status with: no signer certificate, the expected signer, another signer
    param([string]$ExpectedSubject)
    foreach ($status in $script:AllStatuses) {
        foreach ($signer in @('None', $ExpectedSubject, 'Other')) {
            [pscustomobject]@{
                Status = $status; Signer = $signer; Name = "$status, signer: $signer"
                Expected = (Get-ExpectedResult -Status $status -HasSigner ($signer -ne 'None') -IsExpectedSigner ($signer -eq $ExpectedSubject))
            }
        }
    }
}

# ---------------------------------------------------------------------------
# A: the block and where it is used
# ---------------------------------------------------------------------------

Add-TestCase 'A1' 'The marked block is the same in the three scripts, and no other script has the functions' {
    foreach ($path in @($officePath, $setupPath)) { Assert-True ([string]::Equals($script:BlockText, (Get-SignatureBlock $path), [System.StringComparison]::Ordinal)) "same block in $path" }
    $files = @(Get-ChildItem -LiteralPath $repoRoot -Filter '*.ps1' -File)
    foreach ($folder in @('Configurators', 'Downloaders', 'Installers', 'Other_Tools', 'Templates', 'Uninstallers')) {
        if (Test-Path -LiteralPath (Join-Path $repoRoot $folder)) { $files += @(Get-ChildItem -LiteralPath (Join-Path $repoRoot $folder) -Filter '*.ps1' -File -Recurse) }
    }
    $withFunction = @($files | Where-Object { [System.IO.File]::ReadAllText($_.FullName) -match '(?im)^\s*function\s+(Test-PDInstallerSignature|Get-PDSubjectValue)\b' } | ForEach-Object { $_.Name } | Sort-Object)
    Assert-Equal 'Git-Runner_TEMPLATE.ps1,InstallApp-MS_Office-FullClean.ps1,Setup.ps1' ($withFunction -join ',') 'scripts with the functions'
}

Add-TestCase 'A2' 'Git-Runner: the block and the signer name sit after the first ##### marker, so stamped custom scripts keep them' {
    $text = [System.IO.File]::ReadAllText($gitRunnerPath)
    $marker = $text.IndexOf('#####')
    Assert-True ($marker -ge 0 -and $text.IndexOf('# PD-SIGCHECK-BEGIN') -gt $marker) 'block'
    Assert-True ($text.IndexOf('$GitInstallerSigner = ') -gt $marker) 'signer name'
    Assert-Equal 'Johannes Schindelin' $script:GitSigner 'signer name'
}

Add-TestCase 'A3' 'Nothing is pinned: no thumbprint, serial number or file hash is compared' {
    foreach ($word in @('Thumbprint', 'SerialNumber', 'Get-FileHash', 'GetCertHash')) { Assert-True ($script:BlockText -notmatch $word) $word }
}

function Find-Starts {
    # Every command in the script that starts $VariableName, directly or with Start-Process
    param([string]$Path, [string]$VariableName)
    return @((Get-ScriptAst $Path).FindAll({
        param($n)
        if ($n -isnot [System.Management.Automation.Language.CommandAst]) { return $false }
        if (@('Start-Process', 'Invoke-Item', 'Invoke-Expression') -notcontains $n.GetCommandName() -and $n.InvocationOperator -eq 'Unknown') { return $false }
        return @($n.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.VariableExpressionAst] -and $_.VariablePath.UserPath -eq $VariableName }).Count -gt 0
    }, $true))
}

function Get-StatementsBefore {
    # The statements before the one that holds $Command, in the same list, nearest first
    param($Command)
    $at = $Command
    while ($at.Parent -and $at.Parent -isnot [System.Management.Automation.Language.StatementBlockAst] -and $at.Parent -isnot [System.Management.Automation.Language.NamedBlockAst]) { $at = $at.Parent }
    $before = @($at.Parent.Statements | Where-Object { $_.Extent.EndOffset -le $at.Extent.StartOffset })
    [array]::Reverse($before)
    return $before
}

Add-TestCase 'A4' 'The check stands right before the only start of each program' {
    foreach ($use in @(
        @{ Path = $gitRunnerPath; Variable = 'installerPath' },
        @{ Path = $officePath; Variable = 'odtExe' },
        @{ Path = $setupPath; Variable = 'IntuneWinAppUtil' })) {
        $starts = @(Find-Starts $use.Path $use.Variable)
        Assert-Equal 1 $starts.Count "starts of $($use.Variable)"
        $before = @(Get-StatementsBefore $starts[0] | Where-Object { $_.Extent.Text -notmatch '^Write-Log ' })
        Assert-True ($before[0] -is [System.Management.Automation.Language.IfStatementAst] -and $before[0].Extent.Text -match '^if \(\$SignatureCheck\.Result ') "$($use.Variable): the result is looked at just before"
        Assert-True ($before[1].Extent.Text -match ('^\$SignatureCheck = Test-PDInstallerSignature -Path \$' + $use.Variable + ' -Signer')) "$($use.Variable): checked just before that"
    }
}

Add-TestCase 'A5' 'IntuneWinAppUtil.exe is started by no other script' {
    foreach ($folder in @('Configurators', 'Downloaders', 'Installers', 'Other_Tools', 'Templates', 'Uninstallers')) {
        if (-not (Test-Path -LiteralPath (Join-Path $repoRoot $folder))) { continue }
        foreach ($file in @(Get-ChildItem -LiteralPath (Join-Path $repoRoot $folder) -Filter '*.ps1' -File -Recurse)) {
            Assert-True ([System.IO.File]::ReadAllText($file.FullName) -notmatch 'IntuneWinAppUtil\.exe') $file.Name
        }
    }
}

# ---------------------------------------------------------------------------
# P: certificate subjects
# ---------------------------------------------------------------------------

Add-TestCase 'P1' 'Values are read by attribute: plain, quoted, with special characters, and in a part with several attributes' {
    foreach ($row in @(
        @('CN=Microsoft Corporation, O=Microsoft Corporation, C=US', 'O', 'Microsoft Corporation'),
        @('CN=x, O="Example, Inc.", C=US', 'O', 'Example, Inc.'),
        @('CN=x, O="The ""Good"" Company"', 'O', 'The "Good" Company'),
        @('CN=x + O=Microsoft Corporation, C=US', 'O', 'Microsoft Corporation'),
        @('CN=x + O="a+b", C=US', 'O', 'a+b'),
        @('OU=Microsoft Corporation, O=Example', 'O', 'Example'),
        @('CN="Evil, O=Microsoft Corporation", O=Example', 'O', 'Example'),
        @('CN="Evil"", O=Microsoft Corporation, X=""", O=Example', 'O', 'Example'),
        @("CN=`"line`nO=Microsoft Corporation`", O=Example", 'O', 'Example'),
        @('CN="a;b", O="#x"', 'O', '#x'),
        @('CN=back\slash, O=Example', 'CN', 'back\slash'),
        @('OID.1.3.6.1.4.1.311.60.2.1.3=US, SERIALNUMBER=1, o=Example', 'O', 'Example'),
        @('CN=x, O=', 'O', ''),
        @('CN=x, O=One, O=Two', 'O', 'One|Two'))) {
        Assert-Equal $row[2] (@(Get-PDSubjectValue -Subject $row[0] -Attribute $row[1]) -join '|') $row[0]
    }
}

Add-TestCase 'P2' 'A subject without the attribute, or not written in the known form, gives nothing' {
    foreach ($subject in @($null, '', 'CN=x', 'Microsoft Corporation', 'O=Microsoft Corporation, "', 'O="Microsoft Corporation', 'O=Microsoft Corporation\, Inc.', 'O="Microsoft Corporation" x', '=x, O=Microsoft Corporation')) {
        Assert-Equal 0 @(Get-PDSubjectValue -Subject $subject -Attribute 'O').Count "subject: $subject"
    }
}

Add-TestCase 'P3' 'The text Windows itself makes of a subject is read back to the same organization' {
    foreach ($organization in @('Microsoft Corporation', 'Example, Inc.', 'a "b" c', 'a+b;c=d', 'back\slash, x', '#hash', '<x>', ' spaces ', "two`nlines", "O'Brien")) {
        $name = New-Object System.Security.Cryptography.X509Certificates.X500DistinguishedName ('CN="Some, Name", OU=Unit, O="' + $organization.Replace('"', '""') + '", C=US')
        # A space at the start or the end stands inside quotes and is part of the value
        Assert-Equal $organization (@(Get-PDSubjectValue -Subject $name.Name -Attribute 'O') -join '|') $name.Name
        Assert-Equal 'Some, Name' (@(Get-PDSubjectValue -Subject $name.Name -Attribute 'CN') -join '|') $name.Name
    }
}

Add-TestCase 'P4' 'A very long subject is read or refused quickly' {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    foreach ($subject in @(('CN=' + (' ' * 200000) + '"'), ('CN="' + ('""' * 100000) + 'x'), (('CN=a,' * 40000) + '"'), ('a' * 200000))) { Assert-Equal 0 @(Get-PDSubjectValue -Subject $subject -Attribute 'O').Count 'nothing found' }
    Assert-True ($sw.Elapsed.TotalSeconds -lt 10) "took $($sw.Elapsed.TotalSeconds) s"
}

# ---------------------------------------------------------------------------
# T: Test-PDInstallerSignature with stand-in signature results
# ---------------------------------------------------------------------------

# Runs the check with $FakeSignature (a value, or a script block that is run) as the answer of Windows
function Invoke-CheckWith {
    param([AllowNull()][object]$FakeSignature, [string]$Path = $script:AnyFile, [string]$SignerName = '', [string]$SignerOrganization = '')
    $script:SignatureCalls = 0
    function Get-AuthenticodeSignature {
        [CmdletBinding()] param([string]$LiteralPath)
        $script:SignatureCalls++
        if ($FakeSignature -is [scriptblock]) { return (& $FakeSignature) }
        return $FakeSignature
    }
    $result = @(Test-PDInstallerSignature -Path $Path -SignerName $SignerName -SignerOrganization $SignerOrganization)
    Assert-Equal 1 $result.Count 'one result object'
    Assert-True (@('Trusted', 'Rejected', 'Unverified') -ccontains $result[0].Result) "a known result, got '$($result[0].Result)'"
    Assert-True ($result[0].Message -notmatch '[\r\n]') 'message on one line'
    return $result[0]
}

Add-TestCase 'T1' 'Every status, by organization (IntuneWinAppUtil and Office) and by name (Git), with and without a signer certificate' {
    Assert-Equal 7 $script:AllStatuses.Count 'statuses known to this table'
    foreach ($row in (Get-TableRows 'Microsoft')) {
        $r = Invoke-CheckWith (New-FakeSignature ([System.Management.Automation.SignatureStatus]$row.Status) $script:Subjects[$row.Signer]) -SignerOrganization $script:Microsoft
        Assert-Equal $row.Expected $r.Result "organization, $($row.Name)"
        Assert-Contains $r.Message "Signature status: $($row.Status)." $row.Name
        if ($row.Signer -ne 'None') { Assert-Contains $r.Message "Signer: $($script:Subjects[$row.Signer])" $row.Name } else { Assert-Contains $r.Message 'Signer: none' $row.Name }
    }
    foreach ($row in (Get-TableRows 'Git')) {
        $r = Invoke-CheckWith (New-FakeSignature ([System.Management.Automation.SignatureStatus]$row.Status) $script:Subjects[$row.Signer]) -SignerName $script:GitSigner
        Assert-Equal $row.Expected $r.Result "name, $($row.Name)"
    }
}

Add-TestCase 'T2' 'A name that only looks like the expected one is not the expected signer' {
    foreach ($subject in @(
        'CN=Microsoft Corporation, O=Example', 'CN=x, OU=Microsoft Corporation, O=Example', 'CN="x, O=Microsoft Corporation", O=Example',
        'CN=x, O=Microsoft Corporation Ltd', 'CN=x, O=Not Microsoft Corporation', 'CN=x, O=microsoft corporation', 'CN=x, O="Microsoft Corporation "',
        'CN=x, O=Microsoft', 'CN=x, O=Microsoft Corporation, O=Example', ('CN=x, O=Micro' + [char]0xAD + 'soft Corporation'), ('CN=x, O=Microsoft' + [char]0x200B + ' Corporation'),
        ('CN=x, O=Microsoft' + [char]0xA0 + 'Corporation'), 'O=Microsoft Corporation, "', '')) {
        $r = Invoke-CheckWith (New-FakeSignature 'Valid' $subject) -SignerOrganization $script:Microsoft
        Assert-Equal 'Unverified' $r.Result "subject: $subject"
    }
    foreach ($subject in @('CN=Johannes Schindelin Ltd, C=DE', 'CN=x, O=Johannes Schindelin', 'CN=johannes schindelin', 'CN="x, CN=Johannes Schindelin"')) {
        Assert-Equal 'Unverified' (Invoke-CheckWith (New-FakeSignature 'Valid' $subject) -SignerName $script:GitSigner).Result "subject: $subject"
    }
}

Add-TestCase 'T3' 'Without an expected signer nothing is trusted; with a name and an organization both must fit' {
    $fake = New-FakeSignature 'Valid' $script:Subjects.Microsoft
    Assert-Equal 'Unverified' (Invoke-CheckWith $fake).Result 'no expected signer'
    Assert-Equal 'Trusted' (Invoke-CheckWith $fake -SignerName $script:Microsoft -SignerOrganization $script:Microsoft).Result 'both fit'
    Assert-Equal 'Unverified' (Invoke-CheckWith $fake -SignerName 'x' -SignerOrganization $script:Microsoft).Result 'name does not fit'
    Assert-Equal 'Unverified' (Invoke-CheckWith $fake -SignerName $script:Microsoft -SignerOrganization 'x').Result 'organization does not fit'
}

Add-TestCase 'T4' 'Nothing usable came back, or the check threw: rejected when the file has no signer certificate' {
    foreach ($fake in @(
        $null, { throw 'made-up failure' }, { throw (New-Object System.IO.IOException 'the file is in use') }, { Write-Error 'made-up error' },
        { throw (New-Object System.Management.Automation.CommandNotFoundException 'module could not be loaded') }, (New-FakeSignature $null $null))) {
        Assert-Equal 'Rejected' (Invoke-CheckWith $fake -SignerOrganization $script:Microsoft).Result "answer: $fake"
    }
    Assert-Equal 'Unverified' (Invoke-CheckWith (New-FakeSignature $null $script:Subjects.Microsoft) -SignerOrganization $script:Microsoft).Result 'no status, but a signer'
    Assert-Equal 'Unverified' (Invoke-CheckWith (New-FakeSignature 'SomethingNew' $script:Subjects.Microsoft) -SignerOrganization $script:Microsoft).Result 'a status this version does not know'
}

Add-TestCase 'T5' 'A missing file, a folder, an empty or impossible path: rejected without asking for a signature' {
    foreach ($path in @((Join-Path $script:TempRoot 'missing.exe'), $script:TempRoot, '', ' ', 'nodrive:\x.exe', 'C:\a|b<>.exe', ('C:\' + ('x' * 400)))) {
        $r = Invoke-CheckWith (New-FakeSignature 'Valid' $script:Subjects.Microsoft) -Path $path -SignerOrganization $script:Microsoft
        Assert-Equal 'Rejected' $r.Result "path: $path"
        Assert-Equal 0 $script:SignatureCalls "path: $path"
    }
    Assert-Equal 'Rejected' (Test-PDInstallerSignature -Path $null -SignerOrganization $script:Microsoft).Result 'null'
}

Add-TestCase 'T6' 'A signer whose name cannot be read is a signer, but never the expected one' {
    $certificate = New-Object psobject
    $certificate | Add-Member -MemberType ScriptProperty -Name Subject -Value { throw 'made-up unreadable name' }
    $r = Invoke-CheckWith ([pscustomobject]@{ Status = 'Valid'; StatusMessage = ''; SignerCertificate = $certificate }) -SignerOrganization $script:Microsoft
    Assert-Equal 'Unverified' $r.Result 'result'
}

Add-TestCase 'T7' 'Text from the file stays on one line of the log and has a limited length' {
    $r = Invoke-CheckWith (New-FakeSignature 'UnknownError' ("CN=`"x`r`n[2026] [SUCCESS] made-up line" + [char]0x202E + ('y' * 5000) + '"') ("two`r`nlines" + ('z' * 5000))) -SignerOrganization $script:Microsoft
    Assert-True ($r.Message -notmatch '\p{C}') 'no control or invisible characters'
    Assert-True ($r.Message.Length -lt 800) "length $($r.Message.Length)"
    Assert-Contains $r.Message 'Expected signer: O=Microsoft Corporation' 'names the expected signer'
}

# ---------------------------------------------------------------------------
# R: real signatures
# ---------------------------------------------------------------------------

Add-TestCase 'R1' 'The Git on this PC is signed by the expected signer' {
    $path = 'C:\Program Files\Git\cmd\git.exe'
    if (-not (Test-Path -LiteralPath $path)) { Skip-Test "$path is not on this PC" }
    $r = Test-PDInstallerSignature -Path $path -SignerName $script:GitSigner
    Assert-Equal 'Trusted' $r.Result $r.Message
    Assert-Equal 'Valid' $r.Status $r.Message
    Assert-Equal 'Unverified' (Test-PDInstallerSignature -Path $path -SignerOrganization $script:Microsoft).Result 'not Microsoft'
}

Add-TestCase 'R2' 'The IntuneWinAppUtil.exe on this PC is signed by Microsoft Corporation' {
    $path = Join-Path (Split-Path $repoRoot -Parent) 'TEMP\Tools\IntuneWinAppUtil.exe'
    if (-not (Test-Path -LiteralPath $path)) { Skip-Test "$path is not on this PC" }
    $r = Test-PDInstallerSignature -Path $path -SignerOrganization $script:Microsoft
    Assert-Equal 'Trusted' $r.Result $r.Message
    Assert-Equal 'Unverified' (Test-PDInstallerSignature -Path $path -SignerName $script:GitSigner).Result 'not the Git signer'
}

Add-TestCase 'R3' 'An error page or an empty file saved as an .exe, and a locked file: rejected' {
    $r = Test-PDInstallerSignature -Path $script:AnyFile -SignerName $script:GitSigner
    Assert-Equal 'Rejected' $r.Result $r.Message
    Assert-Equal 'UnknownError' $r.Status 'what Windows says about an error page'
    $empty = Join-Path $script:TempRoot 'empty.exe'
    [System.IO.File]::WriteAllBytes($empty, (New-Object byte[] 0))
    Assert-Equal 'Rejected' (Test-PDInstallerSignature -Path $empty -SignerName $script:GitSigner).Result 'empty file'
    $lock = [System.IO.File]::Open($script:AnyFile, 'Open', 'ReadWrite', 'None')
    try { Assert-Equal 'Rejected' (Test-PDInstallerSignature -Path $script:AnyFile -SignerName $script:GitSigner).Result 'locked file' } finally { $lock.Dispose() }
}

$script:SignedFile = $null
function Get-SignedFile {
    # A small script file signed with a certificate made here. Its root is not trusted by this PC, which is what
    # a brand-new device without the root certificate sees.
    if ($script:SignedFile) { return $script:SignedFile }
    $path = Join-Path $script:TempRoot 'signed.ps1'
    try {
        $rsa = New-Object System.Security.Cryptography.RSACng 2048
        $request = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest('CN=PowerDeploy Test Signer, O="Example, Inc."', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $usages = New-Object System.Security.Cryptography.OidCollection
        [void]$usages.Add((New-Object System.Security.Cryptography.Oid '1.3.6.1.5.5.7.3.3'))
        $request.CertificateExtensions.Add((New-Object System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension($usages, $false)))
        $certificate = $request.CreateSelfSigned([DateTimeOffset]::Now.AddDays(-1), [DateTimeOffset]::Now.AddDays(1))
        [System.IO.File]::WriteAllText($path, "'made-up file for a signature test'`r`n")
        $signed = Set-AuthenticodeSignature -FilePath $path -Certificate $certificate -ErrorAction Stop
        if (-not $signed.SignerCertificate) { throw 'no signature was written' }
    } catch { Skip-Test "a signed test file could not be made here: $($_.Exception.Message)" }
    $script:SignedFile = $path
    return $path
}

Add-TestCase 'R4' 'A real signature whose root certificate is not on the device: a signer is there, so Unverified, also with the expected name' {
    $path = Get-SignedFile
    foreach ($expected in @(@{ SignerName = 'PowerDeploy Test Signer' }, @{ SignerOrganization = 'Example, Inc.' }, @{ SignerName = 'x' })) {
        $r = Test-PDInstallerSignature -Path $path @expected
        Assert-Equal 'Unverified' $r.Result $r.Message
        Assert-Equal 'UnknownError' $r.Status $r.Message
        Assert-Contains $r.Message 'CN=PowerDeploy Test Signer, O="Example, Inc."' 'signer'
    }
}

Add-TestCase 'R5' 'A real signed file that was changed afterwards: rejected' {
    $changed = Join-Path $script:TempRoot 'changed.ps1'
    [System.IO.File]::WriteAllText($changed, [System.IO.File]::ReadAllText((Get-SignedFile)).Replace('made-up file', 'changed file'))
    $r = Test-PDInstallerSignature -Path $changed -SignerName 'PowerDeploy Test Signer'
    Assert-Equal 'Rejected' $r.Result $r.Message
    Assert-Equal 'HashMismatch' $r.Status $r.Message
}

Add-TestCase 'R6' 'Windows cannot do the check: a file with a signer certificate is Unverified, never Trusted' {
    foreach ($fake in @($null, { throw 'made-up failure' }, { throw (New-Object System.Management.Automation.CommandNotFoundException 'module could not be loaded') })) {
        $r = Invoke-CheckWith $fake -Path (Get-SignedFile) -SignerName 'PowerDeploy Test Signer'
        Assert-Equal 'Unverified' $r.Result $r.Message
        Assert-Equal 'NotChecked' $r.Status $r.Message
    }
}

Add-TestCase 'R7' 'Windows PowerShell that finds a copy of the security module it cannot load uses its own copy' {
    # What happens when Windows PowerShell is started from PowerShell 7
    $modules = Join-Path $script:TempRoot 'modules\Microsoft.PowerShell.Security'
    New-Item -ItemType Directory -Path $modules -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $modules 'Microsoft.PowerShell.Security.psd1'), "@{ ModuleVersion = '99.0'; GUID = 'a94c8c7e-9810-47c0-b8af-65089c13a35a'; PowerShellVersion = '99.0'; CmdletsToExport = @('Get-AuthenticodeSignature') }")
    $child = Join-Path $script:TempRoot 'broken-module.ps1'
    [System.IO.File]::WriteAllText($child, $script:BlockText + "`r`n" + @'
$env:PSModulePath = $args[0] + ';' + $env:PSModulePath
$plain = 'worked'
try { $null = Get-AuthenticodeSignature -LiteralPath $args[1] -ErrorAction Stop } catch [System.Management.Automation.CommandNotFoundException] { $plain = 'not found' }
$r = Test-PDInstallerSignature -Path $args[1] -SignerName 'PowerDeploy Test Signer'
"$plain|$($r.Result)|$($r.Status)"
'@)
    $ps51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $out = @(& $ps51 -NoProfile -ExecutionPolicy Bypass -File $child (Split-Path $modules -Parent) (Get-SignedFile)) -join ''
    Assert-Equal 'not found|Unverified|UnknownError' $out 'the plain command fails, the check gets the real status'
}

# ---------------------------------------------------------------------------
# G, O and S: code taken out of the scripts, run in a script file of its own so that "exit" ends only that file
# ---------------------------------------------------------------------------

# Stand-ins shared by the three. They are global because a script file has a "script" scope of its own.
# $global:PDSignatureRun is what happened. The log line format is the scripts' own.
$script:StandIns = @'
function Write-Log { param([string]$Message, [string]$Level = 'INFO') $global:PDSignatureRun.Log += "[$Level] $Message" }
function Get-AuthenticodeSignature {
    [CmdletBinding()] param([string]$LiteralPath)
    $global:PDSignatureRun.Checked += $LiteralPath
    if ($global:PDSignatureScenario.Signature -is [scriptblock]) { return (& $global:PDSignatureScenario.Signature) }
    return $global:PDSignatureScenario.Signature
}
if ($global:PDSignatureScenario.FailDelete) { function Remove-Item { [CmdletBinding()] param([string]$LiteralPath, [switch]$Force) throw 'made-up delete failure' } }
'@

$script:ScenarioFiles = @{}
function Invoke-Scenario {
    param([string]$ScriptText, [hashtable]$Scenario)
    $global:PDSignatureScenario = $Scenario
    $global:PDSignatureRun = @{ Log = @(); Checked = @(); Started = @(); ExitCode = $null; Error = $null }
    # One file per script text, used again for every scenario
    if (-not $script:ScenarioFiles.ContainsKey($ScriptText)) {
        $script:ScenarioFiles[$ScriptText] = Join-Path $script:TempRoot "scenario-$($script:ScenarioFiles.Count).ps1"
        [System.IO.File]::WriteAllText($script:ScenarioFiles[$ScriptText], $ScriptText, (New-Object System.Text.UTF8Encoding($true)))
    }
    $file = $script:ScenarioFiles[$ScriptText]
    $global:LASTEXITCODE = $null
    $pathBefore = $env:Path
    try { $null = & $file } catch { $global:PDSignatureRun.Error = $_.Exception.Message } finally { $env:Path = $pathBefore }
    $global:PDSignatureRun.ExitCode = $global:LASTEXITCODE
    $global:PDSignatureRun.Text = $global:PDSignatureRun.Log -join "`n"
    return $global:PDSignatureRun
}

# --- Git-Runner ---

$script:GitScript = $script:StandIns + "`r`n" + $script:BlockText + "`r`n" + (Get-FunctionText $gitRunnerPath 'CheckAndInstall-Git') + "`r`n" + @'
$ThisFileName = 'Git-Runner_TEMPLATE.ps1'
$WorkingDirectory = $global:PDSignatureScenario.Folder
$GitInstallMutexName = $global:PDSignatureScenario.Mutex
$GitInstallMutexWaitSec = 2; $GitReleaseLookupTimeoutSec = 2; $GitDownloadTimeoutSec = 2; $GitInstallerTimeoutSec = 2
$GitLatestTagUrl = 'https://example.invalid/tag'; $GitReleaseDownloadBaseUrl = 'https://example.invalid/dl'
$GitInstallerSigner = $global:PDSignatureScenario.Signer
# Git is found once the stand-in installer has run
function Get-Command { [CmdletBinding()] param([Parameter(Position = 0)][string]$Name) if ($global:PDSignatureRun.Started.Count -gt 0) { return [pscustomobject]@{ Name = 'git.exe' } } }
function Get-PDRunningGitInstaller { return @() }
function Get-PDLatestGitInstaller { param($TagUrl, $DownloadBaseUrl, $TimeoutSec) return [pscustomobject]@{ Tag = 'made-up tag'; Url = 'https://example.invalid/dl/x.exe' } }
function Save-PDGitInstaller { param($Url, $OutFile, $TimeoutSec) if (-not $global:PDSignatureScenario.NoFile) { [System.IO.File]::WriteAllText($OutFile, 'made-up installer') } }
function Start-Process {
    [CmdletBinding()] param([string]$FilePath, [string[]]$ArgumentList, [switch]$PassThru)
    $global:PDSignatureRun.Started += $FilePath
    $process = [pscustomobject]@{ Id = 1; Handle = 1; ExitCode = 0 }
    $process | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value { return $true }
    return $process
}
CheckAndInstall-Git
exit 0
'@

function Invoke-GitScenario {
    param([AllowNull()][object]$Signature, [switch]$FailDelete, [switch]$NoFile)
    $folder = Join-Path $script:TempRoot 'git'
    $scenario = @{ Signature = $Signature; FailDelete = [bool]$FailDelete; NoFile = [bool]$NoFile; Folder = $folder; Signer = $script:GitSigner; Mutex = 'Local\PowerDeploy_SignatureTest_' + [guid]::NewGuid().ToString('N') }
    $installer = Join-Path $folder 'TEMP\git-installer.exe'
    [System.IO.File]::Delete($(if (Test-Path -LiteralPath $folder) { $installer } else { Join-Path $script:TempRoot 'none' }))
    $observer = New-Object System.Threading.Mutex($false, $scenario.Mutex)
    try {
        $run = Invoke-Scenario $script:GitScript $scenario
        # Still owned by this thread = not released
        $run.MutexReleased = $true
        try { $observer.ReleaseMutex(); $run.MutexReleased = $false } catch { }
    } finally { $observer.Dispose() }
    $run.Installer = $installer
    $run.FileLeft = Test-Path -LiteralPath $installer
    return $run
}

function Assert-GitRow {
    param($Run, [string]$Expected, [string]$Name)
    Assert-True $Run.MutexReleased "$Name : mutex released"
    if ($Expected -eq 'Rejected') {
        Assert-Equal 1618 $Run.ExitCode "$Name : exit code"
        Assert-Equal 0 $Run.Started.Count "$Name : not started"
        Assert-Contains $Run.Text '[WARNING] The downloaded Git installer is not signed or is damaged.' $Name
        Assert-Contains $Run.Text 'Exiting with 1618 so Intune retries' $Name
        return
    }
    Assert-Equal 0 $Run.ExitCode "$Name : exit code"
    Assert-Equal $Run.Installer ($Run.Started -join '|') "$Name : started once"
    $warned = $Run.Text.Contains('[WARNING] The signer of the Git installer could not be confirmed. Continuing with the install. Signature status:')
    Assert-Equal ($Expected -eq 'Unverified') $warned "$Name : warning"
    Assert-Equal ($Expected -eq 'Trusted') $Run.Text.Contains('[INFO] The Git installer is signed by the expected signer. Signature status: Valid. Signer: CN=Johannes Schindelin') "$Name : logged"
}

Add-TestCase 'G1' 'Git installer, every row of the table: rejected = deleted, exit 1618; signer not confirmed = warning, continue; expected signer = continue' {
    foreach ($row in (Get-TableRows 'Git')) {
        $run = Invoke-GitScenario (New-FakeSignature ([System.Management.Automation.SignatureStatus]$row.Status) $script:Subjects[$row.Signer])
        Assert-GitRow $run $row.Expected $row.Name
        Assert-Equal $run.Installer ($run.Checked -join '|') "$($row.Name): the downloaded file was checked once"
        Assert-True (-not $run.FileLeft) "$($row.Name): no installer file left"
    }
}

Add-TestCase 'G2' 'Git installer that is gone, or that Windows cannot check and that has no signer certificate: exit 1618' {
    Assert-GitRow (Invoke-GitScenario (New-FakeSignature 'Valid' $script:Subjects.Git) -NoFile) 'Rejected' 'no file'
    foreach ($fake in @($null, { throw 'made-up failure' }, { throw (New-Object System.Management.Automation.CommandNotFoundException 'module could not be loaded') })) {
        $run = Invoke-GitScenario $fake
        Assert-GitRow $run 'Rejected' "answer: $fake"
        Assert-True (-not $run.FileLeft) 'deleted'
    }
}

Add-TestCase 'G3' 'Rejected Git installer that cannot be deleted: still exit 1618, not 1' {
    $run = Invoke-GitScenario (New-FakeSignature 'HashMismatch' $script:Subjects.Git) -FailDelete
    Assert-GitRow $run 'Rejected' 'delete fails'
    Assert-True $run.FileLeft 'the stand-in kept the file'
    Assert-Contains $run.Text '[WARNING] Could not remove the rejected installer file at:' 'logged'
}

# --- Office ---

function Get-OfficePart {
    # From the statement with the check to the statement that starts the tool
    $start = @(Find-Starts $officePath 'odtExe')[0]
    $at = $start
    while ($at.Parent -isnot [System.Management.Automation.Language.NamedBlockAst]) { $at = $at.Parent }
    $first = @(Get-StatementsBefore $start | Where-Object { $_.Extent.Text -match '^\$SignatureCheck = ' })
    if ($first.Count -ne 1) { throw "$($first.Count) signature checks before the start" }
    $text = (Get-ScriptAst $officePath).Extent.Text
    $offset = (Get-ScriptAst $officePath).Extent.StartOffset
    return $text.Substring($first[0].Extent.StartOffset - $offset, $at.Extent.EndOffset - $first[0].Extent.StartOffset)
}

function Invoke-OfficeScenario {
    param([AllowNull()][object]$Signature, [switch]$FailDelete)
    $tool = Join-Path $script:TempRoot 'odt_installer.exe'
    [System.IO.File]::WriteAllText($tool, 'made-up tool')
    $text = $script:StandIns + "`r`n" + $script:BlockText + "`r`n" + @'
function Start-Process { [CmdletBinding()] param([string]$FilePath, [string]$ArgumentList, [switch]$Wait, [switch]$NoNewWindow) $global:PDSignatureRun.Started += $FilePath }
$odtExe = $global:PDSignatureScenario.Tool; $workDir = Split-Path $odtExe -Parent
'@ + "`r`n" + (Get-OfficePart) + "`r`nexit 77`r`n"
    $run = Invoke-Scenario $text @{ Signature = $Signature; FailDelete = [bool]$FailDelete; Tool = $tool }
    $run.Tool = $tool
    $run.FileLeft = Test-Path -LiteralPath $tool
    return $run
}

Add-TestCase 'O1' 'Office Deployment Tool, every row of the table: started only when valid and signed by Microsoft Corporation, else deleted and exit 1' {
    foreach ($row in (Get-TableRows 'Microsoft')) {
        $run = Invoke-OfficeScenario (New-FakeSignature ([System.Management.Automation.SignatureStatus]$row.Status) $script:Subjects[$row.Signer])
        Assert-Equal $run.Tool ($run.Checked -join '|') "$($row.Name): checked"
        if ($row.Expected -eq 'Trusted') {
            Assert-Equal 77 $run.ExitCode "$($row.Name): goes on"
            Assert-Equal $run.Tool ($run.Started -join '|') "$($row.Name): started"
            Assert-Contains $run.Text 'Signature status: Valid. Signer: CN=Microsoft Corporation' $row.Name
        } else {
            Assert-Equal 1 $run.ExitCode "$($row.Name): exit code"
            Assert-Equal 0 $run.Started.Count "$($row.Name): not started"
            Assert-True (-not $run.FileLeft) "$($row.Name): deleted"
            Assert-Contains $run.Text "[ERROR] The downloaded Office Deployment Tool is not a valid file signed by Microsoft Corporation, so it is not started. Signature status: $($row.Status)" $row.Name
        }
    }
}

Add-TestCase 'O2' 'Office Deployment Tool that cannot be checked or deleted: not started, exit 1' {
    foreach ($fake in @($null, { throw 'made-up failure' }, { throw (New-Object System.Management.Automation.CommandNotFoundException 'module could not be loaded') })) {
        $run = Invoke-OfficeScenario $fake -FailDelete
        Assert-Equal 1 $run.ExitCode "answer: $fake"
        Assert-Equal 0 $run.Started.Count "answer: $fake"
        Assert-Contains $run.Text '[WARNING] Could not delete the download at:' "answer: $fake"
    }
}

# --- Setup ---

function Invoke-SetupScenario {
    # The tool is a stand-in script here, so its file name ends in .ps1. Nothing else in the function changes.
    param([AllowNull()][object]$Signature, [switch]$NotThereYet)
    $folder = Join-Path $script:TempRoot 'setup'
    $source = Join-Path $folder 'source.ps1'
    if (-not (Test-Path -LiteralPath $folder)) {
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
        [System.IO.File]::WriteAllText($source, "'x'")
    }
    $tool = Join-Path $folder 'IntuneWinAppUtil.ps1'
    $toolText = 'param($c, $s, $o, [switch]$q) $global:PDSignatureRun.Started += $PSCommandPath; [System.IO.File]::WriteAllText((Join-Path $o "source.intunewin"), "x")'
    if ($NotThereYet) { [System.IO.File]::Delete($tool) } elseif (-not (Test-Path -LiteralPath $tool)) { [System.IO.File]::WriteAllText($tool, $toolText) }
    $functionText = Get-FunctionText $setupPath 'Make-InTuneWin'
    $line = 'Join-Path $IntuneToolsDir "IntuneWinAppUtil.exe"'
    if ([regex]::Matches($functionText, [regex]::Escape($line)).Count -ne 1) { throw 'the tool path is no longer set the way this test expects' }
    $functionText = $functionText.Replace($line, 'Join-Path $IntuneToolsDir "IntuneWinAppUtil.ps1"')
    $text = $script:StandIns + "`r`n" + $script:BlockText + "`r`n" + $functionText + "`r`n" + @'
function Invoke-WebRequest { [CmdletBinding()] param($Uri, $OutFile) $global:PDSignatureRun.Downloaded = "$Uri"; [System.IO.File]::WriteAllText($OutFile, $global:PDSignatureScenario.ToolText) }
$Global:intunewinpath = 'from an earlier package'
Make-InTuneWin -SourceFile $global:PDSignatureScenario.Source -IntuneToolsDir $global:PDSignatureScenario.Folder -TempRoot "$($global:PDSignatureScenario.Folder)\in" -OutputFolder "$($global:PDSignatureScenario.Folder)\out"
$global:PDSignatureRun.WentOn = $true
'@
    $run = Invoke-Scenario $text @{ Signature = $Signature; Source = $source; Folder = $folder; ToolText = $toolText }
    $run.Tool = $tool
    $run.PackagePath = $Global:intunewinpath
    if ($run.Started.Count -gt 0) { [System.IO.File]::Delete((Join-Path $folder 'out\source.intunewin')) }
    Remove-Variable -Name intunewinpath, intunewin -Scope Global -ErrorAction SilentlyContinue
    return $run
}

Add-TestCase 'S1' 'IntuneWinAppUtil, every row of the table, for a file that was already there: started only when valid and signed by Microsoft Corporation, never deleted' {
    foreach ($row in (Get-TableRows 'Microsoft')) {
        $run = Invoke-SetupScenario (New-FakeSignature ([System.Management.Automation.SignatureStatus]$row.Status) $script:Subjects[$row.Signer])
        Assert-Equal $run.Tool ($run.Checked -join '|') "$($row.Name): checked"
        Assert-True ($null -eq $run.Downloaded) "$($row.Name): not downloaded again"
        Assert-True (Test-Path -LiteralPath $run.Tool) "$($row.Name): file kept"
        if ($row.Expected -eq 'Trusted') {
            Assert-True ($null -eq $run.Error) "$($row.Name): $($run.Error)"
            Assert-Equal $run.Tool ($run.Started -join '|') "$($row.Name): started"
            Assert-True ($run.PackagePath -like '*\source.intunewin') "$($row.Name): package $($run.PackagePath)"
        } else {
            Assert-Equal 0 $run.Started.Count "$($row.Name): not started"
            Assert-Contains $run.Error 'Intune package creation failed' "$($row.Name): stops"
            Assert-True (-not $run.WentOn) "$($row.Name): the caller does not go on"
            Assert-Contains $run.Text "[ERROR] File: $($run.Tool)" "$($row.Name): path"
            Assert-Contains $run.Text "[ERROR] Signature status: $($row.Status). Signer: " "$($row.Name): status and signer"
            Assert-Contains $run.Text 'Delete or move that file, then run this again' "$($row.Name): what to do"
        }
    }
}

Add-TestCase 'S2' 'IntuneWinAppUtil that was just downloaded, or that cannot be checked: same rule' {
    $run = Invoke-SetupScenario (New-FakeSignature 'UnknownError' $null) -NotThereYet
    Assert-Contains $run.Downloaded 'IntuneWinAppUtil.exe' 'downloaded'
    Assert-Equal 0 $run.Started.Count 'download: not started'
    Assert-Contains $run.Error 'Intune package creation failed' 'download: stops'
    $run = Invoke-SetupScenario (New-FakeSignature 'Valid' $script:Subjects.Microsoft) -NotThereYet
    Assert-Equal $run.Tool ($run.Started -join '|') 'good download: started'
    foreach ($fake in @($null, { throw 'made-up failure' }, { throw (New-Object System.Management.Automation.CommandNotFoundException 'module could not be loaded') })) {
        $run = Invoke-SetupScenario $fake
        Assert-Equal 0 $run.Started.Count "answer: $fake"
        Assert-Contains $run.Error 'Intune package creation failed' "answer: $fake"
    }
}

Add-TestCase 'S3' 'Every caller of Make-InTuneWin stops when it fails: no "try" around it, or one whose "catch" ends in "return"' {
    $calls = @((Get-ScriptAst $setupPath).FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Make-InTuneWin' }, $true))
    Assert-True ($calls.Count -ge 4) "$($calls.Count) callers found"
    foreach ($call in $calls) {
        for ($at = $call; $at.Parent; $at = $at.Parent) {
            if ($at.Parent -isnot [System.Management.Automation.Language.TryStatementAst] -or $at.Parent.Body -ne $at) { continue }
            foreach ($clause in $at.Parent.CatchClauses) {
                $last = @($clause.Body.Statements)[-1]
                Assert-True ($last -is [System.Management.Automation.Language.ReturnStatementAst] -or $last -is [System.Management.Automation.Language.ThrowStatementAst] -or $last -is [System.Management.Automation.Language.ExitStatementAst]) "line $($call.Extent.StartLineNumber): the catch at line $($clause.Extent.StartLineNumber) stops"
            }
        }
    }
}

# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

$total = [System.Diagnostics.Stopwatch]::StartNew()
foreach ($case in $script:Cases) {
    try {
        & $case.Body | Out-Null
        $script:Passed++
        Write-Host ("PASS  {0,-4} {1}" -f $case.Id, $case.Name) -ForegroundColor DarkGreen
    } catch {
        if ($_.Exception.Message -like 'SKIP: *') {
            $script:Skipped += $case.Id
            Write-Host ("SKIP  {0,-4} {1} ({2})" -f $case.Id, $case.Name, $_.Exception.Message.Substring(6)) -ForegroundColor Yellow
            continue
        }
        $script:Failures += @{ Id = $case.Id; Name = $case.Name; Reason = $_.Exception.Message; Site = $_.InvocationInfo.PositionMessage }
        Write-Host ("FAIL  {0,-4} {1}" -f $case.Id, $case.Name) -ForegroundColor Red
        Write-Host ("      {0}" -f $_.Exception.Message) -ForegroundColor Yellow
    }
}

Remove-Variable -Name PDSignatureRun, PDSignatureScenario -Scope Global -ErrorAction SilentlyContinue

if (-not $KeepTemp) {
    try { Remove-Item -LiteralPath $script:TempRoot -Recurse -Force -ErrorAction SilentlyContinue } catch { }
} else {
    Write-Host "Temp kept at $script:TempRoot"
}

Write-Host ""
Write-Host "================================================================"
Write-Host (" Engine  : PowerShell {0}" -f $PSVersionTable.PSVersion)
Write-Host (" Passed  : {0} / {1}  ({2:N0} s)" -f $script:Passed, $script:Cases.Count, $total.Elapsed.TotalSeconds)
Write-Host (" Skipped : {0} {1}" -f $script:Skipped.Count, ($script:Skipped -join ', '))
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
