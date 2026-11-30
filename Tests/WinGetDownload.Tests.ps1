<#

.SYNOPSIS
    Offline behavioural tests for the time-limited App Installer bundle download used by Install-WinGet
    Method 1 (aka.ms/getwinget). The helper Save-PDDownloadWithDeadline and Function Install-WinGet exist
    as deliberate copies in Installers\Install-WinGet.ps1 and Templates\Detection-Script-Application_TEMPLATE.ps1;
    both copies are tested.

.DESCRIPTION
    Same dependency-free harness as Tests\GitRunnerGitInstall.Tests.ps1.

    Each helper copy is loaded from its file through the AST and run against a small HTTP server on
    127.0.0.1 started by this file. Method 1 is run with Save-PDDownloadWithDeadline replaced by a
    stand-in and with every Add-AppxProvisionedPackage call in its text renamed to a recording stand-in
    before it is loaded, so the real cmdlet can never run. Nothing here installs or removes WinGet or
    App Installer, or reaches the internet.

        powershell -NoProfile -ExecutionPolicy Bypass -File Tests\WinGetDownload.Tests.ps1
        pwsh       -NoProfile -ExecutionPolicy Bypass -File Tests\WinGetDownload.Tests.ps1

    Exit code 0 = every case passed.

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

function Assert-Like {
    param([string]$Pattern, [object]$Actual, [string]$Message)
    if (([string]$Actual) -notlike $Pattern) { throw "Expected '$Pattern' to match '$Actual'. $Message" }
}

function Assert-NotLike {
    param([string]$Pattern, [object]$Actual, [string]$Message)
    if (([string]$Actual) -like $Pattern) { throw "Expected '$Pattern' NOT to match '$Actual'. $Message" }
}

# ---------------------------------------------------------------------------
# Code under test
# ---------------------------------------------------------------------------

$repoRoot = Split-Path $PSScriptRoot -Parent
$script:Copies = [ordered]@{
    'Installers' = @{ Path = (Join-Path $repoRoot 'Installers\Install-WinGet.ps1');                       Other = 'Templates\Detection-Script-Application_TEMPLATE.ps1'; Fn = 'Save-PDTestDownload-Installers' }
    'Detection'  = @{ Path = (Join-Path $repoRoot 'Templates\Detection-Script-Application_TEMPLATE.ps1'); Other = 'Installers\Install-WinGet.ps1';                       Fn = 'Save-PDTestDownload-Detection' }
}

foreach ($copy in $script:Copies.Values) {
    if (-not (Test-Path -LiteralPath $copy.Path)) { Write-Host "FATAL: $($copy.Path) not found"; exit 2 }
}

function Get-FunctionAst {
    param([string]$Path, [string]$Name)
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$parseErrors)
    $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }, $true)
    if (-not $fn) { throw "Function $Name not found in $Path" }
    return $fn
}

# Load each helper copy under its own name, so both copies are exercised
foreach ($copy in $script:Copies.Values) {
    $copy.HelperText = (Get-FunctionAst -Path $copy.Path -Name 'Save-PDDownloadWithDeadline').Extent.Text
    $renamed = $copy.HelperText -replace '^function Save-PDDownloadWithDeadline', ('function ' + $copy.Fn)
    . ([scriptblock]::Create($renamed))
}

$script:TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('PowerDeploy-WinGetDownloadTests-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $script:TempRoot -Force | Out-Null

Write-Host "================================================================"
Write-Host " WinGetDownload tests"
Write-Host " Engine : PowerShell $($PSVersionTable.PSVersion)"
Write-Host " Temp   : $script:TempRoot"
Write-Host "================================================================"
Write-Host ""

# ---------------------------------------------------------------------------
# Local HTTP server (127.0.0.1, random port). Each connection is served on its own runspace.
#   /ok/<bytes>   body of that many bytes (a fixed 81920-byte block repeated), with Content-Length
#   /redirect     302 -> /ok/5000          /redirect2  302 -> /redirect (two hops, like aka.ms)
#   /slow         headers at once (Content-Length), body trickles for minutes
#   /noheaders    reads the request, then sends nothing
#   /silent       headers and one block, then silence
#   /short        Content-Length 100000, sends 50000 bytes, then closes
#   anything else 404
# ---------------------------------------------------------------------------

$script:Block = New-Object byte[] 81920
for ($i = 0; $i -lt $script:Block.Length; $i++) { $script:Block[$i] = [byte]($i % 251) }

$handlerText = @'
param($client, $block, $baseUrl)
function Wait-ForClientGone {
    param([int]$MaxSeconds)
    for ($i = 0; $i -lt ($MaxSeconds * 2); $i++) {
        if ($client.Client.Poll(0, [System.Net.Sockets.SelectMode]::SelectRead) -and $client.Client.Available -eq 0) { return }
        Start-Sleep -Milliseconds 500
    }
}
try {
    $stream = $client.GetStream()
    $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::ASCII, $false, 1024, $true)
    $requestLine = $reader.ReadLine()
    while ($true) { $line = $reader.ReadLine(); if ($null -eq $line -or $line -eq '') { break } }
    $requestPath = ($requestLine -split ' ')[1]

    function Send-Ascii { param([string]$Text) $b = [System.Text.Encoding]::ASCII.GetBytes($Text); $stream.Write($b, 0, $b.Length); $stream.Flush() }
    function Send-Body {
        param([long]$Length)
        $left = $Length
        while ($left -gt 0) {
            $n = [int][Math]::Min($left, $block.Length)
            $stream.Write($block, 0, $n)
            $left -= $n
        }
        $stream.Flush()
    }
    function Send-Redirect { param([string]$To) Send-Ascii "HTTP/1.1 302 Found`r`nLocation: $baseUrl$To`r`nContent-Length: 0`r`nConnection: close`r`n`r`n" }

    if ($requestPath -match '^/ok/([0-9]+)$') {
        $length = [long]$Matches[1]
        Send-Ascii "HTTP/1.1 200 OK`r`nContent-Type: application/octet-stream`r`nContent-Length: $length`r`nConnection: close`r`n`r`n"
        Send-Body $length
    } else {
        switch ($requestPath) {
            '/redirect'  { Send-Redirect '/ok/5000' }
            '/redirect2' { Send-Redirect '/redirect' }
            '/slow' {
                Send-Ascii "HTTP/1.1 200 OK`r`nContent-Type: application/octet-stream`r`nContent-Length: 50000000`r`nConnection: close`r`n`r`n"
                for ($i = 0; $i -lt 480; $i++) { $stream.Write($block, 0, 1000); $stream.Flush(); Start-Sleep -Milliseconds 500 }
            }
            '/noheaders' { Wait-ForClientGone -MaxSeconds 120 }
            '/silent' {
                Send-Ascii "HTTP/1.1 200 OK`r`nContent-Type: application/octet-stream`r`nContent-Length: 50000000`r`nConnection: close`r`n`r`n"
                $stream.Write($block, 0, $block.Length); $stream.Flush()
                Wait-ForClientGone -MaxSeconds 120
            }
            '/short' {
                Send-Ascii "HTTP/1.1 200 OK`r`nContent-Type: application/octet-stream`r`nContent-Length: 100000`r`nConnection: close`r`n`r`n"
                Send-Body 50000
            }
            default {
                Send-Ascii "HTTP/1.1 404 Not Found`r`nContent-Type: text/plain`r`nContent-Length: 9`r`nConnection: close`r`n`r`nnot found"
            }
        }
    }
} catch {
    # Client went away (timed out)
} finally {
    $client.Close()
}
'@

$script:Listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
$script:Listener.Start()
$script:BaseUrl = 'http://127.0.0.1:{0}' -f $script:Listener.LocalEndpoint.Port
$script:Pool = [runspacefactory]::CreateRunspacePool(1, 16)
$script:Pool.Open()

$script:ServerPs = [powershell]::Create()
[void]$script:ServerPs.AddScript({
    param($listener, $pool, $handlerText, $block, $baseUrl)
    while ($true) {
        $client = $null
        try { $client = $listener.AcceptTcpClient() } catch { break }
        $p = [powershell]::Create()
        $p.RunspacePool = $pool
        [void]$p.AddScript($handlerText).AddArgument($client).AddArgument($block).AddArgument($baseUrl)
        [void]$p.BeginInvoke()
    }
}).AddArgument($script:Listener).AddArgument($script:Pool).AddArgument($handlerText).AddArgument($script:Block).AddArgument($script:BaseUrl)
$script:ServerHandle = $script:ServerPs.BeginInvoke()

# ---------------------------------------------------------------------------
# Helpers for the cases
# ---------------------------------------------------------------------------

function New-OutFile { return (Join-Path $script:TempRoot ([guid]::NewGuid().ToString('N') + '.msixbundle')) }

# SHA256 of $Length bytes of the server's repeated block
function Get-ExpectedHash {
    param([long]$Length)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $left = $Length
        while ($left -gt 0) {
            $n = [int][Math]::Min($left, $script:Block.Length)
            [void]$sha.TransformBlock($script:Block, 0, $n, $null, 0)
            $left -= $n
        }
        [void]$sha.TransformFinalBlock((New-Object byte[] 0), 0, 0)
        return [BitConverter]::ToString($sha.Hash)
    } finally { $sha.Dispose() }
}

function Get-FileHashText {
    param([string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = [System.IO.File]::OpenRead($Path)
    try { return [BitConverter]::ToString($sha.ComputeHash($fs)) } finally { $fs.Dispose(); $sha.Dispose() }
}

# Runs one helper copy; returns the caught error (or $null) and the elapsed seconds
function Invoke-Copy {
    param([string]$Fn, [string]$Url, [string]$OutFile, [int]$TimeoutSec)
    $caught = $null
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try { & $Fn -Url $Url -OutFile $OutFile -TimeoutSec $TimeoutSec } catch { $caught = $_ }
    $sw.Stop()
    return [pscustomobject]@{ Error = $caught; ElapsedSec = $sw.Elapsed.TotalSeconds }
}

function Get-InnermostException {
    param($ErrorRecord)
    $e = $ErrorRecord.Exception
    while ($e.InnerException) { $e = $e.InnerException }
    return $e
}

function Assert-TimedOut {
    param($Result, [string]$OutFile, [double]$MinSec, [double]$MaxSec, [string]$Context)
    Assert-True ($null -ne $Result.Error) "threw ($Context)"
    $inner = Get-InnermostException $Result.Error
    Assert-True ($inner -is [System.TimeoutException]) ("TimeoutException ($Context), got " + $inner.GetType().FullName + ': ' + $inner.Message)
    Assert-True ($Result.ElapsedSec -ge $MinSec -and $Result.ElapsedSec -lt $MaxSec) ("stopped between {0} and {1} s ({2}), took {3:N1} s" -f $MinSec, $MaxSec, $Context, $Result.ElapsedSec)
    Assert-True (-not (Test-Path -LiteralPath $OutFile)) "partial file deleted ($Context)"
}

# ---------------------------------------------------------------------------
# Cases: the two copies and the production setting
# ---------------------------------------------------------------------------

Add-TestCase 'M01' 'Save-PDDownloadWithDeadline is identical in both files' {
    $a = $script:Copies['Installers'].HelperText
    $b = $script:Copies['Detection'].HelperText
    Assert-True ($a -ceq $b) 'helper text differs between the two files'
}

Add-TestCase 'M02' 'Install-WinGet Method 1 is identical in both files' {
    $name = 'Install-WinGet-1-Offline-installer--Add-AppxProvisionedPackage-Online'
    $a = (Get-FunctionAst -Path $script:Copies['Installers'].Path -Name $name).Extent.Text
    $b = (Get-FunctionAst -Path $script:Copies['Detection'].Path -Name $name).Extent.Text
    Assert-True ($a -ceq $b) 'Method 1 differs between the two files'
}

Add-TestCase 'M03' 'Function Install-WinGet and the helper carry the mirror tag naming the other file, in both files' {
    foreach ($key in $script:Copies.Keys) {
        $copy = $script:Copies[$key]
        $lines = [System.IO.File]::ReadAllLines($copy.Path)
        $tag1 = "# MIRRORED CODE: also in $($copy.Other) (Function Install-WinGet, Save-PDDownloadWithDeadline). Kept as a copy"
        $tag2 = '# so standalone Intune detection scripts can run without the repo. Change both together.'
        foreach ($decl in @('Function Install-WinGet {', 'function Save-PDDownloadWithDeadline {')) {
            $at = [array]::IndexOf($lines, $decl)
            Assert-True ($at -ge 2) "$key : '$decl' found"
            Assert-Equal $tag1 $lines[$at - 2] "$key : tag line 1 above '$decl'"
            Assert-Equal $tag2 $lines[$at - 1] "$key : tag line 2 above '$decl'"
        }
    }
}

Add-TestCase 'M04' 'Production $WinGetBundleDownloadTimeoutSec is 1800 in both files' {
    foreach ($key in $script:Copies.Keys) {
        $text = [System.IO.File]::ReadAllText($script:Copies[$key].Path)
        Assert-Equal 1 ([regex]::Matches($text, '(?m)^\$WinGetBundleDownloadTimeoutSec = ').Count) "$key : one setting"
        Assert-True ($text -match '(?m)^\$WinGetBundleDownloadTimeoutSec = 1800\r?$') "$key : 1800"
    }
}

Add-TestCase 'M05' 'Method 1 uses the helper with the setting, no Invoke-WebRequest, no leftover junk lines, provisioning line unchanged' {
    foreach ($key in $script:Copies.Keys) {
        $text = (Get-FunctionAst -Path $script:Copies[$key].Path -Name 'Install-WinGet-1-Offline-installer--Add-AppxProvisionedPackage-Online').Extent.Text
        Assert-NotLike '*Invoke-WebRequest*' $text "$key : no Invoke-WebRequest"
        Assert-Like '*Save-PDDownloadWithDeadline -Url $url -OutFile $bundle -TimeoutSec $WinGetBundleDownloadTimeoutSec*' $text "$key : helper call"
        Assert-Like '*$url = "https://aka.ms/getwinget"*' $text "$key : aka.ms URL"
        Assert-Like '*Add-AppxProvisionedPackage -Online -PackagePath $bundle -SkipLicense | Out-Null*' $text "$key : provisioning line"
        Assert-True ($text -notmatch '(?m)^\s*\$Temp\s*$') "$key : no bare `$Temp line"
        Assert-NotLike '*requesty*' $text "$key : no 'Invoking web requesty'"
        Assert-NotLike '*Attempting to do this*' $text "$key : no 'Attempting to do this'"
    }
}

# ---------------------------------------------------------------------------
# Cases: Method 1 behaviour with stand-ins (both copies)
# ---------------------------------------------------------------------------

function Invoke-Method1 {
    param([string]$Path, [string]$DownloadMode, [int]$LimitSec)

    $methodText = (Get-FunctionAst -Path $Path -Name 'Install-WinGet-1-Offline-installer--Add-AppxProvisionedPackage-Online').Extent.Text
    # The real cmdlet can never run: every call in the method text is renamed to the stand-in
    $methodText = $methodText.Replace('Add-AppxProvisionedPackage -Online', 'Invoke-PDTestStubProvision -Online')
    Assert-NotLike '*Add-AppxProvisionedPackage -*' $methodText 'no real provisioning call left'

    $state = @{ Log = New-Object System.Collections.ArrayList; Download = $null; Provision = $null }
    $sb = {
        param($methodText, $state, $workDir, $downloadMode, $limitSec)
        $WorkingDirectory = $workDir
        $WinGetBundleDownloadTimeoutSec = $limitSec
        function Write-Log { param([string]$Message, [string]$Level = 'INFO') [void]$state.Log.Add("[$Level] $Message") }
        function Save-PDDownloadWithDeadline {
            param([string]$Url, [string]$OutFile, [int]$TimeoutSec)
            $state.Download = @{ Url = $Url; OutFile = $OutFile; TimeoutSec = $TimeoutSec }
            if ($downloadMode -eq 'Fail') { throw (New-Object System.TimeoutException 'Download did not finish within 1234s') }
            [System.IO.File]::WriteAllText($OutFile, 'bundle')
        }
        function Invoke-PDTestStubProvision {
            param([switch]$Online, [string]$PackagePath, [switch]$SkipLicense)
            $state.Provision = @{ Online = [bool]$Online; PackagePath = $PackagePath; SkipLicense = [bool]$SkipLicense }
        }
        . ([scriptblock]::Create($methodText))
        $caught = $null
        $output = @()
        try { $output = @(Install-WinGet-1-Offline-installer--Add-AppxProvisionedPackage-Online) } catch { $caught = $_ }
        return @{ Error = $caught; Output = $output }
    }
    $workDir = Join-Path $script:TempRoot ([guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $workDir -Force | Out-Null
    $r = & $sb $methodText $state $workDir $DownloadMode $LimitSec
    return [pscustomobject]@{ Error = $r.Error; Output = $r.Output; Log = ($state.Log -join "`n"); Download = $state.Download; Provision = $state.Provision; WorkDir = $workDir }
}

Add-TestCase 'B01' 'Method 1, download succeeds: aka.ms URL and the setting are passed, bundle is provisioned, no stray output' {
    foreach ($key in $script:Copies.Keys) {
        $r = Invoke-Method1 -Path $script:Copies[$key].Path -DownloadMode 'Ok' -LimitSec 1234
        Assert-True ($null -eq $r.Error) "$key : no error ($($r.Error))"
        Assert-Equal 'https://aka.ms/getwinget' $r.Download.Url "$key : URL"
        Assert-Equal 1234 $r.Download.TimeoutSec "$key : limit comes from the setting"
        Assert-Equal (Join-Path $r.WorkDir 'Temp\AppInstaller\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.msixbundle') $r.Download.OutFile "$key : bundle path"
        Assert-True ($r.Provision.Online -and $r.Provision.SkipLicense -and $r.Provision.PackagePath -eq $r.Download.OutFile) "$key : provisioned the bundle"
        Assert-Like '*Downloading the App Installer bundle from https://aka.ms/getwinget to * (time limit: 1234s)...*' $r.Log "$key : start logged"
        Assert-Like '*SUCCESS] Downloaded the App Installer bundle.*' $r.Log "$key : success logged"
        Assert-Equal 0 @($r.Output | Where-Object { $_ -is [string] }).Count "$key : no stray string output"
    }
}

Add-TestCase 'B02' 'Method 1, download fails: failure logged with the innermost exception, method throws, nothing provisioned' {
    foreach ($key in $script:Copies.Keys) {
        $r = Invoke-Method1 -Path $script:Copies[$key].Path -DownloadMode 'Fail' -LimitSec 1234
        Assert-True ($null -ne $r.Error) "$key : method threw"
        Assert-Like '*Download did not finish within 1234s*' $r.Error.Exception.Message "$key : error passed on"
        Assert-Like '*WARNING] App Installer bundle download failed (System.TimeoutException: Download did not finish within 1234s)*' $r.Log "$key : failure logged"
        Assert-Like '*ERROR] Provisioning failed:*' $r.Log "$key : method failure logged"
        Assert-True ($null -eq $r.Provision) "$key : nothing provisioned"
    }
}

# ---------------------------------------------------------------------------
# Cases: Save-PDDownloadWithDeadline against the local server (both copies)
# ---------------------------------------------------------------------------

Add-TestCase 'D01' 'Success: file written with the exact content' {
    foreach ($copy in $script:Copies.Values) {
        $out = New-OutFile
        $r = Invoke-Copy -Fn $copy.Fn -Url "$script:BaseUrl/ok/200000" -OutFile $out -TimeoutSec 20
        Assert-True ($null -eq $r.Error) "$($copy.Fn) : no error ($($r.Error))"
        Assert-Equal (Get-ExpectedHash 200000) (Get-FileHashText $out) "$($copy.Fn) : content"
    }
}

Add-TestCase 'D02' 'Success through two redirects (as aka.ms does)' {
    foreach ($copy in $script:Copies.Values) {
        $out = New-OutFile
        $r = Invoke-Copy -Fn $copy.Fn -Url "$script:BaseUrl/redirect2" -OutFile $out -TimeoutSec 20
        Assert-True ($null -eq $r.Error) "$($copy.Fn) : no error ($($r.Error))"
        Assert-Equal 5000 (Get-Item -LiteralPath $out).Length "$($copy.Fn) : length"
        Assert-Equal (Get-ExpectedHash 5000) (Get-FileHashText $out) "$($copy.Fn) : content"
    }
}

Add-TestCase 'D03' 'HTTP 404: throws, no file left (an older file at the path is removed too)' {
    foreach ($copy in $script:Copies.Values) {
        $out = New-OutFile
        [System.IO.File]::WriteAllText($out, 'older bundle')
        $r = Invoke-Copy -Fn $copy.Fn -Url "$script:BaseUrl/missing" -OutFile $out -TimeoutSec 20
        Assert-True ($null -ne $r.Error) "$($copy.Fn) : threw"
        Assert-Like '*HTTP 404*' (Get-InnermostException $r.Error).Message "$($copy.Fn) : message"
        Assert-True (-not (Test-Path -LiteralPath $out)) "$($copy.Fn) : no file"
    }
}

Add-TestCase 'D04' 'Body ends before Content-Length: throws, partial file deleted' {
    foreach ($copy in $script:Copies.Values) {
        $out = New-OutFile
        $r = Invoke-Copy -Fn $copy.Fn -Url "$script:BaseUrl/short" -OutFile $out -TimeoutSec 20
        Assert-True ($null -ne $r.Error) "$($copy.Fn) : threw"
        Assert-True (-not (Test-Path -LiteralPath $out)) "$($copy.Fn) : no file"
    }
}

Add-TestCase 'D05' 'Body that trickles: stops near a 3 s limit, partial file deleted' {
    foreach ($copy in $script:Copies.Values) {
        $out = New-OutFile
        $r = Invoke-Copy -Fn $copy.Fn -Url "$script:BaseUrl/slow" -OutFile $out -TimeoutSec 3
        Assert-TimedOut $r $out 2.5 10 $copy.Fn
    }
}

Add-TestCase 'D06' 'Headers never sent: stops near a 3 s limit' {
    foreach ($copy in $script:Copies.Values) {
        $out = New-OutFile
        $r = Invoke-Copy -Fn $copy.Fn -Url "$script:BaseUrl/noheaders" -OutFile $out -TimeoutSec 3
        Assert-TimedOut $r $out 2.5 10 $copy.Fn
    }
}

Add-TestCase 'D07' 'One block then silence: stops near a 3 s limit, partial file deleted' {
    foreach ($copy in $script:Copies.Values) {
        $out = New-OutFile
        $r = Invoke-Copy -Fn $copy.Fn -Url "$script:BaseUrl/silent" -OutFile $out -TimeoutSec 3
        Assert-TimedOut $r $out 2.5 10 $copy.Fn
    }
}

Add-TestCase 'D08' '20 MB body streams to disk with the exact content' {
    $size = 20MB
    $expected = Get-ExpectedHash $size
    foreach ($copy in $script:Copies.Values) {
        $out = New-OutFile
        $r = Invoke-Copy -Fn $copy.Fn -Url "$script:BaseUrl/ok/$size" -OutFile $out -TimeoutSec 60
        Assert-True ($null -eq $r.Error) "$($copy.Fn) : no error ($($r.Error))"
        Assert-Equal ([long]$size) (Get-Item -LiteralPath $out).Length "$($copy.Fn) : length"
        Assert-Equal $expected (Get-FileHashText $out) "$($copy.Fn) : content"
        Remove-Item -LiteralPath $out -Force
    }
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
            $script:Failures += @{ Id = $case.Id; Name = $case.Name; Reason = $_.Exception.Message; Site = $_.InvocationInfo.PositionMessage }
            Write-Host ("FAIL  {0,-6} {1}" -f $case.Id, $case.Name) -ForegroundColor Red
            Write-Host ("      {0}" -f $_.Exception.Message) -ForegroundColor Yellow
        }
    }
} finally {
    try { $script:Listener.Stop() } catch { }
    try { $script:ServerPs.Stop(); $script:ServerPs.Dispose() } catch { }
    try { $script:Pool.Close(); $script:Pool.Dispose() } catch { }
}

if (-not $KeepTemp) {
    try { Remove-Item -LiteralPath $script:TempRoot -Recurse -Force -ErrorAction SilentlyContinue } catch { }
} else {
    Write-Host "Temp kept at $script:TempRoot"
}

Write-Host ""
Write-Host "================================================================"
Write-Host (" Engine  : PowerShell {0}" -f $PSVersionTable.PSVersion)
Write-Host (" Passed  : {0} / {1}" -f $script:Passed, $script:Cases.Count)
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
