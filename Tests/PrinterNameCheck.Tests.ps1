<#

.SYNOPSIS
    Tests for the printer name check in Other_Tools\Convert-PrinterCSV-ToJSON.ps1: names that
    PowerShell would read as code are skipped and listed, everything else is converted.

.DESCRIPTION
    Same dependency-free harness as Tests\PrinterDriverHelpers.Tests.ps1.
    The check itself is lifted out of the converter and called directly. The converter is also run
    as a child process on small sheets, reading and writing only in a temp folder that is removed at
    the end. No network call is made and no printer or driver is touched.

        powershell -NoProfile -ExecutionPolicy Bypass -File Tests\PrinterNameCheck.Tests.ps1
        pwsh       -NoProfile -ExecutionPolicy Bypass -File Tests\PrinterNameCheck.Tests.ps1

    Exit code 0 = every case passed.

#>

[CmdletBinding()]
param(
    [switch]$KeepTemp,
    # Another copy of the converter to test (PrinterDriver_Helpers.ps1 must be next to it).
    [string]$ConverterPath
)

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

# ---------------------------------------------------------------------------
# Paths and fixtures
# ---------------------------------------------------------------------------

$repoRoot = Split-Path $PSScriptRoot -Parent
if (-not $ConverterPath) { $ConverterPath = Join-Path $repoRoot 'Other_Tools\Convert-PrinterCSV-ToJSON.ps1' }
if (-not (Test-Path -LiteralPath $ConverterPath)) { Write-Host "FATAL: $ConverterPath not found"; exit 2 }

$script:TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('PowerDeploy-PrinterNameTests-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $script:TempRoot -Force | Out-Null

Write-Host "================================================================"
Write-Host " PrinterNameCheck tests"
Write-Host " Engine   : PowerShell $($PSVersionTable.PSVersion)"
Write-Host " Temp     : $script:TempRoot"
Write-Host "================================================================"
Write-Host ""

# The check, lifted out of the converter so that nothing else in it runs.
$converterAst = [Management.Automation.Language.Parser]::ParseFile($ConverterPath, [ref]$null, [ref]$null)
$checkAst = $converterAst.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-UnsafePrinterNameReason' }, $true)
if ($checkAst) { . ([scriptblock]::Create($checkAst.Extent.Text)) }

function Get-Reasons { param([string]$Name) return (@(Get-UnsafePrinterNameReason -Name $Name) -join '; ') }

# True when a device would receive exactly this name from: -PrinterName "<name>"
# Parsed only, never run.
function Test-ArrivesUnchanged {
    param([string]$Name)
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput(('X -PrinterName "' + $Name + '"'), [ref]$null, [ref]$errors)
    if (@($errors).Count -or $ast.EndBlock.Statements.Count -ne 1) { return $false }
    $elements = @($ast.EndBlock.Statements[0].PipelineElements)
    if ($elements.Count -ne 1 -or $elements[0].CommandElements.Count -ne 3) { return $false }
    $value = $elements[0].CommandElements[2]
    return ($value -is [Management.Automation.Language.StringConstantExpressionAst] -and $value.Value -ceq $Name)
}

$script:Tick       = [string][char]0x60
$script:LeftQuote  = [string][char]0x201C
$script:RightQuote = [string][char]0x201D
$script:LowQuote   = [string][char]0x201E

$script:OrdinaryNames = @(
    'Library Front Desk'
    "Principal's Office"
    'Room 12 (Color)'
    'Health & Safety'
    'PRN01$'
    'Cost $ Center'
    'A, B; C | D % E + F #1 @ 50% {x} [y] <z> \\srv\q'
    ('Caf' + [char]0x00E9 + ' ' + [char]0x00D1 + 'and' + [char]0x00FA)
    ('Office ' + [char]0x2018 + 'A' + [char]0x2019 + ' ' + [char]0x2013 + ' East')
    ([string][char]0x56FE + [char]0x4E66 + [char]0x9986)
    ([char]::ConvertFromUtf32(0x1F5A8) + ' Lobby')
)

function New-Row {
    param([string]$Name, [string]$Preset = 'DRV-A', [string]$Inf = 'a.inf', [string]$Driver = 'HP Driver A', [string]$Include = 'Y', [string]$Asset = '')
    return [PSCustomObject]@{ Include = $Include; PrinterName = $Name; PrinterIP = '10.0.0.1'; PortName = '010.000.000.001'; PresetDriver = $Preset; DriverName = $Driver; INFFile = $Inf; Model = 'M1'; Asset = $Asset }
}

$script:Sheets = [ordered]@{
    # Row 1 is the header, so the first printer is row 2.
    Some = @(
        (New-Row 'Evil $(Get-Date)' -Inf 'other.inf')                                             # 2: would split DRV-A in two
        (New-Row 'Library Front Desk')                                                            # 3
        (New-Row ('Tick' + $script:Tick + 'Name') -Preset 'DRV-ORPHAN' -Driver 'HP Orphan')       # 4: only printer of its driver
        (New-Row 'Not ticked $(x)' -Include 'N')                                                  # 5
        (New-Row 'PRN01$')                                                                        # 6
        (New-Row 'Say "hi"' -Asset 'only-here')                                                   # 7: only value of its column
        (New-Row "Principal's Office" -Preset 'DRV-B' -Inf 'b.inf' -Driver 'HP Driver B')         # 8
        (New-Row 'Repeat driver' -Preset 'DRV-B' -Inf 'b.inf' -Driver 'HP Driver B2')             # 9: a driver conflict, reported by row
    )
    All = @(
        (New-Row 'Evil $(Get-Date)')
        (New-Row 'Evil $name')
        (New-Row ('Quote' + $script:RightQuote + 'Name'))
    )
    NoneTicked = @((New-Row 'Evil $(Get-Date)' -Include 'N'), (New-Row 'Fine' -Include 'N'))
    Ordinary   = @($script:OrdinaryNames | ForEach-Object { New-Row $_ })
}

# The converter runs once per sheet, all four at the same time.
$script:Runs = @{}
$engine = (Get-Process -Id $PID).Path
foreach ($name in $script:Sheets.Keys) {
    $run = @{
        Csv  = Join-Path $script:TempRoot "$name.csv"
        Json = Join-Path $script:TempRoot "$name.json"
        Out  = Join-Path $script:TempRoot "$name.out.txt"
        Err  = Join-Path $script:TempRoot "$name.err.txt"
    }
    $script:Sheets[$name] | Export-Csv -LiteralPath $run.Csv -NoTypeInformation -Encoding UTF8
    $arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$ConverterPath`" -CsvPath `"$($run.Csv)`" -OutputPath `"$($run.Json)`" -NoNextSteps"
    $run.Process = Start-Process -FilePath $engine -ArgumentList $arguments -RedirectStandardOutput $run.Out -RedirectStandardError $run.Err -PassThru -WindowStyle Hidden
    $null = $run.Process.Handle   # without this, Windows PowerShell loses the exit code
    $script:Runs[$name] = $run
}
foreach ($name in $script:Sheets.Keys) {
    $run = $script:Runs[$name]
    if (-not $run.Process.WaitForExit(60000)) { $run.Process.Kill(); $run.Text = 'TIMED OUT'; $run.ExitCode = -1; continue }
    $run.Process.WaitForExit()
    $run.ExitCode = $run.Process.ExitCode
    # Long lines may be wrapped at the console width: compare without line breaks.
    $run.Text = ([string](Get-Content -LiteralPath $run.Out -Raw)) -replace '\r?\n', ''
    $run.Err  = "$(Get-Content -LiteralPath $run.Err -Raw)"
    if (Test-Path -LiteralPath $run.Json) { $run.Data = Get-Content -LiteralPath $run.Json -Raw -Encoding UTF8 | ConvertFrom-Json }
}

function Assert-Contains {
    param([string]$Text, [string]$Part, [string]$Message)
    if (-not $Text.Contains($Part)) { throw "Expected to find '$Part' in: $Text. $Message" }
}

# ---------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------

Add-TestCase 'N01' 'a backtick is refused, also where PowerShell would drop it without an error' {
    foreach ($name in @(('Lab' + $script:Tick + 'nA'), ('Lab ' + $script:Tick + 'z'), ($script:Tick + '$x'), ('Lab' + $script:Tick))) {
        Assert-Equal "backtick ($($script:Tick))" ((Get-Reasons $name) -split '; ')[0] $name
    }
    Assert-Equal "backtick ($($script:Tick))" (Get-Reasons ('Lab' + $script:Tick)) 'only the backtick is blamed'
}

Add-TestCase 'N02' 'a straight double quote is refused' {
    foreach ($name in @('Say "hi"', 'A" ; Get-Date ; "', '"', 'A""B', 'PRN"01$')) {
        Assert-Equal 'double quote (")' (Get-Reasons $name) $name
    }
}

Add-TestCase 'N03' 'each curly double quote PowerShell accepts is refused and shown' {
    foreach ($quote in @($script:LeftQuote, $script:RightQuote, $script:LowQuote)) {
        Assert-Equal "curly double quote ($quote)" (Get-Reasons ('A' + $quote + 'B')) ('U+{0:X4}' -f [int][char]$quote)
        Assert-Equal "curly double quote ($quote)" (Get-Reasons ('A' + $quote + $quote + 'B')) 'two in a row, which PowerShell reads as one plain quote'
    }
}

Add-TestCase 'N04' 'a dollar sign PowerShell would expand is refused' {
    foreach ($name in @('$(Get-Date)', 'Lab $(Get-Date) East', '$name', 'Lab$name', 'Lab $env:TEMP', 'Lab ${name}', 'Lab $_', 'Lab $$', 'Lab $?', 'Lab $1', 'Lab $(', 'Lab ${', 'Lab $(")")')) {
        Assert-Contains (Get-Reasons $name) 'dollar sign ($)' $name
    }
    Assert-Equal 'dollar sign ($) followed by text that PowerShell would expand' (Get-Reasons 'Lab $name') 'only the dollar sign is blamed'
}

Add-TestCase 'N05' 'PRN01$ and other plain dollar signs are allowed' {
    foreach ($name in @('PRN01$', '$', 'Cost $ Center', 'A$ B$', '$-1', 'A$)')) { Assert-Equal '' (Get-Reasons $name) $name }
}

Add-TestCase 'N06' 'ordinary names are allowed: spaces, apostrophes, parentheses, &, Unicode' {
    foreach ($name in $script:OrdinaryNames) {
        Assert-Equal '' (Get-Reasons $name) $name
        Assert-True (Test-ArrivesUnchanged $name) "the device receives '$name' unchanged"
    }
}

Add-TestCase 'N07' 'several problems in one name are all listed' {
    $all = Get-Reasons ('A' + $script:Tick + 'B"C' + $script:LowQuote + 'D$name')
    foreach ($part in @("backtick ($($script:Tick))", 'double quote (")', "curly double quote ($($script:LowQuote))", 'dollar sign ($)')) { Assert-Contains $all $part '' }
}

Add-TestCase 'N08' 'every character in the common and punctuation ranges is refused exactly when PowerShell would change it' {
    foreach ($code in @(1..0xFF) + @(0x2000..0x206F) + @(0x3000..0x303F) + @(0xFE00..0xFFFF)) {
        $name = 'A' + [char]$code + 'B'
        $safe = (Get-Reasons $name) -eq ''
        if ($safe -ne (Test-ArrivesUnchanged $name)) { throw ('U+{0:X4}: allowed = {1}, but PowerShell keeps it as it is = {2}' -f $code, $safe, (-not $safe)) }
    }
}

Add-TestCase 'N09' 'some rows refused: the rest are converted, with no driver, split or column left over' {
    $run = $script:Runs.Some
    Assert-Equal 0 $run.ExitCode $run.Err
    Assert-Equal "Library Front Desk|PRN01$|Principal's Office|Repeat driver" (@($run.Data.printers | ForEach-Object PrinterName) -join '|') 'the safe, ticked printers in order'
    Assert-Equal 'DRV-A,DRV-B' (@($run.Data.drivers | ForEach-Object PresetDriver) -join ',') 'no driver used only by a refused printer, no split caused by one'
    Assert-Equal 'a.inf' @($run.Data.drivers)[0].INFFile 'the INF of a kept row'
    foreach ($p in @($run.Data.printers)) { Assert-True (@($run.Data.drivers | ForEach-Object PresetDriver) -contains $p.PresetDriver) "$($p.PrinterName) has its driver entry" }
    Assert-True (@($run.Data.printers)[0].PSObject.Properties.Name -contains 'Model') 'an extra column is still carried'
    Assert-Contains $run.Text 'Columns dropped (empty in every row)   : Asset' 'a column only a refused row used'
    Assert-True (-not $run.Text.Contains('DRIVER VERSION SPLIT')) 'no split is reported'
}

Add-TestCase 'N10' 'some rows refused: the names, rows, characters, what to do, and the counts are shown' {
    $text = $script:Runs.Some.Text
    Assert-Contains $text '3 printer(s) skipped.' ''
    Assert-Contains $text 'Row 2: Evil $(Get-Date)   <- dollar sign ($)' ''
    Assert-Contains $text "Row 4: Tick$($script:Tick)Name   <- backtick ($($script:Tick))" ''
    Assert-Contains $text 'Row 7: Say "hi"   <- double quote (")' ''
    Assert-Contains $text 'rename the print queue on the print server, or change PrinterName in the CSV' ''
    Assert-Contains $text 'Printers written : 4' ''
    Assert-Contains $text 'Printers skipped : 3' ''
    Assert-Contains $text 'Distinct drivers : 2' ''
    Assert-Contains $text "'HP Driver B' vs 'HP Driver B2' (row 9)" 'row numbers still match the sheet'
    Assert-True (-not $text.Contains('Row 5:')) 'a printer that was not ticked is not reported as unsafe'
}

Add-TestCase 'N11' 'every row refused: the names are listed, nothing is written, and it ends like a sheet with nothing ticked' {
    $run = $script:Runs.All
    Assert-Contains $run.Text '3 printer(s) skipped.' ''
    foreach ($part in @('Row 2: Evil $(Get-Date)', 'Row 3: Evil $name', 'Row 4: Quote', 'Nothing to convert.')) { Assert-Contains $run.Text $part '' }
    Assert-True (-not (Test-Path -LiteralPath $run.Json)) 'no JSON is written'
    foreach ($part in @('Conversion complete', 'Conversion failed', 'Printers written')) { Assert-True (-not $run.Text.Contains($part)) "no '$part' line" }

    $none = $script:Runs.NoneTicked
    Assert-Contains $none.Text 'No printer is marked Include. Nothing to convert.' 'the existing message'
    Assert-True (-not $none.Text.Contains('skipped')) 'printers that were not ticked are not checked'
    Assert-True (-not (Test-Path -LiteralPath $none.Json)) ''
    Assert-Equal $none.ExitCode $run.ExitCode 'same exit code as the existing path'
    Assert-Equal '' ($run.Err).Trim() 'no error output'
}

Add-TestCase 'N12' 'only refused and blank names: nothing to convert, no empty JSON' {
    $csv  = Join-Path $script:TempRoot 'blank.csv'
    $json = Join-Path $script:TempRoot 'blank.json'
    @((New-Row 'Evil $name'), (New-Row ' ')) | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
    $text = (& $ConverterPath -CsvPath $csv -OutputPath $json -NoNextSteps 6>&1 3>&1 | Out-String -Width 500)
    Assert-Contains $text 'Nothing to convert.' ''
    Assert-True (-not (Test-Path -LiteralPath $json)) 'no JSON is written'
}

Add-TestCase 'N13' 'a sheet of ordinary names converts in full, names unchanged, with nothing about skipping' {
    $run = $script:Runs.Ordinary
    Assert-Equal 0 $run.ExitCode $run.Err
    Assert-Equal ($script:OrdinaryNames -join '|') (@($run.Data.printers | ForEach-Object PrinterName) -join '|') ''
    Assert-Contains $run.Text "Printers written : $($script:OrdinaryNames.Count)" ''
    Assert-True (-not $run.Text.Contains('skipped')) "no 'skipped' line"
}

# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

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
Write-Host (" Skipped : {0}" -f $script:Skipped.Count)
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
