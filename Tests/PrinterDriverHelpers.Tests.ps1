<#

.SYNOPSIS
    Tests for the shared printer-driver naming rules (Other_Tools\PrinterDriver_Helpers.ps1):
    brand list, blob folder, PresetDriver code and print-server suffix, and that every
    printer-driver tool uses that one copy.

.DESCRIPTION
    Same dependency-free harness as Tests\OrgRegistryPlatformScript.Tests.ps1.
    No network call is made and no printer or driver is touched.

        powershell -NoProfile -ExecutionPolicy Bypass -File Tests\PrinterDriverHelpers.Tests.ps1
        pwsh       -NoProfile -ExecutionPolicy Bypass -File Tests\PrinterDriverHelpers.Tests.ps1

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

# ---------------------------------------------------------------------------
# Paths and fixtures
# ---------------------------------------------------------------------------

$repoRoot    = Split-Path $PSScriptRoot -Parent
$helpersPath = Join-Path $repoRoot 'Other_Tools\PrinterDriver_Helpers.ps1'
$script:Tools = @(
    'Other_Tools\Export-PrinterServer-CSV.ps1'
    'Other_Tools\Export-PrinterServer-Drivers.ps1'
    'Other_Tools\Convert-PrinterCSV-ToJSON.ps1'
    'Other_Tools\Convert-VendorPack-ToDriverZip.ps1'
) | ForEach-Object { Join-Path $repoRoot $_ }

foreach ($path in @($helpersPath) + $script:Tools) {
    if (-not (Test-Path -LiteralPath $path)) { Write-Host "FATAL: $path not found"; exit 2 }
}

$script:TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('PowerDeploy-PrinterDriverTests-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $script:TempRoot -Force | Out-Null

Write-Host "================================================================"
Write-Host " PrinterDriverHelpers tests"
Write-Host " Engine   : PowerShell $($PSVersionTable.PSVersion)"
Write-Host " Temp     : $script:TempRoot"
Write-Host "================================================================"
Write-Host ""

# Import purity is checked before the real import, in a throwaway scope.
$script:ImportOutput = @(& { . $helpersPath })
. $helpersPath

function Get-ScriptFunctionNames {
    param([string]$Path)
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
    return @($ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object Name)
}

# ---------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------

Add-TestCase 'H01' 'the helper file is functions only: safe to dot-source' {
    Assert-Equal 0 $script:ImportOutput.Count 'dot-sourcing writes nothing to the pipeline'
    $ast = [Management.Automation.Language.Parser]::ParseFile($helpersPath, [ref]$null, [ref]$null)
    Assert-True ($null -eq $ast.ParamBlock) 'no top-level param() block'
    $other = @($ast.EndBlock.Statements | Where-Object { $_ -isnot [Management.Automation.Language.FunctionDefinitionAst] })
    Assert-Equal 0 $other.Count 'every top-level statement is a function definition'
    foreach ($fn in (Get-ScriptFunctionNames $helpersPath)) { Assert-True ($fn -notlike '*--*') "$fn must not contain '--' (the Setup menu lists those)" }
}

Add-TestCase 'H02' 'the brand list is the only copy: no tool defines its own naming functions' {
    $shared = @('Get-PDPrinterBrandList', 'Get-PDPrinterBrand', 'Get-VendorFolder', 'Get-PresetDriverCode', 'Get-ServerSuffix')
    foreach ($tool in $script:Tools) {
        $own = @(Get-ScriptFunctionNames $tool | Where-Object { $shared -contains $_ })
        Assert-Equal 0 $own.Count "$(Split-Path $tool -Leaf) defines $($own -join ', ') itself"
        Assert-True ((Get-Content -LiteralPath $tool -Raw) -match '\.\s+\$PrinterDriverHelpers') "$(Split-Path $tool -Leaf) loads PrinterDriver_Helpers.ps1"
    }
    $elsewhere = @(Get-ChildItem (Join-Path $repoRoot 'Other_Tools') -Filter *.ps1 |
        Where-Object { $_.FullName -ne $helpersPath -and (Get-ScriptFunctionNames $_.FullName) -contains 'Get-VendorFolder' } | ForEach-Object Name)
    Assert-Equal 0 $elsewhere.Count "Get-VendorFolder is also defined in: $($elsewhere -join ', ')"
}

Add-TestCase 'H03' 'every brand row has a pattern and a fixed folder spelling; no code column' {
    $rows = @(Get-PDPrinterBrandList)
    Assert-True ($rows.Count -gt 0) 'the list is not empty'
    foreach ($r in $rows) {
        Assert-True ($r.Pattern -and $r.Folder) "row '$($r.Pattern)' has Pattern and Folder"
        Assert-True ($r.Folder -match '^[A-Za-z0-9]+$') "folder '$($r.Folder)' is letters and digits only"
        Assert-True (-not $r.ContainsKey('Code')) "row '$($r.Pattern)' carries no code prefix"
    }
}

Add-TestCase 'H04' 'the declared maker is checked first' {
    Assert-Equal 'HID'   (Get-VendorFolder -DriverName 'DTC1250e Card Printer' -Manufacturer 'Fargo') 'Fargo is an HID brand'
    Assert-Equal 'HP'    (Get-VendorFolder -DriverName 'Some Model 400' -Manufacturer 'Hewlett-Packard') ''
    Assert-Equal 'HP'    (Get-VendorFolder -DriverName 'HP Universal Printing PCL 6' -Manufacturer 'hp') 'lower-case maker text, fixed spelling out'
    Assert-Equal 'HID'   (Get-VendorFolder -DriverName 'Card printer for HP workflows' -Manufacturer 'Fargo') 'maker wins when the name mentions another brand'
}

Add-TestCase 'H05' 'the driver name is used when the maker is missing or not a known brand' {
    Assert-Equal 'HP'            (Get-VendorFolder -DriverName 'HP Universal Printing PCL 6') 'no maker given'
    Assert-Equal 'KonicaMinolta' (Get-VendorFolder -DriverName 'KONICA MINOLTA Universal V4 PCL' -Manufacturer 'Acme Printers Inc.') 'unknown maker'
    Assert-Equal 'Brother'       (Get-VendorFolder -DriverName 'Brother QL-820NWB' -Manufacturer '') ''
    Assert-Equal 'Other'         (Get-VendorFolder -DriverName 'DTC1250e Card Printer') 'no maker and no brand in the name: no model rules'
}

Add-TestCase 'H06' 'an unknown maker is never used as a folder' {
    Assert-Equal 'Other' (Get-VendorFolder -DriverName 'Generic / Text Only' -Manufacturer 'Generic') ''
    Assert-Equal 'Other' (Get-VendorFolder -DriverName 'Card Printer' -Manufacturer 'Acme Printers Inc.') 'goes to Other, not to a folder named after it'
    Assert-Equal 'Other' (Get-VendorFolder -DriverName '' -Manufacturer '') ''
}

Add-TestCase 'H07' 'PresetDriver codes: NAME-WIN-ARCH[-SERVER], hyphen-separated; no brand prefix' {
    Assert-Equal 'HP_COLOR_LASERJET_PRO_M478F_9F_PCL_6_V4-WIN-X64-PRINTSRV' (Get-PresetDriverCode -DriverName 'HP Color LaserJet Pro M478f-9f PCL-6 (V4)' -ServerSuffix 'PRINTSRV') ''
    Assert-Equal 'KONICA_MINOLTA_UNIVERSAL_PCL-WIN-X64' (Get-PresetDriverCode -DriverName 'KONICA MINOLTA Universal PCL') 'no KM_ prefix; no suffix when none is given'
    Assert-Equal 'DTC1250E_CARD_PRINTER-WIN-X64-PRINTSRV' (Get-PresetDriverCode -DriverName 'DTC1250e Card Printer' -ServerSuffix 'PRINTSRV') 'no HID_ prefix'
    Assert-Equal 'GENERIC_TEXT_ONLY-WIN-X64' (Get-PresetDriverCode -DriverName 'Generic / Text Only') ''
    Assert-Equal 'UNIVERSAL_PCL-WIN-X64_ARM64' (Get-PresetDriverCode -DriverName 'Universal PCL' -Arch 'x64-arm64') 'vendor pack: architectures from the INF, no server'
    Assert-Equal '' (Get-PresetDriverCode -DriverName '') ''
    $fn = (Get-Command Get-PresetDriverCode).Parameters.Keys
    Assert-True ($fn -notcontains 'Manufacturer') 'the code does not depend on the maker'
}
Add-TestCase 'H08' 'print-server suffix: short host name in capitals; an IP address kept whole' {
    Assert-Equal 'PRINTSRV'     (Get-ServerSuffix 'printsrv') ''
    Assert-Equal 'PRINTSRV'     (Get-ServerSuffix 'printsrv.example.org') ''
    Assert-Equal 'PRINT_SRV01' (Get-ServerSuffix 'print-srv01') ''
    Assert-Equal '192_168_1_20'   (Get-ServerSuffix '192.168.1.20') ''
}

Add-TestCase 'H09' 'vendor-pack INF parser reads the declared maker (token and literal forms)' {
    $vp  = $script:Tools | Where-Object { $_ -like '*Convert-VendorPack-ToDriverZip.ps1' }
    $ast = [Management.Automation.Language.Parser]::ParseFile($vp, [ref]$null, [ref]$null)
    $fn  = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-INFDriverInfo' }, $true)
    . ([scriptblock]::Create($fn.Extent.Text))

    $tokenInf = Join-Path $script:TempRoot 'token.inf'
    Set-Content -LiteralPath $tokenInf -Value @(
        '[Manufacturer]', '%Manufacturer%=FARGO,ntamd64', '',
        '[FARGO.ntamd64]', '"DTC1250e Card Printer" = Install,USBPRINT\FARGO1', '',
        '[Strings]', 'Manufacturer = "Fargo"'
    )
    $info = Get-INFDriverInfo -Path $tokenInf
    Assert-Equal 'Fargo' (@($info.Manufacturers) -join '|') '%Token% resolved through [Strings]'
    Assert-Equal 'HID' (Get-VendorFolder -DriverName $info.DriverNames[0] -Manufacturer (@($info.Manufacturers) -join ' ')) ''

    $literalInf = Join-Path $script:TempRoot 'literal.inf'
    Set-Content -LiteralPath $literalInf -Value @(
        '[Manufacturer]', '"KONICA MINOLTA"=KM,NTamd64', '',
        '[KM.NTamd64]', '"Model 4020i" = Install,USBPRINT\KM1'
    )
    Assert-Equal 'KONICA MINOLTA' (@((Get-INFDriverInfo -Path $literalInf).Manufacturers) -join '|') 'quoted literal'

    # A ; comment after a [Strings] value is not part of it, quoted or bare.
    $commentInf = Join-Path $script:TempRoot 'comment.inf'
    Set-Content -LiteralPath $commentInf -Value @(
        '[Manufacturer]', '%M1%=A,ntamd64', '%M2%=B,ntamd64', '',
        '[Strings]', 'M1 = "Microsoft" ; replaces HP', 'M2 = Fargo ; card printers'
    )
    Assert-Equal 'Microsoft|Fargo' (@((Get-INFDriverInfo -Path $commentInf).Manufacturers) -join '|') 'comments stripped, INF order kept'
}

Add-TestCase 'H11' 'vendor pack: first known maker (INF order) picks the folder; code from the shared rule' {
    $vp   = $script:Tools | Where-Object { $_ -like '*Convert-VendorPack-ToDriverZip.ps1' }
    $text = Get-Content -LiteralPath $vp -Raw
    Assert-True ($text -match 'foreach \(\$Maker in @\(\$Chosen\.Manufacturers\)\)') 'makers are tried one at a time, in INF order'
    Assert-True ($text -notmatch "Manufacturers\) -join") 'makers are not joined into one string (that would let list order, not INF order, decide)'
    Assert-True ($text -match 'Get-PresetDriverCode -DriverName \$FinalDriverName -Arch \$ArchLabel') 'code comes from the shared rule'
    Assert-True ($text -match 'Get-VendorFolder -DriverName \$FinalDriverName -Manufacturer \$BrandMaker') 'folder: first known maker, else the name'
    Assert-True ($text -notmatch '"_WIN_"|-WIN-"') 'no second, local code rule'
}

Add-TestCase 'H10' 'CSV to JSON: the declared maker picks the placeholder folder and stays out of the JSON' {
    $csv  = Join-Path $script:TempRoot 'in.csv'
    $json = Join-Path $script:TempRoot 'out.json'
    @(
        [PSCustomObject]@{ PrinterName = 'Card-1'; PrinterIP = '10.0.0.5'; PortName = '010.000.000.005'; PresetDriver = 'DTC1250E_CARD_PRINTER-WIN-X64-PRINTSRV'; DriverName = 'DTC1250e Card Printer'; INFFile = 'dtc1250e.inf'; Manufacturer_EXCLUDED = 'Fargo' }
    ) | Export-Csv -LiteralPath $csv -NoTypeInformation
    $convert = $script:Tools | Where-Object { $_ -like '*Convert-PrinterCSV-ToJSON.ps1' }
    & $convert -CsvPath $csv -OutputPath $json -NoNextSteps 6>&1 | Out-Null
    $data = Get-Content -LiteralPath $json -Raw | ConvertFrom-Json
    Assert-True (([string]@($data.drivers)[0].DriverZip) -like 'printers/Drivers/HID/*') "placeholder folder is HID: $(@($data.drivers)[0].DriverZip)"
    Assert-True (-not ((Get-Content -LiteralPath $json -Raw) -match 'Manufacturer')) 'Manufacturer_EXCLUDED is not written to the JSON'
}

# --- Merging an export into a copy of PrinterData.json ----------------------

function New-MergeFixture {
    $live = @'
{
  "Version": 3,
  "printers": [
    { "PrinterName": "Alpha", "PortName": "010.000.000.001", "PrinterIP": "10.0.0.1", "PresetDriver": "DRV1" },
    { "PrinterName": "Beta",  "PortName": "010.000.000.002", "PrinterIP": "10.0.0.2", "PresetDriver": "DRV1", "Model": "hand note" }
  ],
  "drivers": [
    { "PresetDriver": "DRV1", "DriverName": "Driver One", "INFFile": "one.inf", "DriverZip": "printers/Drivers/HP/one.zip" },
    { "PresetDriver": "DRV2", "DriverName": "Driver Two", "INFFile": "two.inf", "DriverZip": "printers/Drivers/HP/two.zip" }
  ]
}
'@ | ConvertFrom-Json
    $export = @'
{
  "printers": [
    { "PrinterName": "Alpha", "PortName": "010.000.000.001", "PrinterIP": "10.0.0.1", "PresetDriver": "drv1" },
    { "PrinterName": "BETA",  "PortName": "010.000.000.009", "PrinterIP": "10.0.0.9", "PresetDriver": "DRV1" },
    { "PrinterName": "Gamma", "PortName": "010.000.000.001", "PrinterIP": "10.0.0.1", "PresetDriver": "DRV3" }
  ],
  "drivers": [
    { "PresetDriver": "DRV1", "DriverName": "Driver One", "INFFile": "one.inf", "DriverZip": "printers/Drivers/HP/one.zip" },
    { "PresetDriver": "DRV2", "DriverName": "Driver Two", "INFFile": "two.inf", "DriverZip": "printers/Drivers/HP/TWO.zip" },
    { "PresetDriver": "DRV3", "DriverName": "Driver Three", "INFFile": "three.inf", "DriverZip": "printers/Drivers/HID/three.zip" },
    { "PresetDriver": "DRV4", "DriverName": "Driver Four", "INFFile": "four.inf", "DriverZip": "printers/Drivers/HP/four.zip" }
  ]
}
'@ | ConvertFrom-Json
    return @{ Live = $live; Export = $export }
}

Add-TestCase 'H12' 'merge plan: new / unchanged / different, matched case-insensitively; same-IP warning' {
    $f = New-MergeFixture
    $plan = Get-PDPrinterDataMergePlan -Live $f.Live -Export $f.Export
    Assert-Equal 'Gamma' (@($plan.NewPrinters | ForEach-Object PrinterName) -join ',') 'new printers'
    Assert-Equal 'Alpha' (@($plan.SamePrinters | ForEach-Object PrinterName) -join ',') 'Alpha is unchanged (driver code differs only in case)'
    Assert-Equal 'BETA' (@($plan.ChangedPrinters | ForEach-Object Key) -join ',') 'Beta matched as BETA'
    Assert-Equal 2 @($plan.ChangedPrinters[0].Differences).Count 'PortName and PrinterIP differ'
    Assert-Equal 1 @($plan.IpWarnings).Count 'Gamma has Alpha''s IP'
    Assert-Equal 'DRV1' (@($plan.SameDrivers | ForEach-Object PresetDriver) -join ',') ''
    Assert-Equal 'DRV2' (@($plan.ChangedDrivers | ForEach-Object Key) -join ',') 'a DriverZip differing only in case is a change (blob paths are case-sensitive)'
    Assert-Equal 'DRV3,DRV4' (@($plan.NewDrivers | ForEach-Object PresetDriver) -join ',') ''
}

Add-TestCase 'H13' 'merge, keep all: existing entries untouched, only used new drivers added, input not modified' {
    $f = New-MergeFixture
    $before = $f.Live | ConvertTo-Json -Depth 10
    $m = Merge-PDPrinterData -Live $f.Live -Export $f.Export
    Assert-Equal $before ($f.Live | ConvertTo-Json -Depth 10) 'the current file object is not changed'
    Assert-Equal 'Alpha,Beta,Gamma' (@($m.Data.printers | ForEach-Object PrinterName) -join ',') 'Gamma appended; Beta keeps its name'
    Assert-Equal '10.0.0.2' (@($m.Data.printers | Where-Object PrinterName -eq 'Beta')[0].PrinterIP) 'Beta kept'
    Assert-Equal 'DRV1,DRV2,DRV3' (@($m.Data.drivers | ForEach-Object PresetDriver) -join ',') 'DRV4 is used by no printer, so not added'
    Assert-Equal 'printers/Drivers/HP/two.zip' (@($m.Data.drivers | Where-Object PresetDriver -eq 'DRV2')[0].DriverZip) 'DRV2 kept'
    Assert-Equal 'DRV4' (@($m.UnusedDrivers) -join ',') ''
    Assert-Equal 'printers/Drivers/HID/three.zip' (@($m.ZipsNeeded) -join ',') 'only the added driver''s zip must be uploaded'
    Assert-Equal 3 $m.Data.Version 'other top-level fields are kept'
}

Add-TestCase 'H14' 'merge, replace chosen: exported details win, hand-added fields stay' {
    $f = New-MergeFixture
    $m = Merge-PDPrinterData -Live $f.Live -Export $f.Export -ReplacePrinters @('beta') -ReplaceDrivers @('drv2')
    $beta = @($m.Data.printers | Where-Object { $_.PrinterName -eq 'Beta' })[0]
    Assert-Equal '10.0.0.9' $beta.PrinterIP 'replaced'
    Assert-Equal 'hand note' $beta.Model 'a field only the current file has is kept'
    Assert-Equal 'printers/Drivers/HP/TWO.zip' (@($m.Data.drivers | Where-Object PresetDriver -eq 'DRV2')[0].DriverZip) 'driver replaced'
    Assert-Equal 'BETA' (@($m.ReplacedPrinters) -join ',') ''
    Assert-Equal 'printers/Drivers/HID/three.zip,printers/Drivers/HP/TWO.zip' ((@($m.ZipsNeeded) | Sort-Object) -join ',') 'added and replaced drivers need their zips uploaded'
    Assert-Equal 3 @($m.Data.printers).Count 'no duplicate printer created'
}

Add-TestCase 'H15' 'PrinterData check: duplicate names and codes, missing driver entry, PASTE_ placeholder' {
    $clean = (New-MergeFixture).Live
    Assert-Equal 0 @(Test-PDPrinterData -Data $clean).Count 'a clean file has no problems'
    $bad = @'
{ "printers": [
    { "PrinterName": "A", "PresetDriver": "X" }, { "PrinterName": "a", "PresetDriver": "X" },
    { "PrinterName": "B", "PresetDriver": "MISSING" }, { "PrinterName": "C", "DriverName": "own", "INFFile": "o.inf", "DriverZip": "p/o.zip" } ],
  "drivers": [
    { "PresetDriver": "X", "DriverZip": "printers/Drivers/HP/x.zip" }, { "PresetDriver": "x", "DriverZip": "printers/Drivers/HP/x.zip" },
    { "PresetDriver": "Y", "DriverZip": "printers/Drivers/HP/PASTE_ZIP_FILENAME_HERE.zip" } ] }
'@ | ConvertFrom-Json
    $p = @(Test-PDPrinterData -Data $bad)
    Assert-Equal 4 $p.Count ("problems: " + ($p -join ' | '))
    Assert-True ($p -match "Printer name 'A' appears 2 times") 'duplicate name, case-insensitive'
    Assert-True ($p -match "Driver code 'X' appears 2 times") 'duplicate code, case-insensitive'
    Assert-True ($p -match "'MISSING', which has no driver entry") 'missing driver entry'
    Assert-True ($p -match "'Y' has no driver zip yet") 'placeholder'
}

Add-TestCase 'H16' 'a one-printer file stays a list after merging and saving' {
    $live = '{ "printers": [ { "PrinterName": "Solo", "PrinterIP": "10.0.0.7", "PresetDriver": "D" } ], "drivers": [ { "PresetDriver": "D", "DriverZip": "printers/Drivers/HP/d.zip" } ] }' | ConvertFrom-Json
    $export = '{ "printers": [], "drivers": [] }' | ConvertFrom-Json
    $json = (Merge-PDPrinterData -Live $live -Export $export).Data | ConvertTo-Json -Depth 30
    Assert-True ($json -match '"printers":\s*\[') "printers is still a JSON array: $json"
    Assert-True ($json -match '"drivers":\s*\[') 'drivers is still a JSON array'
    Assert-Equal 1 @(($json | ConvertFrom-Json).printers).Count ''
}

Add-TestCase 'H17' 'edge cases: blank names under keep all, spaces count like the installer, repeats count once, no placeholder upload' {
    $live = '{ "printers": [ { "PrinterName": "", "PortName": "keep" }, { "PrinterName": "Lib ", "PrinterIP": "10.0.0.3", "PresetDriver": "D1 " } ], "drivers": [ { "PresetDriver": "D1", "DriverZip": "printers/Drivers/HP/d1.zip" } ] }' | ConvertFrom-Json
    $export = '{ "printers": [ { "PrinterName": "", "PortName": "CHANGED" }, { "PrinterName": "Lib", "PrinterIP": "10.0.0.4", "PresetDriver": "D2" }, { "PrinterName": "lib", "PrinterIP": "10.0.0.5", "PresetDriver": "D2" } ], "drivers": [ { "PresetDriver": "D2", "DriverZip": "printers/Drivers/HP/PASTE_ZIP_FILENAME_HERE.zip" } ] }' | ConvertFrom-Json
    $m = Merge-PDPrinterData -Live $live -Export $export -ReplacePrinters $null -ReplaceDrivers $null
    Assert-Equal 'keep' (@($m.Data.printers)[0].PortName) 'keep all never touches a blank-named printer'
    Assert-Equal 'Lib' (($m.AddedPrinters) -join ',') '"Lib" is not "Lib " (the installer compares spaces too), and "lib" repeats it'
    Assert-Equal 0 @($m.ZipsNeeded).Count 'a PASTE_ placeholder is never listed for upload'
    Assert-True ((@(Test-PDPrinterData -Data $live)) -match "'D1 ', which has no driver entry") 'a code that differs only by a space is reported, as the installer would not find it'
    $plan = Get-PDPrinterDataMergePlan -Live $live -Export $export
    Assert-Equal 1 @($plan.NewPrinters | Where-Object { $_.PrinterName -ieq 'lib' }).Count 'a name repeated in the export counts once'
}
Add-TestCase 'H18' 'CSV to JSON: only rows marked Include are converted; Include never reaches the JSON; no column = all rows' {
    $convert = $script:Tools | Where-Object { $_ -like '*Convert-PrinterCSV-ToJSON.ps1' }
    $csv  = Join-Path $script:TempRoot 'include.csv'
    $json = Join-Path $script:TempRoot 'include.json'
    $row = { param($inc, $name) [PSCustomObject]@{ Include = $inc; PrinterName = $name; PrinterIP = '10.0.0.1'; PortName = '010.000.000.001'; PresetDriver = 'D-WIN-X64-PRINTSRV'; DriverName = 'HP Universal Printing PCL 6'; INFFile = 'a.inf' } }
    @((& $row 'Y' 'Keep1'), (& $row 'N' 'Drop1'), (& $row ' yes ' 'Keep2'), (& $row '' 'Drop2'), (& $row 'x' 'Keep3')) | Export-Csv -LiteralPath $csv -NoTypeInformation
    & $convert -CsvPath $csv -OutputPath $json -NoNextSteps 6>&1 | Out-Null
    $data = Get-Content -LiteralPath $json -Raw | ConvertFrom-Json
    Assert-Equal 'Keep1,Keep2,Keep3' (@($data.printers | ForEach-Object PrinterName) -join ',') 'Y, yes and x are included; N and blank are left out'
    Assert-True (-not ((Get-Content -LiteralPath $json -Raw) -match '"Include"')) 'Include is not written to the JSON'

    @((& $row 'N' 'Drop1')) | Export-Csv -LiteralPath $csv -NoTypeInformation
    Remove-Item -LiteralPath $json -Force
    & $convert -CsvPath $csv -OutputPath $json -NoNextSteps 6>&1 3>&1 | Out-Null
    Assert-True (-not (Test-Path -LiteralPath $json)) 'nothing ticked: no JSON is written'

    @((& $row 'N' 'Old1')) | Select-Object * -ExcludeProperty Include | Export-Csv -LiteralPath $csv -NoTypeInformation
    & $convert -CsvPath $csv -OutputPath $json -NoNextSteps 6>&1 | Out-Null
    Assert-Equal 'Old1' (@((Get-Content -LiteralPath $json -Raw | ConvertFrom-Json).printers | ForEach-Object PrinterName) -join ',') 'an older CSV without Include converts every row'
}

Add-TestCase 'H19' 'conflicts sheet: one row per differing printer or driver, Replace unticked; ticked rows read back as the choices' {
    $f = New-MergeFixture
    $plan = Get-PDPrinterDataMergePlan -Live $f.Live -Export $f.Export
    $rows = @(ConvertTo-PDMergeConflictSheet -Plan $plan)
    Assert-Equal 2 $rows.Count 'BETA (printer) and DRV2 (driver)'
    Assert-Equal 'Replace,Type,Name,Changed,Current,Exported' (($rows[0].PSObject.Properties | ForEach-Object Name) -join ',') 'columns in order'
    Assert-Equal 'N|N' (($rows | ForEach-Object Replace) -join '|') 'nothing ticked to start with'
    $beta = $rows | Where-Object Name -eq 'BETA'
    Assert-Equal 'Printer' $beta.Type ''
    Assert-Equal 'PortName | PrinterIP' $beta.Changed 'only the fields that differ'
    Assert-Equal '010.000.000.002 | 10.0.0.2' $beta.Current 'current values, same order'
    Assert-Equal '010.000.000.009 | 10.0.0.9' $beta.Exported 'exported values, same order'

    $sheet = Join-Path $script:TempRoot 'conflicts.csv'
    $rows | Export-Csv -LiteralPath $sheet -NoTypeInformation -Encoding UTF8
    $edited = @(Import-Csv -LiteralPath $sheet)
    ($edited | Where-Object Name -eq 'BETA').Replace = ' yes '
    $choice = Get-PDMergeConflictChoices -Rows $edited
    Assert-Equal 'BETA' ($choice.Printers -join ',') 'the ticked printer'
    Assert-Equal 0 @($choice.Drivers).Count 'the unticked driver is kept'
    $m = Merge-PDPrinterData -Live $f.Live -Export $f.Export -ReplacePrinters $choice.Printers -ReplaceDrivers $choice.Drivers
    Assert-Equal '10.0.0.9' (@($m.Data.printers | Where-Object PrinterName -eq 'Beta')[0].PrinterIP) 'the ticked printer is replaced'
    Assert-Equal 'printers/Drivers/HP/two.zip' (@($m.Data.drivers | Where-Object PresetDriver -eq 'DRV2')[0].DriverZip) 'the unticked driver is unchanged'
    Assert-Equal 0 @((Get-PDMergeConflictChoices -Rows @())).Printers.Count 'an empty sheet chooses nothing'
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
