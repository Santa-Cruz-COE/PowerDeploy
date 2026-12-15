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
