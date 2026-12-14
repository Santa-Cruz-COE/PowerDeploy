<#
One-pass print-server export: printer queues -> reviewable CSV -> PrinterData.json + driver zips,
with each driver's DriverZip path already filled in. Setup.ps1: Printer--Export-From-PrintServer.

  .\Export-PrintServer.ps1                           # this computer is the print server
  .\Export-PrintServer.ps1 -ComputerName PRINTSRV    # read a remote print server (needs admin there)

Changes nothing on the print server, uploads nothing, and never touches the live PrinterData.json.
Output:
  <out>\<SERVER>.printers.csv          queues (editable before conversion)
  <out>\<SERVER>.PrinterData.json      printers[] and drivers[] to merge into PrinterData.json
  <out>\printers\Drivers\<Vendor>\     driver zips, laid out like the blob paths in the JSON
#>

param(
    [string]$ComputerName,
    [string]$OutputDirectory,
    # Do not stop for a CSV review between export and conversion.
    [switch]$NoPause
)

$RepoRoot = Split-Path $PSScriptRoot -Parent
$WorkingDirectory = Split-Path $RepoRoot -Parent
if (!(Test-Path "$WorkingDirectory\TEMP")) { $WorkingDirectory = $PSScriptRoot }

$IsRemote = $ComputerName -and $ComputerName -notin @('.', 'localhost', $env:COMPUTERNAME)
$ServerName = if ($IsRemote) { $ComputerName } else { $env:COMPUTERNAME }

if (-not $OutputDirectory) {
    $OutputDirectory = "$WorkingDirectory\TEMP\PrintServer_Export\$($ServerName)_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
}
New-Item -ItemType Directory -Path $OutputDirectory -Force -ErrorAction Stop | Out-Null
$OutputDirectory = (Resolve-Path -LiteralPath $OutputDirectory).ProviderPath

$CsvPath  = Join-Path $OutputDirectory "$ServerName.printers.csv"
$JsonPath = Join-Path $OutputDirectory "$ServerName.PrinterData.json"

# Driver files are copied through the server's admin share. Say so now, not after the CSV review.
if ($IsRemote -and -not (Test-Path "\\$ServerName\C$\Windows" -ErrorAction SilentlyContinue)) {
    Write-Host ""
    Write-Warning "This account cannot read \\$ServerName\C$, so driver files cannot be copied."
    Write-Warning "For driver zips, run Setup.ps1 with an account that is an administrator on $ServerName, or run it on $ServerName."
    if (-not $NoPause) { Read-Host "Press Enter to export the printer list without driver zips, or Ctrl+C to stop" | Out-Null }
}

Write-Host ""
Write-Host "Step 1 of 3: exporting printer queues from $ServerName" -ForegroundColor Cyan
& "$PSScriptRoot\Export-PrinterServer-CSV.ps1" -ComputerName $ComputerName -OutputPath $CsvPath
if (!(Test-Path -LiteralPath $CsvPath)) { throw "No printers were exported from $ServerName. See the messages above." }

if (-not $NoPause) {
    Write-Host ""
    Write-Host "Review the CSV now: delete rows that should not migrate, fix names, adjust PresetDriver codes." -ForegroundColor Yellow
    Write-Host "  $CsvPath"
    Read-Host "Save and close the file, then press Enter to continue" | Out-Null
}

Write-Host ""
Write-Host "Step 2 of 3: converting to JSON" -ForegroundColor Cyan
& "$PSScriptRoot\Convert-PrinterCSV-ToJSON.ps1" -CsvPath $CsvPath -OutputPath $JsonPath -NoNextSteps
if (!(Test-Path -LiteralPath $JsonPath)) { throw "The CSV could not be converted. See the messages above." }
$Data = Get-Content -LiteralPath $JsonPath -Raw | ConvertFrom-Json

Write-Host ""
Write-Host "Step 3 of 3: packaging drivers" -ForegroundColor Cyan
$Names = @($Data.drivers | ForEach-Object { $_.DriverName } | Where-Object { $_ } | Select-Object -Unique)
$ZipByName = @{}
if ($Names.Count) {
    $DriverJson = Join-Path $OutputDirectory "$ServerName.drivers.json"
    # -IncludeMicrosoft: the names already come from the reviewed CSV, so package what it lists.
    & "$PSScriptRoot\Export-PrinterServer-Drivers.ps1" -ComputerName $ComputerName -OutputDirectory $OutputDirectory -DriverName $Names -IncludeMicrosoft -NoNextSteps
    if (Test-Path -LiteralPath $DriverJson) {
        (Get-Content -LiteralPath $DriverJson -Raw | ConvertFrom-Json).drivers | ForEach-Object { $ZipByName[$_.DriverName] = $_.DriverZip }
        # Its entries are merged into the PrinterData.json below; one JSON file avoids confusion.
        Remove-Item -LiteralPath $DriverJson -Force
    }
}

$Missing = @()
foreach ($d in $Data.drivers) {
    if ($ZipByName.ContainsKey([string]$d.DriverName)) { $d.DriverZip = $ZipByName[[string]$d.DriverName] }
    else { $Missing += $d.DriverName }
}
$Data | ConvertTo-Json -Depth 5 | Out-File -LiteralPath $JsonPath -Encoding UTF8 -Force

Write-Host ""
Write-Host "=== EXPORT COMPLETE ===" -ForegroundColor Green
Write-Host "  Printers      : $(@($Data.printers).Count)"
Write-Host "  Driver zips   : $(@($Data.drivers).Count - $Missing.Count) of $(@($Data.drivers).Count) driver entries have one"
Write-Host "  Output folder : $OutputDirectory"
if ($Missing.Count) {
    Write-Warning "No zip was built for: $($Missing -join ', '). Their DriverZip is still a PASTE_ placeholder in the JSON."
}
Write-Host ""
Write-Host "NEXT STEPS:" -ForegroundColor Yellow
Write-Host "  1. Upload the 'Drivers' folder (inside the 'printers' folder above) into the 'printers' blob container."
Write-Host "  2. Merge printers[] and drivers[] from $ServerName.PrinterData.json into the live PrinterData.json."
Write-Host "  3. Test one printer per driver on a test device before wider deployment."
