<#
One-pass print-server export: printer queues -> reviewable CSV -> PrinterData.json + driver zips,
with each driver's DriverZip path already filled in. Setup.ps1: Printer--Export-From-PrintServer.

  .\Export-PrintServer.ps1                           # this computer is the print server
  .\Export-PrintServer.ps1 -ComputerName PRINTSRV    # read a remote print server (drivers come from its print$ share)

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
    [switch]$NoPause,
    # A local copy of the live PrinterData.json. Report-only: lists printer names and driver
    # codes that would clash when the export is merged into it. Nothing is changed.
    [string]$ExistingPrinterData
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

# Driver packages are read from the server's print$ share. Say so now, not after the CSV review.
if ($IsRemote -and -not (Test-Path "\\$ServerName\print$\x64\PCC" -ErrorAction SilentlyContinue)) {
    Write-Host ""
    Write-Warning "\\$ServerName\print$\x64\PCC cannot be read (the share is missing, blocked, or holds no 64-bit packages)."
    Write-Warning "Driver zips can then only come from its C$ share, which needs administrator rights on $ServerName. Running Setup on $ServerName always works."
    if (-not $NoPause) { Read-Host "Press Enter to continue (drivers that cannot be read get PASTE_ placeholders), or Ctrl+C to stop" | Out-Null }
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
# The installer refuses a PrinterName that appears twice, and a PresetDriver that appears twice
# hands it more than one driver entry. Both compare case-insensitively (-eq), so this does too.
if ($ExistingPrinterData) {
    Write-Host ""
    try {
        $Live = Get-Content -LiteralPath $ExistingPrinterData -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        $LiveNames   = @($Live.printers | ForEach-Object { [string]$_.PrinterName })
        $LiveCodes   = @($Live.drivers  | ForEach-Object { [string]$_.PresetDriver })
        $NameClashes = @($Data.printers | Where-Object { $LiveNames -contains [string]$_.PrinterName } | ForEach-Object { $_.PrinterName })
        $CodeClashes = @($Data.drivers  | Where-Object { $LiveCodes -contains [string]$_.PresetDriver } | ForEach-Object { $_.PresetDriver })
        # Same driver already in the catalog under another code: reuse that code instead of adding a second entry.
        $SameDriver  = @(foreach ($d in $Data.drivers) {
            if ($CodeClashes -contains $d.PresetDriver) { continue }
            $match = @($Live.drivers | Where-Object { [string]$_.DriverName -eq [string]$d.DriverName } | ForEach-Object { $_.PresetDriver })
            if ($match.Count) { "$($d.PresetDriver)  ->  already in the catalog as: $($match -join ', ')" }
        })

        if (-not ($NameClashes.Count -or $CodeClashes.Count -or $SameDriver.Count)) {
            Write-Host "No clashes with $ExistingPrinterData." -ForegroundColor Green
        } else {
            Write-Host "CLASHES WITH THE LIVE PrinterData.json ($ExistingPrinterData)" -ForegroundColor Yellow
            if ($NameClashes.Count) {
                Write-Warning "$($NameClashes.Count) printer name(s) already exist. Merged as-is, installs of these printers stop with an error. Drop or rename them:"
                $NameClashes | ForEach-Object { Write-Host "    $_" }
            }
            if ($CodeClashes.Count) {
                Write-Warning "$($CodeClashes.Count) PresetDriver code(s) already exist. Keep one entry per code:"
                $CodeClashes | ForEach-Object { Write-Host "    $_" }
            }
            if ($SameDriver.Count) {
                Write-Host "  These drivers are already in the catalog under another code. To reuse it, point the printers at that code and drop the new driver entry:"
                $SameDriver | ForEach-Object { Write-Host "    $_" }
            }
        }
    } catch {
        Write-Warning "Could not check against '$ExistingPrinterData': $($_.Exception.Message)"
    }
}

Write-Host ""
Write-Host "NEXT STEPS:" -ForegroundColor Yellow
Write-Host "  1. Upload the 'Drivers' folder (inside the 'printers' folder above) into the 'printers' blob container. Check the JSON to confirm expected path for each driver."
Write-Host "  2. Merge printers[] and drivers[] from $ServerName.PrinterData.json into the live PrinterData.json in your Azure Blob."
Write-Host "     NOTE: Every PrinterName and every PresetDriver must appear only once after the merge."
Write-Host "  3. Do testing. We recommend at least 1 printer per driver on a before wider deployment."
