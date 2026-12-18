<#
One-pass print-server export: printer queues -> reviewable CSV -> PrinterData.json + driver zips,
with each driver's DriverZip path already filled in. Setup.ps1: Printer--Export-From-PrintServer.

  .\Export-PrintServer.ps1                           # this computer is the print server
  .\Export-PrintServer.ps1 -ComputerName PRINTSRV    # read a remote print server (drivers come from its print$ share)

Changes nothing on the print server and uploads nothing.
Output:
  <out>\<SERVER>.printers.csv          queues (editable before conversion)
  <out>\<SERVER>.PrinterData.json      printers[] and drivers[] from this server only
  <out>\printers\Drivers\<Vendor>\     driver zips, laid out like the blob paths in the JSON

With -ExistingPrinterData (a downloaded copy of the current PrinterData.json; Setup downloads it):
  <out>\PrinterData_Update\<name>           a copy with this server's printers and drivers merged in,
                                            ready to upload in place of the current file
  <out>\PrinterData_Update\Original\<name>  the current file as downloaded, to restore if needed
For printers and drivers that already exist but differ: with -EditSheet they open in a sheet
(PrinterData_Update\Already-in-PrinterData.csv) to tick Replace on; otherwise it asks keep all
existing (the default), replace all, or decide one by one. -NoPause keeps all existing.
#>

param(
    [string]$ComputerName,
    [string]$OutputDirectory,
    # Do not stop for a CSV review between export and conversion.
    [switch]$NoPause,
    # A downloaded copy of the current PrinterData.json: the export is merged into a copy of it.
    [string]$ExistingPrinterData,
    # Opens a sheet for editing: called with (path, kind) and returns $true when it is saved, $false to
    # cancel. Kinds: PrintServerExport (the printer list to review) and PrintServerConflicts (printers
    # and drivers already in PrinterData.json, to tick Replace on). Setup passes its sheet editor
    # (Excel, LibreOffice, a built-in editor window, or Notepad). Without it, the review is a pause
    # while the CSV is edited in any program, and the conflicts are a keep / replace prompt.
    [scriptblock]$EditSheet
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

# Shared brand list, naming, and the PrinterData.json merge (one copy for every printer-driver tool).
$PrinterDriverHelpers = "$PSScriptRoot\PrinterDriver_Helpers.ps1"
if (-not (Test-Path -LiteralPath $PrinterDriverHelpers)) { throw "Shared printer driver helpers not found at $PrinterDriverHelpers" }
. $PrinterDriverHelpers

$StepCount = if ($ExistingPrinterData) { 4 } else { 3 }

# Asks keep / replace for entries that exist in the current PrinterData.json but differ.
# Returns the keys to replace. Keep all is the default, so nothing changes by accident.
function Read-ReplaceChoice {
    param([string]$What, [object[]]$Items)
    if (-not $Items.Count) { return @() }
    Write-Host ""
    Write-Host "$($Items.Count) $What already in your PrinterData.json with different details:" -ForegroundColor Yellow
    # One line each, so a long list stays readable before the question.
    $width = [Math]::Min(40, (@($Items | ForEach-Object { ([string]$_.Key).Length }) | Measure-Object -Maximum).Maximum)
    foreach ($i in $Items) { Write-Host ("  {0}  {1}" -f ([string]$i.Key).PadRight($width), ($i.Differences -join '; ')) }
    if ($NoPause) { Write-Host "  Kept as they are (-NoPause)."; return @() }
    Write-Host "  [K] Keep all as they are in your PrinterData.json (default)"
    Write-Host "  [R] Replace all with the exported details"
    Write-Host "  [O] Decide one by one"
    while ($true) {
        $a = ([string](Read-Host "K, R or O")).Trim().ToUpperInvariant()
        if ($a -eq "" -or $a -eq "K") { return @() }
        if ($a -eq "R") { return @($Items | ForEach-Object { $_.Key }) }
        if ($a -eq "O") {
            return @(foreach ($i in $Items) {
                if (([string](Read-Host "  Replace '$($i.Key)'? (y/n) [n]")).Trim() -ieq "y") { $i.Key }
            })
        }
    }
}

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
Write-Host "Step 1 of $($StepCount): exporting printer queues from $ServerName" -ForegroundColor Cyan
& "$PSScriptRoot\Export-PrinterServer-CSV.ps1" -ComputerName $ComputerName -OutputPath $CsvPath
if (!(Test-Path -LiteralPath $CsvPath)) { throw "No printers were exported from $ServerName. See the messages above." }

if ($EditSheet -and -not $NoPause) {
    Write-Host ""
    Write-Host "User Step 1: Choose which printers to stage for migration: on the spreadsheet that opens, untick Include (or set it to N) for any printer that should not be imported, and fix names or details if needed. After this, you will be able to review and compare to your present PrinterData.json." -ForegroundColor Yellow
    if (-not (& $EditSheet $CsvPath 'PrintServerExport')) {
        Write-Warning "Cancelled. Nothing was converted, packaged or merged. The exported list is at $CsvPath"
        return
    }
} elseif (-not $NoPause) {
    Write-Host ""
    Write-Host "Review the CSV now: set Include to N (or delete the row) for printers that should not migrate," -ForegroundColor Yellow
    Write-Host "and fix names or details if needed." -ForegroundColor Yellow
    Write-Host "  $CsvPath"
    Read-Host "Save and close the file, then press Enter to continue" | Out-Null
}

Write-Host ""
Write-Host "Step 2 of $($StepCount): converting to JSON" -ForegroundColor Cyan
& "$PSScriptRoot\Convert-PrinterCSV-ToJSON.ps1" -CsvPath $CsvPath -OutputPath $JsonPath -NoNextSteps
if (!(Test-Path -LiteralPath $JsonPath)) { throw "The CSV could not be converted. See the messages above." }
$Data = Get-Content -LiteralPath $JsonPath -Raw | ConvertFrom-Json

Write-Host ""
Write-Host "Step 3 of $($StepCount): packaging drivers" -ForegroundColor Cyan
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
$Merged = $null
if ($ExistingPrinterData) {
    Write-Host ""
    Write-Host "Step 4 of 4: adding these printers and drivers to a copy of your PrinterData.json" -ForegroundColor Cyan
    try {
        $LeafName   = Split-Path -Leaf $ExistingPrinterData
        $UpdateDir  = Join-Path $OutputDirectory 'PrinterData_Update'
        $UpdatePath = Join-Path $UpdateDir $LeafName
        $BackupPath = Join-Path (Join-Path $UpdateDir 'Original') $LeafName
        New-Item -ItemType Directory -Path (Split-Path $BackupPath -Parent) -Force | Out-Null
        Copy-Item -LiteralPath $ExistingPrinterData -Destination $BackupPath -Force

        $Live = Get-Content -LiteralPath $BackupPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
        $Plan = Get-PDPrinterDataMergePlan -Live $Live -Export $Data

        Write-Host ("  Printers: {0} new, {1} already there unchanged, {2} already there with different details" -f $Plan.NewPrinters.Count, $Plan.SamePrinters.Count, $Plan.ChangedPrinters.Count)
        Write-Host ("  Drivers : {0} new, {1} already there unchanged, {2} already there with different details" -f $Plan.NewDrivers.Count, $Plan.SameDrivers.Count, $Plan.ChangedDrivers.Count)
        foreach ($w in $Plan.IpWarnings) { Write-Warning $w }

        if (($Plan.ChangedPrinters.Count + $Plan.ChangedDrivers.Count) -and $EditSheet -and -not $NoPause) {
            # The decisions go in a sheet (same editor as the review): tick Replace, the rest are kept.
            $SheetPath = Join-Path $UpdateDir 'Already-in-PrinterData.csv'
            ConvertTo-PDMergeConflictSheet -Plan $Plan | Export-Csv -LiteralPath $SheetPath -NoTypeInformation -Encoding UTF8
            Write-Host ""
            Write-Host ("User Step 2: Review conflicts. {0} printer(s) and {1} driver(s) are already in your PrinterData.json with different data than your print server import." -f $Plan.ChangedPrinters.Count, $Plan.ChangedDrivers.Count) -ForegroundColor Yellow
            Write-Host "In the spreadsheet that opens, tick (or set to Y) in the Replace column for each one printer should be updated with the incoming data from your print server. Unticked ones stay exactly as they are in your live PrinterData.json." -ForegroundColor Yellow
            if (-not (& $EditSheet $SheetPath 'PrintServerConflicts')) { throw [System.OperationCanceledException]::new('cancelled in the sheet') }
            $Choice = Get-PDMergeConflictChoices -Rows @(Import-Csv -LiteralPath $SheetPath)
            $ReplacePrinters = $Choice.Printers
            $ReplaceDrivers  = $Choice.Drivers
        } else {
            $ReplacePrinters = Read-ReplaceChoice -What 'printer(s) are' -Items $Plan.ChangedPrinters
            $ReplaceDrivers  = Read-ReplaceChoice -What 'driver(s) are' -Items $Plan.ChangedDrivers
        }
        $Merged = Merge-PDPrinterData -Live $Live -Export $Data -ReplacePrinters $ReplacePrinters -ReplaceDrivers $ReplaceDrivers

        # UTF-8 without a byte-order mark, like a file saved from the Azure portal.
        [IO.File]::WriteAllText($UpdatePath, ($Merged.Data | ConvertTo-Json -Depth 30), (New-Object Text.UTF8Encoding($false)))

        Write-Host ""
        Write-Host "  Updated copy written: $UpdatePath" -ForegroundColor Green
        Write-Host ("    printers added {0}, replaced {1}; drivers added {2}, replaced {3}" -f $Merged.AddedPrinters.Count, $Merged.ReplacedPrinters.Count, $Merged.AddedDrivers.Count, $Merged.ReplacedDrivers.Count)
        if ($Merged.UnusedDrivers.Count) { Write-Host "    not added (no printer in the file uses them): $($Merged.UnusedDrivers -join ', ')" }

        $Before   = @(Test-PDPrinterData -Data $Live)
        $Problems = @(Test-PDPrinterData -Data $Merged.Data)
        if ($Problems.Count) {
            Write-Host ""
            Write-Warning "Fix these in the updated copy before uploading it:"
            foreach ($pr in $Problems) { Write-Host ("    {0}{1}" -f $pr, $(if ($Before -contains $pr) { '  (already in your current file)' } else { '' })) }
        }
    } catch [System.OperationCanceledException] {
        Write-Warning "Cancelled. No updated PrinterData.json was written; the export itself is complete."
        $Merged = $null
    } catch {
        Write-Warning "Could not build the updated PrinterData.json: $($_.Exception.Message)"
        $Merged = $null
    }
}

Write-Host ""
Write-Host "NEXT STEPS:" -ForegroundColor Yellow
if ($Merged) {
    $n = 1
    if ($Merged.ZipsNeeded.Count) {
        Write-Host "  $n. Upload these driver zips to blob storage first, each to the path shown (container/path):"
        foreach ($z in $Merged.ZipsNeeded) { Write-Host ("       {0}  ->  {1}" -f (Join-Path $OutputDirectory ($z -replace '/', '\')), $z) }
        $n++
    }
    Write-Host "  $n. Replace PrinterData.json in blob storage with the updated copy: in the Azure portal, open the"
    Write-Host "     container that holds it, choose Upload, select the file below, and tick 'Overwrite if files already exist'."
    Write-Host "       $UpdatePath"
    Write-Host "     Upload it soon: a change someone else makes to PrinterData.json in the meantime would be overwritten."
    Write-Host "     To undo, upload the original the same way: $BackupPath"
    $n++
    Write-Host "  $n. Do testing. We recommend at least 1 printer per driver on a test device before wider deployment."
} else {
    Write-Host "  1. Upload the 'Drivers' folder (inside the 'printers' folder above) into the 'printers' blob container. Check the JSON to confirm expected path for each driver."
    Write-Host "  2. Merge printers[] and drivers[] from $ServerName.PrinterData.json into the live PrinterData.json in your Azure Blob."
    Write-Host "     NOTE: Every PrinterName and every PresetDriver must appear only once after the merge."
    Write-Host "  3. Do testing. We recommend at least 1 printer per driver on a test device before wider deployment."
}