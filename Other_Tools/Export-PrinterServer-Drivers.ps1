<#
NOTE: Review the output before merging it into PrinterData.json. Installing a printer from
an exported zip has not been verified yet.

INSTRUCTIONS:
Run this on the print server, or point it at one with -ComputerName.

Remote: each driver is read from the server's print$ share (x64\PCC\<package>.cab). That is
where a print server keeps complete driver packages for its clients, so no administrator
rights are needed. A driver with no cab there is read through the server's C$ share
instead, which does need administrator rights on the server.
Setup.ps1 runs this through Printer--Export-From-PrintServer (see Export-PrintServer.ps1).

WHAT IT DOES AND WHY

This is the backfill counterpart to Convert-VendorPack-ToDriverZip.ps1:
instead of ingesting a manufacturer's pack, it harvests the drivers your print
server is ALREADY using, and emits blob-ready zips plus the matching
"drivers" JSON entries.

The key insight is that you do not have to guess which files a driver needs.
When a printer driver is installed, Windows stages a flattened, complete,
minimal copy of it into the Driver Store:

    C:\Windows\System32\DriverStore\FileRepository\<inf>_<arch>_<hash>\

Windows has already resolved exactly which files that INF references. That
folder IS the "gutted" driver package you would otherwise hand-build - and
Get-PrinterDriver hands you the path to it directly via its InfPath property,
so no elevation and no pnputil call is needed to read it.

Even better, these are the exact driver VERSIONS currently working in
production on the print server, rather than whatever is newest on a vendor site.

Falls back to `pnputil /export-driver` (which DOES need admin) only for the
unusual case where a driver's InfPath is not inside the Driver Store.

USAGE
  .\Export-PrinterServer-Drivers.ps1 -Analyze     # list what would be exported
  .\Export-PrinterServer-Drivers.ps1              # export every in-use driver
  .\Export-PrinterServer-Drivers.ps1 -DriverName "KONICA MINOLTA Universal PCL"

#>

param(
    # Export only these drivers. Default: every driver actually used by a printer.
    [string[]]$DriverName,

    # Print server to read. Blank = this computer.
    [string]$ComputerName,

    # Include Microsoft in-box drivers (Print to PDF, XPS, IPP class...).
    # Off by default - they ship with Windows and do not need deploying.
    [switch]$IncludeMicrosoft,

    # Export every installed printer driver, not just those in use by a printer.
    [switch]$AllInstalled,

    [string]$BlobPathPrefix = "printers/Drivers",

    [string]$OutputDirectory,

    # Report only; build nothing.
    [switch]$Analyze,

    # Set by Export-PrintServer.ps1, which prints its own next steps.
    [switch]$NoNextSteps
)

# Resolve our own folder even when run via paste/selection, where $PSScriptRoot is empty.
$ScriptDir = $PSScriptRoot
if (-not $ScriptDir) { $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $ScriptDir) { $ScriptDir = (Get-Location).Path }

$RepoRoot = Split-Path $ScriptDir -Parent
$WorkingDirectory = Split-Path $RepoRoot -Parent
if (!(Test-Path "$WorkingDirectory\TEMP")) { $WorkingDirectory = $ScriptDir }

# Blank, ".", "localhost" or this computer's own name all mean "local".
$Remote = @{}
if ($ComputerName -and $ComputerName -notin @('.', 'localhost', $env:COMPUTERNAME)) { $Remote.ComputerName = $ComputerName }
$PrintServerName = if ($Remote.Count) { $ComputerName } else { $env:COMPUTERNAME }
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = "$WorkingDirectory\TEMP\PrintServer_Drivers"
}


# --- Helpers --------------------------------------------------------------

# Shared brand list, folder and PresetDriver naming (one copy for every printer-driver tool).
$PrinterDriverHelpers = "$ScriptDir\PrinterDriver_Helpers.ps1"
if (-not (Test-Path -LiteralPath $PrinterDriverHelpers)) { throw "Shared printer driver helpers not found at $PrinterDriverHelpers" }
. $PrinterDriverHelpers

function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}


$ServerSuffix = Get-ServerSuffix -Name $PrintServerName

# --- Main -----------------------------------------------------------------

Try {

    Write-Host "Print server: $PrintServerName"

    # --- 1. Decide which drivers we care about ----------------------------
    if ($AllInstalled) {
        $TargetNames = @(Get-PrinterDriver @Remote -ErrorAction Stop | Select-Object -ExpandProperty Name -Unique)
        Write-Host "Scope: ALL installed printer drivers"
    } else {
        # Only drivers actually bound to a printer - mirrors the CSV export's intent.
        $TargetNames = @(Get-Printer @Remote -ErrorAction Stop | Select-Object -ExpandProperty DriverName -Unique)
        Write-Host "Scope: drivers in use by printers on this server"
    }

    if (-not $IncludeMicrosoft) {
        $TargetNames = @($TargetNames | Where-Object {
            $_ -notmatch '^Microsoft' -and $_ -notmatch 'Universal Print Class' -and $_ -notmatch '^Remote Desktop'
        })
    }

    if ($DriverName) {
        $TargetNames = @($TargetNames | Where-Object { $DriverName -contains $_ })
        if ($TargetNames.Count -eq 0) { Write-Warning "No driver named '$($DriverName -join ''', ''')' is present. Run with -Analyze to list them."; return }
    }

    if ($TargetNames.Count -eq 0) { Write-Warning "Nothing to export."; return }

    # --- 2. Resolve each driver to its Driver Store package ---------------
    $Resolved = foreach ($name in ($TargetNames | Sort-Object)) {

        # A server can hold x86, x64 and ARM64 drivers under one name; only x64 is deployed.
        $drv = Get-PrinterDriver @Remote -Name $name -ErrorAction SilentlyContinue |
            Where-Object { $_.PrinterEnvironment -eq 'Windows x64' } | Select-Object -First 1
        if (-not $drv) {
            Write-Warning "No 64-bit driver details for '$name' - skipping."
            continue
        }

        $inStore = ($drv.InfPath -like '*\DriverStore\FileRepository\*')
        $pkgDir  = if ($drv.InfPath) { Split-Path $drv.InfPath -Parent } else { $null }
        $pkgCab  = $null
        $files   = 0
        $sizeMB  = 0

        if ($pkgDir -and $Remote.Count) {
            # The print server keeps each package as print$\x64\PCC\<driver store folder name>.cab.
            $cab = "\\$PrintServerName\print$\x64\PCC\$(Split-Path $pkgDir -Leaf).cab"
            if ($inStore -and (Test-Path -LiteralPath $cab -PathType Leaf -ErrorAction SilentlyContinue)) {
                $pkgCab = $cab
                $sizeMB = [math]::Round((Get-Item -LiteralPath $cab).Length / 1MB, 2)
            }
            # Otherwise InfPath is a path on the print server; reach it through the admin share.
            $pkgDir = "\\$PrintServerName\" + ($pkgDir -replace '^([A-Za-z]):\\', '$1$$\')
        }

        $readable = [bool]$pkgCab -or [bool]($pkgDir -and (Test-Path -LiteralPath $pkgDir -ErrorAction SilentlyContinue))
        if ($inStore -and $readable -and -not $pkgCab) {
            $fi = @(Get-ChildItem -LiteralPath $pkgDir -Recurse -File -ErrorAction SilentlyContinue)
            $files  = $fi.Count
            $sizeMB = [math]::Round((($fi | Measure-Object Length -Sum).Sum) / 1MB, 2)
        }

        [PSCustomObject][ordered]@{
            DriverName   = $drv.Name
            Manufacturer = $drv.Manufacturer
            INFFile      = if ($drv.InfPath) { Split-Path $drv.InfPath -Leaf } else { "" }
            InfPath      = $drv.InfPath
            PackageDir   = $pkgDir
            PackageCab   = $pkgCab
            InDriverStore= $inStore
            Readable     = $readable
            FileCount    = $files
            SizeMB       = $sizeMB
        }
    }

    $Resolved = @($Resolved)

    # --- 3. Report --------------------------------------------------------
    Write-Host ""
    Write-Host "=== DRIVERS FOUND ($($Resolved.Count)) ===" -ForegroundColor Cyan
    foreach ($r in $Resolved) {
        Write-Host ""
        Write-Host ("  {0}" -f $r.DriverName) -ForegroundColor Yellow
        Write-Host ("      INF        : {0}" -f $r.INFFile)
        if ($r.InDriverStore -and -not $r.Readable) {
            Write-Host ("      NOT READABLE: {0}" -f $r.PackageDir) -ForegroundColor Magenta
        } elseif ($r.PackageCab) {
            Write-Host ("      Package    : {0}" -f $r.PackageCab)
            Write-Host ("      Size       : {0} MB (compressed)" -f $r.SizeMB)
        } elseif ($r.InDriverStore) {
            Write-Host ("      Package    : {0}" -f $r.PackageDir)
            Write-Host ("      Contents   : {0} files, {1} MB" -f $r.FileCount, $r.SizeMB)
        } else {
            Write-Host ("      NOT in Driver Store - will need pnputil /export-driver (admin)") -ForegroundColor Magenta
            Write-Host ("      InfPath    : {0}" -f $r.InfPath)
        }
    }

    if ($Analyze) {
        Write-Host ""
        Write-Host "-Analyze specified; nothing was exported."
        return
    }

    if (!(Test-Path $OutputDirectory)) { New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null }

    # --- 4. Package each driver ------------------------------------------
    $Entries = New-Object System.Collections.ArrayList
    $IsAdmin = Test-IsAdmin

    foreach ($r in $Resolved) {

        $SafeName = ($r.DriverName -replace '[^A-Za-z0-9]+','_').Trim('_')
        $Vendor   = Get-VendorFolder -DriverName $r.DriverName -Manufacturer $r.Manufacturer
        $ZipName  = "$SafeName-x64-$ServerSuffix.zip"
        # Two driver names can reduce to the same file name; keep both zips.
        $n = 1
        while ($Entries | Where-Object { $_.DriverZip -like "*/$Vendor/$ZipName" }) { $n++; $ZipName = "$SafeName-$n-x64-$ServerSuffix.zip" }
        $BlobPath = "$($BlobPathPrefix.TrimEnd('/'))/$Vendor/$ZipName"
        # Local folders mirror the blob path, so the whole tree can be uploaded as is.
        $ZipPath  = Join-Path $OutputDirectory ($BlobPath -replace '/', '\')
        $SourceDir = $null
        $ExtractDir = $null

        if ($r.PackageCab) {

            # Remote, from print$: unpack the server's own copy of the package. Unpacked in the
            # PowerDeploy TEMP folder, outside the output folder, so an interrupted run leaves
            # nothing in the tree that gets uploaded.
            $ExtractDir = Join-Path "$WorkingDirectory\TEMP\PrintServer_Unpack" $SafeName
            if (Test-Path -LiteralPath $ExtractDir) { Remove-Item -LiteralPath $ExtractDir -Recurse -Force }
            New-Item -ItemType Directory -Path $ExtractDir -Force | Out-Null
            Write-Host "Unpacking '$($r.DriverName)' from: $($r.PackageCab)"
            $out = & "$env:WINDIR\System32\expand.exe" -F:* $r.PackageCab $ExtractDir 2>&1
            if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath (Join-Path $ExtractDir $r.INFFile))) {
                Write-Warning "Could not unpack '$($r.DriverName)' (expand exit $LASTEXITCODE, or $($r.INFFile) missing). Skipping."
                $out | Select-Object -Last 3 | ForEach-Object { Write-Host "      $_" }
                Remove-Item -LiteralPath $ExtractDir -Recurse -Force -ErrorAction SilentlyContinue
                continue
            }
            $SourceDir = $ExtractDir

        } elseif ($r.InDriverStore -and $r.Readable) {

            # Normal path: Windows already flattened and resolved this for us.
            $SourceDir = $r.PackageDir

        } else {

            if ($Remote.Count -and -not $r.InDriverStore) {
                Write-Warning "'$($r.DriverName)' is not in the Driver Store on $PrintServerName (INF: '$($r.InfPath)'). Run this on the print server instead. Skipping."
                continue
            }
            if ($Remote.Count) {
                Write-Warning "'$($r.DriverName)': no package in \\$PrintServerName\print$\x64\PCC, and '$($r.PackageDir)' is not readable (needs administrator rights on $PrintServerName). Run this on the print server instead. Skipping."
                continue
            }
            if (-not $r.InfPath) {
                Write-Warning "'$($r.DriverName)' has no INF path recorded. Skipping - get its driver pack from the manufacturer."
                continue
            }

            # Fallback: ask Windows to export it. Requires elevation.
            if (-not $IsAdmin) {
                Write-Warning "'$($r.DriverName)' is not in the Driver Store and needs admin to export. Skipping - re-run elevated."
                continue
            }
            $ExportDir = Join-Path $OutputDirectory "$SafeName-EXPORT"
            if (Test-Path $ExportDir) { Remove-Item -LiteralPath $ExportDir -Recurse -Force }
            New-Item -ItemType Directory -Path $ExportDir -Force | Out-Null

            $published = Split-Path $r.InfPath -Leaf
            Write-Host "Exporting '$($r.DriverName)' via pnputil ($published)..."
            & "$env:WINDIR\System32\pnputil.exe" /export-driver $published $ExportDir | Out-Null
            if ($LASTEXITCODE -ne 0) { Write-Warning "pnputil export failed for '$($r.DriverName)' (exit $LASTEXITCODE). Skipping."; continue }
            $SourceDir = $ExportDir
        }

        Write-Host "Packaging '$($r.DriverName)' from: $SourceDir"
        try {
            New-Item -ItemType Directory -Path (Split-Path $ZipPath -Parent) -Force -ErrorAction Stop | Out-Null
            Compress-Archive -Path (Join-Path $SourceDir '*') -DestinationPath $ZipPath -Force -ErrorAction Stop
        } catch {
            Write-Warning "Could not package '$($r.DriverName)': $_"
            continue
        } finally {
            if ($ExtractDir) { Remove-Item -LiteralPath $ExtractDir -Recurse -Force -ErrorAction SilentlyContinue }
        }

        $ZipMB = [math]::Round((Get-Item $ZipPath).Length / 1MB, 2)
        Write-Host ("   -> {0} ({1} MB)" -f $ZipName, $ZipMB) -ForegroundColor Green

        # TODO: record which printers were OBSERVED using this driver.
        #
        # Running here on the print server, we can see exactly which queues are
        # bound to each driver - Get-Printer returns DriverName per printer, so
        # grouping by it costs nothing and needs no network calls. That is real
        # evidence from this environment, and arguably more useful than a
        # vendor's theoretical list of every model a universal driver supports.
        #
        # Two caveats to settle before building it:
        #
        #  1. This yields QUEUE NAMES, not models. Nothing on the port exposes a
        #     model - Description is just "Standard TCP/IP Port" and SNMPEnabled
        #     is commonly False. True model strings require an SNMP query to the
        #     device (OID 1.3.6.1.2.1.25.3.2.1.3.1 - which is what HP's own UPD
        #     does; see hpcu3456SPS.xml inside their pack). That is separate work.
        #     Queue names only help if your naming convention embeds the model.
        #
        #  2. It should go in its OWN field (e.g. ObservedOn), not KnownModels.
        #     KnownModels is hand-curated truth; writing machine output into it
        #     means a re-run silently clobbers notes someone wrote by hand.
        #
        # Deferred deliberately - not blocking, and the field is documentation
        # only (the installer never reads KnownModels).
        [void]$Entries.Add([PSCustomObject][ordered]@{
            PresetDriver = Get-PresetDriverCode -DriverName $r.DriverName -ServerSuffix $ServerSuffix
            DriverName   = $r.DriverName
            INFFile      = $r.INFFile
            DriverZip    = $BlobPath
            KnownModels  = "FILL_IN_MODELS_THIS_COVERS"
        })
    }

    if ($Entries.Count -eq 0) { Write-Warning "No drivers were packaged."; return }

    # --- 5. Emit the drivers[] JSON ---------------------------------------
    $JsonPath = Join-Path $OutputDirectory "$PrintServerName.drivers.json"
    ([PSCustomObject]@{ drivers = @($Entries) }) | ConvertTo-Json -Depth 5 |
        Out-File -FilePath $JsonPath -Encoding UTF8 -Force

    Write-Host ""
    Write-Host "=== DONE ===" -ForegroundColor Green
    Write-Host ("  Drivers packaged : {0}" -f $Entries.Count)
    Write-Host ("  Output folder    : {0}" -f $OutputDirectory)
    Write-Host ("  JSON entries     : {0}" -f $JsonPath)
    if ($NoNextSteps) { return }

    Write-Host ""
    Write-Host "NEXT STEPS:" -ForegroundColor Yellow
    Write-Host "  1. Upload each zip to the exact path in its DriverZip field."
    Write-Host "     These are grouped by manufacturer, e.g:"
    foreach ($e in ($Entries | Select-Object -First 3)) { Write-Host ("       {0}" -f $e.DriverZip) }
    Write-Host "     Anything whose manufacturer could not be identified goes under /Other."
    Write-Host "  2. Merge the 'drivers' array into your printer JSON."
    Write-Host "  3. Fill in KnownModels for each entry."
    Write-Host "  4. The PresetDriver codes here match Export-PrinterServer-CSV.ps1,"
    Write-Host "     so printers[] and drivers[] should line up."

} Catch {
    Write-Warning "Failed: $_"
}

Write-Host "Finished"
