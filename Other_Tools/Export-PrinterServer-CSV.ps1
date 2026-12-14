<#
NOTE: Review the output before merging it into PrinterData.json. Installing a printer from
exported output has not been verified yet.

Exports the IP printer queues of a print server to a CSV for review.
Setup.ps1 runs this through Printer--Export-From-PrintServer (see Export-PrintServer.ps1).

  .\Export-PrinterServer-CSV.ps1                          # this computer is the print server
  .\Export-PrinterServer-CSV.ps1 -ComputerName PRINTSRV   # read a remote print server

Run with an account that has administrator rights on the print server.

Skipped by default (listed on screen): shared-printer connections, queues with no IP address
(PDF, Fax, USB, WSD...), and queues using Microsoft in-box drivers. -IncludeAll keeps them.
#>

param(
    [string]$ComputerName,
    [string]$OutputPath,
    [switch]$IncludeAll
)

$RepoRoot = (Split-Path $PSScriptRoot -Parent)
$WorkingDirectory = (Split-Path $RepoRoot -Parent)
if (!(Test-Path "$WorkingDirectory\TEMP")) { $WorkingDirectory = $PSScriptRoot }

# Blank, ".", "localhost" or this computer's own name all mean "local".
$Remote = @{}
if ($ComputerName -and $ComputerName -notin @('.', 'localhost', $env:COMPUTERNAME)) { $Remote.ComputerName = $ComputerName }
$PrintServerName = if ($Remote.Count) { $ComputerName } else { $env:COMPUTERNAME }


# --- Helpers --------------------------------------------------------------

# Suggest a PresetDriver "code" (links a printer to the drivers[] section of the JSON).
# Only a starting point - rename in the CSV to match your own convention.
function Get-PresetDriverCode {
    param([string]$DriverName)

    if ([string]::IsNullOrWhiteSpace($DriverName)) { return "" }

    $vendorMap = @{
        'HP'='HP'; 'Hewlett'='HP'; 'KONICA MINOLTA'='KM'; 'Konica'='KM'; 'Canon'='CANON'
        'Xerox'='XEROX'; 'Ricoh'='RICOH'; 'Brother'='BROTHER'; 'Lexmark'='LEXMARK'
        'Epson'='EPSON'; 'Kyocera'='KYOCERA'; 'Sharp'='SHARP'; 'Toshiba'='TOSHIBA'
    }
    $prefix = $null
    foreach ($key in $vendorMap.Keys) {
        if ($DriverName -match [regex]::Escape($key)) { $prefix = $vendorMap[$key]; break }
    }

    $slug = ($DriverName -replace '[^A-Za-z0-9]+', '_').Trim('_').ToUpper()
    if ($prefix -and $slug -notmatch "^$prefix`_") { $slug = "$prefix`_$slug" }

    return "$slug`_WIN_X64"
}

# Zero-pad an IPv4 address to match the "010.009.028.106" PortName style used in the
# JSON template. Anything that is not a clean IPv4 address is returned unchanged.
function Get-PaddedIP {
    param([string]$IP)

    if ([string]::IsNullOrWhiteSpace($IP)) { return "" }
    $octets = $IP.Trim() -split '\.'
    if ($octets.Count -ne 4) { return $IP }
    try {
        return ($octets | ForEach-Object { '{0:000}' -f [int]$_ }) -join '.'
    } catch {
        return $IP
    }
}


# --- Main -----------------------------------------------------------------

Try {

    Write-Host "Reading printers from: $PrintServerName"

    $printers = @(Get-Printer @Remote -ErrorAction Stop)

    # Read ports and drivers once (one round trip each against a remote server).
    $portByName = @{}
    Get-PrinterPort @Remote -ErrorAction Stop | ForEach-Object { $portByName[$_.Name] = $_ }

    $driverByName = @{}
    Get-PrinterDriver @Remote -ErrorAction Stop |
        Where-Object { $_.PrinterEnvironment -eq 'Windows x64' } |
        ForEach-Object { $driverByName[$_.Name] = $_ }

    $results = @()
    $skipped = @()

    foreach ($printer in ($printers | Sort-Object Name)) {

        $port = $portByName[$printer.PortName]
        $ip = if ($port) { [string]$port.PrinterHostAddress } else { "" }
        # Some ports store "010.009.028.106". PrinterIP must be plain: Windows can read leading zeros as octal.
        if ($ip -match '^\s*(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\s*$') { $ip = ($Matches[1..4] | ForEach-Object { [int]$_ }) -join '.' }

        if (-not $IncludeAll) {
            $reason = $null
            if ([string]$printer.Type -eq 'Connection') { $reason = "connection to a shared printer" }
            elseif ([string]::IsNullOrWhiteSpace($ip)) { $reason = "no IP address on port '$($printer.PortName)'" }
            elseif ($printer.DriverName -match '^Microsoft|Universal Print Class|^Remote Desktop') { $reason = "in-box driver '$($printer.DriverName)'" }
            if ($reason) { $skipped += "$($printer.Name) - $reason"; continue }
        }

        $driver = $driverByName[$printer.DriverName]
        if (-not $driver) { Write-Warning "'$($printer.Name)': no 64-bit driver named '$($printer.DriverName)' on $PrintServerName." }

        # COLUMN CONVENTION (used by Convert-PrinterCSV-ToJSON.ps1)
        #   *_EXCLUDED      - reference only, never written to the JSON.
        #   everything else - carried into each printer object, unless empty in every row.
        $paddedIP = Get-PaddedIP -IP $ip
        $results += [PSCustomObject]@{
            PrinterName              = $printer.Name
            PrinterIP                = $ip
            PortName                 = if ($paddedIP) { $paddedIP } else { $printer.PortName }
            PortName_Raw_EXCLUDED    = $printer.PortName
            PortName_Padded_EXCLUDED = $paddedIP
            PresetDriver             = Get-PresetDriverCode -DriverName $printer.DriverName
            DriverName               = $printer.DriverName
            # Bare file name: the installer looks for it at the root of the DriverZip.
            INFFile                  = if ($driver.InfPath) { Split-Path $driver.InfPath -Leaf } else { "" }
            INFPath_Full_EXCLUDED    = $driver.InfPath

            # Optional fields to fill in by hand. Model is not stored on a print server.
            Model                    = ""
            Location                 = $printer.Location
            Comment                  = $printer.Comment
            Asset                    = ""
            Department               = ""
        }
    }

    if ($skipped.Count) {
        Write-Host ""
        Write-Host "Skipped $($skipped.Count) queue(s):" -ForegroundColor Yellow
        $skipped | ForEach-Object { Write-Host "  $_" }
    }

    if ($results.Count -eq 0) { Write-Warning "No IP printers found on $PrintServerName. Nothing exported."; return }

    if (-not $OutputPath) {
        $OutputPath = "$WorkingDirectory\TEMP\PrintServer_Exports\$PrintServerName.Export.$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
    }
    $parent = Split-Path $OutputPath -Parent
    if ($parent -and !(Test-Path $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }

    $results | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8 -ErrorAction Stop

    $results | Format-Table PrinterName, PrinterIP, DriverName -AutoSize | Out-Host
    Write-Host "Exported $($results.Count) printer(s) to CSV at $OutputPath"

} Catch {

    Write-Warning "Process failed: $_"

}

Write-Host "Finished"
