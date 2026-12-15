<#
Shared naming rules for printer drivers: the brand list, the blob folder a driver zip goes
in, the suggested PresetDriver code, and the print-server name suffix.

Loaded (dot-sourced) by:
    Export-PrinterServer-CSV.ps1, Export-PrinterServer-Drivers.ps1,
    Convert-PrinterCSV-ToJSON.ps1, Convert-VendorPack-ToDriverZip.ps1
so every tool puts the same driver in the same folder under the same code.

Functions only: no param() block, no output and no side effects when dot-sourced.
#>

function Get-PDPrinterBrandList {
    <#
      The ONLY list of printer brands. Each row: a pattern matched against a name, and the blob
      folder (exact spelling and case: Azure Blob paths are case-sensitive). Several rows may
      share one folder (e.g. HP and Hewlett-Packard).

      Rows are checked top to bottom and the first match wins. That only matters for a name
      that contains two different brands.

      To add a brand, add a row here. Patterns match brand names only, never model numbers.
    #>
    return @(
        @{ Pattern = 'KONICA\s*MINOLTA';     Folder = 'KonicaMinolta' }
        @{ Pattern = '\bKonica\b';           Folder = 'KonicaMinolta' }
        @{ Pattern = 'Hewlett[-\s]?Packard'; Folder = 'HP' }
        @{ Pattern = '\bHP\b';               Folder = 'HP' }
        @{ Pattern = '\bCanon\b';            Folder = 'Canon' }
        @{ Pattern = '\bXerox\b';            Folder = 'Xerox' }
        @{ Pattern = '\bRicoh\b';            Folder = 'Ricoh' }
        @{ Pattern = '\bBrother\b';          Folder = 'Brother' }
        @{ Pattern = '\bLexmark\b';          Folder = 'Lexmark' }
        @{ Pattern = '\bEpson\b';            Folder = 'Epson' }
        @{ Pattern = '\bKyocera\b';          Folder = 'Kyocera' }
        @{ Pattern = '\bSharp\b';            Folder = 'Sharp' }
        @{ Pattern = '\bToshiba\b';          Folder = 'Toshiba' }
        @{ Pattern = '\bOKI\b';              Folder = 'OKI' }
        @{ Pattern = '\bZebra\b';            Folder = 'Zebra' }
        @{ Pattern = '\bDymo\b';             Folder = 'Dymo' }
        @{ Pattern = '\bEvolis\b';           Folder = 'Evolis' }
        # FARGO card printers are an HID Global brand.
        @{ Pattern = '\bHID\b';              Folder = 'HID' }
        @{ Pattern = '\bFargo\b';            Folder = 'HID' }
        @{ Pattern = '\bSamsung\b';          Folder = 'Samsung' }
        @{ Pattern = '\bDell\b';             Folder = 'Dell' }
        @{ Pattern = '\bAdobe\b';            Folder = 'Adobe' }
        @{ Pattern = '\bMicrosoft\b';        Folder = 'Microsoft' }
    )
}

function Get-PDPrinterBrand {
    <#
      Finds a driver's brand in two steps, both against Get-PDPrinterBrandList:
        1. the manufacturer the driver declares (Get-PrinterDriver's Manufacturer, or the
           INF's [Manufacturer] name): the field whose job is to say who made the driver;
        2. if that names no known brand, or is not available, the driver name.
      Returns the matching row, or $null. The result always comes from the list: neither
      text is ever used as a folder name itself.
    #>
    param([string]$DriverName, [string]$Manufacturer)

    foreach ($text in @($Manufacturer, $DriverName)) {
        if ([string]::IsNullOrWhiteSpace($text)) { continue }
        foreach ($row in (Get-PDPrinterBrandList)) {
            if ($text -imatch $row.Pattern) { return $row }
        }
    }
    return $null
}

function Get-VendorFolder {
    # The blob folder for a driver zip: printers/Drivers/<folder>/<zip>. "Other" when no brand is found.
    param([string]$DriverName, [string]$Manufacturer)

    $brand = Get-PDPrinterBrand -DriverName $DriverName -Manufacturer $Manufacturer
    if ($brand) { return $brand.Folder }
    return 'Other'
}

function Get-PresetDriverCode {
    <#
      Suggested PresetDriver code, fields separated by hyphens:
          <DRIVER NAME>-WIN-<ARCH>[-<SERVER>]
        "HP Color LaserJet Pro M478f-9f PCL-6 (V4)" + PRINTSRV
            -> HP_COLOR_LASERJET_PRO_M478F_9F_PCL_6_V4-WIN-X64-PRINTSRV
      Inside the driver-name field, words are joined by underscores. No brand prefix is added.
      -Arch is x64 for print-server exports; a vendor pack passes what its INF declares, kept
      as one field ("x64-arm64" -> -WIN-X64_ARM64). -SERVER only for print-server exports.
    #>
    param([string]$DriverName, [string]$ServerSuffix, [string]$Arch = 'x64')

    if ([string]::IsNullOrWhiteSpace($DriverName)) { return "" }

    $slug = ($DriverName -replace '[^A-Za-z0-9]+', '_').Trim('_').ToUpper()

    $code = "$slug-WIN-" + ($Arch -replace '[^A-Za-z0-9]+', '_').Trim('_').ToUpper()
    if ($ServerSuffix) { $code = "$code-$ServerSuffix" }
    return $code
}

function Get-ServerSuffix {
    <#
      The print server's name as used in exported zip names and PresetDriver codes.
      A host name is shortened to its first label (printsrv.example.org -> PRINTSRV);
      an IP address keeps all of it (192.168.1.20 -> 192_168_1_20).
    #>
    param([string]$Name)

    if ($Name -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { $Name = ($Name -split '\.')[0] }
    return ($Name -replace '[^A-Za-z0-9]+', '_').Trim('_').ToUpper()
}
