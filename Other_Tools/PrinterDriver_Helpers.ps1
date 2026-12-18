<#
Shared rules for printer drivers: the brand list, the blob folder a driver zip goes in, the
suggested PresetDriver code, the print-server name suffix, and merging a print-server export into
a copy of PrinterData.json.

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

# ---------------------------------------------------------------------------
# Merging a print-server export into a copy of PrinterData.json
# ---------------------------------------------------------------------------
# Nothing here reads or writes files or blob storage, and nothing asks questions: the caller
# loads both JSON objects, asks keep/replace, and writes the result.
#
# The printer installer matches PrinterName and PresetDriver with -eq: case-insensitive, but
# spaces count. Every comparison here does exactly the same, so "Lib " and "Lib" stay different.

function Get-PDPrinterDataKey {
    param([object]$Value)
    if ($null -eq $Value) { return '' }
    return ([string]$Value).ToLowerInvariant()
}

function Get-PDPrinterDataDifferences {
    # "Field: old -> new" for each of $Fields whose values differ between two entries.
    param($Old, $New, [string[]]$Fields)
    $out = @()
    foreach ($f in $Fields) {
        $a = [string]$Old.$f; $b = [string]$New.$f
        if ((Get-PDPrinterDataKey $a) -ne (Get-PDPrinterDataKey $b)) { $out += "${f}: '$a' -> '$b'" }
    }
    return ,$out
}

function Get-PDPrinterDataMergePlan {
    <#
      Compares an export with the current PrinterData.json, without changing either.
        Printers, matched by PrinterName: new / identical / changed (PortName, PrinterIP or
        PresetDriver differ).
        Drivers, matched by PresetDriver: new / identical / changed (DriverName, INFFile or
        DriverZip differ).
        IpWarnings: an exported printer whose IP is already used by a printer with another name.
    #>
    param([Parameter(Mandatory = $true)]$Live, [Parameter(Mandatory = $true)]$Export)

    $liveByName = @{}
    foreach ($p in @($Live.printers)) { $k = Get-PDPrinterDataKey $p.PrinterName; if ($k -and -not $liveByName.ContainsKey($k)) { $liveByName[$k] = $p } }
    $liveByCode = @{}
    foreach ($d in @($Live.drivers)) { $k = Get-PDPrinterDataKey $d.PresetDriver; if ($k -and -not $liveByCode.ContainsKey($k)) { $liveByCode[$k] = $d } }

    $plan = [PSCustomObject]@{
        NewPrinters = @(); SamePrinters = @(); ChangedPrinters = @()
        NewDrivers  = @(); SameDrivers  = @(); ChangedDrivers  = @()
        IpWarnings  = @()
    }

    $seen = @{}
    foreach ($p in @($Export.printers)) {
        if ($null -eq $p) { continue }
        $k = Get-PDPrinterDataKey $p.PrinterName
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k] = $true
        if (-not $liveByName.ContainsKey($k)) { $plan.NewPrinters += $p }
        else {
            $diff = Get-PDPrinterDataDifferences -Old $liveByName[$k] -New $p -Fields @('PortName', 'PrinterIP', 'PresetDriver')
            if ($diff.Count) { $plan.ChangedPrinters += [PSCustomObject]@{ Key = [string]$p.PrinterName; Existing = $liveByName[$k]; Exported = $p; Differences = $diff } }
            else { $plan.SamePrinters += $p }
        }
        $ip = Get-PDPrinterDataKey $p.PrinterIP
        if ($ip) {
            foreach ($lp in @($Live.printers | Where-Object { (Get-PDPrinterDataKey $_.PrinterIP) -eq $ip -and (Get-PDPrinterDataKey $_.PrinterName) -ne $k })) {
                $plan.IpWarnings += "'$($p.PrinterName)' has the same IP address ($($p.PrinterIP)) as existing printer '$($lp.PrinterName)'."
            }
        }
    }

    $seen = @{}
    foreach ($d in @($Export.drivers)) {
        if ($null -eq $d) { continue }
        $k = Get-PDPrinterDataKey $d.PresetDriver
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k] = $true
        if (-not $liveByCode.ContainsKey($k)) { $plan.NewDrivers += $d }
        else {
            $diff = Get-PDPrinterDataDifferences -Old $liveByCode[$k] -New $d -Fields @('DriverName', 'INFFile', 'DriverZip')
            # Blob paths are case-sensitive, so a DriverZip that differs only in case is a change.
            if (-not $diff.Count -and [string]$liveByCode[$k].DriverZip -cne [string]$d.DriverZip) { $diff = @("DriverZip: '$($liveByCode[$k].DriverZip)' -> '$($d.DriverZip)'") }
            if ($diff.Count) { $plan.ChangedDrivers += [PSCustomObject]@{ Key = [string]$d.PresetDriver; Existing = $liveByCode[$k]; Exported = $d; Differences = $diff } }
            else { $plan.SameDrivers += $d }
        }
    }
    return $plan
}

function Set-PDPrinterDataFields {
    # Copies every field of $From onto $To. Fields only $To has (hand-added notes) are kept.
    param($To, $From)
    foreach ($prop in $From.PSObject.Properties) {
        if ($To.PSObject.Properties[$prop.Name]) { $To.($prop.Name) = $prop.Value }
        else { $To | Add-Member -NotePropertyName $prop.Name -NotePropertyValue $prop.Value }
    }
}

function Merge-PDPrinterData {
    <#
      Returns a merged COPY of $Live (other top-level fields kept) plus what changed.
        New printers are added. An existing printer is replaced only when its name is in
        -ReplacePrinters, otherwise kept as it is.
        A new driver is added only if a printer in the merged result uses its code. An existing
        driver is replaced only when its code is in -ReplaceDrivers.
        ZipsNeeded: the DriverZip of every driver added or replaced (those must be uploaded).
    #>
    param(
        [Parameter(Mandatory = $true)]$Live,
        [Parameter(Mandatory = $true)]$Export,
        [string[]]$ReplacePrinters = @(),
        [string[]]$ReplaceDrivers = @()
    )

    $merged = $Live | ConvertTo-Json -Depth 30 | ConvertFrom-Json
    $printers = New-Object System.Collections.ArrayList
    foreach ($p in @($merged.printers)) { if ($null -ne $p) { [void]$printers.Add($p) } }
    $drivers = New-Object System.Collections.ArrayList
    foreach ($d in @($merged.drivers)) { if ($null -ne $d) { [void]$drivers.Add($d) } }

    # Blank keys are dropped: "keep all" arrives as $null, which would otherwise become one
    # blank key and replace a printer or driver whose name or code is blank.
    $replaceP = @($ReplacePrinters | Where-Object { $_ } | ForEach-Object { Get-PDPrinterDataKey $_ })
    $replaceD = @($ReplaceDrivers  | Where-Object { $_ } | ForEach-Object { Get-PDPrinterDataKey $_ })
    $result = [PSCustomObject]@{ Data = $null; AddedPrinters = @(); ReplacedPrinters = @(); AddedDrivers = @(); ReplacedDrivers = @(); UnusedDrivers = @(); ZipsNeeded = @() }

    foreach ($p in @($Export.printers)) {
        if ($null -eq $p) { continue }
        $k = Get-PDPrinterDataKey $p.PrinterName
        $existing = $printers | Where-Object { (Get-PDPrinterDataKey $_.PrinterName) -eq $k } | Select-Object -First 1
        if (-not $existing) {
            [void]$printers.Add(($p | ConvertTo-Json -Depth 10 | ConvertFrom-Json)); $result.AddedPrinters += [string]$p.PrinterName
        } elseif ($k -and $replaceP -contains $k) {
            Set-PDPrinterDataFields -To $existing -From $p; $result.ReplacedPrinters += [string]$p.PrinterName
        }
    }

    $used = @($printers | ForEach-Object { Get-PDPrinterDataKey $_.PresetDriver } | Where-Object { $_ })
    foreach ($d in @($Export.drivers)) {
        if ($null -eq $d) { continue }
        $k = Get-PDPrinterDataKey $d.PresetDriver
        $existing = $drivers | Where-Object { (Get-PDPrinterDataKey $_.PresetDriver) -eq $k } | Select-Object -First 1
        if (-not $existing) {
            if ($used -contains $k) {
                [void]$drivers.Add(($d | ConvertTo-Json -Depth 10 | ConvertFrom-Json)); $result.AddedDrivers += [string]$d.PresetDriver; $result.ZipsNeeded += [string]$d.DriverZip
            } else { $result.UnusedDrivers += [string]$d.PresetDriver }
        } elseif ($k -and $replaceD -contains $k) {
            Set-PDPrinterDataFields -To $existing -From $d; $result.ReplacedDrivers += [string]$d.PresetDriver; $result.ZipsNeeded += [string]$d.DriverZip
        }
    }

    # Assigned directly: routing a one-item list through an if/else expression would unwrap it
    # into a single object, and the saved file would hold "printers": { } instead of a list.
    if ($merged.PSObject.Properties['printers']) { $merged.printers = @($printers) } else { $merged | Add-Member -NotePropertyName printers -NotePropertyValue @($printers) }
    if ($merged.PSObject.Properties['drivers'])  { $merged.drivers  = @($drivers) }  else { $merged | Add-Member -NotePropertyName drivers  -NotePropertyValue @($drivers) }
    $result.ZipsNeeded = @($result.ZipsNeeded | Where-Object { $_ -and $_ -notlike '*PASTE_*' } | Select-Object -Unique)
    $result.Data = $merged
    return $result
}

function Test-PDPrinterData {
    <#
      Problems that would break printer installs from this PrinterData.json:
        a PrinterName or PresetDriver that appears more than once, a printer whose PresetDriver
        has no driver entry, and a DriverZip that is still a PASTE_ placeholder.
    #>
    param([Parameter(Mandatory = $true)]$Data)

    $problems = @()
    foreach ($g in (@($Data.printers) | Where-Object { $_ } | Group-Object { Get-PDPrinterDataKey $_.PrinterName } | Where-Object { $_.Name -and $_.Count -gt 1 })) {
        $problems += "Printer name '$($g.Group[0].PrinterName)' appears $($g.Count) times."
    }
    foreach ($g in (@($Data.drivers) | Where-Object { $_ } | Group-Object { Get-PDPrinterDataKey $_.PresetDriver } | Where-Object { $_.Name -and $_.Count -gt 1 })) {
        $problems += "Driver code '$($g.Group[0].PresetDriver)' appears $($g.Count) times."
    }
    $codes = @(@($Data.drivers) | Where-Object { $_ } | ForEach-Object { Get-PDPrinterDataKey $_.PresetDriver })
    foreach ($p in @($Data.printers | Where-Object { $_ -and (Get-PDPrinterDataKey $_.PresetDriver) })) {
        if ($codes -notcontains (Get-PDPrinterDataKey $p.PresetDriver)) { $problems += "Printer '$($p.PrinterName)' uses driver code '$($p.PresetDriver)', which has no driver entry." }
    }
    foreach ($d in @($Data.drivers | Where-Object { $_ -and ([string]$_.DriverZip) -like '*PASTE_*' })) {
        $problems += "Driver '$($d.PresetDriver)' has no driver zip yet (DriverZip is a PASTE_ placeholder)."
    }
    # Callers wrap the result in @(): no problems = an empty list.
    return $problems
}

function ConvertTo-PDMergeConflictSheet {
    <#
      One sheet row per printer or driver that is already in PrinterData.json with different details,
      for the admin to tick Replace on:
        Replace (N) | Type (Printer / Driver) | Name | Changed (the fields that differ) |
        Current (their values in PrinterData.json) | Exported (their values from the print server)
      Several changed fields are joined with " | " in the same order in all three columns.
    #>
    param([Parameter(Mandatory = $true)]$Plan)

    $rows = @()
    foreach ($kind in @('Printer', 'Driver')) {
        $items = if ($kind -eq 'Printer') { @($Plan.ChangedPrinters) } else { @($Plan.ChangedDrivers) }
        foreach ($i in $items) {
            if ($null -eq $i) { continue }
            $fields = @($i.Differences | ForEach-Object { ([string]$_ -split ':', 2)[0] })
            $rows += [PSCustomObject][ordered]@{
                Replace  = 'N'
                Type     = $kind
                Name     = [string]$i.Key
                Changed  = $fields -join ' | '
                Current  = (@($fields | ForEach-Object { [string]$i.Existing.$_ }) -join ' | ')
                Exported = (@($fields | ForEach-Object { [string]$i.Exported.$_ }) -join ' | ')
            }
        }
    }
    return $rows
}

function Get-PDMergeConflictChoices {
    <#
      Reads the ticked rows back from that sheet: { Printers = names to replace; Drivers = codes to
      replace }. Replace counts as ticked for Y, Yes, X, TRUE or 1 (any case), like the bulk sheets.
    #>
    param([AllowEmptyCollection()][object[]]$Rows = @())

    $yes = @('y', 'yes', 'x', 'true', '1')
    $ticked = @($Rows | Where-Object { $_ -and $yes -contains ([string]$_.Replace).Trim().ToLowerInvariant() })
    return [PSCustomObject]@{
        Printers = @($ticked | Where-Object { ([string]$_.Type).Trim() -ieq 'Printer' } | ForEach-Object { ([string]$_.Name).Trim() } | Where-Object { $_ })
        Drivers  = @($ticked | Where-Object { ([string]$_.Type).Trim() -ieq 'Driver' }  | ForEach-Object { ([string]$_.Name).Trim() } | Where-Object { $_ })
    }
}
