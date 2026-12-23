<#

.SYNOPSIS
    Offline tests for the registry backup in Configurators\Configure-Registry.ps1: the PowerDeploy key, which
    can hold credentials, is never exported to a .reg file, and everything else works as it did.

.DESCRIPTION
    Same dependency-free harness as Tests\PrinterNameCheck.Tests.ps1. Parts:

      F  Reg-Backup, lifted out of the script, called with every way to write a key path.
      W  The whole script with -Function Modify, Lockdown, Backup and Read. Each run is done twice: with the
         script as it is, and with a copy from which only the skip is cut out ("without the skip"). Exit code,
         returned values and the resulting registry must be the same for both.

    The script itself never runs. The copies have no administrator check, and reg.exe and the registry are
    stand-ins that live in memory, so nothing outside a temp folder is read or written. The copies run in
    child processes, two at the same time. No network, no elevation.

        powershell -NoProfile -ExecutionPolicy Bypass -File Tests\RegistryBackup.Tests.ps1
        pwsh       -NoProfile -ExecutionPolicy Bypass -File Tests\RegistryBackup.Tests.ps1

    Exit code 0 = every case passed.

#>

[CmdletBinding()]
param(
    [switch]$KeepTemp,
    # Another copy of the script to test.
    [string]$ScriptPath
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
# The two copies of the script
# ---------------------------------------------------------------------------

$repoRoot = Split-Path $PSScriptRoot -Parent
if (-not $ScriptPath) { $ScriptPath = Join-Path $repoRoot 'Configurators\Configure-Registry.ps1' }
if (-not (Test-Path -LiteralPath $ScriptPath)) { Write-Host "FATAL: $ScriptPath not found"; exit 2 }
$sourceText = [System.IO.File]::ReadAllText($ScriptPath)

function Get-SourceAst {
    param([string]$Text)
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$null, [ref]$errors)
    if (@($errors).Count) { throw "The script does not parse: $($errors[0].Message)" }
    return $ast
}

function Find-Ast {
    param([object]$Ast, [scriptblock]$Where)
    return @($Ast.FindAll($Where, $true))
}

function Find-Function {
    param([object]$Ast, [string]$Name)
    $found = @(Find-Ast $Ast { param($n) ($n -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and ($n.Name -eq $Name) })
    if ($found.Count -ne 1) { throw "Expected one function $Name, found $($found.Count)" }
    return $found[0]
}

# The skip: the "if" about the PowerDeploy key in Reg-Backup. Empty for a script without it.
function Find-Skip {
    param([object]$BackupAst)
    return @(Find-Ast $BackupAst { param($n) ($n -is [System.Management.Automation.Language.IfStatementAst]) -and $n.Clauses[0].Item1.Extent.Text.Contains('PowerDeploy') })
}

# Replaces parts of a text. Each edit is @(<extent>, <new text>).
function Edit-Text {
    param([string]$Text, [object[]]$Edits)
    foreach ($edit in @($Edits | Sort-Object { $_[0].StartOffset } -Descending)) {
        $Text = $Text.Remove($edit[0].StartOffset, $edit[0].EndOffset - $edit[0].StartOffset).Insert($edit[0].StartOffset, $edit[1])
    }
    return $Text
}

# The script text without the administrator check, with its log kept in memory, and with a stand-in for the
# one place that opens the registry without a cmdlet.
function Get-StampedText {
    param([string]$Text)
    $ast = Get-SourceAst $Text
    $edits = @(, @((Find-Function $ast 'Write-Log').Extent, 'function Write-Log { param([string]$Message, [string]$Level = "INFO") Add-FakeLog "[$Level] $Message" }'))
    $adminCheck = @(Find-Ast $ast { param($n) ($n -is [System.Management.Automation.Language.IfStatementAst]) -and $n.Clauses[0].Item1.Extent.Text.Contains('IsInRole') })
    if ($adminCheck.Count -ne 1) { throw "Expected one administrator check, found $($adminCheck.Count)" }
    $edits += , @($adminCheck[0].Extent, '')
    $openKey = @(Find-Ast $ast { param($n) ($n -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) -and ($n.Expression.Extent.Text -like '*Microsoft.Win32.RegistryKey?') })
    if ($openKey.Count -ne 1 -or -not $openKey[0].Extent.Text.StartsWith('[Microsoft.Win32.RegistryKey]::OpenBaseKey(')) { throw 'Expected one use of the registry class, OpenBaseKey' }
    $edits += , @($openKey[0].Extent, '(Get-FakeBaseKey)')
    return (Edit-Text $Text $edits)
}

$sourceAst   = Get-SourceAst $sourceText
$backupAst   = Find-Function $sourceAst 'Reg-Backup'
$skipAst     = @(Find-Skip $backupAst)
$withoutText = Edit-Text $sourceText @($skipAst | ForEach-Object { , @($_.Extent, '') })

$script:TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('PowerDeploy-RegistryBackupTests-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $script:TempRoot -Force | Out-Null

Write-Host "================================================================"
Write-Host " RegistryBackup tests"
Write-Host " Engine   : PowerShell $($PSVersionTable.PSVersion)"
Write-Host " Temp     : $script:TempRoot"
Write-Host "================================================================"
Write-Host ""

# ---------------------------------------------------------------------------
# What is run
# ---------------------------------------------------------------------------

# Every way to write the PowerDeploy key
$script:PowerDeployForms = @(
    foreach ($root in @('HKLM:\', 'HKLM\', 'HKEY_LOCAL_MACHINE\', 'HKEY_LOCAL_MACHINE:\', 'Registry::HKEY_LOCAL_MACHINE\', 'Registry::HKLM\', 'hklm:\', 'Hkey_Local_Machine\', 'registry::hkey_local_machine\')) {
        foreach ($rest in @('SOFTWARE\PowerDeploy', 'SOFTWARE\PowerDeploy\', 'SOFTWARE\PowerDeploy\\', 'SOFTWARE\PowerDeploy\Printers', 'software\powerdeploy', 'Software\POWERDEPLOY\applications\', 'SOFTWARE\WOW6432Node\PowerDeploy', 'software\wow6432node\powerdeploy\General\')) { $root + $rest }
    }
    'HKLM:\\SOFTWARE\\PowerDeploy\\Printers'
    'HKLM\\SOFTWARE\PowerDeploy'
    'HKLM:\SOFTWARE\\\PowerDeploy'
    'HKLM:\SOFTWARE\WOW6432Node\\PowerDeploy\\'
    'HKLM:/SOFTWARE/PowerDeploy/Printers'       # the registry cmdlets take a slash as well
    'HKLM:\SOFTWARE\PowerDeploy '               # reg.exe drops spaces around the path
    ' HKLM:\SOFTWARE\PowerDeploy\ '
    "HKLM:\SOFTWARE\PowerDeploy`t"
)

# Other keys, and the path reg.exe is given for each
$script:OtherForms = [ordered]@{
    'HKLM:\SOFTWARE\PowerDeploy-Test'                = 'HKLM\SOFTWARE\PowerDeploy-Test'
    'HKLM:\SOFTWARE\PowerDeploy-Test\'               = 'HKLM\SOFTWARE\PowerDeploy-Test\'
    'HKLM:\SOFTWARE\PowerDeploy-Test\Printers'       = 'HKLM\SOFTWARE\PowerDeploy-Test\Printers'
    'HKLM\SOFTWARE\PowerDeploy-Test'                 = 'HKLM\SOFTWARE\PowerDeploy-Test'
    'HKEY_LOCAL_MACHINE\SOFTWARE\PowerDeploy-Test'   = 'HKEY_LOCAL_MACHINE\SOFTWARE\PowerDeploy-Test'
    'HKLM:\SOFTWARE\WOW6432Node\PowerDeploy-Test'    = 'HKLM\SOFTWARE\WOW6432Node\PowerDeploy-Test'
    'HKLM:\SOFTWARE\PowerDeploy-Test\PowerDeploy'    = 'HKLM\SOFTWARE\PowerDeploy-Test\PowerDeploy'
    'HKLM:\SOFTWARE\PowerDeploy2'                    = 'HKLM\SOFTWARE\PowerDeploy2'
    'HKLM:\SOFTWARE\PowerDeploy Test'                = 'HKLM\SOFTWARE\PowerDeploy Test'
    'HKLM:\SOFTWARE\PowerDeploy.old\Printers'        = 'HKLM\SOFTWARE\PowerDeploy.old\Printers'
    'HKLM:\SOFTWARE\MyPowerDeploy'                   = 'HKLM\SOFTWARE\MyPowerDeploy'
    'HKLM:\SOFTWARE\ExampleApp'                      = 'HKLM\SOFTWARE\ExampleApp'
    'HKLM:\SOFTWARE\ExampleApp\PowerDeploy'          = 'HKLM\SOFTWARE\ExampleApp\PowerDeploy'
    'HKLM:\SOFTWARE\WOW6432Node\ExampleApp'          = 'HKLM\SOFTWARE\WOW6432Node\ExampleApp'
    'HKLM:\SYSTEM\PowerDeploy'                       = 'HKLM\SYSTEM\PowerDeploy'
    'HKCU:\SOFTWARE\PowerDeploy'                     = 'HKCU\SOFTWARE\PowerDeploy'
}

$pd    = 'HKEY_LOCAL_MACHINE\SOFTWARE\PowerDeploy'
$other = 'HKEY_LOCAL_MACHINE\SOFTWARE\ExampleApp'
$near  = 'HKEY_LOCAL_MACHINE\SOFTWARE\PowerDeploy-Test'

# Whole runs. Backups = how many exports the script made for this run before there was a skip.
# Key = the existing values of the key, $null when the key does not exist. Strict = its ACL is already right.
# Export: ok, fail (no file) or empty (a file of 0 bytes). Break: what else goes wrong.
$script:Runs = [ordered]@{}
function Add-Run {
    param([string]$Id, [string]$KeyPath, [int]$Backups, [int]$Exit, [hashtable]$With, [object]$Key, [string]$Export = 'ok', [string]$Break = '', [switch]$Strict)
    $script:Runs[$Id] = @{ Id = $Id; KeyPath = $KeyPath; Backups = $Backups; Exit = $Exit; With = $With; Key = $Key; Export = $Export; Break = $Break; Strict = [bool]$Strict }
}

$change = @{ Function = 'Modify'; ValueName = 'PrinterContainerSASkey'; ValueType = 'String'; Value = 'made-up-new' }
$had    = @{ PrinterContainerSASkey = 'made-up-old' }
$lock   = @{ Function = 'Lockdown'; KeyOnly = $true }

foreach ($set in @(@('PD', $pd, "$pd\Printers"), @('Other', $other, "$other\Sub"), @('Near', $near, "$near\Sub"))) {
    $n = $set[0]; $top = $set[1]; $sub = $set[2]
    Add-Run "$n modify: another value"          $sub 1 0 $change $had
    Add-Run "$n modify: value not there yet"    $sub 1 0 $change @{}
    Add-Run "$n modify: already as wanted"      $sub 0 0 $change @{ PrinterContainerSASkey = 'made-up-new' }
    Add-Run "$n modify: new key, locked down"   $sub 1 0 ($change + @{ AlsoLockDown = $true }) $null
    Add-Run "$n modify: write fails"            $sub 1 1 $change $had -Break 'write'
    Add-Run "$n modify: blank value"            $sub 1 0 @{ Function = 'Modify'; ValueName = 'RepoToken'; ValueType = 'String'; Value = ''; ValueNameOnly = $true } @{ RepoToken = 'made-up-old' }
    Add-Run "$n modify: key only, exists"       $top 0 0 @{ Function = 'Modify'; KeyOnly = $true } @{}
    Add-Run "$n modify: key only, new"          $top 0 0 @{ Function = 'Modify'; KeyOnly = $true } $null
    Add-Run "$n lockdown: not locked yet"       $top 1 0 $lock @{}
    Add-Run "$n lockdown: already locked"       $top 0 0 $lock @{} -Strict
    Add-Run "$n lockdown: has no effect"        $top 1 1 $lock @{} -Break 'acl ignored'
    Add-Run "$n lockdown: refused"              $top 1 -1 $lock @{} -Break 'acl refused'
    Add-Run "$n backup: with a value name"      $sub 1 0 @{ Function = 'Backup'; ValueName = 'PrinterContainerSASkey' } $had
    Add-Run "$n backup: key only"               $top 1 0 @{ Function = 'Backup'; KeyOnly = $true } @{}
    Add-Run "$n backup: key does not exist"     $sub 0 0 @{ Function = 'Backup'; ValueName = 'PrinterContainerSASkey' } $null
    Add-Run "$n read"                           $sub 0 -1 @{ Function = 'Read'; ValueName = 'PrinterContainerSASkey' } $had
}
# Other forms the script accepts, through the whole script
Add-Run 'PD form: Security Manager'  'HKLM:\SOFTWARE\PowerDeploy' 1 0 $lock @{}
Add-Run 'PD form: case, backslash'   'hkey_Local_Machine\Software\POWERDEPLOY\' 1 0 $lock @{}
Add-Run 'PD form: doubled'           'HKLM:\SOFTWARE\\PowerDeploy\\Printers' 1 0 $change $had
Add-Run 'PD form: 32-bit view'       'HKLM:\SOFTWARE\WOW6432Node\PowerDeploy\Printers' 1 0 $change $had
# An export that fails still stops a change to any other key
foreach ($export in @('fail', 'empty')) {
    Add-Run "Other export $export, modify"   "$other\Sub" 1 1 $change $had -Export $export
    Add-Run "Other export $export, lockdown" $other 1 1 $lock @{} -Export $export
    Add-Run "Other export $export, backup"   $other 1 1 @{ Function = 'Backup'; KeyOnly = $true } @{} -Export $export
}

# ---------------------------------------------------------------------------
# The child: stand-ins, then the runs
# ---------------------------------------------------------------------------

$childText = @'
param([string]$Folder, [string]$SingleRun)
$plan = Import-Clixml -LiteralPath "$Folder\..\plan.xml"
$env:PATH = $Folder      # the real reg.exe cannot be found from here

Import-Module Microsoft.PowerShell.Security      # adds the Access property the lockdown reads; PowerShell 7 does not load it by itself

function Add-FakeLog { param([string]$Line) [void]$global:Fake.Log.Add($Line) }
function Test-RegistryText { param([string]$Path) return ($Path -match '^\s*(HK|Registry::)') }
function Get-FakeName { param([string]$Path) return (($Path.Trim() -replace '^HKLM:?', '' -replace '[\\/]+', '\').Trim('\').ToLowerInvariant()) }

# reg.exe. Notes how it was called.
function global:reg.exe {
    [void]$global:Fake.Calls.Add(($args -join '|'))
    if ($global:Fake.Export -eq 'fail') { return 'ERROR: made-up failure' }
    $text = ''; if ($global:Fake.Export -eq 'ok') { $text = 'made-up export' }
    [System.IO.File]::WriteAllText($args[2], $text)
    'The operation completed successfully.'
}

# The registry cmdlets. Paths on the disk go to the real cmdlet.
function global:Test-Path {
    param([Parameter(Position = 0)][string]$Path)
    if (Test-RegistryText $Path) { return $global:Fake.Keys.ContainsKey((Get-FakeName $Path)) }
    return (Microsoft.PowerShell.Management\Test-Path -LiteralPath $Path)
}
function global:New-Item {
    param([string]$Path, [string]$ItemType, [switch]$Force)
    if (Test-RegistryText $Path) { $global:Fake.Keys[(Get-FakeName $Path)] = @{}; return }
    [void]$global:Fake.Created.Add($Path)
    Microsoft.PowerShell.Management\New-Item -Path $Path -ItemType $ItemType -Force:$Force
}
function global:Get-ItemProperty {
    [CmdletBinding()] param([string]$Path, [string]$Name)
    if (-not (Test-RegistryText $Path)) { throw "unexpected: $Path" }
    $key = $global:Fake.Keys[(Get-FakeName $Path)]
    if ($key -and $key.ContainsKey($Name)) { return [PSCustomObject]@{ $Name = $key[$Name] } }
}
function global:Set-ItemProperty {
    param([string]$Path, [string]$Name, $Value, $Type)
    if (-not (Test-RegistryText $Path)) { throw "unexpected: $Path" }
    if ($global:Fake.Break -eq 'write') { throw 'made-up write failure' }
    $global:Fake.Keys[(Get-FakeName $Path)][$Name] = $Value
}
foreach ($name in @('Set-Item', 'Remove-Item', 'New-ItemProperty', 'Remove-ItemProperty', 'Get-ChildItem', 'Get-Acl', 'Set-Acl', 'Start-Process')) {
    Set-Item -Path "function:global:$name" -Value ([scriptblock]::Create("throw 'unexpected: $name'")) -ErrorAction Stop
    if ($name -eq 'Set-Item') { Microsoft.PowerShell.Management\Remove-Item -Path 'function:Set-Item' }
}

# What OpenBaseKey returns: only what the lockdown uses
function global:Get-FakeBaseKey {
    $base = New-Object PSObject
    $base | Add-Member ScriptMethod Dispose { }
    $base | Add-Member ScriptMethod OpenSubKey {
        param($SubKeyPath, $Check, $Rights)
        if (-not $global:Fake.Keys.ContainsKey((Get-FakeName "HKLM:\$SubKeyPath"))) { return $null }
        $key = New-Object PSObject
        $key | Add-Member ScriptMethod Dispose { }
        $key | Add-Member ScriptMethod GetAccessControl { return $global:Fake.Acl }
        $key | Add-Member ScriptMethod SetAccessControl {
            param($Acl)
            if ($global:Fake.Break -eq 'acl refused') { throw 'made-up refusal' }
            if ($global:Fake.Break -ne 'acl ignored') { $global:Fake.Acl = $Acl }
        }
        return $key
    }
    return $base
}

function New-Acl {
    param([bool]$Strict)
    $acl = New-Object System.Security.AccessControl.RegistrySecurity
    if ($Strict) {
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
            $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule((New-Object System.Security.Principal.SecurityIdentifier $sid), 'FullControl', 'ContainerInherit', 'None', 'Allow')))
        }
    }
    return $acl
}

function Reset-Fake {
    param([string]$Export = 'ok', [string]$Break = '', [bool]$Strict)
    $global:Fake = @{
        Log = New-Object System.Collections.ArrayList; Calls = New-Object System.Collections.ArrayList; Created = New-Object System.Collections.ArrayList
        Keys = @{}; Acl = (New-Acl $Strict); Export = $Export; Break = $Break
    }
}

# Calls a script the way the other scripts do, and returns all that can be seen of it.
function Invoke-Seen {
    param([string]$Path, [hashtable]$With)
    $seen = @{ Threw = '' }
    $global:LASTEXITCODE = -1
    try { $output = @(& $Path @With 6>$null) } catch { $output = @(); $seen.Threw = "$_" }
    $seen.Exit    = $global:LASTEXITCODE
    $seen.Output  = (@($output | ForEach-Object { if ($null -eq $_) { 'null' } else { "$($_.GetType().Name):$_" } }) -join '|')
    # Only the parts that differ from run to run are left out: the folder and the time
    $clean = { param($t) $t.Replace($Folder, '<folder>') -replace '\d{8}_\d{6}', '<time>' }
    $seen.Log     = (@($global:Fake.Log | ForEach-Object { & $clean $_ }) -join "`n")
    $seen.Calls   = @($global:Fake.Calls | ForEach-Object { & $clean $_ })
    $seen.Created = @($global:Fake.Created | ForEach-Object { & $clean $_ })
    $seen.Keys    = (@($global:Fake.Keys.Keys | Sort-Object | ForEach-Object { $k = $_; "$k {" + (@($global:Fake.Keys[$k].Keys | Sort-Object | ForEach-Object { "$_=$($global:Fake.Keys[$k][$_])" }) -join ';') + '}' }) -join "`n")
    $seen.Acl     = $global:Fake.Acl.GetSecurityDescriptorSddlForm('Access')
    $seen.Folder  = [System.IO.Directory]::Exists("$Folder\temp\Registry_Backups")
    if ($seen.Folder) { [System.IO.Directory]::Delete("$Folder\temp\Registry_Backups", $true) }
    return $seen
}

function Get-RunParameter {
    param([hashtable]$Run)
    Reset-Fake -Export $Run.Export -Break $Run.Break -Strict $Run.Strict
    # As the script itself reads the path
    if ($null -ne $Run.Key) { $global:Fake.Keys[(Get-FakeName ($Run.KeyPath -replace 'HKEY_LOCAL_MACHINE', 'HKLM:'))] = @{} + $Run.Key }
    return ($Run.With + @{ KeyPath = $Run.KeyPath; WorkingDirectory = $Folder })
}

if ($SingleRun) {
    # Nothing around the call, so that the exit code of this process is that of a hand-typed "-File" run
    $with = Get-RunParameter $plan.Runs[$SingleRun]
    & "$Folder\stamped.ps1" @with
    exit $LASTEXITCODE
}

$result = @{ Forms = @{}; Runs = @{} }
foreach ($view in @('', 'x86')) {
    if ($view) { $env:PROCESSOR_ARCHITECTURE = $view }
    for ($i = 0; $i -lt $plan.Forms.Count; $i++) {
        Reset-Fake
        $result.Forms["$view>$i"] = Invoke-Seen "$Folder\backup.ps1" @{ KeyPath = $plan.Forms[$i]; BackupPath = "$Folder\temp\Registry_Backups\x.reg" }
    }
}
$env:PROCESSOR_ARCHITECTURE = $plan.Architecture
foreach ($id in @($plan.Runs.Keys)) {
    $with = Get-RunParameter $plan.Runs[$id]
    $result.Runs[$id] = Invoke-Seen "$Folder\stamped.ps1" $with
}
$result | Export-Clixml -LiteralPath "$Folder\result.xml" -Depth 5
exit 0
'@

Add-Run 'PD lockdown: key does not exist' $pd 1 1 $lock $null -Export 'fail'   # reg.exe fails for a key that does not exist
$planRuns = @{}
foreach ($id in $script:Runs.Keys) { $planRuns[$id] = $script:Runs[$id] }
$script:AllForms = @($script:PowerDeployForms) + @($script:OtherForms.Keys)
@{ Forms = $script:AllForms; Runs = $planRuns; Architecture = $env:PROCESSOR_ARCHITECTURE } | Export-Clixml -LiteralPath (Join-Path $script:TempRoot 'plan.xml') -Depth 5
$childPath = Join-Path $script:TempRoot 'child.ps1'
[System.IO.File]::WriteAllText($childPath, $childText)

$engine = (Get-Process -Id $PID).Path
function Start-Child {
    param([string]$Name, [string]$SingleRun)
    $folder = Join-Path $script:TempRoot $Name
    $tag = 'all'; if ($SingleRun) { $tag = 'single' }
    $child = @{ Out = "$folder\$tag.out.txt"; Err = "$folder\$tag.err.txt"; Folder = $folder }
    $arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$childPath`" -Folder `"$folder`""
    if ($SingleRun) { $arguments += " -SingleRun `"$SingleRun`"" }
    $child.Process = Start-Process -FilePath $engine -ArgumentList $arguments -RedirectStandardOutput $child.Out -RedirectStandardError $child.Err -PassThru -WindowStyle Hidden
    $null = $child.Process.Handle   # without this, Windows PowerShell loses the exit code
    return $child
}
function Wait-Child {
    param([hashtable]$Child)
    if (-not $Child.Process.WaitForExit(60000)) { $Child.Process.Kill(); $Child.ExitCode = 'TIMED OUT'; return }
    $Child.Process.WaitForExit()
    $Child.ExitCode = $Child.Process.ExitCode
}

$script:Children = [ordered]@{}
foreach ($copy in @(@('now', $sourceText), @('without', $withoutText))) {
    $folder = Join-Path $script:TempRoot $copy[0]
    New-Item -ItemType Directory -Path $folder -Force | Out-Null
    # The byte order mark lets Windows PowerShell read the file as UTF-8
    [System.IO.File]::WriteAllText("$folder\stamped.ps1", (Get-StampedText $copy[1]), (New-Object System.Text.UTF8Encoding $true))
    $backupText = (Find-Function (Get-SourceAst $copy[1]) 'Reg-Backup').Extent.Text
    [System.IO.File]::WriteAllText("$folder\backup.ps1", "param(`$KeyPath, `$BackupPath)`r`nfunction Write-Log { param([string]`$Message, [string]`$Level = 'INFO') Add-FakeLog `"[`$Level] `$Message`" }`r`n$backupText`r`nReg-Backup`r`n", (New-Object System.Text.UTF8Encoding $true))
    $script:Children[$copy[0]] = Start-Child $copy[0]
}
$script:Seen = @{}
foreach ($name in @($script:Children.Keys)) {
    $child = $script:Children[$name]
    Wait-Child $child
    if (($child.ExitCode -ne 0) -or -not (Test-Path -LiteralPath "$($child.Folder)\result.xml")) {
        Write-Host "FATAL: the child process '$name' ended with $($child.ExitCode): $(Get-Content -LiteralPath $child.Err -Raw)"
        if (-not $KeepTemp) { Remove-Item -LiteralPath $script:TempRoot -Recurse -Force -ErrorAction SilentlyContinue }
        exit 2
    }
    $script:Seen[$name] = Import-Clixml -LiteralPath "$($child.Folder)\result.xml"
}
# The one run whose end is an error, as a process of its own, for both copies
$missing = 'PD lockdown: key does not exist'
$script:Single = @{ now = (Start-Child 'now' $missing); without = (Start-Child 'without' $missing) }
foreach ($child in $script:Single.Values) { Wait-Child $child }

$viewSwitch = '/reg:64'; if ($env:PROCESSOR_ARCHITECTURE -eq 'x86') { $viewSwitch = '/reg:32' }

function Assert-SkipOnly {
    param([object]$Seen, [string]$What)
    Assert-Equal 0 @($Seen.Calls).Count "$What : calls of reg.exe: $($Seen.Calls)"
    Assert-Equal $false $Seen.Folder "$What : no backup folder"
    Assert-Equal 0 @($Seen.Created).Count "$What : nothing is created on the disk: $($Seen.Created)"
}
# By position: a hashtable would not tell two forms apart that differ only in case
function Get-FormResult {
    param([string]$Copy, [string]$Form, [string]$View)
    return $script:Seen[$Copy].Forms["$View>$([array]::IndexOf($script:AllForms, $Form))"]
}
function Get-RunId { param([string]$Like) return @($script:Runs.Keys | Where-Object { ($_ -like $Like) -and ($_ -ne $missing) }) }

# Same exit code, output, registry and ACL with and without the skip
function Assert-SameEnd {
    param([string]$Id)
    $now = $script:Seen.now.Runs[$Id]; $was = $script:Seen.without.Runs[$Id]; $run = $script:Runs[$Id]
    foreach ($part in @('Exit', 'Threw', 'Output', 'Keys', 'Acl')) { Assert-Equal $was.$part $now.$part "$Id : $part" }
    Assert-Equal $run.Exit $now.Exit "$Id : exit code"
    Assert-Equal $run.Backups @($was.Calls).Count "$Id : exports without the skip"
}

# ---------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------

Add-TestCase 'F1' 'every form of the PowerDeploy key: no call of reg.exe, nothing created, $true and nothing else returned' {
    foreach ($view in @('', 'x86')) {
        foreach ($form in $script:PowerDeployForms) {
            $seen = (Get-FormResult now $form $view)
            Assert-SkipOnly $seen "'$form' $view"
            Assert-Equal 'Boolean:True' $seen.Output "'$form' : return value"
            Assert-Equal '' $seen.Threw "'$form'"
            Assert-Equal -1 $seen.Exit "'$form' : the script goes on"
        }
    }
}

Add-TestCase 'F2' 'the log says that the backup was skipped and why' {
    foreach ($form in $script:PowerDeployForms) {
        $log = (Get-FormResult now $form).Log
        Assert-True ($log.Contains("Backup skipped for ${form}: this key can hold credentials")) "'$form' : $log"
        Assert-True (-not $log.Contains('backed up')) "'$form' : no line says that a backup was made: $log"
    }
}

Add-TestCase 'F3' 'other keys, also with a similar name: the same call of reg.exe as ever' {
    foreach ($view in @('', 'x86')) {
        $switch = $viewSwitch; if ($view) { $switch = '/reg:32' }
        foreach ($form in $script:OtherForms.Keys) {
            $seen = (Get-FormResult now $form $view)
            Assert-Equal "export|$($script:OtherForms[$form])|<folder>\temp\Registry_Backups\x.reg|/y|$switch" (@($seen.Calls) -join '; ') "'$form' $view"
            Assert-Equal 'Boolean:True' $seen.Output "'$form' : return value"
            Assert-Equal $true $seen.Folder "'$form' : a backup is there"
            Assert-Equal (Get-FormResult without $form $view).Log $seen.Log "'$form' : log"
        }
    }
}

Add-TestCase 'F4' 'the check can fail: without the skip, the same forms do reach reg.exe' {
    foreach ($form in $script:PowerDeployForms) { Assert-Equal 1 @((Get-FormResult without $form).Calls).Count "'$form'" }
}

Add-TestCase 'F5' 'the script has one skip and one call of reg.exe, and nothing but a log line comes before the skip' {
    Assert-Equal 1 $skipAst.Count 'the skip in Reg-Backup'
    $calls = @(Find-Ast $sourceAst { param($n) ($n -is [System.Management.Automation.Language.CommandAst]) -and ("$($n.GetCommandName())" -match '^(.*\\)?reg(\.exe)?$') })
    Assert-Equal 1 $calls.Count 'calls of reg.exe in the whole script'
    Assert-True (($calls[0].Extent.StartOffset -gt $skipAst[0].Extent.EndOffset) -and ($calls[0].Extent.EndOffset -lt $backupAst.Extent.EndOffset)) 'the call is in Reg-Backup, after the skip'
    foreach ($statement in @($backupAst.Body.EndBlock.Statements | Where-Object { $_.Extent.StartOffset -lt $skipAst[0].Extent.StartOffset })) {
        Assert-True ($statement.Extent.Text -like 'Write-Log *') "before the skip: $($statement.Extent.Text)"
    }
}

Add-TestCase 'W1' 'Modify, Lockdown, Backup and Read of the PowerDeploy key end as before, with no export' {
    $ids = @(Get-RunId 'PD *')
    Assert-Equal 20 $ids.Count 'runs'
    foreach ($id in $ids) {
        Assert-SameEnd $id
        Assert-SkipOnly $script:Seen.now.Runs[$id] $id
        $skips = [regex]::Matches($script:Seen.now.Runs[$id].Log, 'Backup skipped for ').Count
        Assert-Equal $script:Runs[$id].Backups $skips "$id : skips in the log"
    }
}

Add-TestCase 'W2' 'Modify, Lockdown, Backup and Read of other keys: the same calls, files, log and end as before' {
    $ids = @(Get-RunId 'Other *') + @(Get-RunId 'Near *')
    Assert-Equal 38 $ids.Count 'runs'
    foreach ($id in $ids) {
        Assert-SameEnd $id
        $now = $script:Seen.now.Runs[$id]; $was = $script:Seen.without.Runs[$id]
        foreach ($part in @('Calls', 'Created', 'Log', 'Folder')) { Assert-Equal (@($was.$part) -join '; ') (@($now.$part) -join '; ') "$id : $part" }
        Assert-Equal $script:Runs[$id].Backups @($now.Calls).Count "$id : exports"
        Assert-True (-not $now.Log.Contains('Backup skipped for ')) "$id : no skip in the log"
    }
}

Add-TestCase 'W3' 'the change itself is made: new value written, key created, ACL locked' {
    foreach ($name in @('PD', 'Other')) {
        Assert-True ($script:Seen.now.Runs["$name modify: another value"].Keys.Contains('PrinterContainerSASkey=made-up-new')) "$name : value"
        Assert-True ($script:Seen.now.Runs["$name modify: write fails"].Keys.Contains('PrinterContainerSASkey=made-up-old')) "$name : a failed write"
        foreach ($id in @("$name lockdown: not locked yet", "$name modify: new key, locked down")) { Assert-Equal $script:Seen.now.Runs["$name lockdown: already locked"].Acl $script:Seen.now.Runs[$id].Acl $id }
        Assert-Equal 'String:made-up-old' $script:Seen.now.Runs["$name read"].Output 'the value that is read is still returned'
        Assert-Equal 'made-up refusal' ($script:Seen.now.Runs["$name lockdown: refused"].Threw -replace '^.*"(made-up refusal)"$', '$1') "$name : a refused ACL is still an error for the caller"
    }
}

Add-TestCase 'W4' 'Lockdown of a PowerDeploy key that does not exist still fails: exit code 1, nothing exported or created' {
    foreach ($copy in @('without', 'now')) { Assert-Equal 1 $script:Single[$copy].ExitCode "exit code of the process, $copy" }
    $seen = $script:Seen.now.Runs[$missing]
    Assert-True (($seen.Exit -eq 1) -or $seen.Threw) 'the caller sees a failure'
    Assert-Equal '' $seen.Keys 'no key is created'
    Assert-SkipOnly $seen $missing
    Assert-True (-not $seen.Log.Contains('Lockdown complete')) 'no line says that it worked'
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
