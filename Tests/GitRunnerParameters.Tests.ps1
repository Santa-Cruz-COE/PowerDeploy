<#

.SYNOPSIS
    Offline tests that Git-Runner hands the parameters of -ScriptParamsBase64 to the target script unchanged.

.DESCRIPTION
    Same dependency-free harness as Tests\LogRedaction.Tests.ps1. Each case runs two copies of Git-Runner on
    the same payload and compares what the target script received (every parameter by name, type and value,
    whether it was passed, and $args), all output, and the exit code:

      reference  the way Git-Runner passed parameters before 0.2.0: as PowerShell text. That code is kept in
                 this file, so the comparison still works after the template has changed.
      template   the current Templates\Git-Runner_TEMPLATE.ps1

    Parts:

      F  Which way the template works (text or values), read from its syntax tree.
      B  Every -ScriptParams @{...} block in Generate_Install-Command.ps1 is covered. A new block fails here.
      P  Packaged form (Git-Runner with its param() block), ordinary values, for every block.
      S  Stamped form (the script made by Generate_Custom-Script_FromTemplate.ps1), for every block.
      D  The two intended differences for ordinary values, each pinned with both results: a null is not passed,
         and a registry value with an apostrophe arrives whole. Any other difference fails.
      H  Values that hold PowerShell code arrive as plain text and run nothing.
      T  JSON types that no generated command uses today: numbers, lists, nested objects, dates.
      E  Exit codes, errors and output of the target script.
      L  Left-over variables, broken payloads, and parameters typed by hand.
      R  Generated commands, run as real processes.

    The payloads are made by the functions of Generate_Install-Command.ps1. The target scripts are stand-ins
    with the real param() blocks, read from the real files on every run. Of Git-Runner only the decoder and
    the part that runs the target script are used, never the parts that install Git, use the repo or change
    permissions. No network, no registry, no elevation. The clipboard command is a stand-in.

        powershell -NoProfile -ExecutionPolicy Bypass -File Tests\GitRunnerParameters.Tests.ps1
        pwsh       -NoProfile -ExecutionPolicy Bypass -File Tests\GitRunnerParameters.Tests.ps1

    Exit code 0 = every case passed (skipped cases are listed separately).

.PARAMETER TemplatePath
    Another copy of Git-Runner to test. Default: the template of this repo.

.PARAMETER ExpectedForm
    'values' (default) or 'text': how the template is expected to pass the parameters. 'text' is only for
    running this test on an older copy of Git-Runner.

#>

[CmdletBinding()]
param(
    [string]$TemplatePath,
    [ValidateSet('text', 'values')][string]$ExpectedForm = 'values',
    [switch]$KeepTemp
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
    param([Parameter(Mandatory = $true)][string]$Id, [Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][scriptblock]$Body, [string]$With)
    $script:Cases += @{ Id = $Id; Name = $Name; Body = $Body; With = $With }
}

function Assert-True {
    param([object]$Condition, [string]$Message)
    if (-not $Condition) { throw "Expected true: $Message" }
}

function Assert-Equal {
    param([object]$Expected, [object]$Actual, [string]$Message)
    if ($Expected -cne $Actual) { throw "Expected '$Expected' but got '$Actual'. $Message" }
}

function Skip-InTextForm { if ($script:Form -eq 'text') { throw 'PDSKIP: the template still passes parameters as text' } }

# ---------------------------------------------------------------------------
# The reference: the two statements of Git-Runner as they were before the change
# ---------------------------------------------------------------------------

$script:FrozenDecoder = @'
if ($ScriptParamsBase64) {
    if ($ScriptParams) {
        Write-Host "WARNING: A pre-existing ScriptParams value was found and will be ignored. Using the ScriptParamsBase64 payload instead." -ForegroundColor Yellow
    }
    try {
        Write-Host "Decoding base64 parameters..."
        $decodedJson = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($ScriptParamsBase64))
        $paramsHash = $decodedJson | ConvertFrom-Json
        
        # Convert to parameter string
        $paramArray = @()
        $ScriptParamsLogLines = @()
        $ScriptParamsHidden = $false
        foreach ($key in $paramsHash.PSObject.Properties.Name) {
            $value = $paramsHash.$key
            if ($value -is [string]) {
                $paramArray += "-$key `"$value`""
            } else {
                $paramArray += "-$key $value"
            }
            $shownValue = Get-PDLogValue -Name $key -Value $value
            $ScriptParamsLogLines += "$key = $shownValue"
            if ((Test-PDSecretName -Name $key) -or (-not [string]::IsNullOrWhiteSpace([string]$value) -and ($shownValue -cne [string]$value))) { $ScriptParamsHidden = $true }
        }
        $ScriptParams = $paramArray -join ' '
        
        Write-Host "Decoded parameters:"
        foreach ($logLine in $ScriptParamsLogLines) { Write-Host "   $logLine" }
    } catch {
        # Only the kind of error: its message can repeat part of the decoded text
        Write-Host "ERROR: Failed to decode base64 parameters: $($_.Exception.GetType().Name)" -ForegroundColor Red
        Exit 1
    }
}
'@

$script:FrozenRun = @'
if ($ScriptParams) {
        $command = "& `"$FullScriptPath`" $ScriptParams"
        Invoke-Expression $command
    }
    else {
        & $FullScriptPath
    }
'@

$script:FrozenDecoder = $script:FrozenDecoder.Replace("`r`n", "`n")
$script:FrozenRun     = $script:FrozenRun.Replace("`r`n", "`n")

# ---------------------------------------------------------------------------
# Code under test
# ---------------------------------------------------------------------------

$repoRoot = Split-Path $PSScriptRoot -Parent
if (-not $TemplatePath) { $TemplatePath = Join-Path $repoRoot 'Templates\Git-Runner_TEMPLATE.ps1' }
$generatorPath = Join-Path $repoRoot 'Other_Tools\Generate_Install-Command.ps1'
$stamperPath   = Join-Path $repoRoot 'Other_Tools\Generate_Custom-Script_FromTemplate.ps1'
$script:Engine5 = $PSVersionTable.PSVersion.Major -lt 6

function Read-Script { param([string]$Path) return [System.IO.File]::ReadAllText($Path).Replace("`r`n", "`n") }

function Get-ScriptAst {
    param([string]$Text)
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$null, [ref]$errors)
    if ($errors.Count) { throw "syntax error: $($errors[0].Message)" }
    return $ast
}

function Find-Ast {
    param($Ast, [string]$Type, [scriptblock]$Where = { $true })
    return @($Ast.FindAll({ param($n) $n.GetType().Name -eq $Type }, $true) | Where-Object $Where)
}

function Get-Statement {
    # The two statements that decode the parameters and run the target script
    param($Ast)
    $decoder = @($Ast.EndBlock.Statements | Where-Object { ($_.GetType().Name -eq 'IfStatementAst') -and ($_.Clauses[0].Item1.Extent.Text -eq '$ScriptParamsBase64') })
    $run = @(Find-Ast $Ast 'IfStatementAst' { ($_.Extent.Text -match '& \$FullScriptPath\b') -and ($_.Parent.Parent.GetType().Name -eq 'TryStatementAst') })
    if (($decoder.Count -ne 1) -or ($run.Count -ne 1)) { throw "Git-Runner has another shape than this test knows: $($decoder.Count) decoder, $($run.Count) run statement" }
    return @{ Decoder = $decoder[0]; Run = $run[0] }
}

function Get-RunnerForm {
    # 'text'   = both statements are the reference ones
    # 'values' = the decoder fills a table, the run statement splats that table, and Invoke-Expression is left
    #            only for parameters typed by hand
    # anything else is described, and matches neither
    param([string]$Text)
    $statement = Get-Statement (Get-ScriptAst $Text)
    if (($statement.Decoder.Extent.Text -ceq $script:FrozenDecoder) -and ($statement.Run.Extent.Text -ceq $script:FrozenRun)) { return @{ Form = 'text'; Table = '' } }

    $splatted = @(Find-Ast $statement.Run 'VariableExpressionAst' { $_.Splatted })
    if ($splatted.Count -ne 1) { return @{ Form = "unknown: $($splatted.Count) splatted variables"; Table = '' } }
    $table = $splatted[0].VariablePath.UserPath
    $first = $statement.Run.Clauses[0]
    if (($first.Item1.Extent.Text -ne "`$null -ne `$$table") -or ($first.Item2.Statements.Count -ne 1) -or ($first.Item2.Statements[0].Extent.Text -ne "& `$FullScriptPath @$table")) { return @{ Form = 'unknown: the table is not used first'; Table = $table } }
    if (@(Find-Ast $statement.Decoder 'AssignmentStatementAst' { $_.Left.Extent.Text -eq "`$$table[`$key]" }).Count -ne 1) { return @{ Form = 'unknown: the decoder does not fill the table'; Table = $table } }
    foreach ($node in (Find-Ast $statement.Decoder 'AssignmentStatementAst' { $_.Left.Extent.Text -eq '$ScriptParams' })) { if ($node.Right.Extent.Text -ne '$null') { return @{ Form = 'unknown: the decoder still builds text'; Table = $table } } }
    $asCode = @(Find-Ast $statement.Run 'CommandAst' { $_.GetCommandName() -eq 'Invoke-Expression' })
    if (($asCode.Count -ne 1) -or ($statement.Run.Clauses.Count -ne 2) -or ($statement.Run.Clauses[1].Item1.Extent.Text -ne '$ScriptParams')) { return @{ Form = 'unknown: Invoke-Expression is used for more than typed parameters'; Table = $table } }
    return @{ Form = 'values'; Table = $table }
}

# Stand-in for Write-Log: no time stamp and no log file, so two runs can be compared
$script:WriteLogText = 'function Write-Log { param([string]$Message, [string]$Level = "INFO") Write-Host "[$Level] $(Protect-PDLogText -Text $Message)" }'

function Get-CutRunner {
    # The parts of Git-Runner that handle parameters: the start up to its functions, its parameter lines, the
    # part that runs the target script, and the end. -Reference puts the two statements of the reference in.
    param([string]$Text, [switch]$Reference)
    if ($Reference) {
        $statement = Get-Statement (Get-ScriptAst $Text)
        foreach ($swap in @(@($statement.Run.Extent, $script:FrozenRun), @($statement.Decoder.Extent, $script:FrozenDecoder))) {
            $Text = $Text.Substring(0, $swap[0].StartOffset) + $swap[1] + $Text.Substring($swap[0].EndOffset)
        }
    }
    $anchors = @{
        Functions = "###############`n## Functions ##`n###############`n"
        Lines     = 'foreach ($logLine in $ScriptParamsLogLines) { Write-Log "ScriptParams: $logLine" }' + "`n"
        Run       = "# Build full script path`n"
        AfterRun  = '# Run the Security Manager to ensure strict ACLs on key folders # TODO'
        End       = "if (`$RunFail -eq `$False){`n"
    }
    $at = @{}
    foreach ($name in $anchors.Keys) {
        if (($Text.Split([string[]]@($anchors[$name]), 'None')).Count -ne 2) { throw "not exactly once in Git-Runner: $($anchors[$name])" }
        $at[$name] = $Text.IndexOf($anchors[$name])
    }
    return ($Text.Substring(0, $at.Functions) + $script:WriteLogText + "`n" + $anchors.Lines + $Text.Substring($at.Run, $at.AfterRun - $at.Run) + $Text.Substring($at.End))
}

function Save-Script { param([string]$Path, [string]$Text) [System.IO.File]::WriteAllText($Path, $Text.Replace("`n", "`r`n"), (New-Object System.Text.UTF8Encoding $true)) }

# ---------------------------------------------------------------------------
# Runs. Everything runs in one separate runspace, so nothing of this file can be seen from the scripts.
# ---------------------------------------------------------------------------

$script:TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('PowerDeploy-GitRunnerParameters-' + [guid]::NewGuid().ToString('N'))
# A space, brackets and "&" in the folder name, as a real folder can have
$script:Work = Join-Path $script:TempRoot 'work (1) & b'
$script:Repo = Join-Path $script:Work 'repo'
$script:RunnerPath = @{}
foreach ($kind in @('reference', 'template', 'stamped-reference', 'stamped-template')) {
    $script:RunnerPath[$kind] = Join-Path $script:TempRoot "$kind\Git-Runner_TEMPLATE.ps1"
    New-Item -ItemType Directory -Path (Split-Path $script:RunnerPath[$kind] -Parent) -Force | Out-Null
}
$script:Runspace = [runspacefactory]::CreateRunspace()
$script:Runspace.Open()

function Invoke-Isolated {
    param([string]$Text, [object[]]$Arguments)
    $shell = [powershell]::Create()
    try {
        $shell.Runspace = $script:Runspace
        $null = $shell.AddScript($Text, $true)
        foreach ($argument in $Arguments) { $null = $shell.AddArgument($argument) }
        return , @($shell.Invoke() | ForEach-Object { $_.PSObject.BaseObject })
    } finally { $shell.Dispose() }
}

$script:RunText = @'
param([string]$PDPath, [hashtable]$PDParams, [hashtable]$PDLeftover)
$global:PDRecord = 'the target did not run'
$global:PDMarker = 'nothing ran'
$global:LASTEXITCODE = 0
foreach ($PDName in $PDLeftover.Keys) { Set-Variable -Name $PDName -Value $PDLeftover[$PDName] -Scope Global }
$PDOutput = New-Object System.Collections.ArrayList
try { & $PDPath @PDParams *>&1 | ForEach-Object { $null = $PDOutput.Add("$($_.GetType().Name): $_") } } catch { $null = $PDOutput.Add("NOT CAUGHT: $_") }
foreach ($PDName in $PDLeftover.Keys) { Remove-Variable -Name $PDName -Scope Global }
@{ Exit = $global:LASTEXITCODE; Record = $global:PDRecord; Marker = $global:PDMarker; Output = ($PDOutput -join "`n") }
'@

function Invoke-Runner {
    param([string]$Kind, [hashtable]$Parameters = @{}, [hashtable]$Leftover = @{})
    $result = (Invoke-Isolated $script:RunText @($script:RunnerPath[$Kind], $Parameters, $Leftover))[0]
    if ($null -eq $result) { throw "no result from the $Kind run" }
    return $result
}

function ConvertTo-Payload { param([string]$Json) return [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Json)) }
function ConvertFrom-Payload { param([string]$Payload) return [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Payload)) }

function Invoke-Packaged {
    # Both copies on the same payload
    param([string]$ScriptPath, [string]$Payload, [hashtable]$More = @{})
    $parameters = @{ RepoNickName = 'repo'; RepoUrl = 'https://example.com/org/repo.git'; WorkingDirectory = $script:Work; ScriptPath = $ScriptPath }
    if ($Payload) { $parameters.ScriptParamsBase64 = $Payload }
    foreach ($name in $More.Keys) { $parameters[$name] = $More[$name] }
    return @{ Old = (Invoke-Runner 'reference' $parameters); New = (Invoke-Runner 'template' $parameters) }
}

function Invoke-Stamped {
    param([string]$StampedText, [hashtable]$Leftover = @{})
    Save-Script $script:RunnerPath['stamped-reference'] (Get-CutRunner $StampedText -Reference)
    Save-Script $script:RunnerPath['stamped-template'] (Get-CutRunner $StampedText)
    return @{ Old = (Invoke-Runner 'stamped-reference' @{} $Leftover); New = (Invoke-Runner 'stamped-template' @{} $Leftover) }
}

# ---------------------------------------------------------------------------
# Stand-ins for the target scripts
# ---------------------------------------------------------------------------

$script:RecordText = @'

function Get-PDDescription {
    param($Value)
    if ($null -eq $Value) { return '<null>' }
    if ($Value -is [string]) { return "String '$($Value.Replace("`r", '<CR>').Replace("`n", '<LF>'))'" }
    if ($Value -is [System.Collections.IDictionary]) { return "$($Value.GetType().Name) {$(@($Value.Keys | ForEach-Object { "$_ = $(Get-PDDescription $Value[$_])" }) -join '; ')}" }
    if ($Value -is [System.Management.Automation.PSCustomObject]) { return "PSCustomObject {$(@($Value.PSObject.Properties | ForEach-Object { "$($_.Name) = $(Get-PDDescription $_.Value)" }) -join '; ')}" }
    if ($Value -is [array]) { return "$($Value.GetType().Name) ($(@($Value | ForEach-Object { Get-PDDescription $_ }) -join '; '))" }
    if ($Value -is [IFormattable]) { return "$($Value.GetType().Name) $($Value.ToString($null, [Globalization.CultureInfo]::InvariantCulture))" }
    return "$($Value.GetType().Name) $Value"
}
$PDRecordLines = @(foreach ($PDName in $PDDeclared) {
    $PDState = if ($PSBoundParameters.ContainsKey($PDName)) { 'passed' } else { 'default' }
    "$PDName [$PDState] $(Get-PDDescription (Get-Variable -Name $PDName -ValueOnly))"
})
if (-not $PDAdvanced) { for ($PDIndex = 0; $PDIndex -lt $args.Count; $PDIndex++) { $PDRecordLines += "args[$PDIndex] $(Get-PDDescription $args[$PDIndex])" } }
$global:PDRecord = $PDRecordLines -join "`n"
if ($env:PD_TEST_RECORD) { [System.IO.File]::WriteAllText($env:PD_TEST_RECORD, $global:PDRecord) }
Write-Host 'target ran'
exit $(if ($env:PD_TEST_EXIT) { [int]$env:PD_TEST_EXIT } else { 0 })
'@

function New-StandIn {
    param([string]$ScriptPath, $ParamBlock)
    $attributes = @($ParamBlock.Attributes | ForEach-Object { $_.Extent.Text })
    $names = @($ParamBlock.Parameters | ForEach-Object { "'$($_.Name.VariablePath.UserPath)'" }) -join ', '
    # CmdletBinding or a [Parameter()] attribute makes a script "advanced": such a script has no $args
    $advanced = ($attributes -join '' -match 'CmdletBinding') -or (@($ParamBlock.Parameters | ForEach-Object { $_.Attributes } | Where-Object { $_.TypeName.Name -eq 'Parameter' }).Count -gt 0)
    $text = ($attributes -join "`n") + "`n" + $ParamBlock.Extent.Text + "`n`$PDDeclared = @($names)`n`$PDAdvanced = `$$advanced`n" + $script:RecordText.Replace("`r`n", "`n")
    $path = Join-Path $script:Repo $ScriptPath
    New-Item -ItemType Directory -Path (Split-Path $path -Parent) -Force | Out-Null
    Save-Script $path $text
}

# ---------------------------------------------------------------------------
# The blocks of the generator, and what makes it produce each of them
# ---------------------------------------------------------------------------

$generatorText = Read-Script $generatorPath
$generatorAst  = Get-ScriptAst $generatorText

# Every -ScriptParams @{...} of a call: its target script and its parameter names
$script:Blocks = @(foreach ($call in (Find-Ast $generatorAst 'CommandAst' { $_.GetCommandName() -eq 'New-IntuneGitRunnerCommand' })) {
    $given = @{}
    for ($i = 1; $i -lt $call.CommandElements.Count - 1; $i++) {
        if ($call.CommandElements[$i].GetType().Name -eq 'CommandParameterAst') { $given[$call.CommandElements[$i].ParameterName] = $call.CommandElements[$i + 1] }
    }
    if ($given.ContainsKey('ScriptParams')) {
        $table = $given.ScriptParams
        if ($table.GetType().Name -ne 'HashtableAst') { "-ScriptParams is not a @{...} block at line $($call.Extent.StartLineNumber)"; continue }
        "$($given.ScriptPath.Value) <- $(@($table.KeyValuePairs | ForEach-Object { $_.Item1.Extent.Text } | Sort-Object) -join ',')$(if (@($table.KeyValuePairs | Where-Object { $_.Item1.Extent.Text -eq 'AlsoLockDown' }).Count) { ' (remediate)' })"
    }
})

# One row for each function call that makes payloads. Makes = the payloads, in the order they are made.
# Scripts and Commands = where the generator returns them.
$script:Makers = @(
    @{ Function = 'InstallPrinterByIP'; Makes = @('printer install', 'printer detect')
       Scripts = @('InstallPrinterScript', 'DetectPrinterScript'); Commands = @('MainInstallCommand', 'MainDetectCommand')
       Params = { param($v) @{ FunctionParams = @{ PrinterName = $v } } } }
    @{ Function = 'UninstallPrinterByName'; Makes = @('printer uninstall')
       Scripts = @('UninstallPrinterScript'); Commands = @('UninstallCommand')
       Params = { param($v) @{ FunctionParams = @{ PrinterName = $v } } } }
    @{ Function = 'InstallAppWithJSON'; Makes = @('app install', 'app detect WinGet')
       Scripts = @('InstallAppScript', 'DetectAppScript'); Commands = @('MainInstallCommand', 'MainDetectCommand')
       Params = { param($v) @{ ApplicationName = $v; DetectMethod = 'WinGet'; AppID = $v } } }
    @{ Function = 'InstallAppWithJSON'; Makes = @('app install (MSI)', 'app detect MSI')
       Scripts = @('InstallAppScript', 'DetectAppScript'); Commands = @('MainInstallCommand', 'MainDetectCommand')
       Params = { param($v) @{ ApplicationName = $v; DetectMethod = 'MSI_Registry'; DisplayName = $v } } }
    @{ Function = 'UninstallApp'; Makes = @('app uninstall')
       Scripts = @('UninstallAppScript'); Commands = @('UninstallCommand')
       Params = { param($v) @{ ApplicationName = $v; UninstallType = 'All'; Version = $v; UninstallString_DisplayName = $v; WinGetID = $v; UninstallArgs = $v; UninstallCustomString = $v } } }
    @{ Function = 'RegRemediationScript'; Makes = @('registry detect', 'registry remediate')
       Scripts = @('DetectScript', 'RemediationScript'); Commands = @('DetectScriptCommandTXT', 'RemediationScriptCommandTXT')
       Params = { param($v) @{ StorageAccountName = $v; PrinterDataJSONpath = $v; PrinterContainerSASkey = $v; ApplicationDataJSONpath = $v; ApplicationContainerSASkey = $v; CustomRepoURL = $v; CustomRepoToken = $v } } }
)
$script:BlockNames = @('printer install', 'printer detect', 'printer uninstall', 'app install', 'app detect WinGet', 'app detect MSI', 'app uninstall', 'registry detect', 'registry remediate')

$script:GenerateText = @'
param([string]$PDFunctions, [string]$PDFunction, [hashtable]$PDParams, [string]$TargetWorkingDirectory)
. ([scriptblock]::Create($PDFunctions))
function Write-Log { }
function ExportTXT { }
$RepoNickName = 'repo'; $RepoURL = 'https://example.com/org/repo.git'; $RepoBranch = 'main'; $ThisFileName = 'Generate_Install-Command.ps1'
$PDMade = New-Object System.Collections.ArrayList
$CustomGitRunnerMakerScript = {
    param($RepoNickName, $RepoUrl, $RepoBranch, $WorkingDirectory, $ScriptPath, $ScriptParamsBase64, $CustomNameModifier, $RequireOrgKeys)
    $null = $PDMade.Add(@{ ScriptPath = $ScriptPath; Payload = $ScriptParamsBase64 })
}
$null = & $PDFunction @PDParams
$PDMade
'@
$script:GeneratorFunctions = @($generatorAst.EndBlock.Statements | Where-Object { $_.GetType().Name -eq 'FunctionDefinitionAst' } | ForEach-Object { $_.Extent.Text }) -join "`n"
# One test value goes into every parameter, which can be longer than an Intune command may be
$limit = '$Win32CommandLineMaxLength = 1024'
if (-not $script:GeneratorFunctions.Contains($limit)) { throw "not found in the generator: $limit" }
$script:GeneratorFunctions = $script:GeneratorFunctions.Replace($limit, '$Win32CommandLineMaxLength = 32000')

function Get-Payload {
    # The payloads the generator makes for one value: block name -> script path and payload
    param([string]$Value, [string]$TargetWorkingDirectory = 'C:\ProgramData\PowerDeploy', [string[]]$Function = @('*'))
    $made = @{}
    foreach ($maker in $script:Makers) {
        if (-not @($Function | Where-Object { $maker.Function -like $_ }).Count) { continue }
        $rows = Invoke-Isolated $script:GenerateText @($script:GeneratorFunctions, $maker.Function, (& $maker.Params $Value), $TargetWorkingDirectory)
        if ($rows.Count -ne $maker.Makes.Count) { throw "$($maker.Function) made $($rows.Count) payloads for '$Value', expected $($maker.Makes.Count)" }
        for ($i = 0; $i -lt $rows.Count; $i++) { $made[$maker.Makes[$i]] = $rows[$i] }
    }
    return $made
}

function Get-MadeBlock { param([string]$ScriptPath, [string]$Payload)
    $names = @((ConvertFrom-Payload $Payload | ConvertFrom-Json).PSObject.Properties.Name | Sort-Object)
    return "$ScriptPath <- $($names -join ',')$(if ($names -contains 'AlsoLockDown') { ' (remediate)' })"
}

# ---------------------------------------------------------------------------
# Comparing
# ---------------------------------------------------------------------------

function Get-Difference {
    # What differs between the two runs, one line each: "<reference> => <template>"
    param([hashtable]$Runs)
    $old = @($Runs.Old.Record -split "`n"); $new = @($Runs.New.Record -split "`n")
    if ($old.Count -ne $new.Count) { return @("$($Runs.Old.Record) => $($Runs.New.Record)") }
    $lines = @(for ($i = 0; $i -lt $old.Count; $i++) { if ($old[$i] -cne $new[$i]) { "$($old[$i]) => $($new[$i])" } })
    if ($Runs.Old.Exit -cne $Runs.New.Exit) { $lines += "exit $($Runs.Old.Exit) => exit $($Runs.New.Exit)" }
    if ($Runs.Old.Output -cne $Runs.New.Output) { $lines += "output: $($Runs.Old.Output) => $($Runs.New.Output)" }
    return $lines
}

# The accepted differences for ordinary values. Neither changes what the target script does:
#   AlsoLockDown   a real Boolean in place of the text "True". The registry template only hands it on to
#                  Configure-Registry.ps1, which compares it with $True: both are equal to that (case B4).
#   $args          General_JSON-App_Installer.ps1 is also sent WorkingDirectory, which it does not declare and
#                  does not read. PowerShell writes a splatted name into $args with a colon (case B4).
$script:Accepted = @(
    "AlsoLockDown [passed] String 'True' => AlsoLockDown [passed] Boolean True"
    "args[0] String '-WorkingDirectory' => args[0] String '-WorkingDirectory:'"
)

function Assert-SameRun {
    param([hashtable]$Runs, [string]$Context)
    $found = @(Get-Difference $Runs)
    if ($script:Form -eq 'values') { $found = @($found | Where-Object { $script:Accepted -cnotcontains $_ }) }
    if ($found.Count) { throw "$Context`n        $($found -join "`n        ")" }
}

function Assert-Received {
    # The target received every string of the payload exactly as it is in the payload
    param([hashtable]$Run, [string]$Payload, [string]$Context)
    $json = ConvertFrom-Payload $Payload | ConvertFrom-Json
    $lines = $Run.Record.Split("`n")
    foreach ($property in $json.PSObject.Properties) {
        $value = $property.Value
        if ($value -is [array]) { $value = $value[0].Substring(1, $value[0].Length - 2) }
        if ($value -isnot [string]) { continue }
        $value = $value.Replace("`r", '<CR>').Replace("`n", '<LF>')
        # PowerShell ignores the case of a name, not that of a value
        $wanted = "[passed] String '$value'"
        if (@($lines | Where-Object { ($_ -split ' ', 2)[0] -eq $property.Name -and (($_ -split ' ', 2)[1] -ceq $wanted) }).Count -eq 1) { continue }
        # Not declared by the target: in $args
        if ((@($lines | Where-Object { $_ -match "^args\[0\] String '-$($property.Name):?'$" }).Count -eq 1) -and ($lines -ccontains "args[1] String '$value'")) { continue }
        throw "$Context. Not received: $($property.Name) $wanted`n        $($Run.Record)"
    }
    Assert-Equal 0 $Run.Exit "exit code. $Context"
}

# ---------------------------------------------------------------------------
# Values
# ---------------------------------------------------------------------------

$script:Unicode = "Caf$([char]0xE9) Stra$([char]0xDF)e $([char]0x6771)$([char]0x4EAC) $([char]0x2013) $([char]0xD83D)$([char]0xDDA8)"
# Shaped like a SAS token, with a made-up signature
$script:FakeSas = '?sv=2024-11-04&ss=b&srt=co&sp=rl&se=2030-01-01T00:00:00Z&spr=https&' + 'si' + 'g=Aa1%2BZz9%2Fb%3D'

$script:Ordinary = [ordered]@{
    'plain'              = 'Lobby'
    'spaces'             = 'Lobby Printer  2nd floor'
    'brackets'           = 'Room 5 (East) [new] {x} <y>'
    'and, percent, plus' = 'R&D 50% + more, etc; a|b'
    'other signs'        = '#1 @home ~x ^y = z: a/b!? * _ -'
    'backslash at end'   = '\\server\share\'
    'starts with dash'   = '-Lobby -PrinterIP 1'
    'two dashes'         = '--mode=stub'
    'number'             = '007'
    'decimal'            = '1.50'
    'like a Boolean'     = 'True'
    'like a null'        = 'null'
    'like a date'        = '2026-01-02'
    'outer spaces'       = ' Lobby '
    'other characters'   = $script:Unicode
    'SAS token'          = $script:FakeSas
    'long'               = 'Long name ' * 6 + 'end'
}
# An apostrophe is ordinary in a name. In a registry value it breaks the reference: see case D1.
$script:Apostrophe = "O'Brien's Lab"
$script:OneApostrophe = "O'Brien Lab"

# Each value tries to set $global:PDMarker, or is changed when it is read as PowerShell text
$script:Hostile = [ordered]@{
    'subexpression'     = 'a$($global:PDMarker = "ran")b'
    'quote'             = 'a" ($global:PDMarker = "ran") #'
    'variable'          = 'a $env:COMPUTERNAME $HOME $PID b'
    'backtick'          = 'a`nb `$HOME `" c`'
    'doubled quote'     = 'C:\x ""a"" b'
    'quoted path'       = '"C:\Program Files\App\uninst.exe" /S'
    'curly quote'       = "a$([char]0x201D) (`$global:PDMarker = 'ran') #"
    'single quote'      = "a' (`$global:PDMarker = 'ran') #"
    'curly single'      = "a$([char]0x2019) (`$global:PDMarker = 'ran') #"
    'line break'        = "a`nb`r`n`$global:PDMarker = 'ran'"
}

# ---------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------

$templateText = Read-Script $TemplatePath
$script:FormInfo = Get-RunnerForm $templateText
$script:Form = $script:FormInfo.Form

Add-TestCase 'F1' "the template passes the parameters as $ExpectedForm" {
    Assert-Equal $ExpectedForm $script:Form 'form of the template'
}

Add-TestCase 'F2' 'the form check sees a half-done change' {
    $asText = Get-CutRunner $templateText -Reference
    Assert-Equal 'text' (Get-RunnerForm $asText).Form 'reference'
    foreach ($swap in @(@("-join ' '", "-join '  '"), @('Invoke-Expression $command', 'Invoke-Expression "$command"'), @('& $FullScriptPath', '& $FullScriptPath @X'))) {
        Assert-True $asText.Contains($swap[0]) "'$($swap[0])' is there"
        Assert-True ((Get-RunnerForm $asText.Replace($swap[0], $swap[1])).Form -like 'unknown*') "noticed: $($swap[1])"
    }
}

Add-TestCase 'F3' 'Git-Runner uses Invoke-Expression in one place only' {
    $all = @(Find-Ast (Get-ScriptAst $templateText) 'CommandAst' { $_.GetCommandName() -in @('Invoke-Expression', 'iex') })
    Assert-Equal 1 $all.Count 'uses'
}

Add-TestCase 'B1' 'every -ScriptParams block of the generator is covered' {
    $made = Get-Payload 'Lobby'
    $covered = @(foreach ($name in $script:BlockNames) { Get-MadeBlock $made[$name].ScriptPath $made[$name].Payload })
    Assert-Equal 9 $script:Blocks.Count 'blocks in the generator'
    Assert-Equal (($script:Blocks | Sort-Object) -join "`n") (($covered | Sort-Object) -join "`n") 'blocks and payloads. Add a row for a new block to $script:Makers and $script:BlockNames'
}

Add-TestCase 'B2' 'only the generator writes commands with encoded parameters' {
    $files = @(foreach ($folder in @('.', 'Configurators', 'Downloaders', 'Installers', 'Other_Tools', 'Templates', 'Uninstallers')) { Get-ChildItem -LiteralPath (Join-Path $repoRoot $folder) -Filter '*.ps1' -File -Recurse:($folder -ne '.') })
    Assert-True ($files.Count -gt 20) 'scripts found'
    $names = @($files | Where-Object { (Read-Script $_.FullName) -match '-ScriptParamsBase64\b' } | ForEach-Object { $_.Name })
    Assert-Equal 'Generate_Install-Command.ps1' ($names -join ',') 'scripts'
}

Add-TestCase 'B3' 'a parameter that can be null in a payload is never a mandatory one' {
    # Only these are not put in quotes by the generator. A null is not passed on, and a missing mandatory
    # parameter would make PowerShell ask for it.
    $loose = @(foreach ($call in (Find-Ast $generatorAst 'CommandAst' { $_.GetCommandName() -eq 'New-IntuneGitRunnerCommand' })) {
        foreach ($table in (Find-Ast $call 'HashtableAst')) { foreach ($pair in $table.KeyValuePairs) { if ($pair.Item2.Extent.Text -notmatch '^(".*"|\$True)$') { $pair.Item1.Extent.Text } } }
    }) | Sort-Object -Unique
    Assert-Equal 'AppID,AppToDetect,DetectMethod,DisplayName,RegistryChanges' ($loose -join ',') 'values without quotes'
    foreach ($file in @('Templates\Detection-Script-Application_TEMPLATE.ps1', 'Templates\General_RemediationScript-Registry_TEMPLATE.ps1')) {
        foreach ($parameter in (Get-ScriptAst (Read-Script (Join-Path $repoRoot $file))).ParamBlock.Parameters) {
            if ($loose -contains $parameter.Name.VariablePath.UserPath) { Assert-True ($parameter.Extent.Text -notmatch 'Mandatory') "$file $($parameter.Name)" }
        }
    }
}

Add-TestCase 'B4' 'the accepted differences do not matter to the target scripts' {
    $registry = Get-ScriptAst (Read-Script (Join-Path $repoRoot 'Templates\General_RemediationScript-Registry_TEMPLATE.ps1'))
    foreach ($use in (Find-Ast $registry 'VariableExpressionAst' { $_.VariablePath.UserPath -eq 'AlsoLockDown' })) {
        if ($use.Parent.GetType().Name -eq 'ParameterAst') { continue }
        $asArgument = ($use.Parent.GetType().Name -eq 'CommandAst') -and ($use.Parent.CommandElements[0].Extent.Text -eq '$RegEditScriptPath')
        Assert-True ($asArgument -or ($use.Parent.GetType().Name -eq 'ExpandableStringExpressionAst')) "use in line $($use.Extent.StartLineNumber): $($use.Parent.Extent.Text)"
    }
    $configure = Get-ScriptAst (Read-Script (Join-Path $repoRoot 'Configurators\Configure-Registry.ps1'))
    foreach ($use in (Find-Ast $configure 'VariableExpressionAst' { $_.VariablePath.UserPath -eq 'AlsoLockDown' })) {
        if ($use.Parent.GetType().Name -eq 'ParameterAst') { Assert-Equal '$AlsoLockDown = $False' $use.Parent.Extent.Text 'declaration'; continue }
        Assert-Equal '$AlsoLockDown -eq $True' $use.Parent.Extent.Text "use in line $($use.Extent.StartLineNumber)"
    }
    foreach ($value in @('True', $true)) { Assert-True ($value -eq $True) 'equal to $True' }

    $installer = Get-ScriptAst (Read-Script (Join-Path $repoRoot 'Installers\General_JSON-App_Installer.ps1'))
    Assert-Equal 0 @(Find-Ast $installer 'VariableExpressionAst' { $_.VariablePath.UserPath -eq 'args' }).Count 'uses of $args'
}

for ($i = 0; $i -lt $script:BlockNames.Count; $i++) {
    $number = $i + 1; $name = $script:BlockNames[$i]
    Add-TestCase "P$number" "packaged, $($name): ordinary values" {
        param($Block)
        $values = @($script:Ordinary.Keys | ForEach-Object { $script:Ordinary[$_] })
        if ($Block -notlike 'registry*') { $values += @($script:Apostrophe, $script:OneApostrophe) }
        foreach ($value in $values) {
            $made = $script:Made[$value][$Block]
            $runs = Invoke-Packaged $made.ScriptPath $made.Payload
            Assert-Received $runs.New $made.Payload "'$value'"
            Assert-Received $runs.Old $made.Payload "reference, '$value'"
            Assert-SameRun $runs "'$value'"
        }
    } $name
    Add-TestCase "S$number" "stamped, $($name): the generated script, with left-over variables" {
        param($Block)
        $script = Get-StampedScript $Block
        $payload = [regex]::Match($script, "(?m)^\s*\`$ScriptParamsBase64 = '([^']+)'`$").Groups[1].Value
        Assert-True ($script.IndexOf('$ScriptParamsBase64 = ') -lt $script.IndexOf('#####')) 'the payload is in the injected part'
        $runs = Invoke-Stamped $script (Get-Leftover)
        Assert-Received $runs.New $payload 'template'
        Assert-Received $runs.Old $payload 'reference'
        Assert-SameRun $runs $Block
    } $name
    Add-TestCase "H$number" "$($name): code in a value arrives as plain text and does not run" {
        param($Block)
        Skip-InTextForm
        foreach ($name in $script:Hostile.Keys) {
            $made = $script:Made[$script:Hostile[$name]][$Block]
            $run = (Invoke-Packaged $made.ScriptPath $made.Payload).New
            Assert-Equal 'nothing ran' $run.Marker $name
            Assert-Received $run $made.Payload $name
        }
    } $name
}

function Get-Leftover {
    # What an earlier script can have left in the session. Under the name of the table as well.
    $leftover = @{ ScriptParams = '-PrinterName "LEFTOVER"'; paramArray = @('-PrinterName "LEFTOVER"'); value = 'LEFTOVER'; key = 'LEFTOVER' }
    if ($script:FormInfo.Table) { $leftover[$script:FormInfo.Table] = @{ PrinterName = 'LEFTOVER'; TargetAppName = 'LEFTOVER' } }
    return $leftover
}

Add-TestCase 'S10' 'stamped: code in a value arrives as plain text and does not run' {
    Skip-InTextForm
    $script = Get-StampedScript 'printer install'
    $line = [regex]::Match($script, "(?m)^\s*\`$ScriptParamsBase64 = '([^']+)'`$")
    foreach ($name in @('subexpression', 'quote', 'backtick')) {
        $payload = $script:Made[$script:Hostile[$name]]['printer install'].Payload
        $run = (Invoke-Stamped $script.Replace($line.Groups[1].Value, $payload) (Get-Leftover)).New
        Assert-Equal 'nothing ran' $run.Marker $name
        Assert-Received $run $payload $name
    }
}

Add-TestCase 'H10' 'the reference does run the code, so these checks can find it' {
    foreach ($pair in @(@('printer install', 'subexpression'), @('printer install', 'quote'), @('printer detect', 'curly quote'), @('registry detect', 'single quote'), @('registry remediate', 'curly single'))) {
        $made = $script:Made[$script:Hostile[$pair[1]]][$pair[0]]
        Assert-Equal 'ran' (Invoke-Packaged $made.ScriptPath $made.Payload).Old.Marker ($pair -join ', ')
    }
}

Add-TestCase 'H11' 'code in a parameter name does not run' {
    Skip-InTextForm
    foreach ($name in @('Zz $($global:PDMarker = ''ran'')', 'Zz 1; $global:PDMarker = ''ran''; #', '$($global:PDMarker = ''ran'')')) {
        $payload = ConvertTo-Payload (@{ $name = 'x' } | ConvertTo-Json -Compress)
        $runs = Invoke-Packaged 'Tests\simple.ps1' $payload
        Assert-Equal 'nothing ran' $runs.New.Marker $name
        Assert-Equal 'ran' $runs.Old.Marker "reference, $name"
    }
}

# The two intended differences for ordinary values. Both results are pinned: the reference one, and the
# complete run of the template, compared with a run of the same block that has nothing unusual in it.
Add-TestCase 'D1' 'intended: a registry value with an apostrophe arrives whole (reference: cut off, or the target does not run)' {
    foreach ($name in @('registry detect', 'registry remediate')) {
        $plain = $script:Made['Lobby'][$name]
        $plainRun = (Invoke-Packaged $plain.ScriptPath $plain.Payload).New
        foreach ($value in @($script:Apostrophe, $script:OneApostrophe)) {
            $made = $script:Made[$value][$name]
            $runs = Invoke-Packaged $made.ScriptPath $made.Payload
            if ($value -ceq $script:OneApostrophe) {
                Assert-Equal 'the target did not run' $runs.Old.Record "reference, $name"
                Assert-Equal 1 $runs.Old.Exit "reference exit code, $name"
            } else {
                $cut = @($runs.Old.Record -split "`n" | Where-Object { $_ -like 'RegistryChanges *' })
                Assert-True ($cut[0].EndsWith("-Value `"O'")) "reference, $($name): cut at the apostrophe. $($cut[0])"
            }
            if ($script:Form -eq 'text') { continue }
            Assert-Received $runs.New $made.Payload "$name, $value"
            Assert-Equal $plainRun.Record.Replace('Lobby', $value) $runs.New.Record "$name, $value"
            Assert-Equal $plainRun.Output $runs.New.Output "output of $name, $value"
        }
    }
}

Add-TestCase 'D2' 'intended: a null is not passed, so the target uses its default (reference: the target does not run)' {
    # App detection by registry for a catalog entry without a display name
    $payloads = @(foreach ($more in @(@{}, @{ DisplayName = 'Shown Name' })) {
        (Invoke-Isolated $script:GenerateText @($script:GeneratorFunctions, 'InstallAppWithJSON', (@{ ApplicationName = 'Test App'; DetectMethod = 'MSI_Registry' } + $more), 'C:\ProgramData\PowerDeploy'))[1]
    })
    Assert-True ((ConvertFrom-Payload $payloads[0].Payload).Contains('"DisplayName":null')) 'the payload holds a null'
    $runs = Invoke-Packaged $payloads[0].ScriptPath $payloads[0].Payload
    Assert-Equal 'the target did not run' $runs.Old.Record 'reference'
    Assert-Equal 1 $runs.Old.Exit 'reference exit code'
    if ($script:Form -eq 'text') { return }
    $named = (Invoke-Packaged $payloads[1].ScriptPath $payloads[1].Payload).New
    Assert-Received $named $payloads[1].Payload 'with a display name'
    Assert-Equal $named.Record.Replace("DisplayName [passed] String 'Shown Name'", "DisplayName [default] String ''") $runs.New.Record 'record'
    $lines = foreach ($output in @($named.Output, $runs.New.Output)) { (@($output.Replace('DisplayName = Shown Name', 'DisplayName = ') -split "`n") | Sort-Object) -join "`n" }
    Assert-Equal $lines[0] $lines[1] 'output'
    Assert-Equal 0 $runs.New.Exit 'exit code'
}

# JSON that no generated command uses today. Same = the template passes it like the reference does.
# Result = the parameters the target receives from the template, or "stops" when it does not run.
# Same7 and Result7: under PowerShell 7, which reads numbers and dates in JSON in another way.
$script:TypeRows = @(
    # Text and numbers
    @{ Json = '{"Text":"x"}';                     Same = $true;  Result = "Text String 'x'" }
    @{ Json = '{"TEXT":"x","nUmBer":3}';          Same = $true;  Result = "Text String 'x', Number Int32 3" }
    @{ Json = '{"Text":""}';                      Same = $true;  Result = "Text String ''" }
    @{ Json = '{"Number":"5"}';                   Same = $true;  Result = 'Number Int32 5' }
    @{ Json = '{"Number":5}';                     Same = $true;  Result = 'Number Int32 5' }
    @{ Json = '{"Text":5}';                       Same = $true;  Result = "Text String '5'" }
    @{ Json = '{"Any":"5"}';                      Same = $true;  Result = "Any String '5'" }
    @{ Json = '{"Any":5}';                        Same = $true;  Result = 'Any Int32 5';     Same7 = $false; Result7 = 'Any Int64 5' }
    @{ Json = '{"Any":-5}';                       Same = $false; Result = 'Any Int32 -5';    Result7 = 'Any Int64 -5' }
    @{ Json = '{"Any":1.5}';                      Same = $false; Result = 'Any Decimal 1.5'; Same7 = $true; Result7 = 'Any Double 1.5' }
    # Booleans: the reference stops at [boolean], and reads the text "False" as another parameter after a switch
    @{ Json = '{"Any":false}';                    Same = $false; Result = 'Any Boolean False' }
    @{ Json = '{"Text":true}';                    Same = $true;  Result = "Text String 'True'" }
    @{ Json = '{"Flag":true}';                    Same = $false; Result = 'Flag Boolean True' }
    @{ Json = '{"Flag":"True"}';                  Same = $true;  Result = 'stops' }
    @{ Json = '{"On":true}';                      Same = $false; Result = 'On SwitchParameter True' }
    @{ Json = '{"On":false}';                     Same = $false; Result = 'On SwitchParameter False' }
    @{ Json = '{"Choice":"detect"}';              Same = $true;  Result = "Choice String 'detect'" }
    # Lists: one item is passed as that item, with one pair of single quotes taken off
    @{ Json = '{"Any":["\u0027a b\u0027"]}';      Same = $true;  Result = "Any String 'a b'" }
    @{ Json = '{"Any":["''a b & c''"]}';          Same = $true;  Result = "Any String 'a b & c'" }
    @{ Json = '{"Any":["\u0027a\u0027\u0027b\u0027"]}'; Same = $true; Result = "Any String 'a'b'" }
    @{ Json = '{"Any":["\u0027a\nb\u0027"]}';     Same = $true;  Result = "Any String 'a<LF>b'" }
    @{ Json = '{"Any":["\u0027\u0027"]}';         Same = $true;  Result = "Any String ''" }
    @{ Json = '{"Any":["\u0027"]}';               Same = $false; Result = "Any String '''" }
    @{ Json = '{"Any":["a b"]}';                  Same = $false; Result = "Any String 'a b'" }
    @{ Json = '{"List":["a"]}';                   Same = $true;  Result = "List String[] (String 'a')" }
    @{ Json = '{"List":["a","b"]}';               Same = $false; Result = "List String[] (String 'a'; String 'b')" }
    @{ Json = '{"Any":[]}';                       Same = $false; Result = 'Any Object[] ()' }
    @{ Json = '{"Any":[["\u0027a\u0027"]]}';      Same = $false; Result = "Any Object[] (String ''a'')" }
    # Null: the reference stops, now the parameter is not passed
    @{ Json = '{"Any":null}';                     Same = $false; Result = '' }
    @{ Json = '{"Any":[null]}';                   Same = $false; Result = '' }
    @{ Json = '{"Text":null,"Number":5}';         Same = $false; Result = 'Number Int32 5' }
    # Nested objects: the reference reads them as code
    @{ Json = '{"Any":{"x":"a b"}}';              Same = $false; Result = "Any PSCustomObject {x = String 'a b'}" }
    # Dates: PowerShell 7 turns a full date and time into a date. Devices run Windows PowerShell.
    @{ Json = '{"Text":"2026-01-02"}';            Same = $true;  Result = "Text String '2026-01-02'" }
    @{ Json = '{"Text":"2026-01-02T03:04:05Z"}';  Same = $true;  Result = "Text String '2026-01-02T03:04:05Z'"; Same7 = $false; Result7 = "Text String '01/02/2026 03:04:05'" }
)

Add-TestCase 'T1' 'JSON types, against a simple and an advanced target script' {
    foreach ($row in $script:TypeRows) {
        $same = $row.Same; $result = $row.Result
        if (-not $script:Engine5) { if ($row.ContainsKey('Same7')) { $same = $row.Same7 }; if ($row.ContainsKey('Result7')) { $result = $row.Result7 } }
        foreach ($target in @('simple', 'advanced')) {
            $runs = Invoke-Packaged "Tests\$target.ps1" (ConvertTo-Payload $row.Json)
            if ($script:Form -eq 'text') { Assert-SameRun $runs $row.Json; continue }
            $received = if ($runs.New.Exit) { 'stops' } else { @($runs.New.Record -split "`n" | Where-Object { $_ -match '^\S+ \[passed\] ' } | ForEach-Object { $_ -replace '^(\S+) \[passed\]', '$1' }) -join ', ' }
            Assert-Equal $result $received "$($row.Json), $target"
            Assert-Equal $same (-not @(Get-Difference $runs).Count) "same as the reference: $($row.Json), $target. $(Get-Difference $runs)"
        }
    }
}

function Compare-Behavior {
    param([string]$Json, [int]$Exit, [string]$Context, [hashtable]$More = @{})
    $runs = Invoke-Packaged 'Tests\behave.ps1' (ConvertTo-Payload $Json) $More
    Assert-SameRun $runs $Context
    Assert-Equal $Exit $runs.New.Exit "exit code. $Context"
    return $runs
}

Add-TestCase 'E1' 'exit code of the target: 0 stays 0, anything else becomes 1 and is in the message' {
    $null = Compare-Behavior '{"Mode":"exit","Text":"0"}' 0 'exit 0'
    foreach ($code in @('1', '3', '1618', '-1')) {
        $runs = Compare-Behavior "{`"Mode`":`"exit`",`"Text`":`"$code`"}" 1 "exit $code"
        Assert-True $runs.New.Output.Contains("Script execution failed with exit code/message: $code`n") "message for $code. $($runs.New.Output)"
    }
}

Add-TestCase 'E2' 'errors of the target: throw, a stopping error, a passing error, a failed command' {
    $runs = Compare-Behavior '{"Mode":"throw","Text":"boom"}' 1 'throw'
    Assert-True $runs.New.Output.Contains('Script execution failed with exit code/message: boom') $runs.New.Output
    $null = Compare-Behavior '{"Mode":"stop","Text":"x"}' 1 'Write-Error with Stop'
    $null = Compare-Behavior '{"Mode":"error","Text":"x"}' 0 'Write-Error, then exit 0'
    $null = Compare-Behavior '{"Mode":"method","Text":"x"}' 1 'failed method call'
    $null = Compare-Behavior '{"Mode":"unknown-command","Text":"x"}' 1 'unknown command'
}

Add-TestCase 'E3' 'a target without exit, with return, and with output' {
    $null = Compare-Behavior '{"Mode":"none"}' 0 'no exit'
    $null = Compare-Behavior '{"Mode":"return","Text":"x"}' 0 'return'
    $runs = Compare-Behavior '{"Mode":"output","Text":"x"}' 0 'output'
    foreach ($part in @('String: from output', 'Int32: 5', 'from host', 'WarningRecord: from warning')) { Assert-True $runs.New.Output.Contains($part) "$part in $($runs.New.Output)" }
}

Add-TestCase 'E4' 'a value that does not fit, a missing or empty mandatory parameter, an unknown parameter' {
    $null = Compare-Behavior '{"Mode":"exit","Number":"twelve"}' 1 'text for a number'
    $null = Compare-Behavior '{"Mode":"exit","Choice":"other"}' 1 'not one of the allowed values'
    $null = Compare-Behavior '{"Mode":""}' 1 'empty mandatory parameter'
    $runs = Compare-Behavior '{"Mode":"exit","Text":"0","Unknown":"x"}' 1 'unknown parameter of an advanced script'
    Assert-Equal 'the target did not run' $runs.New.Record 'record'
    # The same error, with a secret in the payload: only the kind of error is shown
    $runs = Compare-Behavior '{"Mode":"exit","Number":"twelve","RepoToken":"made-up"}' 1 'hidden message'
    Assert-True $runs.New.Output.Contains('(message hidden, it can repeat the parameters)') $runs.New.Output
}

Add-TestCase 'E5' 'what the target sees of its own call' {
    $runs = Compare-Behavior '{"Mode":"invocation","Text":"x"}' 0 'invocation'
    Assert-True $runs.New.Output.Contains('behave.ps1|Mode,Text') $runs.New.Output
}

Add-TestCase 'L1' 'stamped without a payload: nothing left over is passed on' {
    $script = Get-StampedScript 'app install'
    $line = [regex]::Match($script, "(?m)^\s*\`$ScriptParamsBase64 = '([^']+)'`$")
    $runs = Invoke-Stamped $script.Replace($line.Groups[1].Value, '') (Get-Leftover)
    Assert-SameRun $runs 'empty payload'
    Assert-Equal "TargetAppName [default] String ''" $runs.New.Record 'record'
}

Add-TestCase 'L2' 'a broken payload ends with 1 and the target does not run' {
    foreach ($payload in @('not base64!', (ConvertTo-Payload '{"A":"b" oops'), (ConvertTo-Payload '{"A":"1","A":"2"} x'))) {
        $runs = Invoke-Packaged 'Tests\simple.ps1' $payload
        Assert-SameRun $runs $payload
        Assert-Equal 1 $runs.New.Exit 'exit code'
        Assert-Equal 'the target did not run' $runs.New.Record 'record'
    }
}

Add-TestCase 'L3' 'an empty payload object runs the target without parameters' {
    $runs = Invoke-Packaged 'Tests\simple.ps1' (ConvertTo-Payload '{}')
    Assert-SameRun $runs '{}'
    Assert-Equal 0 $runs.New.Exit 'exit code'
}

Add-TestCase 'L4' 'parameters typed by hand still work as PowerShell text' {
    foreach ($typed in @('-Text "a b" -Number 5', '-Text "$env:SystemRoot\x" -On', "-Text 'it''s' -List a,b -Flag `$true", 'first 5', '-Text ("a" + "b") -Any @{ x = 1 }')) {
        $runs = Invoke-Packaged 'Tests\simple.ps1' '' @{ ScriptParams = $typed }
        Assert-SameRun $runs $typed
        Assert-Equal 0 $runs.New.Exit "exit code. $typed"
    }
    Assert-True (Invoke-Packaged 'Tests\simple.ps1' '' @{ ScriptParams = '-Text "$env:SystemRoot\x"' }).New.Record.Contains("Text [passed] String '$env:SystemRoot\x'") 'a variable is expanded'
    Assert-SameRun (Invoke-Packaged 'Tests\simple.ps1' '') 'no parameters at all'
}

Add-TestCase 'L5' 'a payload wins over parameters typed by hand' {
    $runs = Invoke-Packaged 'Tests\simple.ps1' (ConvertTo-Payload '{"Text":"payload"}') @{ ScriptParams = '-Text "typed" -Number 5' }
    Assert-SameRun $runs 'both'
    Assert-True $runs.New.Record.Contains("Text [passed] String 'payload'") $runs.New.Record
    Assert-True $runs.New.Record.Contains('Number [default] Int32 0') $runs.New.Record
    Assert-True $runs.New.Output.Contains('will be ignored') 'warning'
}

Add-TestCase 'R1' 'generated commands as real processes: same parameters, exit code 0 and 1' {
    $exe = Join-Path $PSHOME $(if ($script:Engine5) { 'powershell.exe' } else { 'pwsh.exe' })
    $start = '%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe '
    $commands = @{ 'app install' = 0; 'app uninstall' = 3 }
    $jobs = @(foreach ($name in $commands.Keys) { foreach ($kind in @('reference', 'template')) {
        $command = (Get-Generated).Commands[$name]
        Assert-True $command.StartsWith($start) 'start of the command'
        $record = Join-Path $script:TempRoot "$kind-$($commands[$name]).txt"
        $env:PD_TEST_RECORD = $record; $env:PD_TEST_EXIT = $commands[$name]
        try { $process = Start-Process -FilePath $exe -ArgumentList $command.Substring($start.Length) -WorkingDirectory (Split-Path $script:RunnerPath[$kind] -Parent) -PassThru -WindowStyle Hidden } finally { $env:PD_TEST_RECORD = $null; $env:PD_TEST_EXIT = $null }
        $null = $process.Handle   # keeps ExitCode readable
        @{ Name = $name; Kind = $kind; Process = $process; Record = $record; Payload = (Get-Generated).Payloads[$name] }
    } })
    foreach ($job in $jobs) { if (-not $job.Process.WaitForExit(60000)) { $job.Process.Kill(); throw "$($job.Name), $($job.Kind): not finished in time" } }
    foreach ($job in $jobs) {
        Assert-Equal $(if ($commands[$job.Name]) { 1 } else { 0 }) $job.Process.ExitCode "exit code of $($job.Name), $($job.Kind)"
        Assert-Received @{ Record = [System.IO.File]::ReadAllText($job.Record); Exit = 0 } $job.Payload "$($job.Name), $($job.Kind)"
    }
}

# ---------------------------------------------------------------------------
# One full run of the real generator, for the stamped scripts and the commands
# ---------------------------------------------------------------------------

$script:RealText = @'
param([string]$PDGenerator, [string]$PDFunction, [hashtable]$PDParams, [string]$PDWork)
function global:Set-Clipboard { param([Parameter(ValueFromPipeline = $true)]$InputObject) process { } }
& $PDGenerator -DesiredFunction $PDFunction -FunctionParams $PDParams -RepoURL 'https://example.com/org/repo.git' -RepoNickName 'repo' -TargetWorkingDirectory $PDWork *>&1 | Where-Object { $_ -is [hashtable] }
Remove-Item -Path Function:\Set-Clipboard
'@

function Get-Generated {
    if ($script:Generated) { return $script:Generated }
    if ($script:GeneratedOnce) { throw 'the full run of the generator failed, see the first message about it' }
    $script:GeneratedOnce = $true
    $all = @{ Scripts = @{}; Commands = @{}; Payloads = @{} }
    foreach ($maker in $script:Makers) {
        # This value is also part of file names, so without the signs a file name cannot have
        $value = if ($maker.Function -eq 'RegRemediationScript') { 'R&D (50% + more), etc' } else { "O'Brien's R&D (50% + more), etc" }
        $params = & $maker.Params $value
        # An uninstall command may have 1024 characters at most, so not every parameter can have that value
        if ($maker.Function -eq 'UninstallApp') { foreach ($name in @('Version', 'WinGetID', 'UninstallArgs', 'UninstallCustomString')) { $params[$name] = $null } }
        $result = (Invoke-Isolated $script:RealText @((Join-Path $script:Repo 'Other_Tools\Generate_Install-Command.ps1'), $maker.Function, $params, $script:Work))[0]
        if ($null -eq $result) { throw "$($maker.Function) returned nothing" }
        for ($i = 0; $i -lt $maker.Makes.Count; $i++) {
            $name = $maker.Makes[$i]
            $command = [string]$result[$maker.Commands[$i]]
            if ($maker.Commands[$i] -like '*TXT') { $command = [System.IO.File]::ReadAllText($command).Trim() }
            $all.Scripts[$name] = Read-Script ([string]$result[$maker.Scripts[$i]])
            $all.Commands[$name] = $command
            $all.Payloads[$name] = [regex]::Match($command, "-ScriptParamsBase64 '([^']+)'").Groups[1].Value
        }
    }
    $script:Generated = $all
    return $all
}

function Get-StampedScript { param([string]$Name) return (Get-Generated).Scripts[$Name] }

Add-TestCase 'G1' 'full generator: command and stamped script carry the same payload as the functions used above' {
    $all = Get-Generated
    foreach ($name in $script:BlockNames) {
        $value = if ($name -like 'registry*') { 'R&D (50% + more), etc' } else { "O'Brien's R&D (50% + more), etc" }
        Assert-True $all.Scripts[$name].Contains("`$ScriptParamsBase64 = '$($all.Payloads[$name])'") "script and command of $name"
        if ($name -eq 'app uninstall') { continue }   # made with fewer values, see Get-Generated
        $lifted = ConvertFrom-Payload (Get-Payload $value $script:Work)[$name].Payload | ConvertFrom-Json
        $real = ConvertFrom-Payload $all.Payloads[$name] | ConvertFrom-Json
        foreach ($property in $lifted.PSObject.Properties) { Assert-Equal ($property.Value | ConvertTo-Json -Compress) ($real.($property.Name) | ConvertTo-Json -Compress) "$name, $($property.Name)" }
        Assert-Equal @($lifted.PSObject.Properties).Count @($real.PSObject.Properties).Count "$name, number of parameters"
    }
}

# ---------------------------------------------------------------------------
# Setup and run
# ---------------------------------------------------------------------------

try {
    # The files the generator needs, next to the stand-ins
    New-Item -ItemType Directory -Path "$script:Repo\Other_Tools", "$script:Repo\Templates", "$script:Repo\Tests" -Force | Out-Null
    Copy-Item -LiteralPath $generatorPath, $stamperPath -Destination "$script:Repo\Other_Tools"
    Copy-Item -LiteralPath $TemplatePath -Destination "$script:Repo\Templates\Git-Runner_TEMPLATE.ps1"
    foreach ($target in @($script:Blocks | ForEach-Object { ($_ -split ' <- ')[0] } | Sort-Object -Unique)) { New-StandIn $target (Get-ScriptAst (Read-Script (Join-Path $repoRoot $target))).ParamBlock }
    New-StandIn 'Tests\simple.ps1' (Get-ScriptAst 'param([string]$Text, [int]$Number, [boolean]$Flag, [switch]$On, [string[]]$List, [ValidateSet("Detect", "Remediate")][string]$Choice, $Any)').ParamBlock
    New-StandIn 'Tests\advanced.ps1' (Get-ScriptAst '[CmdletBinding()]param([string]$Text, [int]$Number, [boolean]$Flag, [switch]$On, [string[]]$List, [ValidateSet("Detect", "Remediate")][string]$Choice, $Any)').ParamBlock
    Save-Script "$script:Repo\Tests\behave.ps1" @'
[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$Mode, [string]$Text, [int]$Number, [ValidateSet('a', 'b')][string]$Choice, [string]$RepoToken)
$global:PDRecord = "mode $Mode"
switch ($Mode) {
    'exit'            { exit ([int]$Text) }
    'throw'           { throw $Text }
    'stop'            { Write-Error 'stopped' -ErrorAction Stop; exit 0 }
    'error'           { Write-Error 'passing'; exit 0 }
    'method'          { [int]::Parse('x'); exit 1 }
    'unknown-command' { No-SuchCommandHere; exit 1 }
    'none'            { }
    'return'          { return }
    'output'          { 'from output'; 5; Write-Host 'from host'; Write-Warning 'from warning'; exit 0 }
    'invocation'      { Write-Host "$($MyInvocation.MyCommand.Name)|$(@($PSBoundParameters.Keys | Sort-Object) -join ',')|$($MyInvocation.InvocationName)|$PSCommandPath|$PSScriptRoot"; exit 0 }
}
'@.Replace("`r`n", "`n")
    Save-Script $script:RunnerPath['reference'] (Get-CutRunner $templateText -Reference)
    Save-Script $script:RunnerPath['template'] (Get-CutRunner $templateText)

    $script:Made = @{}
    foreach ($value in @($script:Ordinary.Values) + @($script:Apostrophe, $script:OneApostrophe) + @($script:Hostile.Values)) { $script:Made[$value] = Get-Payload $value }

    foreach ($case in $script:Cases) {
        try {
            & $case.Body $case.With
            $script:Passed++
            Write-Host ("PASS  {0,-6} {1}" -f $case.Id, $case.Name) -ForegroundColor DarkGreen
        } catch {
            if ($_.Exception.Message -like 'PDSKIP: *') {
                $script:Skipped += $case.Id
                Write-Host ("SKIP  {0,-6} {1} ({2})" -f $case.Id, $case.Name, $_.Exception.Message.Substring(8)) -ForegroundColor DarkYellow
                continue
            }
            $script:Failures += @{ Id = $case.Id; Name = $case.Name; Reason = $_.Exception.Message; Site = $_.InvocationInfo.PositionMessage }
            Write-Host ("FAIL  {0,-6} {1}" -f $case.Id, $case.Name) -ForegroundColor Red
            Write-Host ("      {0}" -f $_.Exception.Message) -ForegroundColor Yellow
        }
    }
} finally {
    $script:Runspace.Dispose()
    if (-not $KeepTemp) {
        try { Remove-Item -LiteralPath $script:TempRoot -Recurse -Force -ErrorAction SilentlyContinue } catch { }
    } else {
        Write-Host "Temp kept at $script:TempRoot"
    }
}

Write-Host ""
Write-Host "================================================================"
Write-Host (" Engine  : PowerShell {0}" -f $PSVersionTable.PSVersion)
Write-Host (" Passed  : {0} / {1}" -f $script:Passed, $script:Cases.Count)
Write-Host (" Skipped : {0}" -f $script:Skipped.Count)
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
