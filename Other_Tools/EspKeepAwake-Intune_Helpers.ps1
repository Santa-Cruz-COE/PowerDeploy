<#

.SYNOPSIS
    Shared naming for the Intune Platform Script that keeps Windows Autopilot devices awake during the
    Enrollment Status Page (ESP) account setup phase: display name (and its parser), Description, the
    Intune file name, and the source commit it is stamped with.

.DESCRIPTION
    One copy of this logic, used by:
      - Setup.ps1  EspKeepAwake--InTune-Setup  (guided manual steps)
      - Other_Tools\Upload-InTuneEspKeepAwakeScript.ps1  (API upload: finding existing copies, the
        deletion list)

    Existing copies in Intune are found by parsing display names (name + deploy mode, ignoring the
    [VER: x] part), so the name builder and the parser live side by side here and are tested as a pair
    in Tests\IntuneEspKeepAwakeScript.Tests.ps1.

    Same name style as the org registry objects (Other_Tools\OrgRegistry-Intune_Helpers.ps1):
      PRODUCTION:  POWERDEPLOY ESP KEEP-AWAKE: Platform Script
      Other modes: the same, followed by " [MODE: <mode>] [VER: <commit>]"

    This file may be dot-sourced: functions only, no top-level param() block, no output, no side
    effects at import. No function name here contains "--" (Setup.ps1 builds its menu from functions
    whose names contain "--").

#>

Function Get-PDEspKeepAwakeSourceCommit {
    <#
        .SYNOPSIS
        The commit string the ESP keep-awake Intune Platform Script is stamped with: the same as the
        org registry objects (Get-PDOrgRegistrySourceCommit), keyed to uncommitted edits of
        Templates/EspKeepAwake-PlatformScript_TEMPLATE.ps1. "unknown" when git is missing or the
        folder is not a repo. Never throws.
    #>
    param([AllowNull()][string]$RepoRoot)

    try {
        if (-not (Get-Command -Name 'Get-PDOrgRegistrySourceCommit' -CommandType Function -ErrorAction SilentlyContinue)) {
            # Loaded into this function's scope only, so importing this file stays side-effect free.
            $helpers = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.ScriptBlock.File) 'OrgRegistry-Intune_Helpers.ps1'
            if (-not (Test-Path -LiteralPath $helpers)) { return 'unknown' }
            . $helpers
        }
        return (Get-PDOrgRegistrySourceCommit -RepoRoot $RepoRoot -TemplateRelativePath 'Templates/EspKeepAwake-PlatformScript_TEMPLATE.ps1')
    } catch {
        return 'unknown'
    }
}

Function Get-PDEspKeepAwakeIntuneDisplayName {
    <#
        .SYNOPSIS
        PRODUCTION:  POWERDEPLOY ESP KEEP-AWAKE: Platform Script
        Other modes: the same, followed by " [MODE: <mode>] [VER: <commit>]"
    #>
    param(
        [Parameter(Mandatory = $true)][string]$DeployMode,
        [AllowNull()][AllowEmptyString()][string]$SourceCommit
    )

    if ([string]::IsNullOrWhiteSpace($DeployMode)) { throw "DeployMode is required to build the ESP keep-awake Intune display name." }

    $Name = 'POWERDEPLOY ESP KEEP-AWAKE: Platform Script'

    # Case-insensitive on purpose, like the org registry name builder.
    if ($DeployMode -ne "Production") {
        if ([string]::IsNullOrWhiteSpace($SourceCommit)) { $SourceCommit = 'unknown' }
        $Name = "$Name [MODE: $DeployMode] [VER: $SourceCommit]"
    }

    return $Name
}

Function ConvertFrom-PDEspKeepAwakeIntuneDisplayName {
    <#
        .SYNOPSIS
        The inverse of Get-PDEspKeepAwakeIntuneDisplayName. Never throws.

        .OUTPUTS
        { IsEspKeepAwake; DeployMode; Version }. IsEspKeepAwake is $false (and every other field
        empty) for any name Setup would not have produced.

        .NOTES
        Exactly like ConvertFrom-PDOrgRegistryIntuneDisplayName: case-sensitive (Setup always writes
        "POWERDEPLOY ESP KEEP-AWAKE"), a name without the " [MODE: x] [VER: y]" tail is PRODUCTION,
        and the mode is [A-Z][A-Z0-9-]* (no spaces, no lower case), so a near-copy such as
        "[MODE:  PUBLIC-TESTING ]" is never matched or updated. Takes [object] so that anything binds;
        only a single string can be an ESP keep-awake name.
    #>
    param([AllowNull()][object]$DisplayName)

    $result = [pscustomobject]@{ IsEspKeepAwake = $false; DeployMode = ''; Version = '' }

    try {
        if ($DisplayName -isnot [string]) { return $result }
        if ([string]::IsNullOrWhiteSpace($DisplayName)) { return $result }

        $found = [regex]::Match($DisplayName.Trim(), '^POWERDEPLOY ESP KEEP-AWAKE: Platform Script(?: \[MODE: (?<mode>[A-Z][A-Z0-9-]*)\] \[VER: (?<ver>[^\[\]\r\n]*)\])?\z')
        if (-not $found.Success) { return $result }

        $mode = 'PRODUCTION'
        $version = ''
        if ($found.Groups['mode'].Success) {
            $mode    = $found.Groups['mode'].Value
            $version = $found.Groups['ver'].Value
        }

        $result.IsEspKeepAwake = $true
        $result.DeployMode     = $mode
        $result.Version        = $version
    } catch {
        $result = [pscustomobject]@{ IsEspKeepAwake = $false; DeployMode = ''; Version = '' }
    }

    return $result
}

Function Test-PDEspKeepAwakeIntuneNameMatch {
    <#
        .SYNOPSIS
        $true when DisplayName is the ESP keep-awake Intune Platform Script for this DeployMode,
        whatever its [VER: x]. This is how an existing copy is found so it is replaced rather than
        duplicated. Never throws.
    #>
    param(
        [AllowNull()][object]$DisplayName,
        [AllowNull()][object]$DeployMode
    )

    if (($DeployMode -isnot [string]) -or [string]::IsNullOrWhiteSpace($DeployMode)) { return $false }

    $parsed = ConvertFrom-PDEspKeepAwakeIntuneDisplayName -DisplayName $DisplayName
    if (-not $parsed.IsEspKeepAwake) { return $false }

    # Mode names compare case-insensitively, the same way the name builder decides PRODUCTION.
    return ($parsed.DeployMode -eq $DeployMode.Trim())
}

Function Get-PDEspKeepAwakeIntuneDescription {
    <#
        .SYNOPSIS
        The Intune Description: what it does, deploy mode, source commit, generated date/time,
        "Generated by PowerDeploy Setup", and the repository link.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$DeployMode,
        [AllowNull()][AllowEmptyString()][string]$SourceCommit,
        [AllowNull()][object]$GeneratedAt
    )

    if ([string]::IsNullOrWhiteSpace($SourceCommit)) { $SourceCommit = 'unknown' }

    if ($GeneratedAt -is [datetime]) {
        $GeneratedText = $GeneratedAt.ToString('yyyy-MM-dd HH:mm:ss')
    } elseif ([string]::IsNullOrWhiteSpace([string]$GeneratedAt)) {
        $GeneratedText = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    } else {
        $GeneratedText = [string]$GeneratedAt
    }

    $Purpose = "Keeps Windows Autopilot devices awake during the Enrollment Status Page account setup phase with a temporary power plan, so app installs are not stalled by sleep. Restores the normal power plan and removes itself when account setup finishes or after a time limit. Changes nothing on devices that already finished setup. Self-contained: no Git, no network."

    $Lines = @(
        $Purpose,
        "Deploy mode: $DeployMode",
        "Source commit: $SourceCommit",
        "Generated: $GeneratedText",
        "Generated by PowerDeploy Setup",
        "More information: https://github.com/Santa-Cruz-COE/PowerDeploy"
    )

    return ($Lines -join "`n")
}

Function Get-PDEspKeepAwakePlatformScriptFileName {
    <#
        .SYNOPSIS
        The file name the Intune Platform Script carries in Intune: PowerDeploy-EspKeepAwake_<commit>.ps1
        (the generated file on disk adds _<yyyyMMdd_HHmmss>).
    #>
    param([AllowNull()][AllowEmptyString()][string]$SourceCommit)

    if ([string]::IsNullOrWhiteSpace($SourceCommit)) { $SourceCommit = 'unknown' }
    $SafeCommit = $SourceCommit -replace '[^A-Za-z0-9._-]', '_'

    return "PowerDeploy-EspKeepAwake_$SafeCommit.ps1"
}

Function Get-PDEspKeepAwakeGeneratorRepoUrl {
    <#
        .SYNOPSIS
        The repository URL handed to Generate_Install-Command.ps1 for the ESP keep-awake script, with
        any user name / password / token removed (https://user:token@host/... -> https://host/...).

        .DESCRIPTION
        The ESP keep-awake script does not use the repository URL at all, and the generator writes
        every parameter it receives to its log. Only the credential-free URL is passed, so this path
        never puts a repository token into a generator log. Never throws.
    #>
    param([AllowNull()][string]$Url)

    if ([string]::IsNullOrWhiteSpace($Url)) { return '' }
    try {
        return ([regex]::Replace($Url.Trim(), '(?i)^([a-z][a-z0-9+.-]*://)[^/?#]*@', '$1'))
    } catch {
        return ''
    }
}
