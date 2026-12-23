<#

.SYNOPSIS
    Creates or updates PowerDeploy's ESP keep-awake Intune Platform Script through Microsoft Graph.
    Also lists and deletes it.

.DESCRIPTION
    The non-interactive engine behind Setup.ps1 EspKeepAwake--InTune-Setup (automatic setup via API,
    and the deletion list). One object type only: the Intune Platform Script whose display name starts
    with "POWERDEPLOY ESP KEEP-AWAKE:" (Other_Tools\EspKeepAwake-Intune_Helpers.ps1).

    Built on the org registry engine (Other_Tools\Upload-InTuneOrgRegistryScripts.ps1), whose stages
    are type- and name-agnostic once they are given an inventory and a plan:

      - No prompts here. Setup.ps1 owns every question; each stage returns data for it.
      - Every Graph call goes through Invoke-PDGraphRequest / Get-PDGraphCollection in
        InTune-GraphAPI_Helpers.ps1, so the helper library's TestTransport seam makes the whole engine
        testable offline (Tests\IntuneEspKeepAwakeScript.Tests.ps1).
      - Writes use RetryMode Write: a write is never repeated automatically.
      - Script content is read from disk at write time, sent as base64, compared by SHA256 on
        read-back, and never placed in a result object, a log line or a message. Listings never
        request it ($select). The script holds no secrets, but the rule is the same.
      - On a failure, only an object created in THIS run is deleted. A pre-existing object is never
        deleted by the upload.

    Stages, in the order Setup.ps1 calls them. The ones written here are the ones the org registry
    engine hard-wires to its own name prefix; the rest are called as they are:
      Get-PDOrgRegistryAuthContext          (org registry engine) credential, token, application roles
      Get-PDEspKeepAwakeIntuneObjects       every "POWERDEPLOY ESP KEEP-AWAKE:" Intune Platform Script,
                                            all deploy modes, with its direct assignments
      New-PDEspKeepAwakeUploadPlan          create / update / choose
      Get-PDOrgRegistryKeepOption           (org registry engine) can Enter keep the current assignments?
      ConvertTo-PDOrgRegistryTargets        (org registry engine) resolved groups -> assignment targets
      Find-PDOrgRegistryAssignmentOverlap   (org registry engine) other ESP keep-awake copies already
                                            assigned to a group (given this engine's inventory)
      Invoke-PDEspKeepAwakeUpload           checks the plan and names, then Invoke-PDOrgRegistryUpload:
                                            write, assign, read back, roll back
      Get-PDOrgRegistryDeletionList / ConvertFrom-PDOrgRegistryDeletionSelection (org registry engine)
      Remove-PDEspKeepAwakeIntuneObject     checks the name, then Remove-PDOrgRegistryIntuneObject

    This file may be dot-sourced: functions only, no top-level param() block, no output, no side
    effects at import beyond loading its dependencies. No function name here contains "--" (Setup.ps1
    builds its menu from functions whose names contain "--"). It needs InTune-GraphAPI_Helpers.ps1,
    OrgRegistry-Intune_Helpers.ps1, Upload-InTuneOrgRegistryScripts.ps1 and
    EspKeepAwake-Intune_Helpers.ps1, and loads them from this folder when the caller has not.

.LINK
    Other_Tools/Upload-InTuneOrgRegistryScripts.ps1
    Other_Tools/InTune-GraphAPI_Helpers.ps1
    Other_Tools/EspKeepAwake-Intune_Helpers.ps1

#>

# ---------------------------------------------------------------------------
# Dependencies (script scope, like Upload-InTuneOrgRegistryScripts.ps1: a dot-source inside a function
# would vanish when that function returns)
# ---------------------------------------------------------------------------

$script:PDEspKeepAwakeEngineDirectory = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($script:PDEspKeepAwakeEngineDirectory)) {
    $script:PDEspKeepAwakeEngineDirectory = Split-Path -Parent $MyInvocation.MyCommand.Path
}

# The org registry engine loads InTune-GraphAPI_Helpers.ps1 and OrgRegistry-Intune_Helpers.ps1 itself.
if (-not (Get-Command -Name 'Invoke-PDOrgRegistryUpload' -CommandType Function -ErrorAction SilentlyContinue)) {
    $script:PDEspKeepAwakeDependency = Join-Path $script:PDEspKeepAwakeEngineDirectory 'Upload-InTuneOrgRegistryScripts.ps1'
    if (-not (Test-Path -LiteralPath $script:PDEspKeepAwakeDependency)) {
        throw "The org registry scripts uploader (Other_Tools\Upload-InTuneOrgRegistryScripts.ps1) was not found next to Upload-InTuneEspKeepAwakeScript.ps1; the repository may be incomplete."
    }
    . $script:PDEspKeepAwakeDependency
}

if (-not (Get-Command -Name 'Test-PDEspKeepAwakeIntuneNameMatch' -CommandType Function -ErrorAction SilentlyContinue)) {
    $script:PDEspKeepAwakeDependency = Join-Path $script:PDEspKeepAwakeEngineDirectory 'EspKeepAwake-Intune_Helpers.ps1'
    if (-not (Test-Path -LiteralPath $script:PDEspKeepAwakeDependency)) {
        throw "The ESP keep-awake naming helpers (Other_Tools\EspKeepAwake-Intune_Helpers.ps1) were not found next to Upload-InTuneEspKeepAwakeScript.ps1; the repository may be incomplete."
    }
    . $script:PDEspKeepAwakeDependency
}

# ---------------------------------------------------------------------------
# Graph shapes. The Intune Platform Script's collection, assignment and portal shapes are the org
# registry engine's ($script:PDOrgRegistryGraph.Types.PlatformScript), so a shape the live test
# corrects there is corrected here too.
# ---------------------------------------------------------------------------

$script:PDEspKeepAwakeGraph = @{
    NamePrefix = 'POWERDEPLOY ESP KEEP-AWAKE:'
    Type       = 'PlatformScript'
    # The label in every plan entry, inventory object, review, result and message.
    Label      = 'ESP keep-awake Intune Platform Script'
    # Listings: never the script content.
    ListSelect = 'id,displayName,description,lastModifiedDateTime'
}

# ---------------------------------------------------------------------------
# Inventory
# ---------------------------------------------------------------------------

function Get-PDEspKeepAwakeIntuneObjects {
    <#
        .SYNOPSIS
        Every Intune Platform Script whose display name starts with "POWERDEPLOY ESP KEEP-AWAKE:",
        across all deploy modes, with each one's direct assignments.

        .DESCRIPTION
        The collection is read with $select (id, display name, description, last modified) and every
        @odata.nextLink page is followed; script content is never requested. The prefix is matched
        case-sensitively, like the name parser. An object that starts with the prefix but is not a
        name Setup produces (IsRecognized = $false) is still returned, so it appears in the deletion
        list, but it is never matched for an update.

        .OUTPUTS
        The org registry inventory shape, so the org registry stages accept it:
        { Type = 'PlatformScript'; TypeLabel; Id; DisplayName; IsRecognized; DeployMode; Commit;
          LastModified; Assignments (as Graph returned them); AssignmentLines }
    #>
    param(
        [AllowNull()][object]$AuthContext,
        [switch]$SkipGroupNames
    )

    $type  = [string]$script:PDEspKeepAwakeGraph.Type
    $shape = $script:PDOrgRegistryGraph.Types[$type]
    $cache = @{}
    $objects = @()

    $path  = New-PDGraphQueryPath -Path ([string]$shape.Path) -Query @{ '$select' = [string]$script:PDEspKeepAwakeGraph.ListSelect }
    $items = Get-PDGraphCollection -Path $path -AuthContext $AuthContext -Stage 'List' -Description ('{0} list' -f [string]$shape.Label)

    foreach ($item in (Get-PDGraphItems -Payload $items)) {
        $id   = ([string](Get-PDGraphPropertyValue -Object $item -Name 'id')).Trim()
        $name = [string](Get-PDGraphPropertyValue -Object $item -Name 'displayName')
        if ([string]::IsNullOrWhiteSpace($id)) { continue }
        if (-not $name.Trim().StartsWith([string]$script:PDEspKeepAwakeGraph.NamePrefix, [System.StringComparison]::Ordinal)) { continue }

        $parsed = ConvertFrom-PDEspKeepAwakeIntuneDisplayName -DisplayName $name
        $recognized = [bool]$parsed.IsEspKeepAwake

        # The commit: the name's [VER: x] when it has one, otherwise the description's
        # "Source commit:" line (PRODUCTION names carry no version).
        $commit = ''
        if ($recognized) { $commit = [string]$parsed.Version }
        if ([string]::IsNullOrWhiteSpace($commit)) {
            $found = [regex]::Match([string](Get-PDGraphPropertyValue -Object $item -Name 'description'), '(?m)^Source commit: (?<c>[0-9A-Za-z._-]{1,80})\s*$')
            if ($found.Success) { $commit = $found.Groups['c'].Value }
        }

        $assignments = @(Get-PDGraphCollection -Path (Get-PDOrgRegistryObjectPath -Type $type -Id $id -Suffix '/assignments') -AuthContext $AuthContext -Stage 'List' -Description ('assignments of {0} {1}' -f [string]$shape.Label, $id))
        $assignments = @(Get-PDGraphItems -Payload $assignments)

        $lines = @()
        if (-not $SkipGroupNames) { $lines = @(Get-PDOrgRegistryAssignmentLines -Type $type -Assignments $assignments -AuthContext $AuthContext -Cache $cache) }

        $objects += [pscustomobject]@{
            Type            = $type
            TypeLabel       = [string]$script:PDEspKeepAwakeGraph.Label
            Id              = $id
            DisplayName     = $name
            IsRecognized    = $recognized
            DeployMode      = $(if ($recognized) { [string]$parsed.DeployMode } else { '' })
            Commit          = $commit
            LastModified    = (Get-PDOrgRegistryDisplayDate -Value (Get-PDGraphPropertyValue -Object $item -Name 'lastModifiedDateTime'))
            Assignments     = @($assignments)
            AssignmentLines = @($lines)
        }
    }

    return $objects
}

# ---------------------------------------------------------------------------
# Plan
# ---------------------------------------------------------------------------

function New-PDEspKeepAwakeUploadPlan {
    <#
        .SYNOPSIS
        Decides what the upload does for this deploy mode.

        .DESCRIPTION
        Existing copies are found by name and deploy mode, ignoring [VER: x]
        (Test-PDEspKeepAwakeIntuneNameMatch). 0 matches: Create. 1 match: Update it in place. Several:
        Choose, with the candidates, until SelectedId names one of them; the others are left alone
        (they appear in the deletion list afterwards).

        .OUTPUTS
        The org registry plan shape (New-PDOrgRegistryUploadPlan), with one entry and no partner:
        { DeployMode; Entries = @( { Type; TypeLabel; Action; Target; Candidates } ); NeedsChoice;
          PartnerIds = @{ PlatformScript = @() } }
    #>
    param(
        [AllowNull()][AllowEmptyCollection()][object[]]$Inventory,
        [Parameter(Mandatory = $true)][string]$DeployMode,
        [AllowNull()][string]$SelectedId
    )

    $type = [string]$script:PDEspKeepAwakeGraph.Type
    $label = [string]$script:PDEspKeepAwakeGraph.Label

    $candidates = @(@($Inventory) | Where-Object { $null -ne $_ -and $_.Type -eq $type -and $_.IsRecognized -and (Test-PDEspKeepAwakeIntuneNameMatch -DisplayName $_.DisplayName -DeployMode $DeployMode) })

    $entry = [pscustomobject]@{
        Type       = $type
        TypeLabel  = $label
        Action     = 'Create'
        Target     = $null
        Candidates = @($candidates)
    }

    if ($candidates.Count -eq 1) {
        $entry.Action = 'Update'
        $entry.Target = $candidates[0]
    } elseif ($candidates.Count -gt 1) {
        $entry.Action = 'Choose'
        if (-not [string]::IsNullOrWhiteSpace($SelectedId)) {
            $pick = @($candidates | Where-Object { $_.Id -ieq $SelectedId.Trim() })
            if ($pick.Count -ne 1) {
                Stop-PDGraphError -Message ("'{0}' is not one of the existing {1} copies for deploy mode {2}." -f $SelectedId, $label, $DeployMode) -Stage 'Plan'
            }
            $entry.Action = 'Update'
            $entry.Target = $pick[0]
        }
    }

    return [pscustomobject]@{
        DeployMode  = $DeployMode
        Entries     = @($entry)
        NeedsChoice = ($entry.Action -eq 'Choose')
        PartnerIds  = @{ $type = @() }
    }
}

# ---------------------------------------------------------------------------
# Upload
# ---------------------------------------------------------------------------

function Invoke-PDEspKeepAwakeUpload {
    <#
        .SYNOPSIS
        Writes the ESP keep-awake Intune Platform Script: create or PATCH, assign, read back, and on a
        failure roll back only an object created in this run (Invoke-PDOrgRegistryUpload). Never
        throws, never prompts.

        .DESCRIPTION
        Before anything is sent, the plan and the names are checked: the plan must have exactly one
        Intune Platform Script entry, the name to write must be an ESP keep-awake name for the plan's
        deploy mode, and an object to update must carry an ESP keep-awake name for that deploy mode. A
        plan that fails a check writes nothing, so this path can never rename or overwrite an object
        that belongs to something else (an org registry script, for example).

        .PARAMETER Metadata
        @{ DisplayName; Description; FileName }

        .PARAMETER ScriptFile
        The fingerprint of the generated script (Get-PDOrgRegistryFileFingerprint, taken at review
        time). The file is read again at write time; a file whose SHA256 changed is not sent.

        .OUTPUTS
        Invoke-PDOrgRegistryUpload's result: { Success; ApprovalRequired; Objects = @( { Type;
        TypeLabel; Action; Id; DisplayName; PortalUrl; Created; Adopted; Written; Assigned; Verified;
        Status; CleanupStatus; Message } ) }
    #>
    param(
        [AllowNull()][object]$AuthContext,
        [Parameter(Mandatory = $true)][object]$Plan,
        [Parameter(Mandatory = $true)][hashtable]$Metadata,
        [Parameter(Mandatory = $true)][object]$ScriptFile,
        [AllowNull()][AllowEmptyCollection()][object[]]$Targets,
        [switch]$KeepAssignments,
        [AllowNull()][scriptblock]$Log
    )

    $type = [string]$script:PDEspKeepAwakeGraph.Type
    $label = [string]$script:PDEspKeepAwakeGraph.Label
    $entries = @($Plan.Entries)
    $mode = [string]$Plan.DeployMode

    $refusal = ''
    if ($entries.Count -ne 1 -or [string]$entries[0].Type -cne $type) {
        $refusal = 'Not attempted: the plan is not a single ESP keep-awake Intune Platform Script. Nothing was changed.'
    } elseif (-not (Test-PDEspKeepAwakeIntuneNameMatch -DisplayName ([string]$Metadata.DisplayName) -DeployMode $mode)) {
        $refusal = ('Not attempted: the name to write is not the ESP keep-awake name for deploy mode {0}. Nothing was changed.' -f $mode)
    } elseif ($null -ne $entries[0].Target -and -not (Test-PDEspKeepAwakeIntuneNameMatch -DisplayName ([string]$entries[0].Target.DisplayName) -DeployMode $mode)) {
        $refusal = ('Not attempted: the object to update is not an {0} for deploy mode {1}. Nothing was changed.' -f $label, $mode)
    }

    if ($refusal) {
        Write-PDOrgRegistryLog -Log $Log -Message $refusal -Level 'ERROR'
        $objects = @()
        foreach ($entry in @($entries)) {
            $objects += [pscustomobject]@{ Type = [string]$entry.Type; TypeLabel = [string]$entry.TypeLabel; Action = [string]$entry.Action; Id = ''; DisplayName = ''; PortalUrl = ''
                Created = $false; Adopted = $false; Written = $false; Assigned = $false; Verified = $false; Status = 'NotAttempted'; CleanupStatus = 'NotNeeded'
                Message = $refusal }
        }
        if ($objects.Count -eq 0) {
            $objects += [pscustomobject]@{ Type = $type; TypeLabel = $label; Action = ''; Id = ''; DisplayName = ''; PortalUrl = ''
                Created = $false; Adopted = $false; Written = $false; Assigned = $false; Verified = $false; Status = 'NotAttempted'; CleanupStatus = 'NotNeeded'
                Message = $refusal }
        }
        return [pscustomobject]@{ Success = $false; ApprovalRequired = $false; Objects = @($objects) }
    }

    $arguments = @{
        AuthContext = $AuthContext
        Plan        = $Plan
        Metadata    = @{ $type = @{ DisplayName = [string]$Metadata.DisplayName; Description = [string]$Metadata.Description; FileName = [string]$Metadata.FileName } }
        Content     = @{ $type = @{ Script = $ScriptFile } }
        Log         = $Log
    }
    if ($KeepAssignments) { $arguments['KeepAssignments'] = $true } else { $arguments['Targets'] = @($Targets) }

    return (Invoke-PDOrgRegistryUpload @arguments)
}

# ---------------------------------------------------------------------------
# Deletion
# ---------------------------------------------------------------------------

function Remove-PDEspKeepAwakeIntuneObject {
    <#
        .SYNOPSIS
        Deletes one entry of the ESP keep-awake deletion list (Get-PDOrgRegistryDeletionList over
        Get-PDEspKeepAwakeIntuneObjects). Refuses anything that is not an Intune Platform Script whose
        name starts with "POWERDEPLOY ESP KEEP-AWAKE:". Otherwise Remove-PDOrgRegistryIntuneObject: the
        name, ID and current assignments are logged first, read fresh from Intune; if they cannot be
        read, nothing is deleted. Never throws.

        .OUTPUTS
        { Result = Deleted | AlreadyGone | ReadFailed | DeleteFailed | Refused; Message }
    #>
    param(
        [AllowNull()][object]$AuthContext,
        [Parameter(Mandatory = $true)][object]$Entry,
        [AllowNull()][scriptblock]$Log
    )

    $name = [string]$Entry.DisplayName
    if (([string]$Entry.Type -cne [string]$script:PDEspKeepAwakeGraph.Type) -or -not $name.Trim().StartsWith([string]$script:PDEspKeepAwakeGraph.NamePrefix, [System.StringComparison]::Ordinal) -or [string]::IsNullOrWhiteSpace([string]$Entry.Id)) {
        Write-PDOrgRegistryLog -Log $Log -Message ("Not deleting '{0}' ({1}): it is not an ESP keep-awake Intune Platform Script." -f $name, [string]$Entry.Id) -Level 'ERROR'
        return [pscustomobject]@{ Result = 'Refused'; Message = 'It is not an ESP keep-awake Intune Platform Script, so it was not deleted.' }
    }

    return (Remove-PDOrgRegistryIntuneObject -AuthContext $AuthContext -Entry $Entry -Log $Log)
}
