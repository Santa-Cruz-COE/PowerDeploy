# PowerDeploy Architecture

**Status of this document:** Accurate as of 2026-10-14 (verified against commit `5c2cb58`; the optional Intune upload feature, §5.7, was added on that date). This is the canonical architecture reference for PowerDeploy. It is written for three audiences at once: engineers extending the system, IT administrators at adopting organizations (including security reviewers), and AI assistants helping with deployment, troubleshooting, or development. Where the code and this document disagree, the code is correct and this document has a bug — please fix it in the same commit that changes the behavior.

> **Maintenance rule:** any change to a JSON schema, the registry contract, an exit-code convention, or an execution flow MUST update this document in the same pull request.

---

## 1. What PowerDeploy is

PowerDeploy is a PowerShell-based deployment system that installs and manages **applications and network printers** on Windows endpoints — without a print server, and without packaging payloads into Intune.

The one-sentence mental model:

> **Intune (or any RMM) is only the ignition. GitHub is the engine. Azure Blob Storage is the parts warehouse. The endpoint itself does all the work.**

### What PowerDeploy is NOT

These misconceptions come up repeatedly, so they are stated explicitly:

- **There is no cloud compute.** Nothing executes in Azure or anywhere else in the cloud. All network activity is outbound downloads started by the endpoint (or by the admin workstation running Setup.ps1), over HTTPS except where a `URL_Download` entry's URL says otherwise: files from Azure Blob Storage, `git clone`/`git pull` against GitHub, and installers from public Microsoft/vendor sources (WinGet, Git for Windows, `URL_Download` entries, the Office Deployment Tool). §8 lists PowerDeploy's fixed hosts; WinGet packages and `URL_Download` entries may require additional publisher-specific hosts. The one exception to "downloads only" is the **optional** Intune upload feature (§5.7): an admin workstation that has been set up for it publishes apps to Intune through Microsoft Graph. Endpoints never make Graph calls and never hold that credential.
- **There is no server.** No service to patch, back up, or fail over. The failure domain of any operation is a single endpoint.
- **There is no agent.** Nothing is resident on endpoints except the cloned script repository, logs, and the standard Windows/Intune infrastructure the org already runs.
- **There is no telemetry.** Results exist as exit codes (consumed by Intune) and log files on each machine. Nothing phones home.
- **It does not touch security software.** No Defender/AV configuration is read or modified anywhere. (The logging function retries file appends specifically to *coexist* with EDR file scanning.)

---

## 2. The core mechanism: the Runner pattern

Every Intune "Win32 app" PowerDeploy creates contains exactly **one file**: `Git-Runner_TEMPLATE.ps1`, wrapped in a `.intunewin` package. The real payload is never inside the package. (One exception: `OrganizationRegistryEntries--InTune-Setup` can optionally package its parameter-stamped copy of Git-Runner — with the org's registry values, including SAS keys and any PAT, embedded — as a `.intunewin`, as an alternative to Proactive Remediations. The payload is still pulled from git. See §5.4 and §7.2.)

At install time on the endpoint (running as SYSTEM), Git-Runner:

1. Decodes its parameters (Base64-encoded JSON — see §5.4).
   - If the command carries `-RequireOrgKeys 'Printers'` or `'Applications'`: checks, read-only and in the 64-bit registry view, that the org registry values that install needs (§4.1: `StorageAccountName` plus that area's SAS key and JSON path) are present and non-empty. Any missing → exits **1618** (Intune: Retry) before Git is installed or anything is cloned. Only value names and present/missing are logged. Empty or absent switch = no check; any other value exits 1.
2. Installs Git for Windows if missing (serialized fleet-wide by a global named mutex `Global\PowerDeploy_GitInstall`, with abandoned-mutex recovery, because concurrent Autopilot ESP installs once raced each other). Every step under the mutex has a time limit, so one stuck run cannot block the others for long: mutex wait 300 s, latest-version lookup 30 s, download 300 s for the whole transfer, installer 600 s. The latest version is read at run time from `https://gitforwindows.org/latest-tag.txt` (a release tag such as `vX.Y.Z.windows.N`, checked strictly), and the 64-bit installer is downloaded from that tag's Git for Windows release on GitHub (`Git-X.Y.Z-64-bit.exe`, or `Git-X.Y.Z.N-64-bit.exe` when N is not 1); no Git version is built in. Mutex wait timed out, latest-version lookup failed or returned something that is not a release tag, download failed (including a 404 for the built installer URL), or a Git installer still running anywhere on the device (from this run, or an earlier run in any deploy mode) → exits **1618** (Intune: Retry); a still-running installer is left running, because stopping it mid-install can leave a half-installed Git. Installer finished but `git` still not found → exits 1. An installer file left by a run that hit the time limit is removed by a later run once Git is installed and no installer is running.
3. Clones or updates the organization's PowerDeploy repository into the working directory (`C:\ProgramData\PowerDeploy--<MODE>\PowerDeploy-Repo`), stashing local drift, switching branch if requested.
4. Ensures the `HKLM\SOFTWARE\PowerDeploy` registry key exists.
5. Runs `Other_Tools\Security_Manager.ps1` to enforce strict ACLs on the working folders and the registry key (see §7).
6. Executes the requested repo script (e.g. `Installers\General_JSON-App_Installer.ps1`) with the decoded parameters.
7. Reports the child script's exit code (0/1) back to Intune, after a second Security Manager pass.

**Ordering tolerance (org registry values).** The org registry Intune Platform Script (§5.4) writes the values before PowerDeploy's Win32 apps run: Intune runs platform scripts before Win32 apps, including in the Autopilot device phase when the script is assigned to a device group. That order is relied on but not enforced (ESP tracks Win32 apps, not scripts; the Intune Remediation does not run during ESP; one shared dependency for every app exceeds the dependency-graph limit), so the 1618 wait below is the backstop: installs that need the values wait for them. The generator adds `-RequireOrgKeys` to the **install** command only, decided in Setup when the command is generated (printers: always; apps: private catalog, `MSI-`/`EXE-Private-AzureBlob`, or a prerequisite that is private or Blob — one level deep). Git-Runner never guesses. Generated custom (stamped) copies always get `$RequireOrgKeys` injected, empty when not requested, so a leftover session variable can never turn the check on. The check exists only in packages built after it was added (2026-10): an older packaged Git-Runner given the switch swallows it into `$ScriptParams`, the Base64 payload wins, and it installs exactly as before without the check.

Where the decision is made (for maintainers): printers in `New-PDPrinterIntuneMetadata` (`Other_Tools\Printer-Intune_Helpers.ps1`), shared by the one-printer wizard and bulk create; apps in `WindowsApp--InTune-Setup` just before the command is generated, through `Get-PDAppOrgKeysDecision` and `Get-PDAppPrereqCatalogInfo` (Setup.ps1). Those read two globals that `SearchJSONForApp` sets when it resolves the chosen app: `$Global:PDAppCatalogSource` (`Public` / `Private`) and `$Global:PDAppPrereqCatalogInfo` (where each prerequisite resolves, public first, like the installer). Both are on the wizard's stale-field clean-up list, so one selection can never leak into the next. The command itself is built in `New-IntuneGitRunnerCommand` (`Generate_Install-Command.ps1`), which validates the value and appends the switch (and, to every command, the exit-code ending described in §2).

```mermaid
flowchart LR
    A[Intune / any RMM] -- "install command:<br/>run Git-Runner" --> B[Endpoint<br/>SYSTEM context]
    B -- "git clone / pull" --> C[(GitHub<br/>org fork of PowerDeploy)]
    B -- "HTTPS GET + SAS token" --> D[(Azure Blob Storage<br/>catalogs, drivers, installers)]
    B -- "winget install" --> E[(Microsoft WinGet sources)]
    B --> F[Install → Verify → Log locally<br/>exit 0/1 back to Intune]
```

**Why this design (instead of packaging payloads into Intune):**

- **Fixing a deployment bug never requires repackaging.** The `.intunewin` is a constant; a `git push` to the org fork changes what every endpoint runs on its next attempt. Iteration time drops from "repackage, re-upload, wait for Intune" to "commit."
- **Delivery is observable.** Intune's content delivery is a black box; a git pull plus an HTTPS download plus a local transcript is not. Every step of every install is in a plain-text log on the machine.
- **Any delivery channel works.** Anything that can run one PowerShell script (Intune, Datto, CrowdStrike RTR, a tech's USB stick) becomes a full deployment channel. Intune is the *default* ignition, not a dependency.

The generated install command has this exact shape (one line):

```
%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe -NoProfile -ExecutionPolicy Bypass
  -Command "& '.\Git-Runner_TEMPLATE.ps1' -RepoNickName 'PowerDeploy-Repo' -RepoUrl '<org fork URL>'
  -WorkingDirectory 'C:\ProgramData\PowerDeploy--<MODE>' -ScriptPath '<repo-relative script>'
  -ScriptParamsBase64 '<Base64(UTF8(JSON))>'; if ($LASTEXITCODE -is [int]) { exit $LASTEXITCODE } else { exit 1 }"
```

`Sysnative` is deliberate and load-bearing: it escapes Intune's 32-bit management-extension context into 64-bit PowerShell. Do not "simplify" it away.

Install commands that carry `-RequireOrgKeys` (below) put it just before the ending: `... -RequireOrgKeys '<Printers|Applications>'; if ($LASTEXITCODE -is [int]) { exit $LASTEXITCODE } else { exit 1 }"`. The ending, on every generated command, is also load-bearing: under `powershell.exe -Command`, Windows PowerShell 5.1 reports a script's `Exit 1618` as process exit code **1** (tested 2026-10-23), which Intune would treat as Failed instead of Retry. Git-Runner can exit 1618 on any install (Git install step, §2), not only with the switch. Passing `$LASTEXITCODE` back out keeps 1618, 0 and 1 exactly (every Git-Runner path ends in an explicit `Exit`). If Git-Runner never starts (file missing, parse error, parameter binding error), `$LASTEXITCODE` is not set; a plain `; exit $LASTEXITCODE` would then report **0** (success), so the `-is [int]` test reports 1 instead. An error thrown inside Git-Runner stops the whole `-Command` string, which also exits 1.

---

## 3. System components

| Path | Role | Notes |
|---|---|---|
| `Setup.ps1` (+ `Setup_RUNNER.bat`) | The interactive console for humans. Two audiences in one menu: technicians installing/removing assets locally, and admins preparing Intune deployments and org configuration. | 100% interactive (`Read-Host`); one menu action per launch. The menu is generated by reflection over function names containing `--` (see §5.6). |
| `Templates\Git-Runner_TEMPLATE.ps1` | The runner (§2). The only file that lives *outside* the repo at run time — it is what fetches the repo. | Despite the name, this is live production code, not an example. |
| `Installers\General_JSON-App_Installer.ps1` | App orchestrator: resolves an app name against the catalogs and dispatches to an install engine. | Entry point for both Setup.ps1 and Intune app installs. |
| `Installers\General_IP-Printer_Installer.ps1` | Printer orchestrator: resolves a printer against `PrinterData.json`, stages the driver from blob storage (`pnputil`), creates the TCP/IP port, installs the printer. | |
| `Installers\General_{WinGet,MSI,EXE,URL_DL}_Installer.ps1` | The four install engines. Shared shape: pre-check → detect (skip if present) → install with timeout → **verify by re-detection** → exit 0/1. | The EXE engine fingerprints installer frameworks (Inno/NSIS/InstallShield/WiX Burn/…) to choose silent switches. The WinGet engine picks one source by ID shape, the same rule as WinGet detection (`winget` for IDs containing a ".", `msstore` for Microsoft Store product IDs, which cannot take a `Version`), requires AppID to match a strict package-ID pattern, and runs its `winget list` detection through `Invoke-PDWinGetProcess` (time limit `$WinGetListTimeoutSec`; a timeout counts as not detected; a missing helper file logs an ERROR and exits 1). |
| `Installers\Install-WinGet.ps1` | WinGet locate/repair/bootstrap engine (works under SYSTEM). | Its WinGet calls go through `Invoke-PDWinGetProcess`, dot-sourced from `Installers\Invoke-PDWinGetProcess.ps1`: a child process with stdin closed (prompts read end-of-input), a time limit, and the process tree stopped on timeout. If that file is missing the script logs an ERROR and exits 1. |
| `Installers\InstallApp-*-FullClean.ps1` | App-specific "recipes" (MS Office via ODT, Dell Command Update): uninstall-then-reinstall clean flows invoked via the `Custom_Script` install method. | |
| `Uninstallers\General_Uninstaller.ps1` | Universal uninstaller: ~13 removal methods (`Remove-App-*` functions) or `All`; verdict comes from re-detection, never from uninstaller exit codes. | |
| `Uninstallers\Uninstall-Printer.ps1` | Printer + port removal with WMI fallback, detection-bracketed. | |
| `Configurators\Configure-Registry.ps1` | The single registry engine: `Read`, `Read-All`, `Backup`, `Modify`, `Lockdown`. Underpins the entire org-config mechanism (§4). | The most security-mature code in the repo (idempotent ACL lockdown, backup-before-change, verify-after-write). |
| `Templates\OrganizationCustomRegistryValues-Reader_TEMPLATE.ps1` | Reads the seven org-config registry values into a hashtable for every consumer. | **Live production dependency** invoked by Setup.ps1 and four installers — the `_TEMPLATE` suffix refers to the hand-edited mapping block inside it, not to the file being an example. |
| `Templates\Detection-Script-Application_TEMPLATE.ps1` / `Detection-Script-Printer_TEMPLATE.ps1` | Detection scripts (Intune-compatible exit-code contract, §5.5). Every detection runs from the local repo: Intune detection goes through a generated Git-Runner, and the installers call the template from the repo. WinGet detection checks and, if needed, installs WinGet by calling `Installers\Install-WinGet.ps1` (the same call the installers make); there is one copy of that code. WinGet detection then runs `winget list --id <AppID> --exact` with one source (`winget` for IDs containing a ".", `msstore` for Microsoft Store product IDs, which never do) through the same `Invoke-PDWinGetProcess` helper (time limit `$WinGetListTimeoutSec`, no prompts); AppID must match a strict package-ID pattern, and a timeout, an error, or a missing helper counts as not detected. | |
| `Templates\General_RemediationScript-Registry_TEMPLATE.ps1` | Dual-mode Detect/Remediate engine for registry state — the endpoint side of org-config delivery and SAS-key rotation (§6.4). | |
| `Other_Tools\Generate_Install-Command.ps1` | The artifact factory: builds the Base64-parameterized install/uninstall/detect commands and the org-config remediation script pair. Called by Setup.ps1's wizards. | |
| `Other_Tools\Generate_Custom-Script_FromTemplate.ps1` | Produces self-contained, parameter-stamped copies of Git-Runner (for pasting into Intune script fields). | |
| `Other_Tools\Security_Manager.ps1` | ACL enforcer for endpoint folders and the registry key (§7). **It does not manage keys or secrets** despite the name. | |
| `Other_Tools\InTune-GraphAPI_Helpers.ps1` | Library for the optional Intune upload (§5.7): credential store, token and Graph request handling (retry, throttling, sanitized errors), group/category/duplicate lookups, package parsing, payload building, read-back comparison, and the app-registration provisioning/rotation/removal helpers. | Dot-sourced by Setup.ps1 and the uploader: functions only, no side effects at import. |
| `Other_Tools\Upload-InTuneWin32App.ps1` | The non-interactive uploader: preflight (dry run), Win32 app creation, content upload, publish, category, assignments, read-back verification, rollback. Returns one result object; never prompts or exits. | Called by the printer/app wizards; also runnable with `-File` (writes `Logs\Other_Logs`). |
| `Other_Tools\Printer-Intune_Helpers.ps1` | Shared printer builders: field formatting, the printer Description, the technical Notes block, the printer display name and its parser, and `New-PDPrinterIntuneMetadata` (generator calls + everything the uploader needs for one printer). | Dot-sourced by Setup.ps1. The printer wizard and the bulk tools both build through it, so a printer looks the same however it was published; the app wizard uses its formatting and Notes functions. |
| `Other_Tools\Printer-IntuneBulk.ps1` | Logic for the bulk printer tools (§5.8): `PrinterData.json` checks, CSV in/out, group resolution, printer-app listing, staging, create/override, backup and delete. | Functions only, no prompts; Setup.ps1 owns every question. |
| `Other_Tools\CsvGrid-Editor_Helpers.ps1` | How the bulk tools' CSVs get edited when Windows has no program associated with `.csv` (checked with the shell's own `AssocQueryString`): LibreOffice lookup and its no-dialog launch arguments, plus a fallback built-in sheet editor (WinForms `DataGridView`). Tick boxes for yes/no columns, read-only reference columns, Find, tick/untick shown, fill selected cells, block paste. | Ships with Windows/.NET; nothing downloaded. Needs an STA session with a desktop; otherwise Setup falls back to Notepad. |
| `Other_Tools\Get-WinGetAppDescription.ps1` | Bounded `winget show` lookup (Microsoft Store source, then the WinGet community source) used to fill an app's Intune description when the catalog entry has none. | Returns one result object; never installs anything, but passes `--accept-source-agreements`. Unrecognized output yields `N/A`, never a guess. |
| `Other_Tools\PrinterDriver_Helpers.ps1` | The one brand list and the naming built on it: blob folder (`Get-VendorFolder`), suggested `PresetDriver` code (`Get-PresetDriverCode`) and print-server suffix (`Get-ServerSuffix`). | Dot-sourced by the four printer-driver tools below; functions only. Brand = declared maker checked against the list, else the driver name checked against it, else `Other`; neither text is ever used as a folder name itself. Codes: `<DRIVER_NAME>-WIN-<ARCH>[-<SERVER>]`, no brand prefix; print-server exports use `X64` and add `-<SERVER>`, vendor packs use the architectures their INF declares. |
| `Other_Tools\Export-PrintServer.ps1` | One pass: queue CSV → review (Setup passes its sheet editor, `Edit-PrinterBulkSheet -Kind PrintServerExport`, as `-EditSheet`, also used for the `PrintServerConflicts` sheet of entries already in `PrinterData.json` (tick Replace); unticked `Include` rows are left out) → `PrinterData.json` with `DriverZip` filled in, plus driver zips (`TEMP\PrintServer_Export\<SERVER>_<timestamp>`). Exposed in Setup as `Printer--Export-From-PrintServer`. | Calls the three scripts below. `-ExistingPrinterData` (Setup downloads it with `Get-PrinterBulkJsonPath -Source Blob`) merges the export into a copy of the live catalog (`Merge-PDPrinterData`: add new, keep or replace existing-but-different per the admin's choice, add a driver only if a printer uses it), checks it (`Test-PDPrinterData`), and writes it under `PrinterData_Update\` with the original beside it. Nothing is uploaded; writing to blob storage is deliberately out of scope. `-ComputerName` reads a remote server (the print spooler over RPC; driver packages from its `print$\x64\PCC` share, no admin rights needed, else its `C$` share for driver files, which needs administrator rights there). |
| `Other_Tools\Export-PrinterServer-CSV.ps1` (+ `_RUNNER.bat`) | Exports the IP printer queues of a print server to a reviewable CSV, pre-filling `PortName` (zero-padded IP), a suggested `PresetDriver`, the bare `INFFile`, and `Location`/`Comment`. | Skips shared-printer connections, queues with no IP and in-box drivers unless `-IncludeAll`. `*_EXCLUDED` columns are reference-only. |
| `Other_Tools\Convert-PrinterCSV-ToJSON.ps1` (+ `_RUNNER.bat`) | Reviewed CSV → standalone `printers[]`/`drivers[]` JSON (written to `TEMP\PrintServer_Exports`) for the admin to merge by hand. | Drivers de-duplicated on `PresetDriver`; `DriverZip` is left as a placeholder when run by itself; any non-empty extra column is carried into `printers[]`. Never modifies the live catalog. |
| `Other_Tools\Export-PrinterServer-Drivers.ps1` | Zips the in-use x64 drivers from the print server's Driver Store into folders that mirror the blob paths, plus matching `drivers[]` entries (`TEMP\PrintServer_Drivers`). | Remote: reads the package from the server's `print$\x64\PCC\<driver store folder>.cab` (unpacked with `expand.exe` into `TEMP\PrintServer_Unpack`, then removed), else the Driver Store folder through `C$`. For a local server only, falls back to `pnputil /export-driver` (needs admin) when a driver's INF is outside the Driver Store. |
| `Other_Tools\Convert-VendorPack-ToDriverZip.ps1` | Vendor ZIP / self-extracting EXE (needs 7-Zip) / folder → `DriverZip` plus a `drivers[]` entry (`TEMP\DriverPacks`). | Picks the INF by the printer models it declares (optionally narrowed by `-DriverName`); each INF's architecture is reported, and any remaining ambiguity is a pick-list. Exposed in Setup as `Printer--Convert-Vendor-DriverPack`. |
| Other helpers | `Installers\Install-DotNET.ps1` (.NET via WinGet, or .NET Framework 3.5 via Windows Optional Features; used by the `.NET_3.5` catalog entry); `Installers\Install-WinGet_RUNNER.bat` (manual launcher for `Install-WinGet.ps1`); `Configurators\Configure-WindowsOptionalFeatures.ps1` (enable/disable/check a Windows Optional Feature); `Uninstallers\Adobe_Uninstaller_Suite\` (full Adobe Creative Cloud cleanup using bundled Adobe tools; Setup menu `Adobe-Apps-FullCleanup--Uninstall-Local`); `Other_Tools\General_Windows-Fixer.ps1` (runs `sfc /scannow` and DISM health checks/repair); `Other_Tools\Break-DellCommandUpdate.ps1` (test fixture that deliberately breaks Dell Command Update so the DCU full-clean recipe can be exercised). | |
| `Downloaders\DownloadFrom-AzureBlob-SAS.ps1` | The production blob download path (SAS-token URL). | |
| `Downloaders\DownloadFrom-AzureBlob-AADauth.ps1` | Prototype of a SAS-less future (Entra ID auth). Interactive-only, refuses SYSTEM — **not production-ready**; kept as the designed exit ramp from SAS keys. |
| `Templates\ApplicationData_TEMPLATE.json` | **Doubles as the live public catalog** (§4.2) — the app orchestrator parses this file directly. |
| `Templates\PrinterData_TEMPLATE.json` | Example/starter for the org's private printer catalog. |
| `Templates\SearchAndDestroy_TEMPLATE.json` | Aspirational bulk-uninstall manifest. **No code consumes it yet.** |
| `Tests\IntuneGraphUpload.Tests.ps1` (+ `Tests\Fixtures\`, `Tests\Check-PDCompatibility.ps1`) | Automated, offline test suite for the Intune upload feature (mock Graph tenant, synthetic `.intunewin` and `winget show` fixtures), run under both Windows PowerShell 5.1 and PowerShell 7; plus a parse/ASCII/line-ending check for the feature files. | Makes no network calls; covers the upload feature only. |
| `Tests\IntuneEspKeepAwakeScript.Tests.ps1` | Offline tests for the ESP keep-awake Intune setup: name builder/parser pair (org registry names never match and vice versa), create, update in place, keep assignments, overlap, read-back rollback of a newly created copy only, the guards, the deletion list, no script content in results or logs, and the `EspKeepAwake--InTune-Setup` wizard driven with scripted answers (generator replaced by a stub). | Same harness and mock-Graph seam as the org registry suite; no network calls. |
| `Tests\PrinterDriverHelpers.Tests.ps1` | Offline tests for the shared brand list and naming: folder and code rules, server suffix, the vendor-pack INF maker parse, CSV→JSON placeholder folder, and that no tool keeps its own copy. | Same harness; no network calls. |
| `Tests\PrinterIntuneBulk.Tests.ps1` | Offline tests for the bulk printer tools and the shared printer builders (display-name round trip, `PrinterData.json` rules, Excel-edited CSVs, staging, override ordering, backup-before-delete). | Same harness and mock-Graph seam as the upload suite; no network calls. |
| `Tests\GitRunnerGitInstall.Tests.ps1` | Offline tests for Git-Runner's Git install step (time limits, 1618 vs 1 exits, mutex release) and for the command's exit-code ending. | Child Windows PowerShell 5.1 processes with stand-ins for Git, the GitHub API and the installer; downloads only from a local 127.0.0.1 server. Never installs Git or uses the real install mutex. |
| `Tests\General_Tester.ps1` | Interactive smoke-test menu. Real machine mutations, exit-code verification only — a manual harness, not an automated test suite. |

---

## 4. Configuration and data model

### 4.1 The registry contract (org identity)

The engine (the repo) is org-agnostic. Everything organization-specific lives in **seven registry values** on each endpoint, under `HKLM\SOFTWARE\PowerDeploy`:

| Subkey | Value | Meaning |
|---|---|---|
| `\General` | `StorageAccountName` | Azure storage account name (URI built as `https://<name>.blob.core.windows.net/...`) |
| `\General` | `CustomRepoURL` | The org's fork of this repository (used by PRIVATE/PRODUCTION deploy modes) |
| `\General` | `CustomRepoToken` | Optional Git PAT for a private fork (spliced into the clone URL as `https://oauth2:<token>@...`) |
| `\Applications` | `ApplicationContainerSASkey` | SAS token for the applications container |
| `\Applications` | `ApplicationDataJSONpath` | Blob path of the private app catalog, format `<container>/<blob path>` (split at the **first** `/`), e.g. `applications/ApplicationData.json` |
| `\Printers` | `PrinterContainerSASkey` | SAS token for the printers container |
| `\Printers` | `PrinterDataJSONpath` | Blob path of the printer catalog, e.g. `printers/PrinterData.json` |

- The key is ACL-locked to `SYSTEM` + `BUILTIN\Administrators` (FullControl, inheritance blocked, 64-bit registry view) by `Configure-Registry.ps1 -Function Lockdown`, re-asserted by Security Manager on every runner execution.
- This layout is currently defined in three places that must stay in sync by hand: the writer (`Generate_Install-Command.ps1` → `OrgRegistryChangesString`, used by both `RegRemediationScript` and Setup's local writer), the reader (`OrganizationCustomRegistryValues-Reader_TEMPLATE.ps1`), and Setup.ps1's expectations. (Consolidating this into one schema is on the roadmap.)
- **Known gap:** the interactive config wizard currently collects only four of the seven values (`CustomRepoURL`, `CustomRepoToken`, and both SAS keys); `StorageAccountName` and the two JSON paths ship as parameter defaults in `Generate_Install-Command.ps1` and must be changed there by an adopting org until the wizard is extended.

**Why registry (and not a config file or cloud service):** values can be pushed fleet-wide through Intune Proactive Remediations (a channel every Intune org already has), read under SYSTEM with zero dependencies, ACL-protected at rest, and they survive repo re-clones. The same public engine code serves any org because the org's identity is data on the machine, not code in the repo.

### 4.2 Application catalog (`ApplicationData.json`)

Two catalogs exist:

- **Public catalog** = `Templates\ApplicationData_TEMPLATE.json` *inside the repo* — generic, broadly useful apps.
- **Private catalog** = the org's `ApplicationData.json` in blob storage — org-specific apps and private payloads.

Lookup is **sequential, public first**: the orchestrator searches the public catalog, and only on a miss downloads and searches the private one. *A public entry therefore shadows a same-named private entry* — org catalogs must not reuse public `ApplicationName`s. (This is a lookup order, not a merge.)

Top level: `{ "Applications": [ <entry>, ... ] }`

**Fields common to all entries:**

| Field | Required | Meaning / footguns |
|---|---|---|
| `ApplicationName` | yes (unique) | The primary key. Used for menu selection, `PreRequisites` references, log filenames, and Setup's suggested Intune name `APP: <ApplicationName>` (non-production modes append `[MODE: …] [VER: …]`). |
| `InstallMethod` | yes | One of: `WinGet`, `MSI-Private-AzureBlob`, `EXE-Private-AzureBlob`, `URL_Download`, `Custom_Script`. (`MSI-Online` appears in dispatch but is an unimplemented stub — do not use.) |
| `DisplayName` | required whenever `MSI_Registry` detection applies | Matched as a **wildcard substring** (`-like "*<DisplayName>*"`) against both HKLM Uninstall hives. Too generic ⇒ matches sibling products; too specific ⇒ breaks on locale/edition changes. Used only for matching — it does not affect the Intune name. |
| `DetectMethod` | no | `WinGet`, `MSI_Registry`, `AppXpackage`, `AppXProvisionedPackage`, `CIM`, `All`. Auto-default: `WinGet` method ⇒ `WinGet`; every other method ⇒ `MSI_Registry`. |
| `UninstallType` | no | `All` (try every method until one verifies), `Remove-App-WinGet`, or the literal name of any `Remove-App-*` function in `General_Uninstaller.ps1`. |
| `PreRequisites` | no | Comma-separated list of other `ApplicationName`s, installed first. **Resolved one level deep only** — prerequisites of prerequisites are not installed. |
| `Version` | no | Exact version for WinGet install/detection. Not allowed with a Microsoft Store product ID (dotless `WinGetID`): the WinGet installer stops with an error. |
| `AppDescription`, `Publisher`, `Category`, `PackagedVersion` | no (Setup only) | Prefill the Intune app's Description / Publisher / Category / Version in the app wizard. For WinGet apps a missing `AppDescription` / `Publisher` is filled from `winget show`; `Publisher` otherwise defaults to `PowerDeploy`. The Version is `PackagedVersion`, else `Version`, else the source commit. Not read by any installer. |
| `InformationUrl`, `PrivacyUrl` | no (Setup only) | The Company Portal "more information" and privacy links (http/https). For WinGet apps, missing ones are filled from `winget show` (`Homepage`, else `Publisher Url`; `Privacy Url`). Set in a best-effort step after publishing. |
| `IconFile`, `IconUrl` | no (Setup only) | App icon, PNG, JPEG or SVG. `IconFile` is a repo-relative path and wins; `IconUrl` must be `https` and is downloaded on the admin workstation at publish time (1 MB limit, content checked). An SVG (recognised by content) is converted on the admin workstation to a PNG fitted inside 512x512 by `Other_Tools\resvg\resvg.exe` (resvg v0.47.0, MIT/Apache-2.0; licenses beside it), which only runs if its SHA256 matches the pin in `Setup.ps1`. A problem with either field, or a converter that is missing, swapped, or blocked by AppLocker/WDAC (it is not code-signed), is a warning that says which, and the app is published without an icon. |
| `Verified` | no (Setup only) | Free text printed in the generated Intune description. |

**Per-method fields:**

| InstallMethod | Fields |
|---|---|
| `WinGet` | `WinGetID` (required; exact WinGet or msstore ID). |
| `MSI-Private-AzureBlob` | `MSIPathFromContainerRoot` (required; **forward-slash** path; the blob must live in the *same container* as `ApplicationData.json`), `InstallArgs` (caution: replaces the **entire** msiexec argument string including `/i <path>` — usually leave unset). |
| `EXE-Private-AzureBlob` | `EXEPathFromContainerRoot` (required; same container rule), `InstallArgs`. |
| `URL_Download` | `DownloadURL` (required), `DownloadType` (`FILE` \| `ZIP`), `InstallType` (`MSI` \| `EXE`), `ExtractedPathFromDownloadRoot` (required for ZIP; forward-slash path to the installer inside the archive), `InstallArgs`, `ExpectedExitCodes` (optional; e.g. include `3010` for reboot-required installers). |
| `Custom_Script` | `ScriptPathFromRepoRoot` (required; repo-relative, JSON-escaped **backslashes**, e.g. `"Installers\\InstallApp-MS_Office-FullClean.ps1"`), `CustomScriptArgs` (raw parameter string — treated as code; see §7). |

> **Path convention warning:** blob paths use forward slashes; repo paths use escaped backslashes — *in the same file*. This is the most common first-authoring mistake.

**Load-bearing implementation detail:** the selected entry's JSON properties are converted **directly into PowerShell variables** by name (`Set-Variable` / `Set-VariablesFromObject`). The schema *is* the variable namespace. A misspelled field name silently creates a wrong-named variable and leaves the real one empty — there is currently no authoring-time validation. (JSON Schema files and a validator are the next roadmap item; until then, treat catalog edits with code-review discipline.)

### 4.3 Printer catalog (`PrinterData.json`)

Top level: `{ "printers": [...], "drivers": [...] }`

| `printers[]` field | Required | Meaning |
|---|---|---|
| `PrinterName` | yes (unique) | Exact-match key; becomes the installed Windows printer name and the detection target. |
| `PortName` | yes | TCP/IP port name. House convention: zero-padded dotted IP (`010.009.028.106`) so ports sort and deduplicate cleanly. Convention only — not validated. |
| `PrinterIP` | yes | The actual IP (`10.9.28.106`). |
| `PresetDriver` | no | Foreign key into `drivers[]`. If present, the driver entry's fields are used; if absent, the printer entry must carry `DriverName`/`INFFile`/`DriverZip` inline. |
| `Department`, `Location`, `Model`, `Asset`, `Verified` | no (Setup only) | Used only by the printer wizard: `Department` goes into the suggested Intune name (`PRINTER - <Department>: <name>`); all five are printed in the generated Intune description. |

The same rule as §4.2 applies here: the printer installer turns **every** property of the selected printer (and its driver entry) into a PowerShell variable (`Set-VariablesFromObject`), so the schema *is* the variable namespace. `Convert-PrinterCSV-ToJSON.ps1` carries any non-empty extra CSV column into `printers[]`, so CSV column names become variable names too — avoid names that collide with the installer's own variables.

| `drivers[]` field | Required | Meaning |
|---|---|---|
| `PresetDriver` | yes (unique key) | Convention: `VENDOR_UPD_PCL6_WIN_X64`; codes generated by the export and vendor-pack tools read `<DRIVER_NAME>-WIN-<ARCH>`, plus `-<SERVER>` for a print-server export (e.g. `HP_UNIVERSAL_PRINTING_PCL_6-WIN-X64-PRINTSRV`). One driver definition serves any number of printers. |
| `DriverName` | yes | Must **exactly** match the driver name advertised inside the INF (e.g. `HP Universal Printing PCL 6`), or `Add-PrinterDriver` fails. |
| `INFFile` | yes | The bare `.inf` filename (not a path). Looked for at the zip root first, otherwise searched recursively; duplicate names are resolved by the INF's `[Manufacturer]` architecture decoration (`NTamd64` on 64-bit, `NTx86` on 32-bit), then the shallowest path. |
| `DriverZip` | yes | Container-relative forward-slash blob path to the driver zip, e.g. `printers/Drivers/HP/HP_Universal_Printing_PCL_6/upd-pcl6-x64-7.9.0.26347.zip`. |

Install sequence on the endpoint: download zip via SAS → extract to `<zip>-EXTRACTED` → `pnputil /add-driver` (run from inside the folder containing the chosen INF, not the extract root — a deliberate workaround for pnputil path-length/quoting failures; preserve in any rewrite) → `Add-PrinterDriver` → `Add-PrinterPort` (an existing port of the same name is **reused as-is**, its IP is not corrected) → `Add-Printer` → verify by re-detection.

### 4.4 Endpoint file layout

Everything lives under the **working directory**, `C:\ProgramData\PowerDeploy--<MODE>` (see §6 for modes):

```
C:\ProgramData\PowerDeploy--PRODUCTION\
├── PowerDeploy-Repo\          # the git clone (the engine)
├── TEMP\
│   └── Downloads\             # blob payloads, catalogs; "<zip>-EXTRACTED" folders
└── Logs\
    ├── Setup_Logs\  Git_Logs\  Installer_Logs\  Uninstaller_Logs\
    ├── Detection_Logs\  Config_Logs\  Download_Logs\  Security_Logs\
    └── Generator_Logs\  Repair_Logs\  Other_Logs\
```

Log files are named `<ScriptName>.<Qualifier>._Log_<yyyyMMdd_HHmmss>.log`; entries are `[timestamp] [LEVEL] message` with levels `INFO / INFO2 / WARNING / ERROR / SUCCESS / DRYRUN`. Appends use a 5-attempt retry loop specifically to coexist with CrowdStrike/Defender file scanning.

On the **admin workstation**, Setup.ps1's wizards emit artifacts to sibling folders of the repo: `Temp\IntuneWin_Output\<timestamp>\` (packages), `TEMP\Intune_Install-Commands_Output\` (command `.txt` files, also copied to clipboard), `TEMP\Custom_Scripts_Output\` (stamped runner scripts). The printer-migration tools write to `TEMP\PrintServer_Exports\` (CSV and converted JSON), `TEMP\PrintServer_Drivers\` (harvested driver zips), and `TEMP\DriverPacks\` (converted vendor packs). When run outside a PowerDeploy install (no `..\..\TEMP` folder, e.g. copied to a print server), they use a `TEMP\` folder inside their own folder instead.

### 4.5 Exit-code contract

This contract is the API between every component (and between PowerDeploy and Intune):

- Every script: `0` = success, `1` = failure. Nothing else is meaningful.
- **One exception, Git-Runner only: `1618` = not ready yet, retry later.** Two causes, both in §2: organization registry values not present yet (`-RequireOrgKeys`), or Git cannot be installed right now (Git install mutex wait timed out, latest-version lookup failed, installer download failed, or a Git installer is still running). The Git-Runner log says which. Intune treats 1618 as **Retry** (three more attempts, five minutes apart); the automatic uploader publishes it as `retry` on every app it creates and guided mode keeps Intune's default return codes, which include it. Git-Runner collapses every target-script exit code to `1`, so a 1618 from PowerDeploy can only mean one of these. It reaches Intune only because every generated install command ends by passing `$LASTEXITCODE` back out (§2); without it the process exit code would be 1. If the cause does not clear, the app ends Failed after its retries, and Intune offers it again on its normal re-evaluation cycle.
- **Detection scripts:** `0` = **detected / present**, `1` = not detected. (So uninstall verification succeeds on a *nonzero* detection result.)
- The MSI/EXE engines treat `3010` (reboot required) as success; the URL engine defaults to `0` only unless the catalog entry supplies `ExpectedExitCodes`.
- "Already installed" exits `0` (installs are idempotent). "Was never installed" exits `0` from the uninstaller (removals are idempotent). This is deliberate: Intune retries safely.

### 4.6 The RegistryChanges wire format

Org-config delivery squeezes structured data through Intune's parameter plumbing using a small bracketed DSL (this exists because Intune mangles nested quoting):

```
'[-KeyPath "HKEY_LOCAL_MACHINE\SOFTWARE\PowerDeploy\General" -ValueName "StorageAccountName" -ValueType "String" -Value "<name>"],[...],[...]'
```

Split on `],[` boundaries; four `-Param "value"` pairs per group; doubled quotes (`""`) escape a literal quote. Generated by `Generate_Install-Command.ps1`, parsed by `General_RemediationScript-Registry_TEMPLATE.ps1`. Humans should never hand-author this — Setup.ps1 generates it.

---

## 5. Execution flows

### 5.1 Intune-deployed install (the production path)

1. Admin assigns the Win32 app (payload: Git-Runner only) to a device group.
2. Intune runs the **detection script** (a parameter-stamped Git-Runner copy targeting the detection template). Exit 1 ⇒ not installed ⇒ proceed.
3. Intune runs the install command (§2). Git-Runner clones/updates the org fork, locks down ACLs, and executes the target orchestrator with Base64-decoded parameters.
   - Printer installs, and app installs that need the private catalog or Blob storage, first check the org registry values (`-RequireOrgKeys`, §2). Missing → exit 1618 within a second, Intune retries (§4.5). Detection and uninstall never wait.
4. The orchestrator resolves the asset in the catalogs, dispatches to an engine, installs, **verifies by re-detection**, and exits 0/1.
5. Git-Runner propagates the exit code to Intune. Full transcripts of every step are in `Logs\` on the endpoint.

### 5.2 Creating an Intune deployment (admin, via Setup.ps1)

1. Run `Setup_RUNNER.bat` as admin → pick `Printer--InTune-Setup` or `WindowsApp--InTune-Setup`.
2. Choose a **deploy mode** (§6) — this decides which repo/branch the deployed asset will pull from forever.
3. Ensure the asset exists in the catalog. Apps: hand-edit the JSON in the Azure portal blob editor, guided by console instructions. Printers: entries can be generated from an existing print server with the `Other_Tools` export/convert scripts (§3), then merged into `PrinterData.json` by hand.
4. The wizard packages Git-Runner into a `.intunewin` (downloading Microsoft's `IntuneWinAppUtil.exe` on first use), generates the install/uninstall command `.txt` files and the detection script.
5. The wizard builds the Intune Name, Description (shown to users in the Company Portal) and Notes (admin-only technical block: target/source repo and branch, source commit, `Verified`, and for apps install method and versions), then asks **1 - Guided manual setup** or **2 - Automatic setup via the API**. Guided mode prints a step-by-step Intune portal walkthrough with those values (plus Version, and for apps Publisher and Category), install behavior **System**, custom detection script, and assignments; automatic mode is §5.7, and falls back to the guided walkthrough whenever it cannot finish. Name conventions: `APP: <ApplicationName>`; `PRINTER: <name>` or `PRINTER - <Department>: <name>`. Outside `PRODUCTION` mode a mode tag and the source commit are appended (apps: `[MODE: <mode>] [VER: <commit>]`; printers: `[<mode>] [VER: <commit>]`). In guided mode the admin transcribes these into the portal by hand. Printer descriptions always list `Department`, `Location`, `Model`, `Asset`, `PrinterIP` (each `N/A` when missing); app descriptions use the catalog's `AppDescription`, else (WinGet apps only) the WinGet description, else `N/A`. App publisher: catalog `Publisher`, else the WinGet-reported publisher (same `winget show` call), else `PowerDeploy`. App version: `PackagedVersion`, else `Version`, else the source commit (printers always use the commit); WinGet's version is never used because WinGet installs the latest release at install time.

The app wizard generates commands only for `WinGet`, `MSI-Private-AzureBlob`, `EXE-Private-AzureBlob`, and `URL_Download` entries; a `Custom_Script` entry stops with "Unknown Install Method" (§10).

**Guided or automatic, and why both exist:** the guided walkthrough needs no tenant credential at all - a human with their own portal rights makes every tenant-affecting change. Automatic publishing (§5.7) removes the transcription step, which became painful once Intune Multi-Admin Approval made every manual portal change wait for a second administrator. It is opt-in, lives only on an admin workstation, and endpoints are unchanged either way. An organization that wants the original "zero tenant credentials anywhere" posture simply never runs `InTuneAPI--Setup-and-Manage`.

### 5.3 Technician local install (endpoint, via Setup.ps1)

1. Run `Setup_RUNNER.bat` as admin (as the logged-in user — WinGet misbehaves otherwise) → pick `Printer--Install-Local` or `WindowsApp--Install-Local`.
2. Setup.ps1 reads the seven org values from the registry, downloads the catalog(s) from blob storage via SAS, and shows a numbered pick list.
3. The chosen asset installs through exactly the same orchestrators and engines Intune uses — one catalog, no drift between "what techs can install" and "what Intune deploys."

### 5.4 Org-config seeding and SAS rotation

1. Admin generates container SAS tokens in the Azure portal (read-only, HTTPS-only, expiry per org policy).
2. `Setup.ps1` → `OrganizationRegistryEntries--InTune-Setup` collects the values (keep / replace / CLEAR semantics per value).
3. `Generate_Install-Command.ps1` builds two deliverables from the same values:
   - `-DesiredFunction RegRemediationScript`: the **Intune Remediation**'s **Detect + Remediate script pair** (Git-Runner-wrapped). Detect exits 1 if any of the seven registry values mismatch; Remediate writes them (with ACL lockdown) and re-verifies. It runs hourly and keeps the values current (rotation, drift); Intune Remediations do not run during the Enrollment Status Page.
   - `-DesiredFunction OrgRegistryPlatformScript`: the **Intune Platform Script** (`Templates\OrgRegistry-PlatformScript_TEMPLATE.ps1`, stamped with the values; no Git and no network on the device). Intune runs it before Win32 apps, so during Autopilot the values are in place before PowerDeploy's apps and printers install (§2).
4. The admin chooses both, or either one, and sets them up with the **guided manual steps** or **automatically via the API** (§5.7). Names: `POWERDEPLOY ORG REGISTRY: Remediation` / `POWERDEPLOY ORG REGISTRY: Platform Script`; other deploy modes add ` [MODE: <mode>] [VER: <commit>]` (`Other_Tools\OrgRegistry-Intune_Helpers.ps1`). The guided steps also still offer to package the Remediate script as a Win32 app; that legacy option is replaced by the Intune Platform Script and marked for removal.
5. **Rotation = re-run this flow with new SAS values.** Endpoints converge on the Intune Remediation's next hourly run. (A thin UI over this generator is roadmap idea #4; the backend already exists.)

**Single machine, by hand:** `Setup.ps1` → `OrganizationRegistryEntries--Local-Setup` asks the same questions (no deployment mode), builds the same `RegistryChanges` string (`Generate_Install-Command.ps1 -DesiredFunction OrgRegistryChangesString`), shows a review, and on confirmation runs `General_RemediationScript-Registry_TEMPLATE.ps1 -Function Remediate -AlsoLockDown $True` locally — the same write, ACL lockdown and read-back the Intune remediation performs. It then makes Security_Manager's registry call (`Configure-Registry.ps1 -KeyOnly $true -KeyPath 'HKLM:\SOFTWARE\PowerDeploy' -Function Lockdown`), because on endpoints Git-Runner runs Security_Manager around the remediation and the template itself only locks keys it creates. Meant for a PC no remediation targets yet; if one later does, its values win.

**ESP keep-awake (Autopilot account setup):** `Setup.ps1` → `EspKeepAwake--InTune-Setup` generates a second, independent Intune Platform Script (`Generate_Install-Command.ps1 -DesiredFunction EspKeepAwakePlatformScript`, from `Templates\EspKeepAwake-PlatformScript_TEMPLATE.ps1`; stamped with the deploy mode, source commit and working directory (for the log folder) only, no secrets, no Git, no network) and sets it up with the **guided manual steps** or **automatically via the API** (§5.7). Name: `POWERDEPLOY ESP KEEP-AWAKE: Platform Script`, other deploy modes add ` [MODE: <mode>] [VER: <commit>]` (`Other_Tools\EspKeepAwake-Intune_Helpers.ps1`). Why: during the Enrollment Status Page, the account setup phase follows the device's normal power plan; once the display turns off and a Modern Standby device sleeps, the network drops and app installs (Git-Runner's `git pull` among them) stall or fail. The device setup phase runs in OOBE, which keeps the device awake. On a device, as SYSTEM:
- **Guard.** Not elevated: exit 1. Otherwise it reads `HKLM\SOFTWARE\Microsoft\Enrollments\<id>\FirstSync` for every enrollment and changes nothing (exit 0) when there is no FirstSync key (not an ESP enrollment), when any `FirstSync\<user SID>` subkey has `IsSyncDone = 1` (account setup finished), or when `SkipUserStatusPage` is non-zero on any enrollment (a missing value counts as 0). The device-level `IsSyncDone` is not read as finished. Already active (temporary plan active, state file and restore task present): exit 0, so a second copy on the same device is harmless.
- **Apply.** Records the active plan's GUID; creates the work folder `C:\Program Files\PowerDeploy-EspKeepAwake` (native Program Files, where standard users cannot create folders; a pre-existing link is deleted as a link, a pre-existing folder this script did not lock is renamed aside unopened) locked to SYSTEM and Administrators before writing the restore script and `state.json` into it; copies the active plan to the temporary plan `PowerDeploy ESP Keep-Awake` and sets display off, console lock display off, sleep and hibernate to never (0) on AC and DC; the lid close and critical battery actions are not touched. Registers `\PowerDeploy\ESP Keep-Awake Restore` (SYSTEM, at startup and every 10 minutes). Any failure undoes what that run did and exits 1, so Intune retries.
- **Restore.** The task puts the original plan back (else Balanced) and removes itself, the temporary plan and the work folder when account setup finishes, 8 hours after a real user was first seen signed in (OOBE's `defaultuser0` does not count), or 30 days after it was applied (pre-provisioned devices). If the temporary plan is no longer the active plan, the active plan is left alone and keep-awake is cleaned up. "Account setup finishes" is the user's FirstSync `IsSyncDone = 1`, which Windows also writes when account setup FAILED and the setup screen offers Try again / Reset. So when it is set (and no other rule ends keep-awake first), the task reads the setup screen's own result: `Microsoft-Windows-Shell-Core/Operational` event 62407, the latest `AccountSetupCategory` outcome from 30 minutes before keep-awake was applied. Failed: keep-awake holds (one WARNING per failure; the failure's record number and time go into `state.json` as `AccountSetupFailedRecordId` / `AccountSetupFailedUtc`) so Try again runs with the device awake, also the next day. The hold ends when account setup succeeds or the screen is left after the failure, 72 hours after the latest failure (every new failure event starts them again: Try again failing again, or the screen showing the same failure again; a failure time later than now, after the clock was set back, counts as now and is logged), by the 30-day limit, a plan change or `-Remove`; the hours limit after sign-in does not end it (when it is reached during a hold, the setup screen is read again to learn the current result). While held, the device does not sleep, on battery either (the critical battery action is unchanged). Running again: stays on. Succeeded, or the screen left after a failure: restore. The plan check and the days limit come first and never read the setup screen. That read runs in a separate PowerShell instance with a 30-second limit; the script's logic, and any restore, goes on at once after it (no result, a read error or the limit restores as before, logged). A read stuck inside Windows cannot be interrupted, though: it keeps the task's powershell.exe running until Windows returns. If the restore failed and the task remains, the task's 10-minute run limit applies; once the task is removed there is no known upper bound, which is harmless (the read only reads). Forced mode never reads it. The work folder (which holds the script the SYSTEM task runs) is removed only after the task is confirmed gone; if the task cannot be removed or its state cannot be read, everything is kept and the run exits non-zero, so a SYSTEM task can never be left pointing at a missing folder. While the task exists, its next run retries. In the rare case where the task was removed but that could not be confirmed, the folder stays behind: nothing runs from it, it is SYSTEM + Administrators only, and `-Remove` (or a later apply) removes it. The "task not found" answer is only trusted because every entry point requires administrator or SYSTEM rights first: Task Scheduler gives the same answer to an unelevated caller for a task it cannot read.
- **Admin switches.** `-Remove` restores and cleans up now; `-Force` applies outside account setup for testing (recorded as forced: the restore then ignores the account-setup record and ends after the hours limit, the days limit, a plan change or `-Remove`).
- **Log.** PowerDeploy's own log folder, `<working directory>\Logs\Config_Logs`, as for the org registry platform script (the generator stamps `$PDWorkingDirectory` from `-TargetWorkingDirectory`; the restore script gets the same value baked in). The script writes one `PowerDeploy-EspKeepAwake_PlatformScript._Log_<yyyyMMdd_HHmmss>.log` per run (apply or `-Remove`); the restore task appends to one `PowerDeploy-EspKeepAwake_Restore._Log_<yyyyMMdd>.log` per day. The folder is created if missing. A log that cannot be written, or a log path that runs through a junction or symbolic link, never stops the script (console output only); unstamped, there is no log file. Nothing but the restore script and `state.json` is written into the work folder. Read-only checks add to the log: apply lists any power policy (`HKLM\SOFTWARE\Policies\Microsoft\Power\PowerSettings\<setting GUID>` `ACSettingIndex`/`DCSettingIndex` and `ActivePowerScheme`; source Intune when `PolicyManager\current\device` has `<policy>_ProviderSet`) for the four settings keep-awake changes, plus the inactivity lock, and each restore check that keeps the device awake logs a change of that picture and the Kernel-Power 506/42 (sleep) and 507 / Power-Troubleshooter 1 (wake) events logged since the last check. They are read in one query for both providers, oldest first, in batches that continue where the last one stopped, and counted by System log record number rather than by time, so an event still in the log is counted once even when the clock changes. What cannot be seen is reported as a gap (WARNING, and the summary says sleep may be missing): a cleared System log, records overwritten before they were read, and a start time in the future whenever counting has to start by time from the last check (a state without a record number, from older versions or an apply that could not read it, or after a cleared log). When keep-awake ends, the System log is read once more only after the plan is restored and keep-awake removed, so it can never delay a restore, followed by one summary line; the period ends when the restore starts, and sleep after that moment is not counted. Their `state.json` fields (`LastRecordId`, `LastOldestRecordId`, `LastCheckUtc`, `SleepCount`, `FirstSleepUtc`, `PolicyFingerprint`, `SleepCheckGap`) are optional and ignored when invalid, so they can never invalidate the state or change a restore decision.

Intune settings: run as SYSTEM (logged on credentials: No), signature check: No, 64-bit host: Yes, assigned to device groups or user groups (or All devices / All users). Device groups run it in the device setup phase, so the device is kept awake before account setup starts; user groups run it at the user's first sign-in, early in account setup (in the 2026-12-11 test the device slept about 12 minutes after sign-in, so that is normally in time, but not verified with a user assignment). Either way it runs as SYSTEM, and the guard makes a second run (another user, another copy) harmless. One copy per device is enough.

### 5.5 Detection and verification model (the reliability core)

The design signature of PowerDeploy is **detect → act → re-detect**:

- Before acting: if the asset is already present (install) or already absent (uninstall), exit 0 immediately.
- After acting: the verdict comes **exclusively from re-detection** (registry display names, `winget list`, printer presence, AppX queries) — *never* from the installer/uninstaller's own exit code, which experience shows can lie in both directions. The WinGet engine even retries detection up to 15 times because "sometimes it installs anyway despite returning an error."
- Consequence for operators and tooling: **exit 0 means "the desired state is verifiably true,"** not "a command returned 0."

Detection methods (`DetectMethod`): `WinGet` (winget list by exact ID), `MSI_Registry` (wildcard DisplayName in both Uninstall hives), `AppXpackage`, `AppXProvisionedPackage`, `CIM` (Win32_Product — **avoid**: querying it triggers MSI reconfiguration side effects), `All` (first success wins).

### 5.6 Setup.ps1's menu mechanics (for maintainers)

The main menu is built by **reflection**: `Get-Command -CommandType Function -Name "*--*"` — any function whose name contains a double dash is auto-listed alphabetically. `WindowsApp--Uninstall-Local` builds its sub-menu the same way from `*--search-and-uninstall`; the `-zz-` infix (instead of `--`, e.g. `JSON-zz-search-and-uninstall`) is the convention for *hiding* unfinished uninstall methods from that sub-menu. Consequences: menu numbering changes whenever functions are added/renamed (screenshots and runbooks rot), and any new helper containing `--` becomes a menu item. Treat function naming as a public interface.

### 5.7 Automatic Intune publishing (optional, admin workstation only)

**What it is.** A one-time setup on an admin workstation creates a single-tenant **Azure App Registration** named `PowerDeploy Intune Upload` (or reuses an existing registration with that exact display name, as it is - its audience, owners, other secrets and any extra permissions are not changed or checked), and grants three Microsoft Graph *application* permissions: `DeviceManagementApps.ReadWrite.All` (Intune apps, including app configuration and app protection policies), `DeviceManagementScripts.ReadWrite.All` (create, change, assign and delete any Intune platform script or remediation in the tenant; Graph's least-privileged permission for creating and assigning both, used by the org registry scripts upload below) and `Group.Read.All` (all groups' properties and memberships; PowerDeploy itself only reads `id` and `displayName`). Setup grants only these three and verifies they are present; it does not remove extra permissions from a reused or manually entered registration. There is one required list for every feature: a registration set up before the scripts permission was added stops uploading with a "missing permission" error until Setup/Config (Automatic) is run again, which grants only the missing permission. Its client secret is stored on that workstation only (§7.2). The printer and app wizards can then publish the package they just built, instead of printing the portal walkthrough.

**Setup menu (`InTuneAPI--Setup-and-Manage`).**

| Option | What it does |
|---|---|
| 1 - Azure App Registration - Setup/Config | *Automatic:* a temporary sign-in as an administrator creates or reuses the app registration and its service principal, grants the three permissions (only those missing), creates a secret for this PC, waits for it to start working (up to 5 minutes; new secrets take time to replicate), tests it, and saves it. *Manual:* enter the tenant ID, client ID and secret of an existing registration; it is saved only if the test passes. |
| 2 - Azure App Registration - Test config | Token request, required roles present, then two small Intune reads - apps (`mobileApps`) and scripts (`deviceManagementScripts`) - each reported on its own, so one failing never hides the other. Read-only. |
| 3 - Azure App Registration - Rotate local PC secret | Admin sign-in; adds a new secret, tests it, saves it, then revokes the old one by its Secret ID. With no recorded Secret ID (a Manual entry whose Secret ID was skipped), nothing is revoked and nothing is looked up to guess which secret it was: Setup says it assumes a hand-entered secret and leaves it for the operator to delete in Entra (it may also be in use on other PCs). After every successful rotation, from the menu or before an upload, Setup prints exactly one line about the previous secret: deleted (with its Secret ID and expiry), could not be deleted (with the short service reason, e.g. `HTTP 403: ...`, and the portal path; Graph's request id follows on a separate INFO line for support), or no Secret ID recorded (assumed hand-entered, not deleted). The sign-in and progress text only mention removing the old secret when its Secret ID is recorded, and an "expired" note about the old secret is shown only if the rotation fails. If the new secret fails its test or cannot be saved, the old credential stays saved and working (the new key is revoked); if the old key cannot be revoked, it is reported as still active. |
| 4 - Azure App Registration - Remove local PC secret | Deletes the local credential file, optionally revoking that secret in Entra (admin sign-in). If revocation was requested and fails, the file is kept as the record of which key still needs revoking. Never deletes the app registration or anyone else's secret. |
| 5 - MAA Exclusions - Setup/Config manually | Prints the Intune portal steps to exclude the app registration from the Multi-Admin Approval Apps policy and, separately, from the policy for the Scripts profile type. Makes no Graph call. |

The temporary administrator sign-in (Automatic setup, rotation, removal with revocation) uses Microsoft's own `Microsoft Graph Command Line Tools` app with the delegated scopes `Application.ReadWrite.All` (plus `AppRoleAssignment.ReadWrite.All` during setup only). Granting Microsoft Graph application permissions needs **Privileged Role Administrator** or **Global Administrator**. A session Setup opens is process-scoped (`-ContextScope Process`) and disconnected when the option finishes; a pre-existing Graph session the operator explicitly chooses to reuse is left open. Requires the `Microsoft.Graph.Authentication` module; uploads themselves do not use it. When it is missing, Setup offers to install it (`Install-Module -Scope CurrentUser` from the PowerShell Gallery, plus the NuGet package provider for this user if absent; `-Force` skips the untrusted-repository prompt for that one install without marking PSGallery trusted). It is never installed without that yes, and the library itself only reports the prerequisite.

**Multi-Admin Approval.** With MAA enabled, app-only writes to protected Intune resources are refused until approved. Excluding the app registration from the MAA *apps* access policy (a documented Intune feature; adding the exclusion itself needs one approval) lets its uploads complete. Scripts are protected by a separate access policy (profile type *Scripts*), which needs its own exclusion and its own second-admin approval before the org registry scripts upload can write; whether that policy also covers remediations is not yet confirmed and will be tested live. A write that MAA holds comes back as HTTP 412 with an `x-msft-approval-code` header (or, for app-only writes, HTTP 400 asking for an approval justification); Setup reports it as Multi-Admin Approval and prints the exclusion steps. The exclusion covers only application-only calls made with that registration; changes administrators make in the portal still need approval. See §7.1 for what this means for the trust model.

**Upload sequence.** First, if this PC's stored secret has expired or has 2 hours or less left, Setup offers to sign in and rotate it to a new 24-hour secret (the rotation flow of option 3, without the lifetime or tenant questions: the stored credential's tenant is used). Declined for a secret that has not expired yet, the upload continues with it; declined for an expired secret, or failed, the wizard falls back to the guided walkthrough and the bulk tools do not start. The wizard then asks for Required and Available targets (`;`-separated exact group names - case-insensitive - or object IDs, or the built-in targets `/AllDevices` and `/AllUsers`; an unknown `/command` is refused). The uploader then runs a **dry run** - package, commands, credential, token roles, groups, category and duplicate names, with zero tenant writes - and the wizard shows the review. After explicit confirmation (and a separate yes if an app with the same name exists) it re-runs preflight and writes, in order: create the Win32 app -> content version -> file record -> upload the encrypted payload in 4 MiB blocks to the storage URL Intune issues (no Graph token is ever sent to storage) (renewing that URL when needed) -> commit -> set the committed content version (publish) and wait for `publishingState = published` -> app icon if one was given (printers use `Templates\Printer-Icon.png`; a separate best-effort PATCH whose failure is only a warning) -> category link -> assignments (last) -> **read-back verification** of the submitted app fields (detection operator fields excepted) plus the assignment and category sets. A failure after creation deletes only the app id it created - or, when the create response was lost, the one new app with that exact name that was not there at preflight; if deletion fails or the outcome cannot be determined, the leftover app is reported, never guessed at. Any failure returns the operator to the guided walkthrough. Files are fingerprinted at review time; if one changes before the operator confirms, the review runs again.

**Org registry scripts upload.** `OrganizationRegistryEntries--InTune-Setup` > *Automatic via API* sets up the Intune Remediation and/or the Intune Platform Script of §5.4 (`Other_Tools\Upload-InTuneOrgRegistryScripts.ps1`; Setup owns the questions). In order:
1. **List.** Every object in `/beta/deviceManagement/deviceManagementScripts` and `/beta/deviceManagement/deviceHealthScripts` whose display name starts with `POWERDEPLOY ORG REGISTRY:` (all deploy modes), read with `$select` (id, name, description, last modified) across every `@odata.nextLink` page, plus each one's direct assignments. Script content is never requested in the listing.
2. **Match** by type and deploy mode, ignoring `[VER: ...]`; the mode must be `[A-Z][A-Z0-9-]*`, so a near-copy name never matches. None: create. One: update it in place (PATCH name, description, content, settings). Several: the admin picks one; the others are left alone. Objects created by hand before this version are only recognized once renamed to the PowerDeploy name; legacy names are not special-cased.
3. **Groups.** One prompt for both objects (exact names, object IDs, `/AllDevices`, `/AllUsers`). Enter keeps the current assignments only when every object is an update and all have the same assignment set (targets and filters).
4. **Overlap check.** The direct targets about to be assigned (groups by ID, not expanded; All devices and All users as themselves) are compared with the direct assignments of every other org registry object (all modes, both types), excluding the objects being updated and their partner (the other type for the same deploy mode). A match is a warning with the object's name, ID and the shared group; it does not block.
5. **Review, confirm, write.** Create (`POST`) or `PATCH` with `runAsAccount = system`, `enforceSignatureCheck = false`, `runAs32Bit = false`, publisher `PowerDeploy` (Intune Remediation) and file name `PowerDeploy-OrgRegistry_<commit>.ps1` (Intune Platform Script); content is the base64 of the file bytes as written (BOM included), re-read and re-hashed at write time so a file changed after the review is not sent. Intune's own `version` is never written; the commit is in the description. Then `/assign`, which replaces the whole assignment set: new Intune Remediation assignments get `runRemediationScript = true` and an hourly schedule (interval 1); kept assignments are re-sent exactly as Intune returned them, and once more without their read-only `id` if Graph refuses them with HTTP 400. Writes are never retried automatically. The collection is listed again right before each create; after a lost create response the create is never repeated, and the only object adopted is one with this name whose ID was not in that list. It may be this run's object or another admin's copy, so it gets no write of any kind (no assign, no PATCH) and is never deleted: it is reported by name and ID for review.
6. **Read-back.** The object (name, description, settings, file name or publisher, and each content's SHA256 against what was sent), then its assignment targets and, for the Intune Remediation, each assignment's schedule. Each ID is reported with its Intune admin center link.
7. **Failure.** Only an object created in this run is deleted; a pre-existing object never is. The result says exactly what was and was not changed, and the wizard offers the guided steps.
8. **Deletion list.** After a successful upload, and as the first question's *View and delete existing registry scripts in Intune*: one numbered list of every org registry object (type, name, deploy mode, commit, ID, last modified, groups). Objects just uploaded are listed but cannot be selected; nothing is pre-selected. After one confirmation each selected object's name, ID and current assignments go to `Setup_Logs`, and then it is deleted. No backup file is written.

**ESP keep-awake upload.** `EspKeepAwake--InTune-Setup` > *Automatic via API* sets up the ESP keep-awake Intune Platform Script of §5.4 (`Other_Tools\Upload-InTuneEspKeepAwakeScript.ps1`). It is the org registry scripts upload above for one object, and calls that engine's type- and name-agnostic stages as they are (credential and roles, keep option, targets, overlap check, write/assign/read-back/rollback, deletion list and selection). Only what is tied to a name prefix is its own: the listing (every `/beta/deviceManagement/deviceManagementScripts` object whose name starts with `POWERDEPLOY ESP KEEP-AWAKE:`, all deploy modes, `$select`, every page, never content), the match (deploy mode, ignoring `[VER: ...]`, mode `[A-Z][A-Z0-9-]*`; none: create, one: PATCH in place, several: the admin picks one), and two guards: the upload writes nothing unless the plan is a single Intune Platform Script, the name to write is the ESP keep-awake name for the plan's deploy mode and any object to update carries that name too; the delete refuses anything that is not an ESP keep-awake Intune Platform Script. Settings and checks are those of step 5-7 (file name `PowerDeploy-EspKeepAwake_<commit>.ps1`); the overlap check compares only with other ESP keep-awake copies and is a warning (a second copy on a device is harmless). The generator gets only `DeployMode` in `-FunctionParams` and the repository URL without credentials, because it logs every value it receives and this script uses neither.

**Logging and attribution.** Inside the wizards the uploader writes no log of its own; `Setup_Logs` on the workstation records the review, the outcome, the new app id and any failure/cleanup message (the uploader run directly with `-File` writes `Logs\Other_Logs`). In Intune and Entra audit logs, changes appear under the app registration, not a person, and Notes carry no user attribution, so "which administrator published this" is answered from that workstation's `Setup_Logs`.

**Platform notes.** Win32 app operations use Graph `/beta/deviceAppManagement`; directory reads use `/v1.0`. Global Microsoft cloud only. Live-tested in the SCCOE tenant on 2026-10-12/14 (setup, test, MAA exclusion, printer and app uploads to groups and `/AllDevices`, rollback, install/detect/uninstall on a device); rotation and removal have not yet been exercised against a live tenant. The org registry scripts upload and its deletion list are covered by an offline suite (`Tests\IntuneOrgRegistryScripts.Tests.ps1`) and have not yet been exercised against a live tenant.

The ESP keep-awake upload and its deletion list are likewise covered by an offline suite (`Tests\IntuneEspKeepAwakeScript.Tests.ps1`) and have not yet been exercised against a live tenant.

### 5.8 Bulk printer and app tools (optional, admin workstation only)

Three Setup menu entries built on the §5.7 credential and uploader, for publishing or cleaning up many printers, or cleaning up many Windows apps, at once. All three work through a CSV the admin edits, are checked before anything changes, and need a typed confirmation. The CSV opens in whatever program Windows has for `.csv` files. With none: LibreOffice Calc if installed, otherwise an offer (asked once per Setup session, never automatic) to install it as a catalog app: the public catalog's `LibreOffice` entry (`InstallMethod: WinGet`, `TheDocumentFoundation.LibreOffice`) through `General_JSON-App_Installer.ps1`, the same path `WindowsApp--Install-Local` uses. Calc is started with `--infilter="CSV:44,34,76,1,<n>/2..."` (comma, double quote, UTF-8, every column Text) so there is no import dialog and nothing is reformatted. Declined or failed: the built-in editor window (`CsvGrid-Editor_Helpers.ps1`), then Notepad.

**`Printer--InTune-BulkCreate`.** Deploy mode (§6) -> `PrinterData.json` (downloaded from blob, or a local file) -> optional default Required/Available groups -> `draft.csv`, one row per printer. Only `Include`, `RequiredGroups` and `AvailableGroups` are the admin's; `PrinterName` is the key and cannot be edited. Printers that would fail to install (no `PortName`/`PrinterIP`; a `PresetDriver` missing from `drivers[]`; no preset and no own `DriverName`/`INFFile`/`DriverZip`) start with `Include = N` and say why; a duplicate `PrinterName` stops the run, as it does in the wizard. Staging resolves every distinct group once and reports every problem at once. It also lists the existing printer apps, matched by the **PrinterName part of the display name and the same deploy mode**: a PRODUCTION run never touches a development-mode app. For each match the admin chooses override or skip (all / none / one by one). The summary goes to `staged.csv`. On confirmation the `.intunewin` is built **once** (every printer packages the same Git-Runner template), and each printer goes through `New-PDPrinterIntuneMetadata` and the normal uploader. **Override = create the new app first; only when that succeeds, back up and delete the old one.** A failed create never touches the old app, and an old app whose backup cannot be read is never deleted. One printer failing never stops the batch. `results.csv` marks only unfinished printers `Include = Y`, so it can be fed back in as the sheet for a retry.

**Org registry values.** Every printer built here goes through `New-PDPrinterIntuneMetadata`, which always adds `-RequireOrgKeys 'Printers'` to the install command and `Waits for org keys: Yes` to Notes, exactly as the one-printer wizard does (§2, §4.5). The run packages the current Git-Runner once, so every printer in a run after this change carries the check.

**`Printer--InTune-BulkDelete`.** Lists every PowerDeploy printer app (all modes) to `delete.csv`. Rows the admin marks are matched to a fresh list **by AppId only**, each app is backed up (app JSON + assignments) and deleted, and the run continues past failures. This only cleans up Intune: devices keep the printer.

**`WindowsApp--InTune-BulkDelete`.** The same sheet flow and the same code (`Invoke-IntuneAppBulkDeleteSheet` in Setup.ps1, `Invoke-PDIntuneAppBulkDelete` in `Printer-IntuneBulk.ps1`) for every Intune Win32 app whose display name starts with `APP: ` (the prefix `WindowsApp--InTune-Setup` gives), all deploy modes. An app whose type is not `win32LobApp` is left out. Each marked app is backed up and deleted by AppId, and the run continues past failures. Devices keep the installed application.

**Where things land.** `TEMP\PrinterBulk\Create_<timestamp>\` or `Delete_<timestamp>\` (printers) and `TEMP\AppBulk\Delete_<timestamp>\` (Windows apps) in the working directory: the sheets, `results.csv` / `delete-results.csv`, and `backups\<AppId>.json`.

**Known limits.** Override loses the old app's install history (in-place update is a planned follow-up). Renames are not supported: a renamed printer is a new printer, and the old queue stays on devices. Not yet exercised against a live tenant.

---

## 6. Deployment modes

`Set-URL` (asked at the start of every Intune wizard) binds the deployed asset to a repo+branch, and isolates artifacts per mode in separate working directories so test and production coexist on one machine:

| Mode | Repo | Branch | Endpoint working directory |
|---|---|---|---|
| `PUBLIC-DEVELOPMENT` | Official public repo | `dev` | `C:\ProgramData\PowerDeploy--PUBLIC-DEVELOPMENT` |
| `PUBLIC-TESTING` | Official public repo | `main` | `C:\ProgramData\PowerDeploy--PUBLIC-TESTING` |
| `PRIVATE-DEVELOPMENT` | Org fork (`CustomRepoURL`) | `dev` | `C:\ProgramData\PowerDeploy--PRIVATE-DEVELOPMENT` |
| `PRODUCTION` | Org fork (`CustomRepoURL`) | `main` | `C:\ProgramData\PowerDeploy--PRODUCTION` |

Production deployments should always use mode 4: the org fork's `main` is the org's change-controlled deployment surface.

---

## 7. Trust and security model

### 7.1 The trust boundary, stated plainly

> **Write access to the org's fork (and to the blob containers) is equivalent to SYSTEM code execution on every enrolled endpoint.**

Endpoints pull and execute the fork's branch on every run. The catalog JSONs are similarly executable in effect (`Custom_Script` entries name scripts and arguments). Therefore: the fork and the storage containers must be protected like deployment credentials — branch protection, minimal write access, reviewed merges. Adopting organizations must hear this sentence in exactly this form.

> **If the optional Intune upload feature is set up, its client secret is equivalent to publishing code to every device it can assign apps or scripts to.** `DeviceManagementApps.ReadWrite.All` can create, change, assign and delete any Intune app (and manage app configuration/protection policies), `DeviceManagementScripts.ReadWrite.All` can do the same to any Intune platform script or remediation (scripts run as SYSTEM on the devices they are assigned to), and MAA exclusions mean changes made with that registration are not held for a second approval. The org registry scripts upload (§5.7) sends script content that contains the container SAS keys and the repository token: it goes only to Microsoft Graph and is checked on read-back by SHA256. The listing never requests it. Every message and log line the upload and its deletion list produce is scrubbed first: the exact SAS keys, repository token and token-bearing repository URL of that run (case ignored; also URL-encoded once or twice and JSON-escaped; also when a line break was inserted into them; and their start when a truncation cuts them off), URL userinfo anywhere in the text, `sig=` values (plain or URL-encoded), GitHub/GitLab token shapes, and base64-looking runs (containing a digit, `+`, `/` or `=`: 40+ characters, or 16+ cut off by a truncation). Text that cannot be read safely is replaced by a fixed message. What this cannot catch is a secret it was not given that matches none of those shapes. The value prompts that run before the upload still log the values they read (§7.2, known gap). Protect the admin workstation and the Windows account that holds the secret accordingly, keep the secret's lifetime short (default 1 day, i.e. 24 hours, so a copied secret stops working the next day; up to 730 days allowed), and remove it from workstations that no longer need it. Anyone who can add a secret to the registration in Entra (Global Administrator, Application/Cloud Application Administrator, and the registration's owners) holds the same power from any machine.

*Current state:* endpoints track branch **HEAD** (no commit pinning, no signed commits/scripts). Release tags + endpoint pinning are on the roadmap to convert this from "trust our repo hygiene" to "endpoints run reviewed releases."

### 7.2 Secrets inventory

| Secret | Where it lives | Protection |
|---|---|---|
| Container SAS tokens (2) | `HKLM\SOFTWARE\PowerDeploy` on every endpoint | Registry ACL: SYSTEM + Administrators only, inheritance blocked. Tokens should be generated **read-only, HTTPS-only, with expiry** — note this is convention; nothing validates a pasted token's scope. |
| `CustomRepoToken` (Git PAT, optional) | Same registry key; also embedded in generated install commands and `.git/config` on endpoints | Same ACL. Prefer a public(ly readable) fork or a fine-grained, read-only PAT. |
| Intune upload client secret (optional, §5.7) | **Admin workstation only:** `%LOCALAPPDATA%\PowerDeploy\GraphUpload\credential.clixml`, per Windows user | DPAPI-encrypted for that Windows account (other accounts and other machines cannot decrypt it); never written to the registry, the repo, packages, logs, or result objects. Lifetime chosen at setup (default 1 day, i.e. 24 hours; maximum 730 days; a manually entered secret's expiry is whatever the operator states), warning at 24 hours or less left (so on most runs with the default), rotated from the setup menu. Right before an API upload (printer and app wizards, bulk printer tools), an expired secret or one with 2 hours or less left gets an offer to sign in and rotate to a new 24-hour secret; declining continues with a secret that has not expired yet, and means no API upload for an expired one. Endpoints never receive it. |
| Both, in transit to endpoints | Inside the generated org registry Intune Remediation scripts and Intune Platform Script, install commands, and the optional legacy org-config `.intunewin` (Base64 of JSON — **encoding, not encryption**) | Intune script bodies are visible to Intune admins; treat accordingly. |

**Known gap (fix in progress):** several scripts currently echo SAS tokens and the PAT into console output and local log files. Log/temp folders are ACL-locked to admins on endpoints, which mitigates but does not excuse this; masking secrets in all log paths is a committed near-term fix. Security reviewers should assume logs may contain secrets until that lands.

Threat model honesty: any **local administrator** on an endpoint can read the SAS tokens by design. The tokens should therefore be scoped as low-value credentials: read-only access to installer files, rotated on schedule via §5.4. A leaked read-only SAS exposes private installer payloads and catalogs — not tenant credentials, not student data, not write access.

### 7.3 Endpoint hardening the tool performs

- `Security_Manager.ps1` runs before **and** after every runner execution: enforces strict ACLs (SYSTEM + Administrators FullControl only, inheritance blocked, SID-based checks that survive localization) on the repo clone, `TEMP`, `Logs`, and `C:\ProgramData\Microsoft\IntuneManagementExtension\Logs` (the latter because Intune's own logs can contain deployment parameters), plus the registry key. Fail-closed: an ACL failure fails the deployment.
- `Configure-Registry.ps1` backs up (reg export) before modifying, verifies after writing, and locks down keys it creates.

### 7.4 Execution posture (what a security review will ask)

- Scripts are **unsigned**; every generated command runs `-ExecutionPolicy Bypass`; the Intune walkthrough sets "Enforce script signature check: No". This is the standard shape for script-based deployment tooling, but it means adopting orgs must allow-list PowerDeploy's behavior patterns in their EDR (PowerShell spawning PowerShell with Bypass, git clones as SYSTEM, runtime downloads of git/winget bootstrappers). SCCOE runs it under CrowdStrike + Defender; the codebase contains coexistence scar tissue (log-append retries, the git-install mutex) and **never touches AV/EDR configuration**.
- Download integrity is currently transport-level only (HTTPS): no hash pinning on payloads, drivers, or bootstrap tools (git-for-windows "latest", `IntuneWinAppUtil.exe`, winget bundles). Checksum fields in the catalogs and pinned bootstrap versions are roadmap items.
- `Invoke-Expression` is used at two seams (Git-Runner's target invocation; `Custom_Script` args) — another reason catalog/repo write access must be treated as code execution (§7.1).

### 7.5 What the tool never does

**Endpoints:** no cloud writes of any kind (no Graph, no Azure management APIs, no storage writes) and no standing credentials beyond the read-only SAS. **Admin workstation, only if the optional upload feature is set up (§5.7):** Microsoft Graph writes to Intune apps (create, upload content, link a category, assign, delete an app it just created when rollback is needed, and delete the printer and Windows apps an administrator marks in a bulk delete sheet), writes to Intune scripts (the org registry Intune Remediation and Intune Platform Script: create, update in place, assign, delete one it created in the same run when rollback is needed, and delete the org registry objects an administrator selects from the deletion list), and - during setup, rotation and removal, by a signed-in administrator - writes to its own app registration (create, permissions, secrets). It never creates groups or categories, never touches the org's storage account (the package goes to the storage URL Intune itself issues), and uses no Azure management APIs. No inbound listeners. No data collection or exfiltration; logs stay on the machine. No student/user data — the tool handles printers and applications only. (The optional upload credential's `Group.Read.All` permission could read group memberships; PowerDeploy only requests a group's `id` and `displayName`.)

---

## 8. Network requirements (egress allow-list)

Endpoints (SYSTEM context) need HTTPS egress to PowerDeploy's fixed hosts below, plus any publisher-specific hosts used by the selected WinGet packages or `URL_Download` entries:

| Destination | Purpose |
|---|---|
| `<StorageAccountName>.blob.core.windows.net` | Catalogs, private payloads, printer drivers (SAS GET) |
| `github.com`, `api.github.com`, `codeload.github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com` | Repo clone/pull; git-for-windows installer (`github.com` release download); WinGet install Method 1 (`aka.ms/getwinget` redirects to the `winget-cli` release file on `github.com`); WinGet install Method 2, the third-party `winget-install` script, which looks up the WinGet release on `api.github.com` (directly as SYSTEM; through `Repair-WinGetPackageManager` as a local admin) |
| `gitforwindows.org` | Latest Git for Windows version (`latest-tag.txt`), read before Git is installed |
| `aka.ms`, `*.delivery.mp.microsoft.com`, `cdn.winget.microsoft.com`, `storeedgefd.dsx.mp.microsoft.com` | WinGet bootstrap and package sources (incl. msstore) |
| `www.powershellgallery.com`, `onegetcdn.azureedge.net` | WinGet-install fallback module, NuGet provider |
| Hosts in selected WinGet packages' `InstallerUrl` values | The applications' actual installers; these vary by package and publisher |
| Vendor URLs named in `URL_Download` catalog entries | Direct-download apps (e.g. Adobe CDNs) |
| `www.microsoft.com`, `officecdn.microsoft.com` | Office Deployment Tool recipe |
| `download.microsoft.com` | Office Deployment Tool executable (link scraped from `www.microsoft.com`); target of the VCLibs `aka.ms` redirect during WinGet bootstrap |

The **admin workstation** running Setup.ps1 needs `<StorageAccountName>.blob.core.windows.net` (catalogs) plus `github.com`/`raw.githubusercontent.com` (`git fetch`/`git pull` of its own clone, and the `IntuneWinAppUtil.exe` download), and the WinGet source hosts above for the app wizard's optional `winget search` and its `winget show` description lookup (run for WinGet apps with no `AppDescription`, in both guided and automatic mode). If the optional Intune upload (§5.7) is used, the admin workstation also needs `login.microsoftonline.com` (tokens and the admin sign-in, plus the hosts Microsoft's sign-in page loads), `graph.microsoft.com`, the storage host Intune issues for each upload (normally `*.blob.core.windows.net`, Microsoft's content storage - not the org's storage account), and `www.powershellgallery.com` once, to install `Microsoft.Graph.Authentication`. The printer-migration tools in `Other_Tools` (§3) reach no internet host; when given `-ComputerName` they read the print server over RPC to its print spooler (TCP 135, then a dynamic port) and SMB (TCP 445: its `print$` share for driver packages, or its `C$` share for a driver with no package there). WinRM is not used.

School district content filters commonly block several of these for machine (non-user) traffic — verify before pilot.

---

## 9. Design rationale (the "why", condensed)

| Decision | Why |
|---|---|
| Pull scripts from git at install time; `.intunewin` is a constant bootstrapper | Instant fixes without repackaging; versioned, auditable delivery; Intune stops being a black box |
| Endpoint does all work; no server, no cloud compute | Replacing a print server with another server recreates the liability; failure domain = one machine |
| Azure Blob + SAS for payloads | Works under SYSTEM with zero auth dependencies; read-only, expiring, rotatable; storage costs pennies. (Entra-auth downloader exists as the designed successor, not yet production-ready) |
| Org config in ACL-locked HKLM registry | Deliverable through Intune remediations; separates public engine code from org identity; readable under SYSTEM |
| Verification by re-detection, never exit codes | Installer exit codes lie; "is the desired state true" is the only honest verdict; makes everything idempotent and Intune-retry-safe |
| Base64-JSON parameters through Git-Runner | Survives Intune's command-line quoting intact |
| Guided portal walkthrough by default; Graph publishing opt-in and admin-workstation-only | Guided mode needs no tenant credential. Automatic mode trades one well-scoped, short-lived, workstation-bound credential for removing manual transcription under Multi-Admin Approval; endpoints are identical in both modes |
| Four deploy modes with separate ProgramData directories | Test and production coexist safely on the same machine |
| One catalog drives tech-local installs, Intune installs, and the setup wizards | Single source of truth; no drift between what techs and Intune can deploy |
| Installs that need the org registry values wait for them (Git-Runner exits 1618 = Intune Retry) instead of relying on install order | No Intune feature guarantees the values are written first: ESP does not track scripts, and one shared dependency for every app exceeds the dependency-graph limit |
| `-RequireOrgKeys` takes `'Printers'` / `'Applications'`, not a boolean | The two areas need different values (each its own SAS key and JSON path). A boolean would either wait for every value - so a printer-only or app-only organization would wait forever for values it never sets - or make Git-Runner guess the area from the script path. Setup already knows what it is packaging, so it names the set |

---

## 10. Known limitations and active debt (honest list)

For adopters and contributors — these are known, acknowledged, and sequenced on the roadmap; none are hidden:

1. **No non-interactive mode.** Setup.ps1 is entirely prompt-driven; there is no parameterized/headless command surface yet. Any UI or automation must wait for (or build) that layer — it is the current top architecture priority.
2. **No JSON schema validation.** Catalog errors surface at install time on endpoints, not at authoring time. (JSON Schema files + a validator are the companion priority.)
3. **Secrets appear in local logs** (§7.2). Masking is a committed fix.
4. **Endpoints track branch HEAD** — no release tags/pinning/rollback yet (§7.1).
5. **Shared code is copy-pasted.** `Write-Log` exists in ~29 near-identical copies and the path validator (`Test-PathSyntaxValidity`) in ~19; fixes must be applied N times. A common module is the planned refactor.
6. **Public catalog shadows private entries by name** (§4.2) — a lookup-order behavior adopters must know.
7. **Prerequisites resolve one level deep** — not recursively.
8. **Wizard rough edges** pending fixes: the config wizards (`OrganizationRegistryEntries--InTune-Setup` and `--Local-Setup`) cover 4 of 7 registry values (§4.1).
9. **`SearchAndDestroy_TEMPLATE.json` has no consumer** — it documents an intended bulk-uninstall feature, not a shipped one.
10. **Automated tests cover only the Intune upload feature, the bulk tools, the org registry Intune scripts, the ESP keep-awake Intune setup and Git-Runner's Git install step.** `Tests\IntuneGraphUpload.Tests.ps1`, `Tests\PrinterIntuneBulk.Tests.ps1`, `Tests\PrinterDriverHelpers.Tests.ps1`, `Tests\OrgRegistryPlatformScript.Tests.ps1`, `Tests\IntuneOrgRegistryScripts.Tests.ps1`, `Tests\IntuneEspKeepAwakeScript.Tests.ps1` and `Tests\GitRunnerGitInstall.Tests.ps1` are offline suites (mock tenant or stand-ins, both PowerShell engines); everything else relies on `Tests\General_Tester.ps1`, a manual, machine-mutating smoke menu.
11. **Central observability does not exist by design** — results are per-endpoint exit codes and logs. Multi-endpoint health questions currently mean harvesting logs.
12. **The Intune app wizard cannot package `Custom_Script` entries** (in the public catalog: the Office recipes, Dell Command Update, .NET 3.5). They install locally through Setup.ps1, but their Intune install/uninstall commands and detection script must be set up by hand.
13. **Windows-only, public Azure cloud only** (blob endpoint suffix is hardcoded), GitHub-hosted repos assumed by mode detection.
14. **Installing from exported print-server output is unverified.** Export and JSON conversion have been run against real queues and drivers; installing a printer from an exported zip has not. Drivers that depend on a separate vendor core package may be incomplete. Merging is by hand: every `PrinterName` and `PresetDriver` must stay unique (the installer refuses a duplicate printer name, and a duplicate driver code hands it more than one driver entry). Setup's export option builds a merged copy and checks it for these, but the upload to blob storage is by hand.
15. **Intune upload limits:** Win32 app and Intune script work use Graph **beta** endpoints, which Microsoft can change; rotation, removal and the org registry scripts upload are not yet live-tested; assignment settings beyond intent/target (schedules, notifications, filters, exclusions) are left at Intune's defaults, except that new org registry Intune Remediation assignments run hourly.
16. **The org registry values' ordering during Autopilot is not yet Autopilot-tested.** The Intune Platform Script (§2, §5.4) is the primary mechanism: it writes the values before Win32 apps run, but in the Autopilot device phase only on devices in a device group it is assigned to, and ESP does not enforce the order. The org-keys wait (§2, §4.5) is the bounded backstop. It covers Intune's retry window only (three retries, five minutes apart); values that arrive later leave the app Failed until Intune's next re-evaluation. It protects only packages built after it was added (2026-10); older `.intunewin` packages install without the check. The app rule resolves prerequisites one level deep (item 7), and a prerequisite missing from the public catalog counts as needing the values.

---

## 11. Glossary

| Term | Meaning here |
|---|---|
| **Runner / Git-Runner** | The bootstrap script that turns any one-script delivery channel into full repo execution on an endpoint (§2) |
| **Catalog** | The JSON manifests describing deployable assets: public (in-repo) and private (org blob) app catalogs; the printer catalog |
| **Working directory** | `C:\ProgramData\PowerDeploy--<MODE>` — the per-mode root for the repo clone, TEMP, and Logs on a machine |
| **Deploy mode** | Which repo+branch a deployed asset pulls from: PUBLIC-DEVELOPMENT / PUBLIC-TESTING / PRIVATE-DEVELOPMENT / PRODUCTION |
| **SAS token** | Azure "shared access signature" — an expiring, scoped access string appended to a blob URL; PowerDeploy uses read-only container SAS tokens |
| **`.intunewin` / Win32 app** | Intune's packaged-app format; in PowerDeploy every package contains only Git-Runner — the plain template for apps/printers, a parameter-stamped copy for the optional org-config package (§5.4) |
| **Proactive Remediation** | Intune's detect-script/remediate-script pair mechanism (now called Intune Remediation); PowerDeploy uses it to keep the org's registry config current and to rotate it |
| **Intune Platform Script** | An Intune PowerShell script (Devices > Scripts and remediations > Platform scripts); PowerDeploy's org registry one writes the registry config before Win32 apps install, including during Autopilot (§5.4) |
| **Detection script** | Exit-code-contract script (0 = present) used by Intune and by PowerDeploy's own verification |
| **Azure App Registration** | The Entra ID application identity (`PowerDeploy Intune Upload`) the optional uploader signs in as; its tenant instance is a service principal ("enterprise application") |
| **MAA** | Intune Multi-Admin Approval: holds protected changes until a second administrator approves them |
| **Org fork** | An organization's fork of this repository — its change-controlled deployment surface (`CustomRepoURL`) |

---

*PowerDeploy is developed by the Santa Cruz County Office of Education and licensed under Apache 2.0 (see `LICENSE.md` and `NOTICE.md`).*
