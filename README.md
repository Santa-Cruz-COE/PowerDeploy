<img width="1231" height="265" alt="image" src="https://github.com/user-attachments/assets/433557c1-8995-4e46-87c0-0ff699926e51" />



# PowerDeploy

Powerdeploy is an infrastructure framework for core functionalities of your Windows environment.

Key beneficial features include:

- Replace your print server with a reliable, secure, ultralow cost "serverless" solution

- Speed up your app deployments on endpoints

- Increase the reliability of your app deployments

- Increase the available pool of Windows Store apps from 65% to 99.99%

- Flexibility to Install any script or app of any size remotely

- Increase the flexibility and speed of app setup and management

- Use your own app/script/storage hosting solution (local or cloud) rather than relying on Microsoft's black box unreliable crap 

All of these items are measurable and will be benchmarked and presented here thereafter. 

PowerDeploy is intended for use with InTune, but is designed to be flexible with other remote management systems. 

With PowerDeploy in place, your InTune environment can become to a reliable asset.

---

> **Note:** The rest of this README was drafted with AI. It aims to describe the project accurately, but is archaic and messy. Treat it as an evolving overview rather than exhaustive reference documentation.

**PowerDeploy is a PowerShell framework for packaging, deploying, and managing applications and network printers across cloud-managed Windows fleets (Entra ID + Intune).**

It turns *"I need to deploy this app / this printer"* into a finished, reliable Intune package in minutes — and keeps your entire catalog of deployable assets in version-controlled configuration you actually own, instead of scattered across dozens of hand-built, hard-to-update Intune entries.

Two ideas make that work:

- **A catalog, not a pile of one-off packages.** Every app and printer is a single entry in a JSON manifest. Add an entry and a guided wizard builds the Intune Win32 package, the install/uninstall commands, and the detection script for you — after letting you test the install on a real machine first — and can optionally create the app in Intune for you as well ([Publishing to Intune automatically](#publishing-to-intune-automatically-optional)). (Printers and WinGet, MSI, EXE, and URL-download apps are supported by the wizard today; `Custom_Script` apps can be installed locally but not yet packaged — see [Packaging and managing your assets](#packaging-and-managing-your-assets).)
- **Payloads are pulled at run time, not shipped through Intune.** Intune carries only a small runner. The actual installers come from WinGet or your Azure Blob Storage, and the deployment scripts come from Git, at the moment the endpoint runs. That removes Intune's package-size ceiling, and changing how something deploys means editing a script or one line of JSON — never re-wrapping and re-uploading an app.

It runs **both with and without the Company Portal**: the same definition is available as an assigned / self-service app in Intune *and* runnable on demand by a technician directly on the device.

Built for teams that have gone cloud-first and hit the walls — apps that fail to install at scale, printers that Microsoft's own cloud service can't actually deploy, and a packaging cycle measured in hours per change.

---

## Table of contents

- [The problem it solves](#the-problem-it-solves)
- [Printing: solving what Universal Print can't](#printing-solving-what-universal-print-cant)
  - [Printer manifest format](#printer-manifest-format)
- [Packaging and managing your assets](#packaging-and-managing-your-assets)
  - [Publishing to Intune automatically (optional)](#publishing-to-intune-automatically-optional)
  - [Bulk tools (optional)](#bulk-tools-optional)
- [What you can do with it](#what-you-can-do-with-it)
- [How it works (under the hood)](#how-it-works-under-the-hood)
  - [The runner pattern](#the-runner-pattern)
  - [End-to-end flow](#end-to-end-flow)
  - [Where things live: scripts vs. payloads vs. config](#where-things-live-scripts-vs-payloads-vs-config)
- [With and without the Company Portal](#with-and-without-the-company-portal)
- [Components](#components)
  - [Migrating from a print server](#migrating-from-a-print-server)
- [Repository layout](#repository-layout)
- [Configuration model](#configuration-model)
- [Deployment modes (public vs. private fork)](#deployment-modes-public-vs-private-fork)
- [Logging](#logging)
- [Security](#security)
- [Getting started](#getting-started)
- [License](#license)
- [Support](#support)

---

## The problem it solves

Native Intune is a capable MDM, but several day-to-day deployment tasks are slow, unreliable, or awkward. PowerDeploy was built to address the specific pain points an IT team actually hits:

| Pain point | What PowerDeploy does instead |
|---|---|
| **Win32 app packaging is slow to iterate.** Every script change means re-wrapping, re-uploading, and waiting on sync cycles. | Endpoints pull scripts live from Git. Fix a script, commit, and the next run uses it — no re-upload of the Intune app. |
| **Large/complex installers fail often** through native delivery. | Only a small runner is delivered through Intune. The actual payload comes from WinGet, Azure Blob Storage, or a direct URL at run time. |
| **The Intune Store catalog is limited and often outdated.** | Full real-time access to the WinGet catalog, with handling for the quirks of running WinGet in SYSTEM context. |
| **Update management is clunky.** | WinGet apps can be kept current via [Winget-AutoUpdate](https://github.com/Romanitho/Winget-AutoUpdate); custom apps update by editing the JSON/Blob source, not the Intune entry. |
| **Logging is scattered and vague.** | PowerDeploy's deployment scripts write structured, timestamped, severity-tagged logs to a predictable location under `C:\ProgramData`. |
| **No way to trigger a deployment on demand.** | Scripts live locally on the endpoint and can be launched immediately for testing or urgent installs — no waiting on a sync cycle. |
| **Finding uninstall strings is a treasure hunt.** | A multi-method uninstaller resolves removal automatically (WinGet, MSI, registry, CIM/WMI, AppX). |

---

## Printing: solving what Universal Print can't

Moving to a cloud-based user directory (Entra ID) and device management (Intune) is mainstream now and generally works well. **Printers are where that path tends to break down.** Microsoft's cloud answer is **Universal Print**, and if you've evaluated it for a real environment, you've likely run into the same walls we did:

- **Hardware support is the exception, not the rule.** Universal Print requires printers with native support. In our fleet of ~150 printers — most of them modern and recently in production — only about **10% qualify**. We buy primarily HP, and exactly **one** of our printers supports it natively. Going all-in on UP would mean buying from a narrow approved list and replacing hardware that works perfectly well.
- **The workaround defeats the purpose.** Microsoft's bridge for making non-UP printers work requires an **on-premises connector server** — reintroducing the very on-prem print infrastructure that going cloud was supposed to eliminate, and it doesn't work well even then.
- **It asks you to weaken your security posture.** Registering printers requires loosening settings many organizations (us included) are unwilling to loosen.
- **Deployment is unreliable and hard to troubleshoot**, even where the hardware is supported.

The net result in our environment: **a 0% success rate deploying printers through Universal Print** — not for lack of trying, but because the trade-offs simply don't hold up.

**PowerDeploy replaces the print server, not the printers.** It deploys directly to standard IP printers with no on-prem server, no hardware allow-list, and no change to your security posture:

- Driver packs live as **version-managed files in your Azure Blob Storage** — a centrally managed driver library, not drivers embedded in dozens of packages.
- Each printer is **one entry** in a `PrinterData.json` manifest: name, IP/port, and which driver to use.
- At deploy time the endpoint pulls the right driver pack, stages it with `pnputil`, and creates the port and print queue — in SYSTEM context, fully unattended.
- Define a printer once and it's deployable everywhere: available through the **Company Portal** for assigned devices *and* installable **on demand** by a technician.

The result is the cloud printer management Universal Print promised — that actually works with the printers you already own.

### Printer manifest format

`PrinterData.json` has two lists. The recommended format gives each printer a `PresetDriver` that links to one entry in `drivers`, so many printers can share one driver definition. Alternatively, a printer can define `DriverName`, `INFFile`, and `DriverZip` directly in its own entry. (Example based on [`Templates/PrinterData_TEMPLATE.json`](Templates/PrinterData_TEMPLATE.json).)

```json
{
  "printers": [
    {
      "PrinterName": "Example-HP-Printer",
      "PortName": "010.009.028.106",
      "PrinterIP": "10.9.28.106",
      "PresetDriver": "HP_UPD_PCL6_WIN_X64"
    }
  ],
  "drivers": [
    {
      "PresetDriver": "HP_UPD_PCL6_WIN_X64",
      "DriverName": "HP Universal Printing PCL 6",
      "INFFile": "hpcu345u.inf",
      "DriverZip": "printers/Drivers/HP/HP_Universal_Printing_PCL_6/upd-pcl6-x64-7.9.0.26347.zip"
    }
  ]
}
```

- **`printers[]`** — always includes `PrinterName`, `PortName`, and `PrinterIP`. Use either a `PresetDriver` link or inline `DriverName`, `INFFile`, and `DriverZip` values.
- **`drivers[]`** — shared driver definitions used by `PresetDriver`. Each contains `PresetDriver`, `DriverName` (must match the driver name declared inside the INF), `INFFile` (the bare file name, not a path), and `DriverZip` (the blob path of the driver zip, starting with the container name).
- **Optional printer fields** — `Department`, `Asset`, `Location`, `Model`, and `Verified` are used only to fill in the suggested Intune app name and description. The installer ignores them.
- **The INF doesn't have to sit at the root of the zip.** If it isn't there, the installer searches the zip's subfolders for it, and if it finds more than one copy it picks the one that matches the computer's architecture.

---

## Packaging and managing your assets

Most of the recurring cost of fleet deployment isn't the install itself — it's the **packaging** and the **ongoing upkeep**. PowerDeploy is built to make both cheap, and that's the core of what it offers.

**Packaging is a guided, minutes-long task.** Run [`Setup.ps1`](Setup.ps1), pick (or define) an app or printer, and the wizard:

- optionally **test-installs it on the local machine first**, so you validate the configuration before you ship it;
- builds the **`.intunewin` package** (wrapping the runner) for you — no manual `IntuneWinAppUtil` runs;
- generates the **install command, uninstall command, and detection script**, with parameters Base64-encoded for clean Intune compatibility — no hand-writing detection logic or guessing silent-install switches;
- then either prints exactly what to paste into each field of the Intune Win32 app form (**guided manual setup**), or creates the app in Intune for you (**automatic setup via the API**, optional — see below).

> **Which apps the wizard can package today:** the app wizard (`WindowsApp--InTune-Setup`) supports the `WinGet`, `MSI-Private-AzureBlob`, `EXE-Private-AzureBlob`, and `URL_Download` install methods. Apps that use `Custom_Script` (for example Microsoft Office and Dell Command Update) can be installed locally with `WindowsApp--Install-Local`, but the wizard can't package them yet — it builds the `.intunewin`, then stops with an "Unknown Install Method" error before generating the install commands and detection script. In guided mode the Intune app is created by hand in the Intune portal, using the files and text the wizard produces; in automatic mode Setup creates it.

**Management is editing a catalog, not maintaining packages.** Your deployable assets live in JSON manifests — a shared public catalog in this repo and your organization's private catalog in Azure Blob:

- **Add or change an app/printer** → edit one JSON entry. The Intune app entry never has to be rebuilt.
- **Change how an installer behaves** → edit a script and commit. Endpoints pick it up on their next run.
- **Ship a new payload** (updated MSI, newer driver pack) → replace the file in Azure Blob. Nothing in Intune changes.
- **Reuse across the fleet** → define an asset once and deploy it everywhere, via Company Portal or on demand.

This is the difference between maintaining *dozens of brittle, individually-built Intune packages* and maintaining *one catalog behind a runner that always pulls the current version.*

### Publishing to Intune automatically (optional)

Instead of copying the wizard's output into the Intune portal by hand, Setup can create the Win32 app for you through Microsoft Graph: upload the package, set the description, notes, category and detection script, assign it, and then read everything back to confirm Intune stored exactly what was sent. It is **opt-in and runs on an admin workstation only** — managed computers are not involved and never receive the credential. Without it, the guided walkthrough works exactly as before.

**One-time setup** — run `Setup.ps1` → `InTuneAPI--Setup-and-Manage`:

| Option | Use it to |
|---|---|
| 1 - Azure App Registration - Setup/Config | **Automatic:** sign in as an administrator; Setup creates an app registration named `PowerDeploy Intune Upload` (or uses an existing one with that exact name, after showing who can act as it and what it may already do; see *Existing registration* below), grants it three Microsoft Graph application permissions (`DeviceManagementApps.ReadWrite.All` for Intune apps, `DeviceManagementScripts.ReadWrite.All` for Intune platform scripts and remediations, `Group.Read.All`), and creates, tests and saves a secret for this PC. A registration set up before the scripts permission was added stops uploading with a "missing permission" error until you run this Automatic option again; it grants only what is missing. **Manual:** enter the tenant ID, client ID and secret of an existing registration; it is saved only if it passes the test. |
| 2 - Azure App Registration - Test config | Check the saved credential works (read-only): token, permissions, and one small read each of Intune apps and Intune scripts, reported separately. |
| 3 - Azure App Registration - Rotate local PC secret | Replace this PC's secret (admin sign-in required). The new secret is tested before the old one is revoked; if the new one fails, the old one stays saved and working. The old one is deleted from Entra by its recorded Secret ID; if none is recorded, Setup says it assumes a hand-entered (Manual) secret and leaves it for you to delete. |
| 4 - Azure App Registration - Remove local PC secret | Delete this PC's saved secret, optionally revoking it in Entra (admin sign-in required for revoking; if revoking fails, the file is kept so you still know which secret to revoke). |
| 5 - MAA Exclusions - Setup/Config manually | Show the portal steps for Multi-Admin Approval (below). |

- **Who can run setup:** granting Microsoft Graph application permissions needs **Privileged Role Administrator** or **Global Administrator**. If you don't hold those, have someone who does create the registration and use the *Manual* choice.
- **Existing registration:** Automatic setup finds an existing registration by its name, so before using it Setup reads (and changes nothing) who can sign in to it, its owners, its secrets, certificates and federated credentials, and any permissions beyond the three above. If nothing stands out, one "Go ahead?" question follows. Otherwise Setup lists the reasons, including anything that could not be checked, and offers three choices: **1** - go back without changing anything (default), **2** - create a new app registration and leave the existing one alone, **3** - use the existing one. After choice 2, write down the ID Setup shows for the new registration: both have the same name, so the next Automatic setup lists both and asks which one to use.
- **Admin sign-in prerequisite:** Automatic setup, rotation, and removal-with-revocation each open a temporary administrator sign-in, which needs the `Microsoft.Graph.Authentication` module (uploads themselves don't). If it is missing, Setup offers to install it for your Windows account from the PowerShell Gallery; or install it yourself with `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser`. The Microsoft sign-in screen names *Microsoft Graph Command Line Tools* (Microsoft's app for Graph PowerShell); leave **Consent on behalf of your organization** unchecked.
- **Where the secret lives:** `%LOCALAPPDATA%\PowerDeploy\GraphUpload\credential.clixml`, encrypted with Windows DPAPI for your Windows account only. Lifetime is chosen at setup (default 1 day, i.e. 24 hours; up to 730 days). The short default limits how long a copied secret could be used, because it can change Intune apps and scripts on every device. Setup warns when 24 hours or less are left, and right before an API upload, if the secret has expired or has 2 hours or less left, it offers to sign in and create a new 24-hour secret. The old one is deleted from Entra by its recorded Secret ID (always recorded for secrets Setup created; Manual entry asks for it). If none is recorded, Setup says it assumes the secret was entered by hand through the Manual option, does not delete it, and leaves it for you to delete in Entra once no other PC uses it. Saying no to a secret that has not expired yet continues the upload with it; an expired secret means no API upload until it is replaced. Automatic setup gives each admin PC its own secret; with Manual entry, avoid sharing one secret between PCs.
- **Multi-Admin Approval (MAA):** if your tenant requires a second admin to approve app changes, add `PowerDeploy Intune Upload` to the **Exclusions** of the MAA *apps* access policy (Intune → Tenant administration → Multi Admin Approval → Access policies; `InTuneAPI--Setup-and-Manage` > *MAA Exclusions - Setup/Config manually* prints the exact steps). Scripts are protected by a separate access policy: add the same registration to the Exclusions of the policy for the **Scripts** profile type as well (the org registry scripts upload needs it). Each exclusion change needs approval by a second admin. Whether the Scripts policy also covers remediations is not yet confirmed. The exclusions cover only uploads made by that app registration; changes made in the portal still need approval. They survive secret rotation.

**Publishing** — in `Printer--InTune-Setup` or `WindowsApp--InTune-Setup`, choose **2 - Automatic setup via the API** when asked:

1. Enter **Required** and then **Available** targets, separated by `;` — exact group names (letter case doesn't matter) or group object IDs, or `/AllDevices` / `/AllUsers` for Intune's built-in targets (e.g. `/AllDevices; Techs`). Leave both blank for no assignments. A typo is reported and you can re-enter the lists.
2. Setup runs a **dry run** (nothing is created) and shows a review: name, publisher, version, description, notes, category, assignments, duplicate app names, and the secret's expiry.
3. Confirm. If the printer or app is already in Intune in the same deployment mode, Setup first shows its current assignments next to the new ones and lists what replacing changes. Exclusions, assignment filters and assignment settings are not carried over to the new app: losing an exclusion or a filter, or current assignments that cannot be read, needs its own yes (default No) before the replace question, and answering No creates nothing. Any other app with the same name also needs a separate yes. Setup then uploads, waits for Intune to publish, assigns, and verifies. On success it shows the new app's ID and portal link.
4. If anything fails, Setup deletes the half-created app; if it can't, it shows the leftover app's ID so you can remove it. Either way you continue with the guided walkthrough — Setup never exits on a failure.

**What goes where:** the **Description** (shown to users in the Company Portal) is, for printers, `Department`, `Location`, `Model`, `Asset` and `PrinterIP` (`N/A` for any that are blank); for apps, the catalog's `AppDescription`, or — for WinGet apps without one — the description from `winget show` (Microsoft Store first, then the WinGet community source), else `N/A`. Printers also get the standard icon [`Templates/Printer-Icon.png`](Templates/Printer-Icon.png) (replace that file to use your own); apps can name one with `IconFile` (a PNG/JPEG/SVG in the repo) or `IconUrl` (an `https` link, downloaded at publish time). An SVG is converted to a PNG at publish time with the bundled [resvg](https://github.com/linebender/resvg) (`Other_Tools/resvg/resvg.exe`, pinned by SHA256); it is not code-signed, so an AppLocker/WDAC policy may block it, and Setup then warns and publishes without an icon. The Company Portal **information and privacy links** come from the catalog's `InformationUrl` / `PrivacyUrl`, or — for WinGet apps — from `winget show` (`Homepage`, else `Publisher Url`; `Privacy Url`). Icons and links are set in a separate best-effort step, so a problem with them is a warning, never a failed upload. The **Publisher** is the catalog's `Publisher`, else (WinGet apps) the publisher `winget show` reports, else `PowerDeploy`. The **Version** is the catalog's `PackagedVersion` or `Version`, else the PowerDeploy source commit (printers always use the commit) — never WinGet's version number, since WinGet installs the latest release on each device. The **Notes** (admin-only) hold the technical block: target and source repo/branch, source commit, `Verified`, install method, versions and prerequisites for apps, and a `Created:` timestamp. Repository URLs are shown without any embedded credentials.

**Org registry scripts** — `OrganizationRegistryEntries--InTune-Setup` builds the two Intune objects that write the organization registry values (`HKLM\SOFTWARE\PowerDeploy`) on devices:

- the **Intune Remediation** `POWERDEPLOY ORG REGISTRY: Remediation`. It runs every hour and keeps the values current (SAS key rotation, drift).
- the **Intune Platform Script** `POWERDEPLOY ORG REGISTRY: Platform Script`. It is self-contained (no Git, no network on the device), and Intune runs it before Win32 apps. Assign it to device groups (or /AllDevices) whenever any app or printer that needs the values is assigned to device groups: during Autopilot, device groups run it in the device setup phase, before those installs. User groups run it only after the user signs in, in the account setup phase, so device-assigned installs that need the values fail (they wait through Intune's retries, then stay Failed until Intune re-evaluates them), and if one of them blocks device setup, Autopilot fails. User groups are safe only when every app and printer that needs the values is also assigned to user groups. Printers always need the values; apps need them when they come from the private catalog or Azure Blob, or have a prerequisite that does.

Other deploy modes add ` [MODE: <mode>] [VER: <commit>]` to the names. Choose both or either one, then **Guided manual steps** or **Automatic via API** (offered when this PC has a client secret). Automatic via API:

1. Reads every `POWERDEPLOY ORG REGISTRY:` object in Intune (names and assignments, never script content) and finds the one for this deploy mode, whatever its `[VER: ...]`. If there is none, it creates one; if there is one, it updates it in place; if there are several, you pick the one to update.
2. Asks for one set of groups for both objects (same rules as above). When every object is an update and they all have the same assignments, Enter keeps them.
3. Warns, and asks before continuing, when another org registry object (any deploy mode, either type) is already assigned to one of those groups.
4. Shows a review. After you confirm, it writes, assigns (new Intune Remediation assignments run hourly) and reads everything back, comparing the script content by SHA256. Each object's ID is shown with its Intune admin center link.
5. If anything fails, it deletes only an object it created in that run, says exactly what was and wasn't changed, and offers the guided steps.
6. After a successful upload it lists every org registry object in Intune (all deploy modes), numbered, so old copies can be deleted. The objects just uploaded can't be selected. Each deleted object's name, ID and assignments are written to the Setup log first.

The same list is the first question's **View and delete existing registry scripts in Intune** choice. Objects created by hand before this version are only recognized once they are renamed to the PowerDeploy name.

**ESP keep-awake** — `EspKeepAwake--InTune-Setup` builds the **Intune Platform Script** `POWERDEPLOY ESP KEEP-AWAKE: Platform Script` (other deploy modes add ` [MODE: <mode>] [VER: <commit>]`). During the Autopilot Enrollment Status Page, account setup follows the device's normal power plan: once the display turns off and a Modern Standby device goes to sleep, the network drops and app installs stall or fail. The script keeps the device awake until account setup is over, then puts everything back. It is self-contained (no Git, no network, no secrets) and generated from [`Templates/EspKeepAwake-PlatformScript_TEMPLATE.ps1`](Templates/EspKeepAwake-PlatformScript_TEMPLATE.ps1). On a device it:

- changes nothing (exit 0) unless the device is in Autopilot setup: no ESP enrollment record, account setup already finished for a user, or the account setup page skipped all mean nothing is touched. A device that is already kept awake is left as it is, so a second copy of the script is harmless.
- copies the active power plan to a temporary plan, "PowerDeploy ESP Keep-Awake", and sets display off, display off while locked, sleep and hibernate to **never**, on AC and on battery. The lid close action and the critical battery action are not touched.
- registers the scheduled task `\PowerDeploy\ESP Keep-Awake Restore` (SYSTEM, at startup and every 10 minutes). It restores the original power plan and removes itself, the temporary plan and its work folder (`C:\Program Files\PowerDeploy-EspKeepAwake`, locked to SYSTEM and Administrators and holding only the restore script and `state.json`; the folder is removed only after the task is confirmed gone) when account setup finishes, 8 hours after the first real user signs in (OOBE's temporary account doesn't count), or 30 days after it was applied (for pre-provisioned devices waiting to be handed out). If the temporary plan is no longer the active plan, the active plan is left alone and keep-awake is cleaned up. Windows records account setup as finished also when it failed and the setup screen offers Try again, so the task then checks the setup screen's own result: after a failure keep-awake stays on, so Try again runs with the device awake (also when a technician comes back the next day), until account setup succeeds, at most 3 days after the latest failure (every new failure on the setup screen starts the 3 days again, also when the screen shows the same failure again); the 8-hour limit after sign-in does not end it, the 30-day limit and a changed power plan still do. While it is held the device does not sleep, on battery either. If that result cannot be read within 30 seconds, the task restores as before.
- logs to PowerDeploy's own log folder, `<working directory>\Logs\Config_Logs` (for example `C:\ProgramData\PowerDeploy--PRODUCTION\Logs\Config_Logs`), like the other PowerDeploy endpoint scripts: one `PowerDeploy-EspKeepAwake_PlatformScript._Log_<yyyyMMdd_HHmmss>.log` per run of the script, and one `PowerDeploy-EspKeepAwake_Restore._Log_<yyyyMMdd>.log` per day for the restore task. A log that cannot be written never stops the script. The log also shows whether an Intune or Group Policy power policy controls display off, display off while locked, sleep or hibernate (such a policy overrides the temporary plan's settings without switching plans), and whether the device went to sleep while keep-awake was active, read from the System log, with one summary line when keep-awake ends. These checks only read and log; they never change what keep-awake does.

An administrator can run the generated script by hand from an elevated Windows PowerShell: `-Remove` restores the original plan and cleans up now; `-Force` applies it outside Autopilot setup, for testing.

In Intune it is an Intune Platform Script with **Run this script using the logged on credentials: No** (runs as SYSTEM), **Enforce script signature check: No** and **Run script in 64-bit PowerShell host: Yes**, assigned to device groups or user groups (or All devices / All users). Device groups run it in the device setup phase, so the device is already kept awake when account setup starts; user groups run it when the user signs in, early in account setup, which is normally well before the device would go to sleep. Either way it runs as SYSTEM. One copy per device is enough, and a second run (another user, another copy) is harmless. Choose **Guided manual steps** or **Automatic via API**; the API path works like the org registry one above for a single object: it finds the copy for this deploy mode by name and updates it in place (or creates one, or lets you pick when there are several), asks for groups (Enter keeps the current assignments of a copy being updated), warns when another ESP keep-awake copy is already assigned to one of those groups, shows a review, writes, assigns and reads everything back (SHA256 of the content), deletes only a copy it created in that run if anything fails, and then shows an optional cleanup step that lists every ESP keep-awake copy in Intune so old ones can be deleted (the copy just uploaded cannot be selected). The first question's **View and delete existing ESP keep-awake Intune Platform Scripts** shows the same list. Deleting the script in Intune changes nothing on devices: a device that is still kept awake restores itself on its own.

### Bulk tools (optional)

With the upload credential set up, three Setup entries handle many printers or apps at once through a CSV you edit (usually in Excel). Nothing changes in Intune until you confirm a summary.

**`Printer--InTune-BulkCreate`** — publish printers from `PrinterData.json`:

1. Pick the deployment mode.
2. Choose how to start: **1** - a fresh spreadsheet export from `PrinterData.json` in Azure Blob (normal), **2** - the same from a `PrinterData.json` file on this PC, or **3** - a pre-existing sheet, to resume an earlier run. Option 3 lists your recent runs (a run's `results.csv` has only its unfinished printers ticked) and still downloads the current `PrinterData.json`, because the sheet holds only your choices while printer details always come from the JSON. If the download fails, Setup offers a local file instead.
3. For a fresh export, optionally enter default Required/Available groups to pre-fill every row (leave both blank to skip), and choose whether every printer starts ticked or none do (easier for picking a few). The sheet shows every `PrinterData.json` field (department, location, model, asset, IP, port, driver, verified, and any others) for reference. Printer details always come from the JSON itself, and the summary warns if any of those cells were edited.
4. Edit `draft.csv`. It opens in your spreadsheet program. **If this PC has none** (common on admin VMs without Office), Setup offers to install **LibreOffice** (free and open source, about 360 MB; only after you answer yes) from the public app catalog, like any other PowerDeploy app, and opens the sheet in Calc with no import dialog and every column kept as text. When saving, choose **Use Text CSV Format!**. If you decline, a basic built-in editor window is used instead, and Notepad as a last resort. Set `Include` to `N` (or delete the row) for printers you don't want, and adjust `RequiredGroups` / `AvailableGroups` (`;`-separated, same rules as the wizard). Other columns are for reference; don't change `PrinterName`. Printers that would fail to install start at `Include = N` with the reason in `Problem`.
5. Save the sheet and press Enter (in the built-in editor: **Save and continue**). Setup checks every group and every row, and lists **all** problems at once for you to fix; the built-in editor shows them above the grid when it reopens. It also finds printers that already exist in Intune **in the same deployment mode**; apps in other modes are never touched.
6. For existing printers choose **Override all**, **Skip all**, or **Decide each**. Override creates the new app first and only then backs up and deletes the old one, so the printer is never missing from Intune. The old app's install history is lost. The current assignments of the old app are read first: if it has an exclusion or an assignment filter, or its assignments cannot be read, that printer is reported as `Failed`, nothing is created for it and the old app stays. Change the assignments in Intune, or replace that printer with `Printer--InTune-Setup`, which shows the loss and asks.
7. Type `yes` at the summary. Each printer is created with the same package, commands, description and notes as `Printer--InTune-Setup`. One failure doesn't stop the rest.

`results.csv` lists every printer's outcome. For a replaced printer, the `AssignmentChanges` column lists how the new app is assigned differently from the old one (groups, intents, assignment settings). To retry the failures, run it again and choose **Use a pre-existing sheet**; that run is at the top of the list.

**`Printer--InTune-BulkDelete`** — clean up Intune: lists every PowerDeploy printer app (all modes) in `delete.csv` (same editor rules as above). Put `Y` in `Delete` (or tick it) for the ones to remove, save, and type the count to confirm. Each app is backed up (settings and assignments) to a JSON file before it is deleted. **Devices keep printers they already have.**

**`WindowsApp--InTune-BulkDelete`** — the same for apps: lists every Intune Win32 app whose name starts with `APP: ` (the prefix `WindowsApp--InTune-Setup` gives), all deploy modes, in `delete.csv`. Mark the ones to remove, save, and type the count to confirm. Each app is backed up (settings and assignments) to a JSON file before it is deleted. **Devices keep the installed application.**

Files go to `TEMP\PrinterBulk\` (printers) and `TEMP\AppBulk\` (apps) in the PowerDeploy working directory. Renaming printers isn't supported yet: a renamed printer is created as a new one, and the old queue stays on devices.

---

## What you can do with it

- **Deploy applications** via WinGet, MSI, EXE, direct URL download, or fully custom installer scripts.
- **Deploy network (IP) printers** with centrally managed driver packs and per-printer JSON config.
- **Uninstall almost anything** through a single multi-method uninstaller.
- **Generate Intune Win32 packages, install/uninstall commands, and detection scripts** automatically from a guided wizard.
- **Push organization configuration** (repo URL and token, container SAS keys, plus the storage account name and manifest paths) to endpoints via an Intune Platform Script (before Win32 apps, including during Autopilot) and an Intune Remediation (hourly).
- **Manage Windows registry and optional features** with safe, ACL-aware operations.
- **Run everything locally on demand** for testing and urgent fixes, independent of the management tool's schedule.

---

## How it works (under the hood)

### The runner pattern

The central design decision is **decoupling orchestration from payload hosting**.

- **Orchestration** (the *logic* — what to install and how) lives in this Git repository.
- **Payloads** (the *bits* — installers, driver ZIPs) live in WinGet or your Azure Blob Storage.
- **The management tool** (Intune/RMM/SCCM) only ever holds [`Git-Runner_TEMPLATE.ps1`](Templates/Git-Runner_TEMPLATE.ps1) — a small, rarely-changing launcher — wrapped in a `.intunewin` package.

When an endpoint runs the package (in **SYSTEM** context), the runner:

1. **Decodes its parameters** — Intune-friendly Base64-encoded JSON is decoded, and each value is passed to the target script as a value, never run as PowerShell. A catalog value that Setup puts into a command (a name, a WinGet ID, uninstall arguments) therefore arrives exactly as written: `$env:...`, `$variables` and backticks are not expanded, and `""` stays two quotes (put a path with spaces in single quotes in `UninstallCustomString`). Only a `-ScriptParams` string typed by hand is still PowerShell text. Decoding happens first; if decoding fails, the runner stops.
   - **Waits for the organization registry values, when the install needs them** — install commands for printers, and for apps that use the private catalog or Blob storage (directly or through a prerequisite), carry `-RequireOrgKeys 'Printers'` or `'Applications'`. Before Git is installed or the repo is cloned, the runner checks that the matching values under `HKLM\SOFTWARE\PowerDeploy` exist. If any is missing (for example early in Autopilot, before the script that writes them has run), it exits **`1618`**, which Intune treats as **Retry**: three more attempts, five minutes apart. Only value names are logged, never the values. Setup decides when to add the switch; detection, uninstall and public-catalog app commands never carry it.
2. **Ensures Git is present** — installs Git for Windows if missing, guarded by a named mutex so parallel deployments don't collide. Each install step has a time limit (download 5 minutes, installer 10 minutes), so one stuck device run cannot hold up the others. The runner always installs the latest Git release: it reads the current version from `gitforwindows.org/latest-tag.txt` and downloads the installer from the Git for Windows release on GitHub. If Git cannot be installed right now (another install still holds the lock, the latest version cannot be read, the download fails, the downloaded installer is unsigned or was altered, or the installer is still running), the runner exits **`1618`** so Intune retries; a still-running installer is left to finish. The installer's signature is checked before it is started: an unsigned or altered file is deleted, and a signer that cannot be confirmed (for example because a new device does not have the root certificate yet) is logged as a warning and the install continues.
3. **Clones or pulls** the target repo into the working directory (e.g. `C:\ProgramData\PowerDeploy--<MODE>\PowerDeploy-Repo`), stashing any local drift first.
4. **Locks down permissions** — runs [`Security_Manager.ps1`](Other_Tools/Security_Manager.ps1) to enforce strict ACLs (SYSTEM + Administrators only) on the working folders, the Intune Management Extension log folder (`C:\ProgramData\Microsoft\IntuneManagementExtension\Logs`), and the `HKLM\SOFTWARE\PowerDeploy` registry hive.
5. **Invokes the target script** (an installer, uninstaller, printer install, etc.) with the decoded parameters, capturing every line of output, then runs the Security Manager again.
6. **Logs and exits** with `0` on success or `1` on any failure. The target script's own exit code is written to the Git log but is not passed through to Intune.

The one other exit code is `1618`, from the registry-values check or the Git install step above, so a `1618` from PowerDeploy always means "not ready yet, retry later" (the Git log says which). Generated install commands end in `; if ($LASTEXITCODE -is [int]) { exit $LASTEXITCODE } else { exit 1 }`, because Windows PowerShell 5.1 would otherwise report the runner's `1618` to Intune as `1` (Failed), and a runner that never starts must not be reported as `0` (success). The registry-values check exists only in packages built after it was added: the runner on a device is the copy inside its `.intunewin`, and an older runner given `-RequireOrgKeys` ignores it and installs exactly as before.

Because the runner *pulls the latest commit each time it runs*, iterating on a deployment is just editing a script and committing — the Intune app entry never changes.

### End-to-end flow

```
TECHNICIAN (Setup.ps1, run as admin)
   │
   ├─ Reads org config from HKLM\SOFTWARE\PowerDeploy
   ├─ Picks a deployment mode (dev/test/prod → which repo & branch)
   ├─ Selects an app/printer from JSON (or adds a new one)
   ├─ (optional) Tests the install locally on this machine
   │
   ├─ Make-InTuneWin  ── wraps Git-Runner_TEMPLATE.ps1 ──► .intunewin
   └─ Generate_Install-Command.ps1 ──► install/uninstall commands
                                       + detection script
                                       (params Base64-encoded)
                 │
                 ▼
        Technician creates the Win32 app in Intune —
        by hand (guided walkthrough) or automatically
        via Microsoft Graph (optional, admin workstation)
                 │
                 ▼
ENDPOINT (SYSTEM context, triggered by Intune or on demand)
   │
   └─ Git-Runner_TEMPLATE.ps1
        ├─ decode Base64 params
        ├─ install Git (mutex-guarded) → clone/pull repo
        ├─ Security_Manager → lock down ACLs
        └─ run target script, e.g. General_JSON-App_Installer.ps1
                 │
                 ├─ WinGet            → Microsoft Store / WinGet catalog
                 ├─ MSI / EXE / URL   → Azure Blob (SAS or AAD) or direct URL
                 └─ Custom_Script     → Office, Dell Command Update, .NET, …
```

### Where things live: scripts vs. payloads vs. config

| Concern | Source of truth | Delivered to endpoint by |
|---|---|---|
| **Deployment logic / scripts** | This Git repo (public or your private fork) | `git clone` / `git pull` at run time |
| **App payloads** | WinGet catalog, Azure Blob Storage, or a direct URL | WinGet, or `DownloadFrom-AzureBlob-*` at run time |
| **Printer drivers** | Driver ZIPs in Azure Blob Storage | Azure Blob download → extract → `pnputil` |
| **What to install (manifest)** | Apps: public catalog `Templates/ApplicationData_TEMPLATE.json` in the repo + private `ApplicationData.json` in Blob. Printers: private `PrinterData.json` in Blob only | Read at run time |
| **Org configuration** | `HKLM\SOFTWARE\PowerDeploy` registry | Set by an Intune Platform Script and kept current by an Intune Remediation |

---

## With and without the Company Portal

The same deployment serves two execution paths from one definition:

- **With Company Portal (managed):** The Win32 app generated by the wizard is assigned in Intune. End users install it self-service from the Company Portal, or it's pushed as required — with a detection script reporting compliance.
- **Without Company Portal (on demand):** Because the repo and scripts are cloned locally into `C:\ProgramData`, a technician can run `Setup.ps1` and install the same app or printer immediately — useful for testing a new package or fixing a machine right now, with no sync-cycle wait.

---

## Components

**Application installers** (general-purpose, parameter-driven):

- [`General_WinGet_Installer.ps1`](Installers/General_WinGet_Installer.ps1) — WinGet installs hardened for SYSTEM context (bootstraps WinGet if missing, resets sources, re-detects after install, retries on failure).
- [`General_MSI_Installer.ps1`](Installers/General_MSI_Installer.ps1) — silent MSI with timeout protection and pre/post-install registry verification.
- [`General_EXE_Installer.ps1`](Installers/General_EXE_Installer.ps1) — EXE installs with **installer-type auto-detection** (InnoSetup, NSIS, InstallShield, WiX Burn, etc.) to infer silent switches.
- [`General_URL_DL_Installer.ps1`](Installers/General_URL_DL_Installer.ps1) — downloads from a URL (file or ZIP), extracts, and hands off to the MSI/EXE installer.
- [`General_JSON-App_Installer.ps1`](Installers/General_JSON-App_Installer.ps1) — **the orchestrator.** Looks up an app in the JSON manifest, resolves prerequisites recursively, and dispatches to the right installer by `InstallMethod`.

**Custom multi-step installers:**

- [`InstallApp-MS_Office-FullClean.ps1`](Installers/InstallApp-MS_Office-FullClean.ps1) — Microsoft 365 Apps with a full clean. The downloaded Office Deployment Tool is started only if it has a valid Microsoft Corporation signature; otherwise it is deleted and the install fails.
- [`InstallApp-DellCommandUpdate-FullClean.ps1`](Installers/InstallApp-DellCommandUpdate-FullClean.ps1) — Dell Command Update with a full clean.
- [`Install-DotNET.ps1`](Installers/Install-DotNET.ps1), [`Install-WinGet.ps1`](Installers/Install-WinGet.ps1) — framework / tooling bootstrap.

**Printers:**

- [`General_IP-Printer_Installer.ps1`](Installers/General_IP-Printer_Installer.ps1) — reads `PrinterData.json`, downloads the driver ZIP from Azure Blob, stages the driver via `pnputil`, and creates the port and print queue.
- [`Uninstall-Printer.ps1`](Uninstallers/Uninstall-Printer.ps1) — removes a printer by name.

**Uninstallers:**

- [`General_Uninstaller.ps1`](Uninstallers/General_Uninstaller.ps1) — one tool, many methods: WinGet, MSI uninstall strings, registry, CIM/WMI (`Win32_Product`), and AppX/provisioned packages. `UninstallType` selects a method or `All`.
- [`Adobe_Uninstaller_Suite/`](Uninstallers/Adobe_Uninstaller_Suite) — bundled Adobe cleanup utilities.

**Downloaders (Azure Blob):**

- [`DownloadFrom-AzureBlob-SAS.ps1`](Downloaders/DownloadFrom-AzureBlob-SAS.ps1) — SAS-token auth (works in SYSTEM context; the primary method).
- [`DownloadFrom-AzureBlob-AADauth.ps1`](Downloaders/DownloadFrom-AzureBlob-AADauth.ps1) — Azure AD / connected-account auth (runs in user context, uses the `Az` modules).

**Configurators:**

- [`Configure-Registry.ps1`](Configurators/Configure-Registry.ps1) — read / backup / modify / lock-down registry with explicit 32- and 64-bit view handling. `HKLM\SOFTWARE\PowerDeploy` and everything below it is never exported to a `.reg` backup file, because it can hold credentials; other keys are backed up before they are changed.
- [`Configure-WindowsOptionalFeatures.ps1`](Configurators/Configure-WindowsOptionalFeatures.ps1) — enable/disable Windows optional features.

**Templates** (cloned to endpoints and/or used to generate artifacts):

- [`Git-Runner_TEMPLATE.ps1`](Templates/Git-Runner_TEMPLATE.ps1) — the endpoint runner described above.
- [`Detection-Script-Application_TEMPLATE.ps1`](Templates/Detection-Script-Application_TEMPLATE.ps1) / [`Detection-Script-Printer_TEMPLATE.ps1`](Templates/Detection-Script-Printer_TEMPLATE.ps1) — Intune detection scripts.
- [`General_RemediationScript-Registry_TEMPLATE.ps1`](Templates/General_RemediationScript-Registry_TEMPLATE.ps1) / [`OrganizationCustomRegistryValues-Reader_TEMPLATE.ps1`](Templates/OrganizationCustomRegistryValues-Reader_TEMPLATE.ps1) — push and read org config in the registry.
- [`ApplicationData_TEMPLATE.json`](Templates/ApplicationData_TEMPLATE.json) — the live public app catalog (read directly at run time). [`PrinterData_TEMPLATE.json`](Templates/PrinterData_TEMPLATE.json) — a starter example of the printer manifest format (not used for deployments; Setup only shows it as an example).

**Tooling:**

- [`Setup.ps1`](Setup.ps1) — the technician's main entry point (guided wizards + local install/uninstall + config remediation generation). Its menu is built when it starts, so the numbers can change; the functions are:
  - `Adobe-Apps-FullCleanup--Uninstall-Local` — runs the bundled Adobe full-cleanup uninstaller on this machine.
  - `EspKeepAwake--InTune-Setup` — generates the Intune Platform Script that keeps devices awake during Autopilot account setup and restores the normal power plan afterwards, then sets it up in Intune with guided manual steps or automatically via the API; also lists and deletes existing ones (see [ESP keep-awake](#publishing-to-intune-automatically-optional)).
  - `InTuneAPI--Setup-and-Manage` — sets up, tests, rotates or removes the optional Intune upload credential, and shows the Multi-Admin Approval steps (see [Publishing to Intune automatically](#publishing-to-intune-automatically-optional)).
  - `OrganizationRegistryEntries--InTune-Setup` — generates the Intune Remediation and the Intune Platform Script that write the org configuration to the registry, then sets them up in Intune with guided manual steps or automatically via the API; also lists and deletes existing ones (see [Publishing to Intune automatically](#publishing-to-intune-automatically-optional)).
  - `OrganizationRegistryEntries--Local-Setup` — asks the same questions as `OrganizationRegistryEntries--InTune-Setup` (no deployment mode), then writes the org configuration straight to this PC's `HKLM\SOFTWARE\PowerDeploy`, locks the key down, and reads the values back. For setting up a machine by hand when no registry remediation targets it.
  - `Printer--Convert-Vendor-DriverPack` — turns a manufacturer's driver pack into a PowerDeploy driver zip (see [Migrating from a print server](#migrating-from-a-print-server)).
  - `Printer--Export-From-PrintServer` — exports a print server's IP printers and drivers to a `PrinterData.json` file plus driver zips (see [Migrating from a print server](#migrating-from-a-print-server)).
  - `Printer--InTune-BulkCreate` / `Printer--InTune-BulkDelete` — create many printers in Intune from `PrinterData.json`, or delete many printer apps, through one CSV (see [Bulk tools](#bulk-tools-optional)).
  - `Printer--InTune-Setup` — packages a printer from `PrinterData.json` for Intune, then walks you through creating it or creates it automatically.
  - `Printer--Install-Local` / `Printer--Uninstall-Local` — installs or removes a printer on this machine.
  - `WindowsApp--InTune-BulkDelete` — deletes many PowerDeploy Windows apps from Intune through one CSV (see [Bulk tools](#bulk-tools-optional)).
  - `WindowsApp--InTune-Setup` — packages an app from the catalog for Intune (not `Custom_Script` apps yet), then walks you through creating it or creates it automatically.
  - `WindowsApp--Install-Local` — installs a catalog app on this machine.
  - `WindowsApp--Uninstall-Local` — opens a sub-menu of search-and-uninstall methods for this machine: `AppPackage`, `CIM`, and `Registry`.
- [`Generate_Install-Command.ps1`](Other_Tools/Generate_Install-Command.ps1) — builds the Base64-encoded Intune install/uninstall commands and detection scripts.
- [`Security_Manager.ps1`](Other_Tools/Security_Manager.ps1) — enforces strict ACLs on PowerDeploy folders and registry.
- [`Upload-InTuneWin32App.ps1`](Other_Tools/Upload-InTuneWin32App.ps1), [`InTune-GraphAPI_Helpers.ps1`](Other_Tools/InTune-GraphAPI_Helpers.ps1), [`Get-WinGetAppDescription.ps1`](Other_Tools/Get-WinGetAppDescription.ps1) — the optional Intune upload: uploader, Graph/credential library, and the WinGet description lookup (`winget show` only; it installs nothing, but does accept WinGet's source agreements on the workstation). Tested offline by [`Tests/IntuneGraphUpload.Tests.ps1`](Tests/IntuneGraphUpload.Tests.ps1) (Windows PowerShell 5.1 and PowerShell 7).
- [`Printer-Intune_Helpers.ps1`](Other_Tools/Printer-Intune_Helpers.ps1), [`Printer-IntuneBulk.ps1`](Other_Tools/Printer-IntuneBulk.ps1), [`CsvGrid-Editor_Helpers.ps1`](Other_Tools/CsvGrid-Editor_Helpers.ps1) — the printer name/description/notes builders shared by the printer wizard and the bulk tools, the bulk tools' logic, and the built-in sheet editor used when no program opens `.csv` files. Tested offline by [`Tests/PrinterIntuneBulk.Tests.ps1`](Tests/PrinterIntuneBulk.Tests.ps1).
- Print-server migration tools — [`Export-PrinterServer-CSV.ps1`](Other_Tools/Export-PrinterServer-CSV.ps1), [`Convert-PrinterCSV-ToJSON.ps1`](Other_Tools/Convert-PrinterCSV-ToJSON.ps1), [`Export-PrinterServer-Drivers.ps1`](Other_Tools/Export-PrinterServer-Drivers.ps1), and [`Convert-VendorPack-ToDriverZip.ps1`](Other_Tools/Convert-VendorPack-ToDriverZip.ps1). See below.

### Migrating from a print server

**From Setup:** choose `Printer--Export-From-PrintServer` and enter the print server name (blank if Setup is running on the print server). It exports the queues to a CSV, opens the list for review in the same sheet editor as the bulk tools (Excel or the PC's program for .csv files; else LibreOffice Calc, offered for install; else a built-in editor window; else Notepad) so you can untick **Include** for printers that stay on the print server and fix names or details, then writes `<SERVER>.PrinterData.json` with each `DriverZip` already filled in, and the zips under `printers\Drivers\<Vendor>\`, all in `TEMP\PrintServer_Export\<SERVER>_<timestamp>\` (the PowerDeploy working folder's `TEMP`; nothing is written elsewhere). Every exported driver carries the server's name: zips are named like `HP_Universal_Printing_PCL_6-x64-PRINTSRV.zip` and driver codes like `HP_UNIVERSAL_PRINTING_PCL_6-WIN-X64-PRINTSRV`. The brand folder always comes from one fixed list of brands ([`PrinterDriver_Helpers.ps1`](Other_Tools/PrinterDriver_Helpers.ps1)), shared by every printer-driver tool: first the maker the driver declares is checked against it (FARGO card printers go under `HID`), then, if that is missing or not a known brand, the driver name. Anything else goes under `Other`; neither text ever becomes a folder name itself. To add a brand, add a row to that list. Upload that `Drivers` folder into the `printers` container, then merge the JSON.

Another server can be read from your workstation without administrator rights on it. Each driver comes from the server's `print$` share (`x64\PCC`), where a print server keeps a complete copy of every driver package for its clients. A driver with no package there is read through the server's `C$` share instead, which needs administrator rights on the server; without them it is skipped and keeps a `PASTE_` placeholder. Running Setup on the print server itself always works.

Setup also asks: "Would you like to automatically update your PrinterData.json from your blob?" Answer yes, and Setup downloads your current `PrinterData.json` (with the storage settings already on the PC) and, after the export, adds the server's printers and drivers to a copy of it:
- A printer or driver that is new is added. One already in the file with the same details is left as it is.
- Printers (matched by name) and drivers (matched by code) already in the file with **different** details open in a sheet, in the same editor as the review (`PrinterData_Update\Already-in-PrinterData.csv`): one row each, with the fields that differ and their current and exported values. Tick **Replace** for each one that should take the exported details; unticked ones stay exactly as they are. (Run outside Setup, the script asks instead: keep all, replace all, or one by one.) Replacing keeps any extra fields you added by hand.
- A printer whose IP address is already used by a printer with another name is flagged.
- The updated copy is checked before you upload it: every printer name and driver code once, every printer's driver present, no `PASTE_` placeholders.

Nothing is uploaded. The export ends with `PrinterData_Update\PrinterData.json` (the updated copy), `PrinterData_Update\Original\PrinterData.json` (the file as downloaded, to restore if needed), and the steps: upload the listed driver zips first, then upload the updated copy in the Azure portal with **Overwrite if files already exist** ticked. Upload it soon after the export: a change someone else makes to `PrinterData.json` in the meantime would be overwritten.

> **Before you merge:** every `PrinterName` and every `PresetDriver` must appear only once in `PrinterData.json`. The printer installer stops with an error for a printer name that appears twice, and a driver code that appears twice gives it more than one driver entry. Exported driver codes are generated from the driver and server names (e.g. `HP_UNIVERSAL_PRINTING_PCL_6-WIN-X64-PRINTSRV`), so a driver already in your catalog under your own code becomes a second entry unless you point its printers at the existing code.

> **Review before use:** installing a printer from an exported zip has not been verified yet. Test one printer per driver before wider deployment.

The same steps are also available as separate scripts.

These four tools turn an existing Windows print server into `PrinterData.json` entries and driver zips. None of them changes your live `PrinterData.json` or uploads anything — you review the output and merge it by hand. Output goes under `TEMP\` in the PowerDeploy working directory; if the scripts aren't running from inside a PowerDeploy install (no `..\..\TEMP` folder), they write to a `TEMP\` folder inside the script's own folder (`Other_Tools\TEMP\`) instead.

1. **Export the print queues** — run [`Export-PrinterServer-CSV.ps1`](Other_Tools/Export-PrinterServer-CSV.ps1) (or `Export-PrinterServer-CSV_RUNNER.bat`) on the print server, or pass `-ComputerName <server>`. It exports the IP printer queues to `TEMP\PrintServer_Exports\<SERVER>.Export.<timestamp>.csv` and lists what it skipped (shared-printer connections, queues with no IP address, Windows built-in drivers; `-IncludeAll` keeps them). Columns:
   - `Include` (`Y` for every printer; set to `N`, or untick it in the editor, to leave a printer out), `PrinterName`, `PrinterIP` (leading zeros removed), `PortName` (the zero-padded IP, e.g. `010.009.028.106`), a **suggested** `PresetDriver` code, `DriverName`, and `INFFile` (bare file name).
   - `Location` and `Comment` copied from the queue; `Model`, `Asset`, and `Department` left blank for you to fill in.
   - Columns ending in `_EXCLUDED` (raw port name, padded IP, full INF path) are for reference only and are never written to the JSON.
2. **Review the CSV** — check names and ports, set `Include` to `N` (or delete the row) for queues you don't want to migrate, and rename `PresetDriver` codes to your own convention. Printers that share a driver should share the same `PresetDriver` value.
3. **Convert it to JSON** — run [`Convert-PrinterCSV-ToJSON.ps1`](Other_Tools/Convert-PrinterCSV-ToJSON.ps1) (or `Convert-PrinterCSV-ToJSON_RUNNER.bat`). Pass `-CsvPath`, or leave it out to pick from the CSVs in `TEMP\PrintServer_Exports`; `-OutputPath` is optional. It writes `<csv name>.PrinterData.json` with a `printers[]` list and a de-duplicated `drivers[]` list.
   - A printer name that PowerShell would interpret is skipped: one with a backtick, a double quote (straight or curly), or a `$` followed by text PowerShell would expand (`PRN01$` is fine). The tool lists the skipped rows with the characters found and converts the rest; rename the queue, or change `PrinterName` in the CSV, and run it again.
   - Any extra column is carried into the printer entries that have a value for it; blank cells are left out.
   - If one `PresetDriver` code covers two different INF files (different driver versions), the tool splits it into separate codes and tells you.
   - Each driver's `DriverZip` is a placeholder for you to fill in: `printers/Drivers/<Vendor>/PASTE_ZIP_FILENAME_HERE.zip` (or `.../PASTE_ZIP_FOR_<inf>_HERE.zip` for a split entry).
4. **Get the driver zips**, from either source:
   - **From the print server** — run [`Export-PrinterServer-Drivers.ps1`](Other_Tools/Export-PrinterServer-Drivers.ps1) on the print server, or pass `-ComputerName <server>`. It zips each in-use x64 driver's folder from the Windows Driver Store (remotely: the package from the server's `print$\x64\PCC` share, or its Driver Store folder through `C$`) into `TEMP\PrintServer_Drivers\printers\Drivers\<Vendor>\` and writes matching `drivers[]` entries to `<SERVER>.drivers.json`. Options: `-Analyze` (list only, build nothing), `-DriverName` (one or more drivers), `-AllInstalled` (every installed driver, not just ones in use), `-IncludeMicrosoft` (include Windows built-in drivers), `-BlobPathPrefix` (default `printers/Drivers`), and `-OutputDirectory`. Remotely, administrator rights on the server are only needed for a driver with no package in `print$`; locally, only for a driver that isn't in the Driver Store.
   - **From a manufacturer's driver pack** — on an admin workstation, run [`Convert-VendorPack-ToDriverZip.ps1`](Other_Tools/Convert-VendorPack-ToDriverZip.ps1) `-PackPath <pack>`, or use Setup's `Printer--Convert-Vendor-DriverPack`. It accepts a vendor `.zip`, a self-extracting `.exe` (needs 7-Zip installed), or an already-extracted folder. It reads the INFs to find the real printer driver; if more than one INF still matches, it asks you to choose. Options: `-DriverName`, `-PresetDriver`, `-Analyze`, `-BlobPathPrefix`, and `-OutputDirectory`. Output: `TEMP\DriverPacks\<pack>-<arch>.zip` plus `<pack>.driver-entry.json`. Its brand folder and suggested `PresetDriver` code follow the same shared rules as a print-server export (e.g. `KONICA_MINOLTA_UNIVERSAL_V4_PCL-WIN-X64`), without the server suffix.
5. **Upload the zips** to your printers container in Azure Blob.
6. **Fill in the placeholders** — set each `DriverZip` to the zip's blob path, and check that every printer's `PresetDriver` matches a `drivers[]` entry.
7. **Merge** the reviewed `printers[]` and `drivers[]` entries into your private `PrinterData.json` in Azure Blob. Every `PrinterName` and every `PresetDriver` must appear only once after the merge.

---

## Repository layout

```
PowerDeploy/
├─ Setup.ps1                  # Technician entry point (run as admin)
├─ Setup_RUNNER.bat
├─ Installers/                # WinGet, MSI, EXE, URL, JSON orchestrator, custom installers
├─ Uninstallers/              # General multi-method uninstaller, printer, Adobe suite
├─ Downloaders/               # Azure Blob (SAS + AAD)
├─ Configurators/             # Registry + Windows optional features
├─ Templates/                 # Git runner, detection/remediation scripts, JSON manifests
├─ Other_Tools/               # Install-command generator, Security Manager, print-server migration tools, utilities
├─ Tests/
├─ LICENSE.md  /  NOTICE.md
└─ README.md
```

---

## Configuration model

Per-organization settings live in the registry under **`HKLM\SOFTWARE\PowerDeploy`**, organized into three subkeys. They're typically deployed fleet-wide with the **Intune Remediation** and **Intune Platform Script** that `Setup.ps1` generates (`OrganizationRegistryEntries--InTune-Setup`), and read at run time by [`OrganizationCustomRegistryValues-Reader_TEMPLATE.ps1`](Templates/OrganizationCustomRegistryValues-Reader_TEMPLATE.ps1).

| Subkey | Value | Purpose |
|---|---|---|
| `\General` | `StorageAccountName` | Azure Storage account hosting payloads & private JSON |
| `\General` | `CustomRepoURL` | Your private fork's Git URL (for production) |
| `\General` | `CustomRepoToken` | OAuth token for the private repo (optional) |
| `\Printers` | `PrinterDataJSONpath` | Blob path to `PrinterData.json` |
| `\Printers` | `PrinterContainerSASkey` | SAS token for the printers container |
| `\Applications` | `ApplicationDataJSONpath` | Blob path to `ApplicationData.json` |
| `\Applications` | `ApplicationContainerSASkey` | SAS token for the applications container |

The hive is ACL-locked to SYSTEM + Administrators by the Security Manager.

**JSON manifests** describe *what* is available to deploy. Apps are searched sequentially: first the **public** catalog in this repo at `Templates/ApplicationData_TEMPLATE.json` (despite the name, the installers and `Setup.ps1` read this file directly as the live public catalog), then the private `ApplicationData.json` in your Azure Blob if no public match is found. A public entry therefore takes precedence over a private entry with the same `ApplicationName`. Printers have no public catalog: they are read only from the private `PrinterData.json` in your Azure Blob. `Templates/PrinterData_TEMPLATE.json` is just a starter example of the format (see [Printer manifest format](#printer-manifest-format)).

Each app entry declares an `InstallMethod` (`WinGet`, `MSI-Private-AzureBlob`, `EXE-Private-AzureBlob`, `URL_Download`, `Custom_Script`) plus the fields that method needs, and optional `PreRequisites`.

---

## Deployment modes (public vs. private fork)

PowerDeploy is meant to be **forked into a private organization repo**. The public repo carries shared logic and the community app catalog; your private fork carries your org's customizations and is what production endpoints pull from.

`Setup.ps1` asks which of four **deployment modes** an artifact should target, which selects the repo + branch the generated package will pull from at run time:

| Mode | Repo | Branch | Use it for |
|---|---|---|---|
| `PUBLIC-DEVELOPMENT` | Official public repo | `dev` | Testing public development code |
| `PUBLIC-TESTING` | Official public repo | `main` | Testing the latest public code before merging it into your fork |
| `PRIVATE-DEVELOPMENT` | Your fork (`CustomRepoURL`) | `dev` | Testing your own changes |
| `PRODUCTION` | Your fork (`CustomRepoURL`) | `main` | Real deployments |

The two private modes require `CustomRepoURL` to be set in the registry (see [Configuration model](#configuration-model)); Setup won't let you pick them until it is. If `CustomRepoToken` is set, it's used to authenticate to your fork.

Each mode installs into its own `C:\ProgramData\PowerDeploy--<MODE>` working directory (for example `C:\ProgramData\PowerDeploy--PRODUCTION`) so test and production payloads stay isolated on the same machine.

> Detailed setup of the private fork, Azure Blob containers, and SAS/AAD configuration is intended to be documented separately as the project matures.

---

## Logging

Scripts write structured logs under the working directory, e.g. `C:\ProgramData\PowerDeploy--<MODE>\Logs\`, split by area:

| Folder | Written by |
|---|---|
| `Git_Logs` | The Git runner (and the test harness) |
| `Installer_Logs` | App and printer installers |
| `Uninstaller_Logs` | General uninstaller, printer uninstaller, Adobe cleanup |
| `Detection_Logs` | Intune detection scripts and the registry remediation script |
| `Config_Logs` | Registry and Windows optional-feature configurators |
| `Setup_Logs` | `Setup.ps1` |
| `Security_Logs` | Security Manager |
| `Download_Logs` | Azure Blob downloaders |
| `Generator_Logs` | `Generate_Install-Command.ps1` |
| `Other_Logs` | `Convert-VendorPack-ToDriverZip.ps1`, `Generate_Custom-Script_FromTemplate.ps1`, `Upload-InTuneWin32App.ps1` when run directly with `-File` (inside the wizards the uploader writes no log of its own; `Setup_Logs` records the review, the outcome, the new app's ID, and any failure or cleanup message) |
| `Repair_Logs` | `General_Windows-Fixer.ps1` |

The print-server migration tools (`Export-PrintServer.ps1`, `Export-PrinterServer-CSV.ps1`, `Convert-PrinterCSV-ToJSON.ps1`, and `Export-PrinterServer-Drivers.ps1`) write to the console only — they don't create log files.

SAS keys and repository tokens are logged as a state only: `set (hidden)` or `blank`, and in the registry scripts also `matches the expected value`, `differs from the expected value` or `missing`. URLs are logged without their query string, where a SAS signature sits. Other catalog values are logged, so don't put passwords or keys in a catalog entry, including `CustomScriptArgs` and `InstallArgs`.

Each entry is timestamped and tagged with a severity level (`INFO`, `WARNING`, `ERROR`, `SUCCESS`) and color-coded in the console. Because everything lands in a predictable, per-area location, troubleshooting a failed deployment is reading one log rather than correlating across the Intune Management Extension logs.

---

## Security

- **Runs in SYSTEM context** on managed endpoints, with the working directory under `C:\ProgramData` (not visible to standard users by default).
- **ACL enforcement** via the Security Manager: working folders, the Intune Management Extension log folder (`C:\ProgramData\Microsoft\IntuneManagementExtension\Logs`), and the `HKLM\SOFTWARE\PowerDeploy` hive are restricted to SYSTEM + Administrators, with inheritance broken.
- **Path validation** guards against malformed/injection-prone paths before any file or registry operation runs.
- **Azure Blob access** uses scoped, read-only SAS tokens (or AAD for user-context scenarios) rather than embedded account keys.
- **Secrets stay out of logs and registry backups:** SAS keys and repository tokens are logged as a state only (see [Logging](#logging)), and the `HKLM\SOFTWARE\PowerDeploy` key is never exported to a `.reg` file.
- **Signature checks** before a downloaded tool is started: the Office Deployment Tool and `IntuneWinAppUtil.exe` (checked before every use) must have a valid Microsoft Corporation signature, and an unsigned or altered Git installer is deleted instead of started.
- **Endpoints hold no tenant credentials.** The only PowerDeploy credential that can change Intune is the optional upload secret, which lives on an admin workstation only, DPAPI-encrypted for one Windows account, and expires (default 24 hours). Its permissions cover Intune apps (including app configuration and protection policies), Intune platform scripts and remediations (which run as SYSTEM on the devices they are assigned to), and reading all groups and their members — protect that workstation and account accordingly, and remove the secret from PCs that no longer need it. The org registry scripts upload sends script content that contains the SAS keys and the repository token only to Microsoft Graph, and removes those values from every message and log line it writes (see [ARCHITECTURE.md §7.2](ARCHITECTURE.md#72-secrets-inventory)). Entra administrators who can manage the app registration can also issue new secrets for it. See [ARCHITECTURE.md §7](ARCHITECTURE.md#7-trust-and-security-model).

---

## Getting started

> High-level only — assumes Intune + an Azure Storage account.

**Before you run `Setup.ps1`:**

- **Run it as administrator** (or run `Setup_RUNNER.bat` as administrator). It uses Windows PowerShell 5.1 (`powershell.exe`), which is built into Windows.
- **To test WinGet installs locally, run it as the logged-in user who is also an administrator.** WinGet won't work properly otherwise, and Setup warns you. You can still use Setup to package apps for Intune either way.
- **Keep it in the standard location.** Setup expects its repo folder to sit inside a `C:\ProgramData\PowerDeploy…` folder. If it's anywhere else, it warns that it will lock down (restrict to SYSTEM + Administrators) the `Temp` and `Logs` folders in the repo's parent folder, and the repo folder itself — then waits for you to press Enter to continue.

1. **Fork** this repo into your organization's private repo (for production use).
2. **Stand up Azure Blob Storage**: containers for application payloads and printer drivers, plus your private `ApplicationData.json` / `PrinterData.json`.
3. **Generate and deploy the config remediation** from `Setup.ps1` (`OrganizationRegistryEntries--InTune-Setup`) to populate `HKLM\SOFTWARE\PowerDeploy` on your fleet. The wizard only asks for four values: your private repo URL, the repo token, and the printer and application container SAS keys. The other three are fixed defaults in the `OrgRegistryChangesString` function of [`Other_Tools/Generate_Install-Command.ps1`](Other_Tools/Generate_Install-Command.ps1): `StorageAccountName` = `powerdeploy`, `PrinterDataJSONpath` = `printers/PrinterData.json`, and `ApplicationDataJSONpath` = `applications/ApplicationData.json`. **If your storage account name, container names, or manifest paths are different, edit those defaults (in your private fork) before generating the scripts.** To set up a single machine by hand instead — one no remediation targets yet — use `OrganizationRegistryEntries--Local-Setup`: same questions and defaults, written straight to that PC's registry.
4. **Run `Setup.ps1` as an administrator** and follow a wizard to add an app or printer: it can test the install locally, then produce the `.intunewin`, the install/uninstall commands, and the detection script. (`Custom_Script` apps can't be packaged by the wizard yet — see [Packaging and managing your assets](#packaging-and-managing-your-assets).)
5. **Create the Win32 app in Intune** using those generated artifacts, and assign it — by hand from the guided walkthrough, or let Setup do it (optional; set up once with `InTuneAPI--Setup-and-Manage`, see [Publishing to Intune automatically](#publishing-to-intune-automatically-optional)).

---

## License

Licensed under the **Apache License 2.0** — see [LICENSE.md](LICENSE.md). Trademark and attribution terms are in [NOTICE.md](NOTICE.md).

Copyright © Santa Cruz County Office of Education.

## Support

For issues and feature requests, please use the [GitHub Issues](https://github.com/Santa-Cruz-COE/PowerDeploy/issues) page.

---

**Source:** <https://github.com/Santa-Cruz-COE/PowerDeploy>

> **Note:** Portions of this README were drafted with AI assistance and describe an evolving project. Verify specifics against the scripts themselves before relying on them in production.

<p align="center">
  <img src="https://github.com/user-attachments/assets/38b2e30d-dd82-4681-a18a-4e7c96e23d9b" />
</p>
