# VolTrace DFIR

License: [MIT](LICENSE).

VolTrace DFIR is a Windows memory triage app. It keeps a case, hashes a raw memory dump, and asks Volatility 3 (and optionally Volatility 2.6) for process, network, injection, persistence, and related checks. It links the results in Memory Trace, keeps every row tied to the plugin output it came from, and exports a bundle that can be verified later.

See [CHANGELOG.md](CHANGELOG.md) for release history.

## What's new in 0.6.0

- **Files, account hashes and secrets, and extra timeline events** now come from Volatility 3, so they work on current Windows versions. Volatility 2 is a fallback
- **Search all evidence** finds a name, path, address, PID or hash in every table at once
- **Save CSV** saves the rows you are looking at, with the plugin run each one came from
- **Settings** shows which features the chosen Volatility 3 has, and what is missing
- Hashes that are not in the image, and window titles that Volatility 3 cannot read, are no longer reported as **None**

See the [changelog](CHANGELOG.md) for earlier versions and what they got wrong.

Opening an older case migrates it to schema v5 and backs up `case.db` first. Earlier versions cannot open a migrated case. See [docs/case-schema-v5.md](docs/case-schema-v5.md).

## Prerequisites

Before the first case: the app is installed, Volatility 3 is chosen, a raw dump is on this computer, and the network is available for the first symbol download. If you need clipboard, shellbags, console history from Volatility 2, or the other Volatility 2 scans, also choose Volatility 2.6 and a profile.

### Required

These are the minimum to run process triage on a local raw dump.

| What | You need |
|------|----------|
| Host | Windows 10 or 11 (x64), or macOS. On Windows, Microsoft Edge WebView2. Current Windows 10 and 11 already include it. |
| VolTrace DFIR | The installer you were given. On Windows that is `VolTrace DFIR_0.6.0_x64-setup.exe`. On Mac it is `VolTrace DFIR.app`, or the DMG that contains it. |
| Volatility 3 | A separate install. VolTrace DFIR does not include Volatility, Python, Rust, or Node. On Windows select `vol.exe`. On Mac select the `vol` executable. Select the Volatility 3 executable. The Volatility 2 `volatility.exe` has its own setting. |
| Memory image | A Windows raw physical memory dump on the same computer as the app. The dump is hashed in place and stays where it is. VolTrace DFIR does not convert E01, AFF4, or hibernation files. |
| Machine folder | A writable folder for the saved Volatility path and the symbol cache: `C:\ProgramData\VolTrace` on Windows, or `/Library/Application Support/VolTrace` on Mac. Creating the Mac folder can require an administrator the first time. |
| First analysis | Network access so Volatility 3 can download Microsoft symbol files into the `symbols` folder under that path, and free disk space there. The first process list can take several minutes. If the computer is offline, or the symbols cannot be downloaded, Volatility reports an unsatisfied requirement or that it found no suitable symbol table, and the process list does not load. |

### Optional

These are needed only for specific plugins or features.

| What | You need |
|------|----------|
| Volatility 2.6 | A separate executable, chosen under **Volatility 2** in Settings and saved as `volatility2.txt` beside the Volatility 3 path. Clipboard text, Shellbags, and **connscan** need it. For files, window titles, SAM hashes, LSA secrets, cached domain hashes, and Timeliner it is a fallback, used only when Volatility 3 does not have the plugin or cannot read this version of Windows. Console text uses Volatility 2 `consoles` when a profile is saved, and Volatility 3 otherwise. Connections use connscan when the case profile starts with `WinXP` or `Win2003`. If Volatility 3 cannot return a process list, the app can fall back to Volatility 2 `pslist` when this executable and a profile are set. |
| Volatility 2 profile | One profile for the case. The list in the app is `WinXPSP2x86`, `WinXPSP3x86`, `Win7SP1x86`, `Win7SP1x64`, and `Win10x64_14393`. You can type any other profile name from that Volatility 2 install. **Suggest a profile** runs `imageinfo`. You still choose the profile. If the image is a Windows build newer than 14393, clipboard and Shellbags stay off because Volatility 2.6 has no profile for that build. Console text still runs through Volatility 3. |
| AI narrator | A local OpenAI-compatible endpoint (default `http://127.0.0.1:11434/v1`, model `llama3.2`), such as Ollama or LM Studio. Without it, report generation falls back to deterministic-only content. An endpoint on another computer requires a redaction preview and explicit confirmation. |

### Volatility 3 install (your responsibility)

Install Volatility 3 from the [Volatility 3 project](https://github.com/volatilityfoundation/volatility3) using that project's instructions for your operating system. That is typically Python 3 plus a `vol` or `vol.exe` entry point.

After it is installed, confirm that executable runs and includes the Windows plugins. VolTrace DFIR calls `windows.pslist`, `windows.info`, and the other `windows.*` plugins named under Triage workflow, including `windows.netscan`, `windows.netstat`, `windows.malware.psxview`, `windows.malware.malfind`, `windows.malware.ldrmodules`, `windows.vadinfo` (per process), `windows.cmdline`, `windows.modules`, `windows.dlllist`, `windows.svcscan`, `windows.registry.scheduled_tasks`, `windows.registry.printkey`, `windows.registry.userassist`, `windows.shimcachemem`, `windows.registry.amcache`, `windows.getsids`, `windows.etwpatch`, and, under `windows.malware`, `pebmasquerade`, `processghosting`, `hollowprocesses`, `suspicious_threads`, `svcdiff`, and `drivermodule`. On a Volatility version without the `windows.malware.*` names, it uses the older names, such as `windows.malfind`. `pebmasquerade` has no older name.

In the app, choose the executable once for this machine, in Settings. The path is saved in `volatility.txt` under the machine folder above.

## Install

Volatility 3 and the memory dump are covered under Prerequisites.

**Windows.** Run the setup exe. It installs for the current user only, puts `VolTrace DFIR.exe` in `%LOCALAPPDATA%\VolTrace DFIR`, and adds a Start menu shortcut named VolTrace DFIR. Start it from the Start menu. To install on another PC, copy the setup exe. Do not copy an already-installed exe.

**Mac.** Open `VolTrace DFIR.app`. If macOS blocks it, allow it in Privacy & Security, or right-click the app and choose Open.

## Configure Volatility

Open **Settings** (the gear at the top right). Under **Volatility 3**, press **Choose executable** and select `vol.exe` on Windows or `vol` on Mac.

**Volatility 2** is optional. See Prerequisites for which plugins need it, and for the profile. Choose its executable in the same place, then set a profile for the open case.

The Volatility 3 choice is saved for the whole machine:

- Windows: `C:\ProgramData\VolTrace\volatility.txt`
- Mac: `/Library/Application Support/VolTrace/volatility.txt`

The app can run only the plugins that this Volatility install actually has. **Settings** lists the features that are missing, and the library that would add them. VolTrace DFIR does not install anything itself.

VolTrace DFIR tells Volatility to keep its cache in the machine folder: `C:\ProgramData\VolTrace` on Windows and `/Library/Application Support/VolTrace` on Mac. Downloaded symbols go in the `symbols` folder under that path. A symbol package you already have can sit there as `windows.zip`. Network access and the first download are covered under Prerequisites.

## Cases

**Create case** makes `Documents\VolTrace\cases\Name.voltrace` under your user profile (`%USERPROFILE%` on Windows, your home folder on Mac). A case is that folder, with `case.db` inside. **Open existing case** selects an existing case folder, including an older `.lumen` case or a case from a previous default location.

## Triage workflow

The steps are the same on Windows and Mac.

1. Create a case, or open one.
2. Choose the Volatility 3 executable in **Settings**.
3. Press **Choose image** and select a raw dump on this computer. Wait until it is hashed. The dump stays where it is and is not copied into the case.
4. Press **Run analysis**, pick plugins, and start them. They run one after another. If one fails, the rest still run. To end them early, open **Activity** and press **Stop**.
5. Start on **Overview**: it lists flagged processes with the reason for each flag, and what has been checked.
6. Select any row to see why it was flagged, its process, and its source.
7. Build **Trace** to see how the evidence is linked. **Export case** writes the frozen bundle.

### Reading the sidebar

An empty table does not always mean a clean result, so each entry says which it is.

| Shown | Meaning |
|-------|---------|
| A number | Rows stored |
| None | The plugin ran and found nothing |
| Not run | Nothing has looked for this yet |
| Failed | The last run failed. Any rows shown are from an earlier run |
| Partial | Some of the checks for this view have not run, or do not support this image |
| Unsupported | The plugin cannot read this version of Windows, so nothing was checked |
| Stopped | You stopped the last run. Any rows shown are from an earlier run |
| Interrupted | The app closed during the last run. Any rows shown are from an earlier run |
| Older | An older app version read these rows. Use **Read stored output again**, or run the plugin again |
| Out of date | Trace was built before the newest results |

Choosing a different image asks first, then clears every table and Trace, because those rows describe the old image. Stored plugin output, threads, and the audit log stay.

### Searching and saving a table

**Search all evidence** is at the top of the window (Command-K on Mac, Ctrl-K on Windows).

- A row must contain every word you type. Case does not matter
- An address that starts with `0x` also finds the stored memory range that contains it
- It searches the values VolTrace stores. It does not search the image itself, the raw plugin output, Threads or the report
- The end of the results lists what was not searched, because no plugin has read it yet

**Save CSV**, above each table, saves the rows on screen in the order shown. It adds columns for the evidence ID, the matching process, the plugin run and the image SHA-256. Timeline rows come from many plugins, so they name no run.

- Text that a spreadsheet would run as a formula gets a leading apostrophe, because malware can choose that text. **Export case** keeps the exact values, so take care when you open those files in a spreadsheet
- A file saved from **Accounts** contains credentials
- Save outside the case folder. The save is recorded in the audit log, with the file's SHA-256

### Flags

Flags are leads to check, not verdicts. Each one shows its reason and a severity.

| Flag | Severity | When it appears |
|------|----------|-----------------|
| Hidden | High | A memory scan found the process, the active process list did not, and it has no exit time |
| Unexpected location | High | A Windows system program ran from outside its normal folder. `explorer.exe` belongs in `C:\Windows`. `svchost.exe`, `dllhost.exe`, and `rundll32.exe` belong in `System32` or `SysWOW64`. `lsass.exe`, `services.exe`, `csrss.exe`, and similar belong in `System32` |
| Injection | High or medium | `malfind` reported private executable memory. High when it starts with an MZ header |
| Multiple | Medium | More than one running copy of `smss.exe`, `wininit.exe`, `lsass.exe`, `services.exe`, or `lsm.exe`. Exited copies do not count |
| Unusual path | Medium or low | The program ran from a temporary, recycle bin, `Users\Public`, or `PerfLogs` folder, or a script host was given a file there. Low when it ran from AppData, as many normal apps do |
| Loader | Medium or low | A mapped file is missing from the loader's module lists. The main program's normal absence from the init list is ignored. Low for files in Windows system folders and DLLs whose file name could not be read. Not used when none of a process's modules are listed, because its lists could not be read |
| Replaced | High or medium | The main program in memory is not the one Windows started, or is not mapped the normal way. Medium for a DLL |
| Deleted file | High or medium | The file behind a running program was set to be deleted. Medium for other loaded files, and when Windows has no file for the program |
| Disguised | High or low | The process gives a different program name than Windows recorded. Low when only the folder differs |
| Thread | Medium | A thread started in memory with no file behind it, in a second program, or in memory not mapped the normal way |
| Logging | High or medium | An event logging function returns at once. Medium when it jumps elsewhere, as security tools do |
| Hidden service, Hidden driver | Medium | In memory but missing from the lists Windows keeps. These appear in **Tampering**, not on a process |
| Network | Info | The process has connections to public or private addresses |
| WOW64, Exited | Info | A 32-bit process on 64-bit Windows, or a process that has ended |

Location rules use the path of the program, not its arguments. If the command line was no longer in memory, these rules cannot be applied.

### Linking rows to processes

Windows reuses PIDs, so a PID alone does not identify a process. VolTrace also compares times. A match that is not certain is labelled **Uncertain**, and rows are never matched by name alone.

### Plugins

| Choice | Engine | What it stores |
|--------|--------|----------------|
| Processes | Vol 3 | `windows.pslist`, the hidden process scan (`psxview`), and `windows.cmdline`. Falls back to Volatility 2 `pslist` when Volatility 3 cannot list processes |
| Connections | Vol 3 | `windows.netscan`, then `windows.netstat` if that finds nothing. Uses Volatility 2 `connscan` instead when the profile starts with `WinXP` or `Win2003` |
| Injections | Vol 3 | `malfind` results with bytes and disassembly, then the memory ranges (`windows.vadinfo`) of those processes |
| Loader lists | Vol 3 | `ldrmodules`. The table opens on flagged rows. Choose **All** for the rest |
| Autostart and program history | Vol 3 | Services, scheduled tasks, Run and RunOnce keys (machine, user, and 32-bit), UserAssist, and Shimcache, each recorded separately |
| Console text | Vol 3 or Vol 2 | `windows.cmdscan` and `windows.consoles`, or Volatility 2 `consoles` when a profile is saved |
| DLLs | Vol 3 | `windows.dlllist` |
| Kernel modules | Vol 3 | `windows.modules` |
| Process owners | Vol 3 | `getsids`: the account and integrity level of each process |
| Amcache | Vol 3 | `registry.amcache`: programs, files and drivers, with SHA-1 |
| Hidden services and drivers | Vol 3 | `svcdiff` (64-bit Windows 10 build 15063 or later) and `drivermodule` |
| Process tampering | Vol 3 | `pebmasquerade`, `processghosting`, and `hollowprocesses`. Slow |
| Suspicious threads | Vol 3 | `suspicious_threads`. Slow |
| Tampered logging | Vol 3 | `etwpatch`. Slow |
| Files | Vol 3, then Vol 2 | `filescan` names and offsets. It does not dump files |
| Windows | Vol 3, then Vol 2 | Window titles. Volatility 3 2.28 could not read them on the Windows 10 and 11 images tested, and VolTrace says so |
| Timeliner | Vol 3, then Vol 2 | When threads started and ended, drivers were unloaded, and symbolic links were created. File system (MFT) events too if `yara-python` is installed. Slow |
| SAM hashes, LSA secrets, Cached domain hashes | Vol 3, then Vol 2 | `hashdump`, `lsadump`, and `cachedump`. Volatility 3 needs `pycryptodome` for these |
| Connections (Windows XP) | Vol 2 | `connscan`. Replaces the stored connections |
| Shellbags | Vol 2 | Folders opened in Explorer |
| Clipboard | Vol 2 | Copied text |

Slow choices take several minutes each, so they are not selected for you. Neither are account hashes and secrets, because they store credentials in the case and in its export.

To load memory ranges for one process, select it and open **Memory ranges** in the details pane.

A Shimcache time is when the file was last modified, not when it ran. An Amcache entry shows that a file was present, not that it ran. Its hash may be of another version of the file at that path. The timeline says what each time means. All times are UTC.

### Keyboard

| Key | Action |
|-----|--------|
| `/` | Filter the table |
| Up, Down, Home, End | Move between rows |

## Memory Trace and Evidence Threads

Open **Trace** and press **Build Trace** once processes exist. Uncertain links are dashed.

- **Process tree** shows parents and children. **Around selection** shows everything linked to one node.
- **Source** in the details pane shows the plugin, run, stored file, its SHA-256, and the row as the plugin wrote it.
- **Start thread** collects the selected item, the evidence linked directly to it, and its parent processes. Each save keeps the earlier version. Threads can be verified or rejected. Deleting one keeps its history in the case.

## AI reports

Configure the report writer in **Settings**: endpoint (default `http://127.0.0.1:11434/v1`), model (default `llama3.2`), and optional API key. The key is stored as `ai.key` with restrictive permissions, never in plaintext `ai.json`.

- **Report** produces model-generated synthesis with an explicit outcome (`provider_success`, `validation_failed`, `provider_unavailable`, or `deterministic_only`).
- Local is the default. Any endpoint on another computer needs a redaction preview and confirmation, even in local mode. User names, profile paths, and IP addresses are masked. Read the preview: masking cannot recognise every identifying detail.
- Uncited claims are dropped. Stale narratives are flagged when the graph hash changes.
- AI prose is never labeled as a verified observation.

Reports are written under `ai/report_*.md` in the case and copied into the export bundle at the next export. Writing a report does not change an existing bundle.

## Export and verification

**Export case** writes a frozen evidence bundle into `export/`. It does **not** rebuild the Trace graph or rerun plugins. Build Trace first. If Trace is out of date, the export says so in the app and in `export_receipt.json`. After export, the app verifies the bundle and shows the result. Verification fails if a file is missing, changed, or not listed in the manifest.

### CSV projections

`processes.csv`, `connections.csv`, `findings.csv`, `timeline.csv`, `persistence.csv`, `clipboard.csv`, `accounts.csv`, `files.csv`, `windows.csv`, `ldr_modules.csv`, `detections.csv`, `process_owners.csv`

### Trace and investigation artifacts

`trace_graph.json`, `case_brief.json`, `evidence_threads.json`, `investigation_report_deterministic.md`

### Evidence and audit

`observations.json`, `analysis_runs.json`, `source_artifacts.json`, `audit_events.json`, `ai_runs.json`

### AI (when a narrative exists)

`ai_narrative.json`, `ai_narrative_report.md`, `investigation_report.md`

### Integrity

`manifest.json`, `manifest.sha256`, `export_receipt.json`

## Evidence vocabulary

| Term | Meaning |
|------|---------|
| Source artifact | Immutable plugin stdout/stderr under `jobs/<job-id>/` with SHA-256 |
| Observation | Normalized row with stable ID (not display order) |
| Assertion / edge | Rule-derived relationship with ruleset version and confidence class |
| AI claim | Model synthesis or hypothesis — requires analyst verification |

## Building from source

### Requirements

- Rust stable (edition 2021)
- Node.js and npm
- [Tauri 2 prerequisites](https://tauri.app/start/prerequisites/) for your OS (WebView2 and MSVC build tools on Windows; Xcode Command Line Tools on macOS)

### Install dependencies

```bash
npm install
npm --prefix ui install
```

### Develop

```bash
npm run dev
```

That runs `tauri dev`. The Vite frontend listens on `http://localhost:1420`.

To work on the interface with made-up data and no backend, run `npm --prefix ui run dev` and open `http://localhost:1420/?mock`. Add `&empty`, `&welcome`, or `&files=50000` for other states. Release builds do not contain this data.

### Release bundle

```bash
npm run build
```

Targets are NSIS on Windows and `.app` / DMG on macOS (`src-tauri/tauri.conf.json`).

### Tests

```bash
cargo test --workspace
```

The tests use a small stand-in for Volatility, so they need no memory image. They also run on macOS and Windows for each pull request.

### Layout

| Path | Role |
|------|------|
| `crates/voltrace-core` | Case SQLite store, Trace graph, export, AI narration |
| `crates/voltrace-bridge` | Volatility 3/2 runner and output parsers |
| `crates/voltrace-cli` | Command-line case runner |
| `src-tauri` | Tauri desktop shell and IPC commands |
| `ui` | React frontend |
| `docs` | Case schema notes and plugin evaluation notes |

## CLI reference

From the repo root:

```bash
cargo run -p voltrace-cli -- <command> …
```

| Command | Arguments | Purpose |
|---------|-----------|---------|
| `check` | | Show what the chosen Volatility 3 can do |
| `create` | `<case-dir>` | Create a case at that path |
| `ingest-local` | `<case-dir> <dump-path> [--replace]` | Hash a local raw dump into the case. `--replace` allows a different image and clears the old rows |
| `pslist` | `<case-dir>` | Read processes |
| `netscan` | `<case-dir>` | Network job |
| `malfind` | `<case-dir>` | Injections |
| `extended` | `<case-dir>` | Network + Injections + Loader anomalies |
| `cmdline` | `<case-dir>` | Command lines |
| `modules` | `<case-dir>` | Kernel modules |
| `dlls` / `dlllist` | `<case-dir>` | DLLs |
| `persistence` | `<case-dir>` | Persistence plugins |
| `consoles` | `<case-dir>` | Console text |
| `fill` | `<case-dir>` | Modules + DLLs |
| `clipboard` | `<case-dir>` | Clipboard (Vol 2) |
| `sam` / `hashdump` | `<case-dir>` | SAM hashes |
| `lsa` / `lsadump` | `<case-dir>` | LSA secrets |
| `cached` / `cachedump` | `<case-dir>` | Cached domain hashes |
| `suggest` | `<case-dir>` | Suggest Volatility 2 profile |
| `connscan` | `<case-dir>` | Volatility 2 connscan |
| `filescan` | `<case-dir>` | File names and offsets |
| `timeliner` | `<case-dir>` | Extra timeline events |
| `wndscan` | `<case-dir>` | Window titles |
| `shellbags` | `<case-dir>` | Volatility 2 shellbags |
| `ldrmodules` / `loader` | `<case-dir>` | Loader anomalies |
| `tampering` | `<case-dir>` | Replaced, deleted and disguised programs |
| `threads` | `<case-dir>` | Suspicious threads |
| `logging` | `<case-dir>` | Tampered event logging |
| `hidden` | `<case-dir>` | Hidden services and drivers |
| `amcache` | `<case-dir>` | Amcache programs and hashes |
| `owners` | `<case-dir>` | Process owners |
| `vadinfo` | `<case-dir> <pid>` | VAD ranges for one PID |
| `reprocess` | `<case-dir>` | Read stored plugin output again with the current parsers |
| `status` | `<case-dir>` | Print what was run, failed, or found nothing |
| `summary` | `<case-dir>` | Print case counts and job status |
| `trace` / `brief` | `<case-dir>` | Build and persist Memory Trace + case brief |
| `export-report` | `<case-dir>` | Build Trace again, then write the export bundle under `<case-dir>/export` |
| `verify` | `<case-dir>` | Verify the export bundle |
| `narrative` | `<case-dir> [--cloud]` | Generate an AI narrative report |
| `--version` | | Print `voltrace-cli` version |

### Environment variables

| Variable | Effect |
|----------|--------|
| `VOLTRACE_VOL3`, `VOLTRACE_VOL2` | Volatility executables for local runs, used when no path is saved |
| `VOLTRACE_HOME` | Folder for saved settings and the symbol cache, instead of the machine folder |

The app and the CLI share these settings.
