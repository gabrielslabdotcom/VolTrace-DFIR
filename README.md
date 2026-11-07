# VolTrace DFIR

License: [MIT](LICENSE).

VolTrace DFIR is a Windows memory triage app. It keeps a case, hashes a raw memory dump, and asks Volatility 3 (and optionally Volatility 2.6) for process, network, injection, persistence, and related checks. Version **0.3.0** adds Memory Trace — a scored evidence graph — plus trustworthy export (stable observation IDs, immutable plugin artifacts, auditable threads, and a verifiable export bundle).

See [CHANGELOG.md](CHANGELOG.md) for release history.

## What's new in 0.3.0

- Stable observation IDs (`obs:…`) derived from the image hash, locator, and row digest — not display order
- Immutable plugin stdout/stderr under `jobs/<job-id>/` with SHA-256 source artifacts
- Append-only, hash-chained audit ledger for create, analysis, graph build, AI, threads, and export
- Revisioned Evidence Threads (Save creates a revision; verify / reject; tombstone instead of hard delete)
- Frozen export with `manifest.json`, `manifest.sha256`, and `export_receipt.json`; export does not rebuild Trace or rerun plugins
- AI claims model with explicit outcomes; uncited claims are dropped; stale narratives are flagged when the graph hash changes

Opening an older case migrates it to schema v3 (`PRAGMA user_version = 3`). The app backs up `case.db` before migrating. See [docs/case-schema-v3.md](docs/case-schema-v3.md).

## Prerequisites

Before the first case: the app is installed, Volatility 3 is chosen, a raw dump is on this computer, and the network is available for the first symbol download. If you need clipboard, accounts, shellbags, console history from Volatility 2, or the other Volatility 2 scans, also choose Volatility 2.6 and a profile.

### Required

These are the minimum to run process triage on a local raw dump.

| What | You need |
|------|----------|
| Host | Windows 10 or 11 (x64), or macOS. On Windows, Microsoft Edge WebView2. Current Windows 10 and 11 already include it. |
| VolTrace DFIR | The installer you were given. On Windows that is `VolTrace DFIR_0.3.0_x64-setup.exe`. On Mac it is `VolTrace DFIR.app`, or the DMG that contains it. |
| Volatility 3 | A separate install. VolTrace DFIR does not include Volatility, Python, Rust, or Node. On Windows select `vol.exe`. On Mac select the `vol` executable. Select the Volatility 3 executable. Leave the Volatility 2 `volatility.exe` for **Choose Volatility 2**. |
| Memory image | A Windows raw physical memory dump on the same computer as the app. The dump is hashed in place and stays where it is. VolTrace DFIR does not convert E01, AFF4, or hibernation files. |
| Machine folder | A writable folder for the saved Volatility path and the symbol cache: `C:\ProgramData\VolTrace` on Windows, or `/Library/Application Support/VolTrace` on Mac. Creating the Mac folder can require an administrator the first time. |
| First analysis | Network access so Volatility 3 can download Microsoft symbol files into the `symbols` folder under that path, and free disk space there. The first process list can take several minutes. If the computer is offline, or the symbols cannot be downloaded, Volatility reports an unsatisfied requirement or that it found no suitable symbol table, and the process list does not load. |

### Optional

These are needed only for specific plugins or features.

| What | You need |
|------|----------|
| Volatility 2.6 | A separate executable, chosen with **Choose Volatility 2** and saved as `volatility2.txt` beside the Volatility 3 path. Clipboard text, SAM hashes, LSA secrets, cached domain hashes, and Shellbags need it. So do **connscan**, **filescan**, **timeliner**, and **wndscan**. Console text uses Volatility 2 `consoles` when a profile is saved, and Volatility 3 otherwise. Network uses connscan when the case profile starts with `WinXP` or `Win2003`, and when netscan and netstat are both empty. If Volatility 3 cannot return a process list, the app can fall back to Volatility 2 `pslist` when this executable and a profile are set. |
| Volatility 2 profile | One profile for the case. The list in the app is `WinXPSP2x86`, `WinXPSP3x86`, `Win7SP1x86`, `Win7SP1x64`, and `Win10x64_14393`. You can type any other profile name from that Volatility 2 install. **Suggest profile** runs `imageinfo`. You still choose the profile. If the image is a Windows build newer than 14393, clipboard, SAM hashes, LSA secrets, cached domain hashes, and Shellbags stay off because Volatility 2.6 has no profile for that build. Console text still runs through Volatility 3. |
| AI narrator | A local OpenAI-compatible endpoint (default `http://127.0.0.1:11434/v1`, model `llama3.2`), such as Ollama or LM Studio. Without it, report generation falls back to deterministic-only content. Cloud use is optional and requires a redaction preview plus explicit confirmation. |

### Volatility 3 install (your responsibility)

Install Volatility 3 from the [Volatility 3 project](https://github.com/volatilityfoundation/volatility3) using that project's instructions for your operating system. That is typically Python 3 plus a `vol` or `vol.exe` entry point.

After it is installed, confirm that executable runs and includes the Windows plugins. VolTrace DFIR calls `windows.pslist`, `windows.info`, and the other `windows.*` plugins named under Triage workflow, including `windows.netscan`, `windows.netstat`, `windows.psxview`, `windows.malfind`, `windows.ldrmodules`, `windows.vadinfo` (per process), `windows.cmdline`, `windows.modules`, `windows.dlllist`, `windows.svcscan`, `windows.registry.scheduled_tasks`, `windows.registry.printkey`, `windows.registry.userassist`, and `windows.shimcachemem`.

In the app, use **Choose Volatility 3** once for this machine. The path is saved in `volatility.txt` under the machine folder above.

## Install

Volatility 3 and the memory dump are covered under Prerequisites.

**Windows.** Run the setup exe. It installs for the current user only, puts `VolTrace DFIR.exe` in `%LOCALAPPDATA%\VolTrace DFIR`, and adds a Start menu shortcut named VolTrace DFIR. Start it from the Start menu. To install on another PC, copy the setup exe. Do not copy an already-installed exe.

**Mac.** Open `VolTrace DFIR.app`. If macOS blocks it, allow it in Privacy & Security, or right-click the app and choose Open.

## Configure Volatility

After the app is open, use **Choose Volatility 3** in the side panel and select that computer's Volatility 3 executable (`vol.exe` on Windows, `vol` on Mac). **Read processes** stays off until this is set. Leave `volatility.exe` for **Choose Volatility 2**.

**Choose Volatility 2** is optional. See Prerequisites for which plugins need it. The executable is saved on this machine as `volatility2.txt` beside the Volatility 3 path. Choose a profile for that case. The profile list is `WinXPSP2x86`, `WinXPSP3x86`, `Win7SP1x86`, `Win7SP1x64`, and `Win10x64_14393`. Type any other profile name from that Volatility 2 install. **Suggest profile** runs `imageinfo` and shows the suggestion. You still choose the profile. If the image is a Windows build newer than 14393, clipboard, SAM hashes, LSA secrets, cached domain hashes, and Shellbags stay off because Volatility 2.6 has no profile for that build. Console text still runs through Volatility 3.

The Volatility 3 choice is saved for the whole machine:

- Windows: `C:\ProgramData\VolTrace\volatility.txt`
- Mac: `/Library/Application Support/VolTrace/volatility.txt`

**Change Volatility 3** replaces the saved path. The app can run only the plugins that this Volatility install actually has.

VolTrace DFIR tells Volatility to keep its cache in the machine folder: `C:\ProgramData\VolTrace` on Windows and `/Library/Application Support/VolTrace` on Mac. Downloaded symbols go in the `symbols` folder under that path. A symbol package you already have can sit there as `windows.zip`. Network access and the first download are covered under Prerequisites.

## Cases

**New case** creates `Documents\VolTrace\cases\Name.voltrace` under your user profile (`%USERPROFILE%` on Windows, your home folder on Mac). A case is that folder, with `case.db` inside. **Open** selects an existing case folder, including an older `.lumen` case or a case from a previous default location.

## Triage workflow

The steps are the same on Windows and Mac.

1. **New case**, or **Open** a case folder.
2. **Choose Volatility 3** and select `vol.exe` (Windows) or `vol` (Mac).
3. **Choose a raw dump** on this computer. Wait until the hash job finishes. The dump stays where it is. The app does not copy it into the case.
4. **Read processes.**
5. Check the plugins you want and press **Run selected**.
6. Review the tabs. Select a process or finding to load that process's DLLs and any stored VADs.
7. **Build Trace** when you want the evidence graph. **Export case** when you want the frozen bundle.

### Process flags

**Read processes** stores the command line for every process that still has one, compares the list with a pool scan, and marks a process **Hidden** when the pool scan sees it and the process list does not. If none are hidden, the process view says so.

| Flag | When it appears |
|------|-----------------|
| Unusual path | Command line under Temp, AppData, Documents and Settings, or Recycler |
| Unexpected location | `explorer.exe`, `svchost.exe`, `csrss.exe`, `lsass.exe`, `services.exe`, or `smss.exe` whose command line is outside `System32` and `SysWOW64` |
| Multiple | `smss.exe`, `wininit.exe`, `lsass.exe`, `services.exe`, or `lsm.exe` appears more than once |

The detail pane shows the full command line. If the arguments were no longer in memory, it says so.

### Plugins

**Select extended** checks Network, Injections, and Loader anomalies. **Select fill-in** checks Modules and DLLs. Neither preset starts a job — press **Run selected**.

| Plugin | Engine | What it stores |
|--------|--------|----------------|
| Network | Vol 3, then Vol 2 fallback | Tries `windows.netscan`, then `windows.netstat` if that list is empty, then Volatility 2 `connscan` when both are empty and Volatility 2 is configured. When the case profile starts with `WinXP` or `Win2003`, Network runs `connscan` instead. |
| Injections | Vol 3 | `windows.malfind` findings. After it finishes, VolTrace also loads VAD ranges for each process that had a finding. |
| Loader anomalies | Vol 3 | `windows.ldrmodules` rows. The Loader tab defaults to interesting rows (in memory but missing from a loader list, excluding `.mui` files). Use **Show all** for the rest. |
| Modules | Vol 3 | Kernel modules (`windows.modules`) |
| DLLs | Vol 3 | Per-process DLLs (`windows.dlllist`). Select a process to load that process's DLLs. |
| Console text | Vol 2 or Vol 3 | Volatility 2 `consoles` when a profile is saved; otherwise `windows.cmdscan` and `windows.consoles`. The Consoles tab shows the console process, title, attached process, and each command. Empty when the console host had already exited. |
| Persistence | Vol 3 | Services (`windows.svcscan`), scheduled tasks (`windows.registry.scheduled_tasks`), Run keys (`windows.registry.printkey`), UserAssist (`windows.registry.userassist`), and Shimcache (`windows.shimcachemem`) as separate jobs |
| Clipboard | Vol 2 | Clipboard Unicode text as text |
| SAM hashes | Vol 2 | `hashdump` rows as `username:rid:lmhash:nthash:::` |
| LSA secrets | Vol 2 | Readable secrets as text; binary secrets as hex |
| Cached domain hashes | Vol 2 | `cachedump` hashes |
| filescan | Vol 2 | File name and offset so you can filter for an executable. It does not dump the file. |
| timeliner | Vol 2 | Rows added to the timeline |
| wndscan | Vol 2 | Window title, process, and offset |
| Shellbags | Vol 2 | Each folder Explorer remembered, with the last access time |
| connscan | Vol 2 | Separate network scan choice (also used as Network fallback) |

**Suggest profile** lists every suggested Volatility 2 profile as its own **Use** button.

You can load VADs for any selected process from the detail pane (**Load VADs** / **Reload VADs**). That runs `windows.vadinfo` for that PID only.

### Tabs

Trace, Processes, Network, Injections, Loader, Modules, Timeline, Persistence, Clipboard, Consoles, Accounts, Files, Windows, and Shellbags.

Selecting a connection, injection, loader row, module, timeline event, persistence entry, or console also shows the matching process: its command line, console text, DLLs, other connections, and injection findings.

## Memory Trace and Evidence Threads

**Build Trace** (toolbar) or open the **Trace** tab after processes exist. Graph format v2 uses `obs:…` IDs. Heuristic edges show as candidates.

- Filter by artifact kind and minimum score; switch **Tree** vs **Neighborhood** layout; page the node list.
- Click an AI citation or **Open source** to resolve the observation, plugin run, and normalized row.
- Start an Evidence Thread from a node; **Save** creates a revision. Threads can be verified or rejected; they are tombstoned instead of hard-deleted.

## AI reports

Configure the narrator in the side rail: endpoint (default `http://127.0.0.1:11434/v1`), model (default `llama3.2`), and optional API key. The key is stored as `ai.key` with restrictive permissions, never in plaintext `ai.json`.

- **Generate report** produces model-generated synthesis with an explicit outcome (`provider_success`, `validation_failed`, `provider_unavailable`, or `deterministic_only`).
- Local is the default. Cloud requires a redaction preview and confirmation; usernames and paths are redacted on the cloud path.
- Uncited claims are dropped. Stale narratives are flagged when the graph hash changes.
- AI prose is never labeled as a verified observation.

Reports are written under `ai/report_*.md` in the case and copied into the export bundle when present.

## Export and verification

**Export case** writes a frozen evidence bundle into `export/`. It does **not** rebuild the Trace graph or rerun plugins. Build Trace first, or export will return `export_incomplete` (or proceed with warnings if allowed). After export, the app verifies the bundle automatically and shows the result in the status banner.

### CSV projections

`processes.csv`, `connections.csv`, `findings.csv`, `timeline.csv`, `persistence.csv`, `clipboard.csv`, `accounts.csv`, `files.csv`, `windows.csv`, `ldr_modules.csv`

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

That runs `tauri dev`. The Vite frontend listens on `http://127.0.0.1:1420`.

### Release bundle

```bash
npm run build
```

Targets are NSIS on Windows and `.app` / DMG on macOS (`src-tauri/tauri.conf.json`).

### Tests

```bash
cargo test --workspace
```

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
| `create` | `<case-dir>` | Create a case at that path |
| `ingest-local` | `<case-dir> <dump-path>` | Hash a local raw dump into the case |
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
| `sam` / `hashdump` | `<case-dir>` | SAM hashes (Vol 2) |
| `lsa` / `lsadump` | `<case-dir>` | LSA secrets (Vol 2) |
| `cached` / `cachedump` | `<case-dir>` | Cached domain hashes (Vol 2) |
| `suggest` | `<case-dir>` | Suggest Volatility 2 profile |
| `connscan` | `<case-dir>` | Volatility 2 connscan |
| `filescan` | `<case-dir>` | Volatility 2 filescan |
| `timeliner` | `<case-dir>` | Volatility 2 timeliner |
| `wndscan` | `<case-dir>` | Volatility 2 wndscan |
| `shellbags` | `<case-dir>` | Volatility 2 shellbags |
| `ldrmodules` / `loader` | `<case-dir>` | Loader anomalies |
| `vadinfo` | `<case-dir> <pid>` | VAD ranges for one PID |
| `summary` | `<case-dir>` | Print case counts and job status |
| `trace` / `brief` | `<case-dir>` | Build and persist Memory Trace + case brief |
| `export-report` | `<case-dir>` | Build Trace if needed, then write the export bundle under `<case-dir>/export` |
| `narrative` | `<case-dir> [--cloud]` | Generate an AI narrative report |
| `--version` | | Print `voltrace-cli` version |

Volatility paths for local CLI runs use the same saved machine paths as the app (`volatility.txt` / `volatility2.txt`), or the `VOLTRACE_VOL3` / `VOLTRACE_VOL2` environment variables when set.
