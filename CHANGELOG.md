# Changelog

## 0.7.0 — Installers

### Added

- Installers for Windows x64, Macs with Apple silicon, and Macs with Intel, built by GitHub with checksums and a record of where they were built. They are not signed
- The first screen finds copies of Volatility 3 on the computer, or shows how to get one. A copy is never started before you choose it
- A note when the chosen Volatility 3 is not the tested version (2.28.2)
- The Volatility Software License 1.0 as a second license, beside MIT
- A new logo and app icon

### Changed

- Settings and symbols are kept per user, so no administrator is needed: `%LOCALAPPDATA%\VolTrace` on Windows, `~/Library/Application Support/VolTrace` on Mac
- On a Mac, settings from the old shared folder are copied once, and its symbols are still used. On Windows they are not taken over, because any user of the PC can change that folder. Your earlier Volatility 3 is offered as a choice, and AI settings must be entered again
- macOS 13.1 or later is required. The interface did not display properly on older versions

### Fixed

- On Windows, each plugin could open a console window


## 0.6.0 — Volatility 3 first

### Added

- Files, SAM hashes, LSA secrets, cached domain hashes and extra timeline events from Volatility 3. Until now they needed Volatility 2, which has no profile for current Windows versions
- A feature check in **Settings**, and `voltrace-cli check`: which features the chosen Volatility 3 has, and what is missing, such as `pycryptodome` for account hashes
- What each Timeliner date means, such as **thread started** or **driver unloaded**
- **Search all evidence**, at the top of the window: every table, DLLs and memory ranges at once. It also lists what was not searched because no plugin has read it yet
- **Save CSV** on every table: the rows on screen, in that order, with their evidence IDs, the plugin run they came from, and the image SHA-256

### Changed

- Volatility 2 runs for these only when Volatility 3 does not have the plugin or cannot read this version of Windows. Finding nothing is a result, and does not start Volatility 2
- The filter on a table also matches values that have no column, such as offsets
- Account hashes and secrets are not selected for you, because they store credentials in the case
- Timeliner collects only events that VolTrace does not read elsewhere, so the timeline has no duplicates

### Never reported as "None"

- Account hashes, when the registry data they need is not in the image
- Window titles, when Volatility 3 returns none at all. Every running desktop has windows

### Volatility 2.28 problem that VolTrace works around

- The normal output of `timeliner` gives every row the dates of the last item. VolTrace reads its body file, which has the right dates

## 0.5.0 — Signs of tampering

### Added

- **Tampering**: replaced programs (`hollowprocesses`), deleted program files (`processghosting`), disguised programs (`pebmasquerade`), suspicious threads (`suspicious_threads`), changed event logging (`etwpatch`), hidden services (`svcdiff`) and hidden drivers (`drivermodule`). Flags appear on the process and in Trace, each with its reason
- **Amcache** in Program history, with SHA-1. The hash also shows on processes and autostart entries at the same path, unless Amcache has several hashes for it
- **Runs as**: the account and integrity level of each process (`getsids`)
- **Partial** in the sidebar when only some of a view's checks have run, instead of **None**
- `detections.csv` and `process_owners.csv` in the export, and a SHA-1 column in `persistence.csv`
- A clear message when the chosen Volatility 3 does not have a plugin

### Volatility 2.28 problems that VolTrace works around

- `pebmasquerade` swaps its two "spoofed" columns, and they only compare text lengths. VolTrace compares the two program paths instead
- `amcache` removes leading zeros from SHA-1 values. VolTrace puts them back
- `suspicious_threads` prints an unfilled placeholder in one message. VolTrace removes it

### Changed

- Cases use schema v5. A backup is made first, and earlier versions cannot open a migrated case
- Trace built with the older rules is marked out of date

## 0.4.1 — Stop, and say when a plugin cannot work

### Added

- **Stop** in Activity. It ends Volatility and every process it started, skips the plugins still waiting, and keeps results that are already stored. It also stops the hashing of an image
- **Not supported**, a new status for a plugin that cannot read this version of Windows. Some plugins only log this and return no rows, which VolTrace showed as **None found**
- Tests and the UI build run on macOS and Windows for each pull request

- A warning when `netstat` replaces `netscan`. On Windows 11 build 26100, `netscan` returns nothing and `netstat` misses active and closed connections

### Fixed, after checking against a real Windows 11 image

Choose **Read stored output again** to apply these to an existing case.

- Scheduled tasks and DLLs whose names could not be read were left out. On the test image that was 186 of 300 task rows and 61 of 7,038 DLLs
- Each service was listed about twice, and every running service whose path was written with `%SystemRoot%` was said to have a different path in memory
- Loader flagged normal Windows apps whose module lists were paged out, Windows resource files, and DLLs whose file name could not be read
- Counts and handles from `cmdscan` were shown as typed commands
- Packaged apps in Shimcache were shown as a row of raw fields

### Changed

- Closing the app ends a plugin that is still running
- Recorded commands put quotes around paths that contain spaces

### Removed

- Support for images on another computer over SSH, including `VOLTRACE_SSH_VOL3` and `VOLTRACE_SSH_VOL2`. No part of the app could start it. Older cases that use it still open, but plugins need a local copy of the image

## 0.4.0 — Accurate evidence, new interface

Results in cases made with earlier versions can be wrong or incomplete in the ways listed under Fixed. Open the case and choose **Read stored output again**, then run any plugin still marked **Older**.

### Fixed: missing or misread data

- Machine-wide Run keys were never found. RunOnce and 32-bit keys were not read
- Services showed their start type instead of their state. Service DLLs and registry paths were dropped
- Scheduled tasks had no times, arguments, or enabled state
- Injections showed disassembly in place of the bytes
- One invalid byte in plugin output discarded all of it
- IPv6 addresses without a port were split in the wrong place
- The Windows build was not recorded, so Volatility 2 plugins were offered for builds they do not support

### Fixed: wrong findings

- Exited processes were marked Hidden
- `C:\Windows\explorer.exe` was flagged as an unexpected location
- Loader flagged nearly every process and missed DLLs unlinked from all three lists
- Path rules looked at arguments as well as the program path
- Multiple counted exited processes
- Reused PIDs linked evidence and parents to the wrong process, and some rows were matched by name
- Listening and loopback sockets scored as outside connections
- Hidden processes carried the MITRE ID for process hollowing. They now use Rootkit (T1014)
- A new thread pulled in unrelated processes. It now holds the item, its direct evidence, and its parents

### Fixed: stale state and integrity

- Choosing another image kept the old image's rows
- A run that found nothing was recorded as a failure, and a failed run did not say that its rows were old
- A case stayed busy after the app closed during a job
- Trace did not say when it was out of date, and left out some files and loader rows without saying so
- Events with no time sorted to the top of the timeline
- Writing an AI report broke an export that had been verified. Verification ignored extra files
- Redaction masked only the first user name in a text, and missed IPv6 and Windows XP profile paths
- An endpoint on another computer could receive case data without confirmation
- The backup made before migration could miss recent writes

### Added

- New interface: grouped sidebar, overview, sortable and filterable tables, details pane with sources, activity log, light and dark themes, row density
- **Read stored output again**, and the CLI commands `reprocess`, `status`, and `verify`
- `VOLTRACE_HOME` to keep settings in another folder
- End-to-end tests that run the CLI against a stand-in Volatility

### Changed

- Case format **4**. Version 0.3.0 cannot open a migrated case. See [docs/case-schema-v4.md](docs/case-schema-v4.md)
- Uses the `windows.malware.*` plugin names first, with the older names as a fallback
- Error messages name the plugin that failed
- Connections no longer try `connscan` after an empty netscan and netstat. It supports only Windows XP and 2003, whose profiles already use it directly

## 0.3.0 — Trustworthy evidence

Forensic integrity foundations for Memory Trace: stable observation identity, immutable plugin artifacts, auditable analyst work, frozen verifiable exports, and epistemically honest AI.

### Added

- **Sequential SQLite migrations** via `PRAGMA user_version` (schema v3) with pre-migration `case.db` backup
- **Analysis runs / source artifacts / observations** — immutable plugin outputs under `jobs/<job-id>/`, stable `obs:…` IDs from image hash + locator + row digest
- **Trace graph v2** — nodes reference observation IDs; edges carry derivation, confidence class, ruleset version; heuristic `touched_path` labeled as candidate
- **Audit ledger** — append-only hashed `audit_events` for create, analysis, graph build, AI, threads, export
- **Revisioned threads** — `thread_revisions`, explicit Save / verify / reject, tombstone instead of hard delete
- **Frozen export** — atomic staging publish, `manifest.json` + `manifest.sha256` + `export_receipt.json`; no Trace rebuild during export; verify API
- **Evidence resolver** — typed resolution to observation, source run/artifact, tab, raw row; citation jump + evidence drawer
- **AI claims model** — synthesis vs hypothesis, explicit outcomes (`provider_success`, `validation_failed`, `provider_unavailable`, `deterministic_only`), drop uncited claims, stale narrative detection
- **Bounded Trace UX** — kind/score filters, process-tree vs focus-neighborhood layout, paged node list, Investigation Summary panel
- API key stored outside plaintext `ai.json` (`ai.key` with restrictive permissions); cloud path redacts usernames/paths

### Changed

- Case format **3**; Trace graph format **2**; app version **0.3.0**
- Export no longer rebuilds Memory Trace or overwrites reports silently
- AI narrative report kept separate from deterministic report content in export bundle
- Top-bar status banner for export / notices / errors (Reveal folder + dismiss)
- AI reports written under `ai/report_*.md` and copied into export as `ai_narrative_report.md`
- Working theories carry observed activity, supporting evidence reasons, and next steps; report leads with theories and labeled evidence refs

### Deferred

- Force-directed full-artifact layout, SOAR import, model-generated next steps, CLI `resolve`

## 0.2.0 — Memory Trace

Investigator-facing evolution of VolTrace DFIR: deterministic Memory Trace graph, Evidence Threads, extended timeline, hybrid AI reports, and versioned case artifacts.

### Added

- **Memory Trace graph** — scored nodes/edges from case artifacts (`trace_graph.json`, format v1)
- **Case brief** — compact non-sensitive summary with investigation gaps (`case_brief.json`, format v1)
- **Evidence Threads** — persisted paths through the graph with pin/annotate/delete in `case.db`
- **Trace tab** — process-tree canvas, scored node list, thread rail, report preview
- **Local AI narrator** — OpenAI-compatible endpoint (Ollama/LM Studio); citation-validated JSON narrative
- **Hybrid cloud path** — redaction manifest, opt-in consent, stripped secrets by default
- **Investigation report** — Markdown export under `export/investigation_report.md`
- CLI: `trace` / `brief`, `export-report`, `narrative`, `--version`
- Case meta: `voltrace_version`, `case_format` (2)

### Changed

- Timeline rebuild now includes persistence, console, and injection signals
- Export case also writes trace graph, brief, threads, and report
- App version **0.2.0** (workspace, Tauri bundle, UI)

## 0.1.0

Initial Windows memory triage app: Volatility 3/2 jobs, case SQLite store, process/network/injection/persistence views, CSV export.
