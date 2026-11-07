# Changelog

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
