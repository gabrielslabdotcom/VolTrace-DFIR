# Case schema v3 (VolTrace 0.3)

`PRAGMA user_version = 3`. Meta `case_format` is set to `3` only after a successful migration.

## New tables

| Table | Role |
|-------|------|
| `analysis_runs` | One row per plugin execution (command, outcome, image hash) |
| `source_artifacts` | Immutable relative paths + SHA-256 for stdout/stderr |
| `observations` | Stable evidence IDs (`obs:…`) and canonical JSON |
| `observation_sources` | Links observations to the runs/artifacts that produced them |
| `rule_assertions` | Versioned derived relationships (optional persistence) |
| `audit_events` | Append-only hash-chained ledger |
| `thread_revisions` | Full history of analyst thread saves |
| `export_runs` | Export outcomes and manifest hashes |

## Identity

```
observation_id = sha256(v1 | image_sha256 | kind | locator | row_digest)
```

Process locator: `offset|create|pid` (never PID alone).

## Export

Frozen bundle under `export/` includes `manifest.json` and `manifest.sha256`. Export must not rebuild Trace.
