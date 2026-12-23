# Case schema v4 (VolTrace 0.4)

`PRAGMA user_version = 4`. Builds on [schema v3](case-schema-v3.md). Observation IDs are computed as before, so saved threads and citations still resolve.

## New table

| Table | Role |
|-------|------|
| `dataset_runs` | For each kind of evidence, the run and plugin that produced the stored rows, the row count, and when they were stored |

`dataset_runs` is what separates "found nothing" from "never run", and shows when rows come from a run before the latest one.

## New columns

| Column | Meaning |
|--------|---------|
| `findings.disasm`, `findings.notes` | Disassembly and notes, kept apart from the hex bytes in `preview` |
| `persistence.at_meaning` | What the time means, for example "file modified" |
| `timeline.sort_at` | UTC time in one format, used for ordering. Null when the event has no time |
| `timeline.meaning` | What happened at that time |

New indexes: `vads_pid` and `dlls_pid`.

## Migration

The case is backed up before any change, including writes still held in the SQLite write-ahead log. Rows read by an older version are marked as such until the stored output is read again or the plugin is run again. Runs from before v3 may have no stored output. For those, run the plugin again.

Version 0.3.0 cannot open a v4 case. To go back, use the backup.
