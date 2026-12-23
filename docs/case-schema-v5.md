# Case schema v5 (VolTrace 0.5)

`PRAGMA user_version = 5`. Builds on [schema v4](case-schema-v4.md). Observation IDs are computed as before, so saved threads and citations still resolve.

## New tables

| Table | Role |
|-------|------|
| `detections` | Rows from the plugins that look for tampering. `kind` is the dataset, such as `hollowing`. `finding` is a short code for what was seen, which the triage rules judge |
| `process_owners` | One row per process: account SID, account name and integrity level |

`finding` values:

| `kind` | `finding` |
|--------|-----------|
| `hollowing` | `base`, `program`, `library` |
| `ghosting` | `deleted`, `no_file` |
| `masquerade` | `name`, `folder` |
| `threads` | `no_file`, `other_program`, `protection` |
| `etwpatch` | `return`, `jump` |
| `svcdiff` | `hidden` |
| `drivermodule` | `unknown`, `known` |

## New column

| Column | Meaning |
|--------|---------|
| `persistence.sha1` | Set for Amcache rows only. It is part of the observation ID of those rows |

The hash shown on processes and autostart entries is matched by path when the case is read. It is not stored.

## Migration

The case is backed up before any change. No existing row changes, so stored output does not need to be read again. Versions before 0.5.0 cannot open a v5 case. To go back, use the backup.
