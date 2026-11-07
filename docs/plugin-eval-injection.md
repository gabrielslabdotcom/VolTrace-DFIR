# Injection-plugin lab eval (VolTrace)

Lab: Windows 10 x64 memory image (~7.5 GB), Volatility 3 **2.28.2**. Symbol cache under the VolTrace machine folder. Run date: 2026-10-01.

First `windows.pslist` took ~14 minutes (symbol cache warm-up for 3261 files). Later plugins on the same dump were much faster.

## Baseline

| Plugin | Exit | Wall time | JSON size | Rows | Notes |
|--------|------|-----------|-----------|------|-------|
| `windows.pslist` | 0 | ~830 s (cold cache) | 25 KB | 76 processes | Keys: PID, PPID, ImageFileName, Offset(V), Threads, Handles, SessionId, Wow64, CreateTime, ExitTime |
| `windows.dlllist` | 0 | **25 s** | 2.9 MB | 4562 | Keys: PID, Process, Base, Size, Name, Path, LoadTime, LoadCount |
| `windows.malfind` | 0 | **102 s** | 28 KB | 19 regions / 4 PIDs | Help marks plugin **deprecated**; still works. Keys include Protection, Tag, Start/End VPN, Hexdump, Disasm, Notes, PrivateMemory |

Malfind hits on this lab image (mostly expected noise on a defended host):

| PID | Process | Regions |
|-----|---------|---------|
| 2412 | MsMpEng.exe | 11 |
| 5604 | powershell.exe | 5 |
| 3304 | SearchApp.exe | 2 |
| 6040 | smartscreen.exe | 1 |

Typical row: `PAGE_EXECUTE_READWRITE`, `Tag=VadS`, `Notes=Function prologue`.

## Candidate results

### `windows.ldrmodules` — GO

| Metric | Value |
|--------|-------|
| Wall time | **49 s** (~0.5× malfind) |
| Rows | 4839 |
| JSON keys | `Pid`, `Process`, `Base`, `InLoad`, `InInit`, `InMem`, `MappedPath` |
| Parse stability | Stable object-array JSON; fits existing `flatten_rows` / `first_*` helpers |

**Signal / noise on this image**

- Any of InLoad/InInit/InMem false: **352 / 4839 (7.3%)** — too noisy to show raw.
- Classic hide pattern `InMem=true` and `InLoad=false`: **0** (good: low FP on a clean-ish lab dump).
- `(InLoad,InInit,InMem)=(true,false,true)`: **72** — almost always the process main EXE (normal; InInit often false for the image itself).
- All three false: **280** — mostly `.mui` resource mappings and similar; paths still under System32.

**Product rule:** store all rows (or at least anomaly candidates), but UI default filter should highlight:

1. `InMem=true` and (`InLoad=false` or both load/init false) with MappedPath not ending in `.mui`
2. Optionally badge processes that have any such row next to existing HIDDEN / injection markers

Malfind PIDs still had small ldr anomaly counts (4–19), mostly the noisy FFF/.mui class — complementary, not redundant with malfind.

### `windows.vadinfo` — GO (PID-scoped only)

| PID | Process | Time | Rows |
|-----|---------|------|------|
| 712 | lsass.exe | **3.2 s** | 147 |
| 828 | svchost.exe | **3.2 s** | 171 |
| 4320 | explorer.exe | **7.9 s** | 865 |

JSON keys: `PID`, `Process`, `Offset`, `Start VPN`, `End VPN`, `Tag`, `Protection`, `PrivateMemory`, `Parent`, `File`, `CommitCharge`.

**UX:** Do **not** run image-wide or put in “Select extended”. Use:

- on-demand for the selected process in the detail pane, and/or
- automatic follow-up for PIDs that already have malfind hits

Default table filter for triage: `Tag=VadS` and/or `PrivateMemory` and/or `PAGE_EXECUTE_READWRITE` (explorer alone is 865 rows unfiltered; RWX count was 0 on the three sample PIDs here while VadS/PrivateMemory tracked private regions well).

### YARA / `yarascan` — NO-GO (for now)

- Lab Volatility **2.28.2 has no `yarascan` / `windows.yarascan`**.
- Stand-in tested: `windows.vadregexscan --pid 712 --pattern 4d5a` (MZ bytes).
  - Time: **440 s (~7.3 min)** for one PID
  - Result: empty `[]`
- Full-image regex/YARA is too heavy for the desktop triage flow without curated rules and PID scoping.
- Revisit only if: (a) a YARA plugin is installed with the user’s Vol3, (b) VolTrace ships a small rule pack path under the machine folder, and (c) default is PID-scoped (selected process or malfind PIDs).

Closest malware plugins already in 2.28.2 that were **not** timed here but are worth a later pass: `windows.malware.hollowprocesses`, `windows.malware.suspicious_threads`, `windows.malware.malfind` (non-deprecated path).

## Go / no-go summary

| Plugin | Decision | Why |
|--------|----------|-----|
| `windows.ldrmodules` | **GO** | Fast, stable JSON, classic unlinked filter is quiet on clean image; pairs with malfind |
| `windows.vadinfo` | **GO, PID-only** | Seconds per process; too wide for global job; detail-pane / malfind follow-up |
| `yarascan` / vadregexscan | **NO-GO** | Missing YARA plugin; regex stand-in slow and empty on test |

## Implementation spec (GO plugins only)

Follow existing patterns in [`crates/voltrace-bridge/src/run.rs`](../crates/voltrace-bridge/src/run.rs), [`parse.rs`](../crates/voltrace-bridge/src/parse.rs), [`crates/voltrace-core/src/case.rs`](../crates/voltrace-core/src/case.rs), [`ui/src/App.tsx`](../ui/src/App.tsx).

### 1. Loader anomalies (`windows.ldrmodules`)

**Bridge**

- Add `JobKind::LdrModules` (`"ldrmodules" | "loader"`).
- `run_ldrmodules` via `run_simple(..., "windows.ldrmodules", &[], ...)`.
- Artifact: `jobs/ldrmodules.json`.
- Optional later: `--pid` when a process is selected.

**Parse**

```text
LdrModuleRow {
  pid, process, base,
  in_load, in_init, in_mem,   // bool
  mapped_path,
  source, raw_json
}
```

Map columns case-insensitively: `Pid`/`PID`, `InLoad`, `InInit`, `InMem`, `MappedPath`, `Base`, `Process`.

Derived flag for UI (not stored required):

```text
interesting = in_mem && (!in_load || !in_init)
              && !mapped_path.to_lowercase().ends_with(".mui")
```

**Case DB**

- New table `ldr_modules` (or reuse `findings` with `kind='ldrmodule'` — prefer dedicated table to keep injection hexdumps separate).
- Snapshot field `ldrModules: LdrModuleRow[]`.
- Export: `ldr_modules.csv` on Export case.

**UI**

- Plugin checkbox: **Loader anomalies** (`id: "ldrmodules"`).
- Add to **Select extended** together with Network + Injections (or a new “Select injection pack”: Injections + Loader anomalies).
- New tab or filter under Injections: show interesting rows by default; toggle “Show all”.
- Process badges / RelatedProcess: count of interesting ldr rows for that PID.

### 2. VAD detail (`windows.vadinfo`)

**Bridge**

- Add `JobKind::VadInfo` (`"vadinfo"`).
- Require PID: `run_vadinfo(case, pid)` → `windows.vadinfo --pid <pid>`.
- Artifact: `jobs/vadinfo.<pid>.json`.
- Do **not** wire into Fill-in / Extended presets without a PID.

**Parse**

```text
VadRow {
  pid, process, offset,
  start_vpn, end_vpn, tag, protection,
  private_memory, parent, file, commit_charge,
  source, raw_json
}
```

**Case DB**

- Table `vads` keyed by `(pid, start_vpn)` or replace-per-pid.
- API: `processVads(caseDir, pid)` similar to `processDlls`.

**UI**

- Detail pane section **VADs** when a process is selected: button **Load VADs** (runs job) or auto-load if already stored.
- Default filter chips: VadS / Private / Execute.
- Optional: after Injections job succeeds, queue vadinfo for each distinct malfind PID (background, best-effort).

### 3. Out of scope this round

- `yarascan` / rule packs
- Global `windows.vadinfo`
- Switching default malfind to `windows.malware.malfind` (note deprecation; separate cleanup)

## Decision rule check (from plan)

- **ldrmodules:** JSON stable; full-image time 49 s ≪ 2× malfind (102 s) → **add**.
- **vadinfo:** only with `--pid` → **add as on-demand**, not global preset.
- **yarascan:** no plugin + no rule commitment → **do not add**.
