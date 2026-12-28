# Export and verify

An export is a folder with the results, the original plugin output and a hash for each file. Use it to hand over a case or to keep a record.

## Before you export

- [ ] Wait until no plugin is running.
- [ ] Build **Trace**, or build it again if it is out of date. The export does not do this for you.
- [ ] Finish your thread notes and decisions.
- [ ] If you want an [AI report](../optional/ai-reports.md) in the export, write it first.

## Export the case

Select **Export case**. The app writes the files to the `export` folder inside the case, then checks them.

<figure markdown>
![A message that says: Case exported. Every file matches its recorded hash](../images/export.png){ .shot }
</figure>

Select **Show folder** to open it. If there are warnings, for example because Trace is out of date, the message lists them.

A new export replaces the last one. The last one is moved to `export.prev`, and anything already in `export.prev` is deleted. Copy an export elsewhere if you need to keep it.

!!! danger "Check the contents before you share an export"
    An export holds the stored output of **every** plugin you ran. This can include password hashes, secrets, clipboard and console text, user names and the location of the memory image. This is true even if you changed the image later. The memory image itself is not included.

## What is in the folder

| Files | Contents |
| --- | --- |
| `processes.csv`, `connections.csv`, `findings.csv`, `ldr_modules.csv`, `detections.csv`, `process_owners.csv`, `persistence.csv`, `timeline.csv`, `files.csv`, `windows.csv`, `clipboard.csv`, `accounts.csv` | The tables. `findings.csv` holds injections, and `detections.csv` holds tampering |
| `investigation_report_deterministic.md` | A report made by fixed rules, without AI |
| `trace_graph.json`, `case_brief.json`, `evidence_threads.json` | Trace, its summary, and your threads |
| `observations.json`, `analysis_runs.json`, `source_artifacts.json`, `audit_events.json`, `ai_runs.json` | Where each result came from, and what was done in the case |
| `jobs` | The original plugin output |
| `ai_narrative.json`, `ai_narrative_report.md`, `investigation_report.md` | The latest report from the **Report** page, if there is one |
| `manifest.json`, `manifest.sha256`, `export_receipt.json` | The list of files with their hashes, the hash of that list, and any warnings |

## Verify an export later

The app checks an export only when it makes it. To check one again, use the [command line](../reference/command-line.md):

```bash
voltrace-cli verify path/to/finance-laptop.voltrace
```

Give it the case folder that contains `export`, not the `export` folder itself. It prints `verified`, or lists each file that is missing, changed or unexpected.

!!! note "What verification proves"
    It shows that the files match the list in the export. Someone who can change both could make them match again. Write down the value in `manifest.sha256`, and keep it somewhere separate, such as in your case notes.
