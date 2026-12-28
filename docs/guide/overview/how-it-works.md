# How it works

VolTrace DFIR sits between you and Volatility. Volatility reads the memory image. VolTrace DFIR runs it, stores the results in a case folder, and helps you review them.

<figure markdown>
![VolTrace DFIR runs Volatility 3, which reads the memory image. Results go into a case folder, and you check them. Volatility 2.6 and an AI model are optional.](../images/architecture.svg){ .diagram }
<figcaption>Solid lines are always used. Dashed lines are optional.</figcaption>
</figure>

## From image to export

<figure markdown>
![Six steps: choose an image, run plugins, review flags, connect evidence, decide, and export.](../images/workflow.svg){ .diagram }
</figure>

1. **Choose.** You pick a memory image. The app records its SHA-256 hash, and leaves the image where it is.
2. **Run.** Volatility plugins read the image one after another. If one fails, the rest still run.
3. **Review.** The app flags unusual results and gives a reason for each flag.
4. **Connect.** Trace links processes to their parents, connections and other evidence.
5. **Decide.** You collect related evidence in a thread, add notes, and mark it as verified or rejected.
6. **Export.** You get the results, the original plugin output and a list of hashes in one folder.

## Why you can check every result

Each row in the app points back to the plugin run it came from. Select a row and open **Source** in the details pane to see it.

<figure markdown>
![The Source section, with the plugin, the run, the stored file, its SHA-256 and the row as the plugin wrote it](../images/source.png){ .shot width="480" }
</figure>

The original output is stored separately from the tables. If a later version of the app reads that output better, it can [read it again](../help/update.md#after-you-update) without running Volatility.

## How rows are matched to processes

Windows reuses process IDs (PIDs), so a PID alone does not identify a process. The app also compares times and names. A match that is not certain is marked **Uncertain**, and rows are never matched by name alone.

## Terms used in this guide

| Term | Meaning |
| --- | --- |
| **Audit log** | A record of actions in the case, such as plugin runs, saved files and exports. Each entry includes the hash of the one before it. |
| **Case** | A folder that holds everything about one memory image. |
| **Evidence ID** | A fixed identifier for one result. Threads, reports and saved tables use it. |
| **Flag** | A reason to look more closely at something. |
| **Hash** | A short fingerprint of a file. If the file changes, so does the hash. |
| **Injection** | Code placed in the memory of another program. |
| **Memory image** | A file with a copy of a computer's memory. Also called a memory dump. |
| **Plugin** | A part of Volatility that looks for one kind of evidence. |
| **Process** | A running program. Each has a number, its PID. |
| **Raw image** | A plain copy of memory without a special format, often named `.raw`, `.mem`, `.dmp` or `.bin`. |
| **Symbols** | Files that describe a Windows version to Volatility. |
| **Thread** | In the menu, a list of linked evidence with your notes and decision. In **Suspicious threads**, a running part of a program. |
| **Trace** | A diagram that shows how the evidence is linked. |
