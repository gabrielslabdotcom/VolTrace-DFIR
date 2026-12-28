# Tour of the app

<figure markdown>
![The Processes page, with the menu on the left, a table in the middle and the details pane on the right](../images/processes.png){ .shot }
</figure>

## The menu

| Group | Page | What it shows |
| --- | --- | --- |
| | **Overview** | The image, flagged processes, and what has been checked |
| Execution | **Processes** | Programs that were running, and some that had ended |
| | **Console text** | Commands and text from console windows |
| | **Windows** | Window titles |
| Network | **Connections** | Open, closed and listening connections |
| Memory | **Injections** | Private memory that can run code |
| | **Tampering** | Replaced, deleted or disguised programs, and hidden services and drivers |
| | **Loader** | Program files that are missing from the lists Windows keeps |
| | **Kernel modules** | Loaded drivers |
| | **Files** | Names of files that were open in memory |
| Persistence | **Autostart** | Services, scheduled tasks and Run keys |
| User activity | **Program history** | Traces of programs that ran or were present |
| | **Shellbags** | Folders opened in Explorer |
| | **Clipboard** | Copied text |
| | **Accounts** | Password hashes and stored secrets |
| Timeline | **Timeline** | Events from all plugins, in order of time |
| Investigation | **Trace** | How the evidence is linked |
| | **Threads** | Evidence you collected, with notes and decisions |
| | **Report** | An optional draft report |

## Counts and labels in the menu

An empty table does not always mean a clean result, so the menu says which it is.

| Shown | Meaning |
| --- | --- |
| A number | Rows found. For **Tampering** and **Loader**, only the flagged rows |
| **None** | The plugin ran and found nothing |
| **Not run** | Nothing has looked for this yet |
| **Running** | A plugin is working on it |
| **Partial** | Some of the checks for this page have not run, or do not support this image |
| **Failed** | The last run failed |
| **Stopped** | You stopped the last run |
| **Interrupted** | The app closed during the last run |
| **Unsupported** | The plugin cannot read this version of Windows, so nothing was checked |
| **Older** | An earlier version of the app read these rows. [Read them again](../help/update.md#after-you-update) |
| **Not built** or **Out of date** | Trace does not exist yet, or was built before the newest results |

If a run fails or stops, rows from an earlier run stay in the table. A line above the table says so.

## The top bar

- **The case name** closes the case and returns to the first screen.
- **The arrow** goes back to where you were.
- **Idle**, or the name of the running plugin, opens **Activity**.
- **Search all evidence** looks through [all results](search.md).
- **Export case** saves the [results for others](export.md).
- **Run analysis** starts plugins.
- **The gear** opens **Settings**, including light and dark themes and the height of table rows.

## Tables

- Select a column heading to sort.
- Type in **Filter rows** to narrow the table. A row must contain every word.
- Use the buttons beside the filter, such as **Flagged**, to show one kind of row.
- In **Processes**, choose **Tree** to see which process started which.

**Loader** opens on flagged rows only, and **Timeline** on rows with a time. Choose **All** to see the rest.

## The details pane

Select a row to see more about it on the right:

| Section | What it shows |
| --- | --- |
| **Why flagged** | Each flag, how serious it is, and the reason |
| **Details** | All stored values |
| **Process** | The process that the row belongs to |
| **Family** | For a process, its parent and children |
| **DLLs** and **Memory ranges** | For a process, its loaded files and parts of its memory. Select **Read memory ranges** to load them |
| **Source** | The plugin, the stored output, and the row as the plugin wrote it |

Drag the edge of the pane to make it wider.

## Keyboard shortcuts

| Key | Action |
| --- | --- |
| ++cmd+k++ on a Mac, ++ctrl+k++ on Windows | Search all evidence |
| ++slash++ | Filter the table |
| ++up++ ++down++ ++home++ ++end++ | Move between rows |
| ++alt+left++ (++option+left++ on a Mac) | Go back |
| ++esc++ | Leave the search or filter box |

All times in the app are in UTC.
