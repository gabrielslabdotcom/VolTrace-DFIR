# Settings, files and privacy

## What can leave your computer

<figure markdown>
![The memory image is never uploaded. Volatility asks Microsoft for symbols. A masked summary goes to a remote AI service only if you set one up and agree.](../images/data-flow.svg){ .diagram }
</figure>

| Action | What is sent | How to avoid it |
| --- | --- | --- |
| First analysis of a Windows version | Volatility asks Microsoft for the symbols of that version | [Work offline](../optional/offline.md) |
| AI report from another computer | A [masked summary](../optional/ai-reports.md#use-a-service-on-another-computer) of the case, after you agree | Use a model on your own computer, or no AI |

VolTrace DFIR has no user account and does not collect usage data. It never uploads the memory image.

If the `Documents` folder is backed up to a service such as OneDrive or iCloud, **your cases may be uploaded too**. Exclude the `VolTrace` folder, or [keep cases elsewhere](#keep-cases-in-another-folder).

## Cases

The app creates cases here:

| System | Folder |
| --- | --- |
| Windows | `%USERPROFILE%\Documents\VolTrace\cases` |
| Mac | `~/Documents/VolTrace/cases` |

Each case is a folder whose name ends in `.voltrace`:

| Item | Contents |
| --- | --- |
| `case.db` | Results, threads, notes and the audit log |
| `jobs` | The original plugin output |
| `ai` | Reports, and the data given to the AI model |
| `export` and `export.prev` | The latest export and the one before it |

The memory image is not in the folder. The case stores its location, size and hash.

!!! warning "Cases are not encrypted"
    Anyone who can open the folder can read the case, including any credentials in it. Use disk encryption, such as BitLocker or FileVault, and limit who can use the computer.

### Keep cases in another folder

1. Close the case.
2. Move the whole `.voltrace` folder.
3. Select **Open existing case** and choose it.

Do not change files inside the folder.

### Back up a case

Close the case, then copy the whole `.voltrace` folder. Back up the memory image separately.

## Settings and symbols

Settings are kept for each user:

| System | Folder |
| --- | --- |
| Windows | `%LOCALAPPDATA%\VolTrace` |
| Mac | `~/Library/Application Support/VolTrace` |

| Item | Contents |
| --- | --- |
| `volatility.txt`, `volatility2.txt` | The chosen copies of Volatility |
| `ai.json` | The address and model for reports |
| `ai.key` | The API key, if you saved one. It is **not encrypted**. On a Mac, only your account can read it |
| `symbols` | Symbols for Windows versions |

The app never shows a saved API key. To remove it, delete `ai.key`.

## Hashes and the audit log

- The SHA-256 of the memory image is recorded when you choose it. Before each run, the app checks that the size is the same. To check the content, calculate the hash again with another tool.
- The original output of each plugin is stored with its SHA-256.
- Each entry in the audit log includes the hash of the one before it, so a change to an earlier entry can be detected. The log is in `audit_events.json` in an [export](../use/export.md).
