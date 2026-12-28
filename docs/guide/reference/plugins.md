# Plugins

These are the choices in **Run analysis**. **Slow** ones take several minutes each and are not selected for you.

## Volatility 3

| Choice | What it finds | Volatility plugins |
| --- | --- | --- |
| **Processes** | Running and ended processes, hidden processes and command lines | `pslist`, `psxview`, `psscan`, `cmdline`, `info` |
| **Connections** | Network connections | `netscan`, then `netstat` if that finds nothing |
| **Injections** | Private memory that can run code, and the memory ranges of those processes | `malfind`, `vadinfo` |
| **Loader lists** | Files in memory that are missing from the lists of loaded files | `ldrmodules` |
| **Autostart and program history** | Services, scheduled tasks, Run keys, UserAssist and Shimcache | `svcscan`, `scheduled_tasks`, `printkey`, `userassist`, `shimcachemem` |
| **Console text** | Commands and text from console windows | `cmdscan`, `consoles` |
| **DLLs** | Files loaded by each process | `dlllist` |
| **Kernel modules** | Loaded drivers | `modules` |
| **Process owners** | The account and integrity level of each process | `getsids` |
| **Amcache** | Programs, files and drivers that were present, with SHA-1 | `amcache` |
| **Hidden services and drivers** | Items that are missing from the lists Windows keeps | `svcdiff`, `drivermodule` |
| **Process tampering** (slow) | Disguised, deleted and replaced programs | `pebmasquerade`, `processghosting`, `hollowprocesses` |
| **Suspicious threads** (slow) | Threads that started in unexpected memory | `suspicious_threads` |
| **Tampered logging** (slow) | Changed event logging functions | `etwpatch` |
| **Files** | Names and positions of files in memory | `filescan` |
| **Timeliner** (slow) | Threads, unloaded drivers, links and file system events | `timeliner` |
| **Windows** | Window titles | `windows` |
| **SAM hashes** | Password hashes of local accounts | `hashdump` |
| **LSA secrets** | Secrets stored by services | `lsadump` |
| **Cached domain hashes** | Saved domain sign-ins | `cachedump` |

!!! danger "Credentials"
    **SAM hashes**, **LSA secrets** and **Cached domain hashes** store credentials in the case and in its export. They are never selected for you.

## Volatility 2

These need [Volatility 2 and a profile](../optional/volatility-2.md).

| Choice | What it finds | Plugin |
| --- | --- | --- |
| **Connections (Windows XP)** | Network connections. Replaces the stored connections | `connscan` |
| **Shellbags** | Folders opened in Explorer | `shellbags` |
| **Clipboard** | Copied text | `clipboard` |

## Limits to know about

- **Connections:** if `netscan` finds nothing, `netstat` can miss active and closed connections. The table says so.
- **Hidden services** need 64-bit Windows 10 build 15063 or later.
- **Window titles** could not be read on the Windows 10 and 11 images tested with Volatility 3 2.28. The app shows **Unsupported** rather than **None**.
- **Account hashes** cannot be read if Windows had moved the data to disk. The app shows **Failed** rather than **None**.
- **File system events** in the timeline need the `yara-python` library.

Older versions of Volatility 3 use different names for some plugins. The app tries both.
