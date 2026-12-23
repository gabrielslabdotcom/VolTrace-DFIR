# Check against a real image (0.4.1)

VolTrace results were compared with Volatility 3 2.28.2 run directly on the same image.

- **Image:** the 13Cubed Windows memory challenge, a public training image with simulated ransomware. Windows 11 build 26100, 64-bit, 2 processors, 4 GB crash dump
- **SHA-256 of memory.dmp:** `ed03fdeb9add7d56868777d31608c0be471f492a8dd63f22d48172b90e375543`
- The image is not in this repository

## Current plugins

Times are for an 8-core Intel Mac running up to five plugins at once.

| Plugin | Rows | Time | VolTrace compared with direct output |
|---|---|---|---|
| pslist | 160 | 4 s | Same, including times |
| psxview | 159 | 93 s | One hidden process. Four more hits are second copies of listed processes, and are left out |
| cmdline | 160 | 4 s | Same, apart from spaces at the end |
| netscan | 0 | 48 s | Finds nothing on this build |
| netstat | 52 | 13 s | Same, but listeners only. A published walkthrough of this image shows active and closed connections |
| malfind | 16 | 299 s | Same. All are in Defender and OneDrive |
| ldrmodules | 7,274 | 51 s | Same |
| svcscan | 1,478 | 28 s | 688 after merging copies |
| scheduled_tasks | 300 | 16 s | Same. 186 have no readable name |
| shimcachemem | 362 | 2 s | Same. Includes the ransomware, `backup.exe` |
| dlllist | 7,038 | 16 s | Same |
| modules | 190 | 1 s | Same |
| cmdscan, consoles | 1 each | 14 s | No typed commands on this image |

Four processes are flagged: Defender, OneDrive, Windows Security and one hidden `svchost.exe`. None is the ransomware, which had already exited.

## Plugins considered for later versions

| Plugin | Rows | Time | Note |
|---|---|---|---|
| hollowprocesses | 0 | 244 s | |
| processghosting | 0 | 43 s | |
| suspicious_threads | 0 | 322 s | |
| etwpatch | 0 | 446 s | |
| svcdiff | 0 | 25 s | |
| pebmasquerade | 160 | 3 s | One row for each process. The "spoofed" columns compare text lengths only, and 2.28 has the two swapped. All 4 marked rows were normal, so VolTrace must compare the paths itself |
| drivermodule | 1 | 27 s | A normal Windows driver, which the plugin itself marks as a known exception |
| amcache | 777 | 60 s | 663 at the top level and 114 nested below them |
| getsids | 2,182 | 6 s | |
| filescan | 7,129 | 61 s | |
| windows | | | The short name is ambiguous in 2.28. Use `windows.windows.Windows` |
| hashdump, lsadump, cachedump | | 4 s | Failed: needed memory was paged out |

No rows means no false alarms here. It does not show that these plugins detect anything, because this image has no known example.

## Limits

One image cannot cover every case. Volatility 2, other Windows versions, and VolTrace running on Windows were not tested.
