# Plugin evaluation for 0.5.0

Each new plugin was run directly with Volatility 3 2.28.2, then through `voltrace-cli`, on the same image as in [plugin-eval-0.4.1.md](plugin-eval-0.4.1.md): 13Cubed's Windows 11 challenge, build 26100. The rows match.

**No detection has been confirmed on a real example.** This image contains none of these techniques. It shows that the plugins run, that their output is stored correctly, and that they raise no false alarms here. The flags themselves were tested only with made-up rows.

## Results

Three jobs ran at the same time, so one job alone may be faster.

| Choice | Plugin | Rows | Flags | Time |
|--------|--------|------|-------|------|
| Process tampering | `pebmasquerade` | 160 read, 0 stored | 0 | 2 s |
| | `processghosting` | 0 | 0 | 40 s |
| | `hollowprocesses` | 0 | 0 | 245 s |
| Suspicious threads | `suspicious_threads` | 0 | 0 | 337 s |
| Tampered logging | `etwpatch` | 0 | 0 | 484 s |
| Hidden services and drivers | `svcdiff` | 0 | 0 | 36 s |
| | `drivermodule` | 1 | 0 | 31 s |
| Amcache | `registry.amcache` | 777 | | 55 s |
| Process owners | `getsids` | 160 processes | | 7 s |

- `pebmasquerade`: 148 of 160 processes had both paths in memory. The other 12 could not be compared, and the run log says so
- `drivermodule`: the row is `RAW`, a normal Windows driver that the plugin marks as a known exception. It is shown without a flag
- `amcache`: 30 SHA-1 values had lost their leading zeros and were restored. The challenge's `backup.exe` is listed with its hash
- The number of flagged processes did not change: 4 before and after

## Also checked

- Cases with schema v3 and v4 were migrated, with a backup
- **Read stored output again** gave identical rows
- The export verified

## Not tested

Real examples of any detection, other versions of Windows as the image, and VolTrace running on Windows.
