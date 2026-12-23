# Plugin evaluation for 0.6.0

Run with Volatility 3 2.28.2 through `voltrace-cli` on two real images:

- **Windows 11**, build 26100, 4 GB: 13Cubed's challenge, as in [plugin-eval-0.4.1.md](plugin-eval-0.4.1.md)
- **Windows 10**, reported as build 19041, 8 GB: a snapshot of a running VMware virtual machine

Up to three jobs ran at the same time, so one job alone may be faster.

## Moved from Volatility 2

| Choice | Windows 11 | Windows 10 |
|--------|------------|------------|
| Files | 7,129 in 70 s | 32,507 in 121 s |
| Timeliner | 2,404 events in 111 s | 1,713 events in 88 s |
| SAM hashes | Not in the image | 5 in 4 s |
| LSA secrets | Not in the image | 2 in 4 s |
| Cached domain hashes | Not in the image | None, in 3 s |
| Window titles | Not supported | Not supported |

- File names match Volatility's direct output on both images
- Window titles: Volatility finds the windows, but cannot read which process owns them, and leaves out every one. Only its debug log says so. VolTrace reports this as not supported
- Account hashes on Windows 11: the plugins stop at memory that Windows had moved to disk. VolTrace reports a failure, not "None"

## Wrong dates in `timeliner`

The normal output of `timeliner` in 2.28.2 gives every row the dates of the last item read. On the Windows 11 image, all 160 processes had the same start time. The body file (`--create-bodyfile`) has the right dates: all 160 match `pslist`. VolTrace reads the body file.

`mftscan` needs `yara-python`, which was not installed, so file system events were not tested.

## False alarms on Windows 10

The virtual machine is not known to be compromised, but it was not checked independently.

- 6 of 123 processes were flagged, all medium: `MsMpEng.exe`, `SearchApp.exe`, `smartscreen.exe` (injection), and `MicrosoftEdgeUpdate.exe`, `TiWorker.exe`, `dwm.exe` (loader)
- The tampering checks from 0.5.0 raised no flags. `drivermodule` listed only `RAW`, which is normal
- `netscan` works on this version. On the Windows 11 image it returns nothing

## Not tested

Real Volatility 2 as the fallback (a stand-in was used), Windows 7 and 8 images, and VolTrace running on Windows.
