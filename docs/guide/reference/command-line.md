# Command line

`voltrace-cli` does the same work without the app. Use it for scripts, or to verify an export. Most people do not need it.

## Build it

The installers do not include it. You need [Git](https://git-scm.com) and [Rust](https://rustup.rs). On Windows, Rust also asks for the Visual Studio C++ Build Tools.

```bash
git clone https://github.com/gabrielslabdotcom/VolTrace-DFIR.git
```

```bash
cd VolTrace-DFIR
```

```bash
cargo build --release -p voltrace-cli
```

The program is `target/release/voltrace-cli`, or `voltrace-cli.exe` on Windows. The examples below assume that it is on your `PATH`. If not, use its full path.

It uses the same settings as the app, so choose Volatility 3 there first. Or set `VOLTRACE_VOL3`, as described [below](#environment-variables).

## Example

```bash
voltrace-cli create finance-laptop.voltrace
voltrace-cli ingest-local finance-laptop.voltrace /images/finance-laptop.raw
voltrace-cli pslist finance-laptop.voltrace
voltrace-cli extended finance-laptop.voltrace
voltrace-cli status finance-laptop.voltrace
voltrace-cli export-report finance-laptop.voltrace
voltrace-cli verify finance-laptop.voltrace
```

You can open the same folder in the app with **Open existing case**.

## Cases

Unless the table says otherwise, give each command the case folder.

| Command | What it does |
| --- | --- |
| `create` | Creates a case |
| `ingest-local <case> <image>` | Records an image and its hash. Add `--replace` to use a different image and clear the old results |
| `status` | Shows what ran, failed or found nothing |
| `summary` | Shows counts and runs |
| `reprocess` | Reads the stored plugin output again |
| `trace` or `brief` | Builds Trace |
| `export-report` | Builds Trace, then exports the case |
| `verify` | Checks the export |
| `narrative` | Builds Trace, then writes an AI report |
| `check` | Shows what the chosen Volatility 3 can do. Needs no case |
| `--version` | Shows the version. Needs no case |

!!! danger "`narrative --cloud` sends data without a preview"
    With `--cloud`, the command sends masked case data to Ollama's online service at once. Adding the option counts as your agreement. It needs a saved API key. To see the data first, use the **Report** page in the app.

## Plugins

| Command | What it runs |
| --- | --- |
| `pslist` | Processes, hidden processes and command lines |
| `netscan` | Connections |
| `malfind` | Injections |
| `ldrmodules` or `loader` | Loader lists |
| `extended` | Connections, injections and loader lists |
| `cmdline` | Command lines |
| `modules` | Kernel modules |
| `dlls` or `dlllist` | DLLs |
| `fill` | Command lines, kernel modules and DLLs |
| `persistence` | Autostart and program history |
| `consoles` | Console text |
| `owners` | Process owners |
| `amcache` | Amcache |
| `hidden` | Hidden services and drivers |
| `tampering` | Process tampering |
| `threads` | Suspicious threads |
| `logging` | Tampered logging |
| `filescan` | Files |
| `timeliner` | Extra timeline events |
| `wndscan` | Window titles |
| `sam` or `hashdump` | SAM hashes |
| `lsa` or `lsadump` | LSA secrets |
| `cached` or `cachedump` | Cached domain hashes |
| `vadinfo <case> <pid>` | Memory ranges of one process |
| `suggest` | Suggests a Volatility 2 profile |
| `connscan`, `shellbags`, `clipboard` | The [Volatility 2 plugins](plugins.md#volatility-2). Set the profile in the app first |

## Results for scripts

A command that works ends with exit code 0. A failed command ends with 1 and prints the reason. A missing argument gives 2.

## Environment variables

| Variable | Effect |
| --- | --- |
| `VOLTRACE_VOL3` | Path of Volatility 3, used when none is saved in the settings |
| `VOLTRACE_VOL2` | Path of Volatility 2, used when none is saved in the settings |
| `VOLTRACE_HOME` | Uses this folder for settings and symbols instead of the [normal one](files-privacy.md#settings-and-symbols) |
