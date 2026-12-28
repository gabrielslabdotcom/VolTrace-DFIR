# Understand flags

A flag is a reason to look more closely. It is a lead, not a verdict. Each one shows how serious it is and why it was raised.

| Severity | Meaning |
| --- | --- |
| **High** | Rarely normal. Check these first |
| **Medium** | Unusual, but some normal software does this |
| **Low** | Often normal. Useful together with other signs |
| **Info** | A fact, not a suspicion |

## Flags on processes

| Flag | Severity | What it means |
| --- | --- | --- |
| **Hidden** | High | A scan of memory found the process, but the list of active processes did not, and it has no exit time |
| **Unexpected location** | High | A Windows program ran from outside its normal folder |
| **Replaced** | High or medium | The main program in memory is not the one Windows started. Medium when it is about a DLL |
| **Deleted file** | High or medium | The file behind a running program was set to be deleted. Medium for other files, or when Windows has no file for the program |
| **Disguised** | High or low | The process gives a different program name than Windows recorded. Low when only the folder differs |
| **Injection** | High or medium | The process has private memory that can run code. High when that memory appears to hold a whole program |
| **Logging** | High or medium | An event logging function was changed. High when it returns at once, so events are lost |
| **Multiple** | Medium | More than one copy is running of a program that Windows normally runs once, such as `lsass.exe` |
| **Thread** | Medium | Part of a program started in unexpected memory, as injected code does |
| **Unusual path** | Medium or low | The program ran from a temporary or shared folder, or a script host was given a file there. Low for AppData, which many normal apps use |
| **Loader** | Medium or low | A file is in memory but missing from the lists of loaded files. Low for files in Windows system folders |
| **Network** | Info | The process has connections to other computers |
| **WOW64** | Info | A 32-bit program on 64-bit Windows |
| **Exited** | Info | The process had ended |

## Flags on services and drivers

These appear on the **Tampering** page.

| Flag | Severity | What it means |
| --- | --- | --- |
| **Hidden service** | Medium | A service is in memory but missing from the list of services. A deleted service can look the same |
| **Hidden driver** | Medium | The code of a driver is outside every listed module |

<figure markdown>
![The Tampering page, with a replaced program, a suspicious thread and a driver that is known to be normal](../images/tampering.png){ .shot }
</figure>

**Known normal** marks a driver that Volatility recognizes as harmless.

## Common innocent causes

| Flag | Often caused by |
| --- | --- |
| **Injection** | .NET programs, browsers and security tools |
| **Logging**, **Replaced** (DLL) | Security tools |
| **Deleted file** (medium) | Installers and updaters |
| **Thread** | Some script engines |
| **Unusual path** (low) | Apps that install into a user's profile |

## How to judge a flag

- **Look for several signs that agree.** A program in the wrong folder, with injected memory and an odd parent, matters more than one medium flag.
- **Compare with a normal computer.** Does the same software cause the same flag elsewhere?
- **Read the source.** Open **Source** in the details pane to see what the plugin reported.
- **Check outside memory.** Look for the file, its hash and the remote address in other evidence.

!!! note "When location cannot be checked"
    Location flags need the command line of the process. If it was no longer in memory, these flags cannot appear, even for a program in the wrong place.
