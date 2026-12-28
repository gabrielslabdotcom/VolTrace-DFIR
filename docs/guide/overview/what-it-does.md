# What it does and does not do

The memory of a running computer holds evidence that may never reach its disk, such as running programs, open connections and injected code. Volatility 3 can read that evidence, but it is a command-line tool with many separate plugins. VolTrace DFIR runs those plugins for you and brings the results together.

## Who it is for

VolTrace DFIR suits incident responders, forensic analysts and students who examine Windows memory images. You do not need to know Volatility commands. Some knowledge of how Windows works helps you judge the results.

## What it does

- **Shows what stands out.** It flags hidden, replaced or injected processes, programs in unusual places, and signs of tampering. Every flag gives its reason.
- **Shows what was checked.** "Found nothing", "not run", "failed" and "not supported" are never confused.
- **Links the evidence.** Follow a process to its parent, connections, injected memory and autostart entries.
- **Searches everything at once.** Look for a name, path, address or hash across all results.
- **Records where each result came from.** The original plugin output is kept, with SHA-256 hashes and an audit log.
- **Exports a case that can be checked later.** Verification shows whether a file is missing, changed or added.
- **Drafts a report, if you want it.** An AI model on your computer can write a first draft that cites its evidence.

## What it does not do

| It does not | What this means for you |
| --- | --- |
| Capture memory | Use a separate capture tool first. VolTrace DFIR starts from a finished image. |
| Read Linux or macOS memory | The image must come from a Windows computer. The app itself runs on Windows and Mac. |
| Convert image formats | It needs a raw image. E01, AFF4 and hibernation files are not converted. |
| Include Volatility | You [install Volatility 3 yourself](../start/volatility.md). It is free. |
| Examine disks | It reads memory only. It lists files that were open in memory, but does not extract them. |
| Decide what is malicious | Flags are leads to check, not verdicts. Normal software causes some of them. |
| Prove that a computer is clean | Memory holds only part of the picture, and some of it may be unreadable. |
| Guarantee that AI is right | AI text can be wrong. Check each statement against its evidence. |

!!! warning "Memory images contain private information"
    An image can hold passwords, messages and personal files. Examine only images that you are allowed to examine, and store images and cases securely.
