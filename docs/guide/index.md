# VolTrace DFIR documentation

VolTrace DFIR is a desktop app for examining the memory of a Windows computer. It runs [Volatility 3](https://github.com/volatilityfoundation/volatility3) on a memory image, flags what deserves a closer look, and links every finding to the plugin output it came from.

<figure markdown>
![The Overview page, with details of the image, two flagged processes, and a list of what has been checked](images/overview.png){ .shot }
<figcaption>The Overview page. Screenshots in this guide show a made-up case.</figcaption>
</figure>

## Start here

1. Read [what it does and does not do](overview/what-it-does.md) to see whether it suits you.
2. Go through the [requirements and checklist](start/requirements.md).
3. Install it on [Windows](start/install-windows.md) or on a [Mac](start/install-mac.md).
4. [Set up Volatility 3](start/volatility.md), the free program that reads the image.
5. [Work your first case](use/first-case.md).

## Find what you need

| I want to | Go to |
| --- | --- |
| Understand the parts and the terms | [How it works](overview/how-it-works.md) |
| Find my way around the app | [Tour of the app](use/tour.md) |
| Know what a flag means | [Understand flags](use/flags.md) |
| Look for a name, address or hash | [Search and save tables](use/search.md) |
| See how evidence is connected | [Trace and threads](use/trace.md) |
| Hand over the results | [Export and verify](use/export.md) |
| Work without internet access | [Work offline](optional/offline.md) |
| Know where my data goes | [Settings, files and privacy](reference/files-privacy.md) |
| Fix a problem | [Troubleshooting](help/troubleshooting.md) |

This guide describes version 0.7.0.
