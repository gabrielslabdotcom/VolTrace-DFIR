# Questions and support

## Frequently asked questions

### Does it change my memory image?

No. It only reads the file. The image stays where it is and is not copied into the case.

### Does my evidence leave my computer?

Not unless you set up an AI service on another computer and agree to send a summary. Volatility also asks Microsoft for symbol files. See [what can leave your computer](../reference/files-privacy.md#what-can-leave-your-computer).

### Do I need AI to use it?

No. Flags, Trace, threads and exports use fixed rules, and work without AI.

### Can it examine a Mac or Linux memory image?

No. The app runs on Windows and Mac, but the image must come from Windows.

### Can it capture memory?

No. Use a capture tool first, and choose the raw format.

### Which versions of Windows can it examine?

Those that Volatility 3 supports. Some plugins need newer versions, and very old ones may need [Volatility 2](../optional/volatility-2.md). The app says when a plugin does not support an image.

### Why does my computer warn me about the installer?

It is not signed with a paid certificate. [Check its hash](../start/install-windows.md#step-2-check-the-download) before you open it.

### Can several people work on one case?

Not at the same time. Copy the case folder, or share an [export](../use/export.md).

### Can I use the results in court?

The app records hashes, plugin output and an audit log, which help you explain your work. Whether that is enough depends on your procedures and the law. Confirm important findings with a second tool.

### What does it cost?

It is free and open source. You may use it under the MIT License or the Volatility Software License 1.0. Some AI services charge for use.

### Is it made by the Volatility Foundation?

No. VolTrace DFIR is not affiliated with or endorsed by the Volatility Foundation.

## Report a problem

1. Check [Troubleshooting](troubleshooting.md).
2. Search the [existing issues](https://github.com/gabrielslabdotcom/VolTrace-DFIR/issues).
3. If it is new, [open an issue](https://github.com/gabrielslabdotcom/VolTrace-DFIR/issues/new).

Include:

- The version, shown at the bottom of **Settings**
- Your operating system, and the version of Volatility 3
- The version of Windows in the image, shown under **System** on **Overview**
- What you did, what you expected, and what happened
- The message from **Activity**

!!! danger "Do not post evidence"
    Issues are public. Never attach a memory image, case or export. Remove user names, computer names, paths, IP addresses and hashes from messages and screenshots.
