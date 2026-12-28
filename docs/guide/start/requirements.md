# Requirements and checklist

## What you need

| Requirement | Details |
| --- | --- |
| **Computer** | Windows 10 or 11 (64-bit Intel or AMD), or a Mac with macOS 13.1 or later |
| **Volatility 3** | A separate, free program. VolTrace DFIR 0.7.0 was tested with version 2.28.2 |
| **Memory image** | A raw image of a Windows computer's memory, stored on or connected to the computer that runs the app |
| **Free disk space** | Room for the memory image, plus the case. The case does not contain a copy of the image |
| **Internet access** | To download the programs, and for the first analysis of each Windows version. You can also [work offline](../optional/offline.md) |

On Windows, the app also uses Microsoft Edge WebView2, which current versions of Windows include.

You do not need to be an administrator to install or use the app on Windows. On a Mac, you confirm the first start with a password.

## Checklist

Have these ready before you start:

- [ ] A supported Windows PC or Mac
- [ ] Permission to examine the memory image
- [ ] The memory image in raw format
- [ ] The hash that was recorded when the image was captured, if there is one
- [ ] A secure place for the case, because it can contain private information

!!! tip "Which file formats work?"
    The file name does not matter, but the content must be a raw image. If your capture tool offers a choice, choose **raw**. Convert E01 and AFF4 files with another tool first.

## Next step

- [Install on Windows](install-windows.md)
- [Install on a Mac](install-mac.md)
