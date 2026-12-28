# Troubleshooting

## First checks

1. Select the status at the top of the window, such as **Idle**, to open **Activity**.
2. Choose **Failed** and open the entry. The end of the message usually names the cause.
3. In **Settings**, check that Volatility 3 shows a version, and look for missing features.

For problems with the installer, see [Windows](../start/install-windows.md#common-problems) or [Mac](../start/install-mac.md#common-problems).

## The image cannot be used

| What you see | What to do |
| --- | --- |
| **Cannot read the memory image** | The file was moved, or its drive is not connected. Put it back, or select **Change image** and choose it in its new place |
| **The memory image changed after it was hashed** | The size is different. Find out why before you continue. Then choose the image again |
| **Use a different image?** | The file is not the image of this case. Select **Keep current image** if you are not sure |
| **This case uses an image on another computer over SSH** | Copy the image to this computer and choose that copy |

## No processes appear

| What you see | What to do |
| --- | --- |
| **Unsatisfied requirement**, or a message about symbols | Check the internet connection and run **Processes** again, or [add the symbols yourself](../optional/offline.md) |
| **Volatility returned no processes** | Check that the file is a complete raw image of a Windows computer |
| The same messages with a new image | The image may be damaged, or not in raw format. Capture or convert it again if you can |

## A plugin fails or finds nothing

| What you see | What it means | What to do |
| --- | --- | --- |
| **None** | The plugin ran and found nothing | Nothing to fix |
| **Unsupported** | It cannot read this version of Windows. Nothing was checked | Look for the same evidence elsewhere |
| **needs pycryptodome** | A library is missing | [Install it](../start/volatility.md#step-3-check-the-features) |
| **does not have** a plugin | This copy of Volatility is too old | Use version 2.28.2 |
| **could not read data it needs from this image** | Windows may have moved the data to disk | Running it again does not help |
| **That executable is Volatility 2** | The wrong program is chosen | Choose Volatility 3 in **Settings** |

## The app is busy or a button is gray

| What you see | What to do |
| --- | --- |
| **Another job is already running on this case** | Wait for it, or select the status at the top and choose **Stop** |
| **This job was not started from this window** | Stop it in the window or terminal where it started |
| **Run analysis** is gray | Choose a memory image and Volatility 3 first |
| **Export case** is gray | Read the processes first, and wait until nothing is running |
| Volatility 2 choices are gray | [Set up Volatility 2](../optional/volatility-2.md). It does not support newer versions of Windows |
| **Interrupted** | The app closed during a run. Run the plugin again |

## Saving or exporting fails

| What you see | What to do |
| --- | --- |
| **Choose a folder outside the case** | Save the CSV file somewhere else |
| **The evidence has changed since this table was read** | Select **Save CSV** again |
| **Trace is out of date** in the export message | Build Trace again, then export |
| **Verification failed** | Export again. If it still fails, check the disk and the security software |

## It is slow

- The first run for a Windows version downloads and prepares symbols. Later runs are faster.
- Large images take longer to hash and scan. Keep them on a fast internal drive or SSD.
- Run the slow plugins separately, when you can leave the computer working.

## Still stuck?

[Get help or report a problem](faq.md#report-a-problem).
