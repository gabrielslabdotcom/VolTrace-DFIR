# Work offline

Volatility needs a symbol file for the version of Windows in the image. Normally it downloads this file from Microsoft the first time. You can add the files yourself for a computer without internet access.

## Add the Windows symbols

1. On a computer with internet access, download the [Windows symbol package](https://downloads.volatilityfoundation.org/volatility3/symbols/windows.zip) from the Volatility Foundation. It is about 840 MB.
2. Copy `windows.zip` to the offline computer. Do not unzip it.
3. Put it in the `symbols` folder. Create the folder if it does not exist:

    | System | Folder |
    | --- | --- |
    | Windows | `%LOCALAPPDATA%\VolTrace\symbols` |
    | Mac | `~/Library/Application Support/VolTrace/symbols` |

4. Run **Processes** again. The first run takes longer, because Volatility indexes the package.

!!! tip "Open the folder"
    On Windows, paste the path into the address bar of File Explorer. On a Mac, choose **Go > Go to Folder** in Finder and paste it there.

## If the Windows version is not in the package

A very new version of Windows may be missing. Volatility then reports an **unsatisfied requirement**, and no processes are listed.

Analyze an image of the same Windows version on a computer with internet access. Then copy the contents of its `symbols` folder to the offline computer. A test computer with the same version of Windows works too, so you do not have to move the evidence.

## Install the programs offline

Download the [VolTrace DFIR installer](../start/requirements.md) and, for Windows, the Volatility 3 ZIP file. [Check the hash of the installer](../start/install-windows.md#step-2-check-the-download), then copy both files to the offline computer.

On a Mac, installing Volatility 3 with pipx needs internet access.
