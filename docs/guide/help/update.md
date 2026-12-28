# Update or remove

## Update

1. Export or copy important cases first. An older version cannot open a case that a newer version has converted.
2. Close VolTrace DFIR.
3. Install the new version over the old one. Follow the steps for [Windows](../start/install-windows.md) or [Mac](../start/install-mac.md), and check the hash again.
4. Open the app. The version is at the bottom of **Settings**.

Your cases and settings stay where they are. The [changelog](https://github.com/gabrielslabdotcom/VolTrace-DFIR/blob/main/CHANGELOG.md) lists what is new.

## After you update

**Old cases** are converted when you open them. If the format changed, the app first saves a copy of the database in the case folder. Its name starts with `case.db.bak`.

**If Overview says that some rows were read by an older version**, select **Read stored output again**. This applies the improvements of the new version without running Volatility.

**If Trace is out of date**, build it again.

## Update from version 0.6 or earlier

Version 0.7.0 keeps settings for each user, not for the whole computer.

=== "Windows"

    Settings are not copied, because any user of the PC could change the old folder.

    1. Choose Volatility 3 again. The first screen offers your earlier copy.
    2. Enter your Volatility 2 and report writer settings again, if you use them.
    3. To keep downloaded symbols, copy the `symbols` folder from `C:\ProgramData\VolTrace` to `%LOCALAPPDATA%\VolTrace`.

=== "Mac"

    Your settings are copied the first time you open the new version. Symbols in the old folder are still used.

## Remove VolTrace DFIR

=== "Windows"

    Open **Settings > Apps** in Windows, find **VolTrace DFIR**, and uninstall it.

=== "Mac"

    Move **VolTrace DFIR** from **Applications** to the Trash.

This keeps your cases, settings and Volatility. To remove those too, delete the [folders for cases and settings](../reference/files-privacy.md).

!!! danger "Deleted cases cannot be restored"
    Export or copy what you need before you delete the `cases` folder.
