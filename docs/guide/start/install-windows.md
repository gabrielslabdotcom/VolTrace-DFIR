# Install on Windows

## Step 1: Download

Open the [latest release](https://github.com/gabrielslabdotcom/VolTrace-DFIR/releases/latest) and download these two files to the same folder:

- `VolTrace-DFIR_0.7.0_windows-x64-setup.exe`
- `SHA256SUMS.txt`

## Step 2: Check the download

The installer is **not signed**, so Windows cannot tell you who made it. Check that your copy is the published one before you open it.

1. Open PowerShell in the folder with the download.
2. Show the hash of the file:

    ```powershell
    Get-FileHash .\VolTrace-DFIR_0.7.0_windows-x64-setup.exe
    ```

3. Open `SHA256SUMS.txt` and compare the hash with the line for this file. Capital and small letters do not matter.

!!! danger "If the hashes are different"
    Do not open the file. Delete it and download it again from the release page.

??? note "Optional: confirm where the file was built"
    With the [GitHub CLI](https://cli.github.com), you can confirm that GitHub built the file from the project's source code:

    ```powershell
    gh attestation verify VolTrace-DFIR_0.7.0_windows-x64-setup.exe --repo gabrielslabdotcom/VolTrace-DFIR
    ```

## Step 3: Install

1. Open the setup file.
2. If **Windows protected your PC** appears, select **More info**, then **Run anyway**. This appears because the installer is not signed.
3. Follow the steps in the installer.
4. Start **VolTrace DFIR** from the Start menu.

The app is installed only for your Windows account, in `%LOCALAPPDATA%\VolTrace DFIR`.

## Check that it works

You should see the first screen, with **New case** and **Set up Volatility 3**.

**Next step:** [Set up Volatility 3](volatility.md)

## Common problems

| What you see | What to do |
| --- | --- |
| Your organization blocks the installer | Ask your IT team to approve it. Do not turn off security software |
| The window stays blank or does not open | Install [Microsoft Edge WebView2](https://developer.microsoft.com/microsoft-edge/webview2/), then start the app again |
| You want to use it on another PC | Copy the setup file and run it there. Copying the installed program does not work |
