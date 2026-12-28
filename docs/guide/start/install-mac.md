# Install on a Mac

## Step 1: Download

1. Open the **Apple menu > About This Mac** to see which kind of Mac you have.
2. Open the [latest release](https://github.com/gabrielslabdotcom/VolTrace-DFIR/releases/latest) and download the right file:

    | Your Mac shows | Download |
    | --- | --- |
    | **Chip:** Apple M1 or later | `VolTrace-DFIR_0.7.0_macos-apple-silicon.dmg` |
    | **Processor:** Intel | `VolTrace-DFIR_0.7.0_macos-intel.dmg` |

3. Also download `SHA256SUMS.txt`.

## Step 2: Check the download

The app is **not signed by an identified developer**, so macOS cannot tell you who made it. Check that your copy is the published one before you open it.

1. Open Terminal and go to the folder with the download:

    ```bash
    cd ~/Downloads
    ```

2. Show the hash of the file:

    === "Apple silicon"

        ```bash
        shasum -a 256 VolTrace-DFIR_0.7.0_macos-apple-silicon.dmg
        ```

    === "Intel"

        ```bash
        shasum -a 256 VolTrace-DFIR_0.7.0_macos-intel.dmg
        ```

3. Open `SHA256SUMS.txt` and compare the hash with the line for this file.

!!! danger "If the hashes are different"
    Do not open the file. Delete it and download it again from the release page.

??? note "Optional: confirm where the file was built"
    With the [GitHub CLI](https://cli.github.com), you can confirm that GitHub built the file from the project's source code. Use the name of your file:

    ```bash
    gh attestation verify VolTrace-DFIR_0.7.0_macos-intel.dmg --repo gabrielslabdotcom/VolTrace-DFIR
    ```

## Step 3: Install

1. Open the DMG file and drag **VolTrace DFIR** to **Applications**.
2. Open **VolTrace DFIR** from Applications. macOS says that it could not check the app. Select **Done**.
3. Open **System Settings > Privacy & Security** and scroll down to **Security**.
4. Beside the message about VolTrace DFIR, select **Open Anyway**. The button is there for about an hour after you try to open the app.
5. Confirm with your password.

You do this once for each version you install.

## Check that it works

You should see the first screen, with **New case** and **Set up Volatility 3**.

**Next step:** [Set up Volatility 3](volatility.md)

## Common problems

| What you see | What to do |
| --- | --- |
| There is no **Open Anyway** button | Try to open the app again, then go back to **Privacy & Security** |
| macOS says that the app is not supported on this Mac | You need macOS 13.1 or later, and the right file for your kind of Mac |
| macOS asks for access to a folder | Allow it if your cases or memory images are in that folder |
