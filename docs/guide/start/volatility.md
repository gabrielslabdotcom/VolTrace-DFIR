# Set up Volatility 3

[Volatility 3](https://github.com/volatilityfoundation/volatility3) is the program that reads the memory image. It is free, and separate from VolTrace DFIR. You set it up once.

## Step 1: Get Volatility 3

=== "Windows"

    You do not need Python for this version.

    1. Open the [Volatility 3 2.28.2 release](https://github.com/volatilityfoundation/volatility3/releases/tag/v2.28.2).
    2. Download `volatility3-win-exes-2.28.2.zip`.
    3. Unzip it into a folder that you will keep, for example `C:\Tools\volatility3`.

=== "Mac"

    1. Install [pipx](https://pipx.pypa.io). With [Homebrew](https://brew.sh), run this in Terminal:

        ```bash
        brew install pipx
        ```

    2. Install Volatility 3 and the libraries for its extra features:

        ```bash
        pipx install volatility3==2.28.2 && pipx inject volatility3 pycryptodome yara-python capstone
        ```

## Step 2: Choose it in the app

Open VolTrace DFIR. The first screen lists the copies of Volatility 3 that it finds.

<figure markdown>
![The first screen, with two copies of Volatility 3 found on the computer](../images/setup.png){ .shot width="640" }
</figure>

- If your copy is listed, select **Use this copy**.
- If you installed it while the app was open, select **Look again**.
- If it is not listed, select **Choose executable** and pick `vol.exe` on Windows or `vol` on a Mac.

VolTrace DFIR never starts a copy that you have not chosen.

## Step 3: Check the features

The app now shows the version, and any feature that this copy does not have.

<figure markdown>
![The chosen copy of Volatility 3, with two features that need extra libraries](../images/new-case.png){ .shot width="640" }
</figure>

| Message | What it affects | What to do |
| --- | --- | --- |
| **All features available** | Nothing | Continue |
| **Needs pycryptodome** | Account hashes and secrets | On a Mac, run the command in step 1 again. If you installed Volatility another way, install the library in the same place |
| **Needs yara-python** | File system events in the timeline | The same |
| **This version does not have** a plugin | The feature named beside it | Use version 2.28.2 |
| **VolTrace was tested with** another version | Usually nothing | Continue, or install version 2.28.2 if results look wrong |

You can continue without the missing features. To change your choice later, open **Settings**, the gear at the top right.

**Next step:** [Work your first case](../use/first-case.md)

## Common problems

| What you see | What to do |
| --- | --- |
| **That program is not Volatility 3** | Choose `vol.exe` or `vol`, not another file from the same folder |
| **Volatility 2 … is chosen here** | Choose Volatility 3 here. [Volatility 2](../optional/volatility-2.md) has its own setting |
| `pipx: command not found` | Install pipx first, then open a new Terminal window |
| **Could not start** the program | Check that the file is still there, and that security software has not blocked it |
