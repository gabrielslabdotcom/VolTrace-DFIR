# Work your first case

This page follows one memory image from a new case to a decision. [Set up Volatility 3](../start/volatility.md) first.

## Step 1: Create a case

1. On the first screen, type a name under **New case**. Letters, digits, `-` and `_` are kept. Other characters become `-`.
2. Select **Create case**.

The case is a folder in `Documents/VolTrace/cases`. Use one case for each memory image.

## Step 2: Choose the memory image

<figure markdown>
![A new case that asks for a memory image](../images/choose-image.png){ .shot }
</figure>

1. Select **Choose image** and pick the raw image.
2. Wait while the app calculates its SHA-256. A large image can take several minutes.
3. If a hash was recorded when the image was captured, compare it with the **SHA-256** on the **Overview** page.

The app does not change or copy the image. Leave it in the same place while you work on the case.

## Step 3: Run plugins

1. On **Overview**, select **Read processes**. Other results build on the process list.

    The first analysis of a Windows version can take longer, because Volatility downloads [symbols](../optional/offline.md) from Microsoft.

2. Check that **System** on the **Overview** page shows the version of Windows you expect.
3. Select **Run analysis**.

    <figure markdown>
    ![The Run analysis window, with a list of plugins and the result of the last run beside each](../images/run-analysis.png){ .shot width="560" }
    </figure>

4. Keep the suggested choices for a first look, and select **Run**.

Plugins run one after another, and you can look at the results while the rest are running. To end early, select the status at the top and choose **Stop**. Results that are already stored are kept.

Two kinds of plugin are not selected for you:

- **Slow ones.** These take several minutes each. Run them when you want to look for tampering, or need more events in the timeline.
- **SAM hashes, LSA secrets and Cached domain hashes.** These store credentials in the case and in its export. Run them only if you need them and are allowed to.

## Step 4: Review what is flagged

<figure markdown>
![The Overview page, with two flagged processes](../images/overview.png){ .shot }
</figure>

**Overview** lists up to eight flagged processes, most serious first. Select one to open it.

In the details pane, ask yourself:

1. **Why was it flagged?** Read each reason. [Understand flags](flags.md) explains them.
2. **Where did it run from?** Look at **Program** and **Command line**.
3. **What started it?** Look at the parent under **Family**.
4. **Who ran it?** Look at **Runs as**.
5. **What else belongs to it?** Follow its connections, injections and autostart entries.

In the example, a program called `svchost.exe` ran from `C:\Users\Public`. Windows keeps the real one in `C:\Windows\System32`. It was started by PowerShell, which was started by Word.

## Step 5: Check what was not covered

Under **What has been checked** on **Overview**, look for **Not run**, **Failed** and **Not supported**. These are gaps, not clean results. Select the status at the top of the window to see why something failed.

<figure markdown>
![The Activity window, with a failed plugin, its command and its message](../images/activity.png){ .shot }
</figure>

## Step 6: Connect the evidence and decide

1. Select **Build Trace** on **Overview** to see [how the evidence is linked](trace.md).
2. Select the item that matters most and choose **Start thread**.
3. Add your notes and reason, then choose **Mark verified** or **Reject**.

## Step 7: Export

Select **Export case**. The app saves the results in the case folder and checks every file. See [Export and verify](export.md).

!!! warning "No flags does not mean clean"
    Malware can avoid these checks, and part of the memory may be unreadable. Compare your results with disk, log and network evidence before you reach a conclusion.

## Use a different image

Select **Change image** on **Overview**. If the new file is not the same image, the app asks before it clears every table and Trace. Stored plugin output, threads and the audit log are kept. To keep both sets of results, create a new case instead.
