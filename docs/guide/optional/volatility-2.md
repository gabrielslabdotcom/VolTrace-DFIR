# Volatility 2

Volatility 2.6 is an older version for older images. **Most people do not need it.**

## When it helps

| Evidence | How Volatility 2 is used |
| --- | --- |
| Clipboard and Shellbags | Always needed |
| Connections on Windows XP and Server 2003 | Always needed |
| Console text | Used instead of Volatility 3 if a profile is saved for the case |
| Files, window titles, account hashes, Timeliner | Used only if Volatility 3 cannot do it |
| Process list | Used only if Volatility 3 cannot list processes |

It cannot read Windows versions newer than Windows 10 build 14393. For those images, Clipboard and Shellbags are not available.

## Set it up

1. Get the standalone Volatility 2.6 program for your computer from the [Volatility Foundation](https://github.com/volatilityfoundation/volatility/releases) and unzip it.
2. Open your case, then open **Settings**.
3. Under **Volatility 2 (optional)**, select **Choose executable** and pick the program.

<figure markdown>
![The Settings window, with sections for appearance, Volatility 3, Volatility 2 and the report writer](../images/settings.png){ .shot width="560" }
</figure>

## Choose a profile

A profile tells Volatility 2 which version of Windows the image came from. Each case has its own.

1. If you do not know the version, select **Suggest a profile** and wait until it finishes. This can take a while.
2. Choose one of the suggestions, or type a profile such as `Win7SP1x64`.
3. Select **Save profile**.

If the results are empty or make no sense, try another suggestion. If you change the memory image, choose the profile again.

You can now select the plugins under **Volatility 2** in **Run analysis**.
