# AI reports

The **Report** page can ask an AI model for a draft that sums up the evidence. It is optional, and everything else works without it.

!!! warning "Check every statement"
    AI can be wrong. A memory image can also contain text written by an attacker to mislead it. Open the evidence behind each statement before you rely on it.

## Set up a model on your computer

This keeps case data on your computer. The steps use [Ollama](https://ollama.com), but any program with an OpenAI-compatible address works, such as LM Studio.

1. Install and start Ollama.
2. Download the default model:

    ```bash
    ollama pull llama3.2
    ```

3. In VolTrace DFIR, open **Settings** and find **Report writer**.
4. Check the values. These are the defaults:

    | Field | Value |
    | --- | --- |
    | **Endpoint** | `http://127.0.0.1:11434/v1` |
    | **Model** | `llama3.2` |
    | **API key** | Leave empty |

5. Select **Save**, then **Test connection**. A message that starts with **ok** means that the program answers. It does not check that the model is installed.

## Write a report

1. Build **Trace**, or build it again if it is out of date.
2. Open **Report**.
3. Select **Include short pieces of console text** only if you want the model to see them.
4. Select **Write report**. On a slow computer this can take several minutes.

<figure markdown>
![A report with a summary, a theory to test, and links to the evidence behind each statement](../images/report.png){ .shot }
</figure>

Select a label beside a statement to open its evidence. Statements that do not cite evidence from the case are removed.

The line under **Latest report** says how it was made:

| Message | Meaning |
| --- | --- |
| **Written by the model from the cited evidence** | The model answered, and its citations exist in the case |
| **The model did not answer** | Fixed rules built the report instead |
| **The model's answer did not match the evidence** | Fixed rules built the report instead |

Reports are saved in the `ai` folder of the case. To include the latest one in an export, export the case again.

## Use a service on another computer

You can enter the address of an online service, or of another computer, together with an API key if it needs one. **This sends case data to that computer.** Check that your organization and the owner of the evidence allow it.

Before anything is sent:

1. Select **Show what would be sent** and read it.
2. Confirm that you agree. The app does not send case data without this.
3. Select **Write report**.

| Data | What happens |
| --- | --- |
| Memory image, clipboard, accounts and secrets | Never sent |
| IP addresses | Masked |
| User names in profile folders | Masked |
| Console text | Left out unless you include it, then cut to short pieces |
| Other names, paths, the Windows version and the hash of the image | Sent |

!!! danger "Masking has limits"
    It cannot recognize every private detail. Computer names, project names or customer names in a path can remain. Read the preview each time.

An Ollama model whose name ends in `cloud` runs on Ollama's servers, even if the address is your own computer. VolTrace DFIR treats it as another computer and asks first.

## Common problems

| What you see | What to do |
| --- | --- |
| **Build Trace first** | Open **Trace** and build it |
| The model did not answer | Check that Ollama is running, then use **Test connection** in **Settings** |
| The test works, but reports fail | Check the model name with `ollama list` |
| It takes too long | Use a smaller model, or close other programs |
