# Trace and threads

**Trace** shows how the evidence is linked. A **thread** is where you collect the parts that matter and record your decision.

## Build Trace

Open **Trace** and select **Build Trace**. You need a process list first.

If you run more plugins later, Trace is marked **Out of date**. Select **Build again** to include the new results.

<figure markdown>
![Trace around svchost.exe, with its parent, a hidden child process, an injection, a connection and an autostart entry](../images/trace.png){ .shot }
</figure>

| Control | What it does |
| --- | --- |
| **Process tree** | Shows which process started which |
| **Around selection** | Shows everything linked to the item you selected |
| **Filter nodes** | Shows only items that contain your text |
| **Only with a score** | Hides items without any sign of trouble |
| **Fit**, **+** and **−** | Change the zoom. You can also scroll and drag |

Double-click an item to see what is around it. The details pane lists its links and evidence.

**Solid lines** are direct links. **Dashed lines** are uncertain, for example when a PID was used by more than one process. Check these before you rely on them.

## Start a thread

1. Select a row in a table, or an item in Trace.
2. Select **Start thread** in the details pane.

The thread starts with the selected item, the evidence linked directly to it, and its parent processes. If Trace is missing or out of date, the app builds it first.

<figure markdown>
![A thread with eight pieces of evidence, notes, and a reason for the decision](../images/thread.png){ .shot }
</figure>

## Record your decision

1. Give the thread a clear title.
2. Write what you found in **Notes**.
3. Fill in **Reason for your decision**.
4. Choose **Mark verified**, **Reject**, or **Save** to leave it open.

| Choice | Use it when |
| --- | --- |
| **Mark verified** | You checked the evidence and it supports your finding |
| **Reject** | The evidence has an innocent cause, or does not hold up |
| **Reopen** | New evidence means that you have to look again |

Every save keeps the earlier version. **Delete** removes a thread from the list, but its history stays in the case.
