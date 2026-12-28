# Search and save tables

## Search all evidence

Use the box at the top of the window, or press ++cmd+k++ on a Mac or ++ctrl+k++ on Windows. Type at least two characters.

<figure markdown>
![Search results for the word public, grouped by table](../images/search.png){ .shot }
</figure>

- **A row must contain every word.** Capital and small letters do not matter.
- **Search for almost anything:** a name, path, IP address, PID or hash.
- **An address that starts with `0x`** also finds the stored memory range that contains it.
- **Select a result** to open it, or **Show in table** to see all matches in one table.

### What is not searched

Search looks through the results stored in the case. It does not search the memory image itself, the raw plugin output, threads or reports.

The end of the results lists the plugins that have no results yet. "Nothing found" applies only to what has been read.

## Filter one table

Type in **Filter rows**, or press ++slash++. The filter also matches values that have no column of their own.

## Save a table as CSV

1. Open the table and set the filter and order you want.
2. Select **Save CSV**.
3. Choose a folder outside the case.

The file contains the rows on the screen, in the same order. Extra columns show the evidence ID, the matching process, the plugin run and the SHA-256 of the image. The save is recorded in the audit log.

!!! danger "Account files contain credentials"
    A table saved from **Accounts** contains password hashes or secrets. Store it like a password.

!!! note "Leading apostrophes"
    Malware can choose text that a spreadsheet would run as a formula. **Save CSV** puts an apostrophe in front of such text. The CSV files from **Export case** keep the exact values, so take care when you open those in a spreadsheet.

## Read times and history with care

- **Shimcache:** the time is when the file was last changed, not when it ran.
- **Amcache:** an entry shows that a file was present, not that it ran. Its SHA-1 may belong to another version of the file at that path.
- **Timeline:** the **What happened** column says what each time means.

All times are in UTC.
