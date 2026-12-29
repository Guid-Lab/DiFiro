# DiFiro operator guide

**From version 0.1.0-lab.375.** For the person who collects and checks the material and does not know the program yet.

**Laboratory build.** Use this version on a lab computer with synthetic test data. The “Synthetic data only” notice describes the intended test environment. **View this system** and **Collect evidence** read actual data from the computer. The notice does not filter or anonymize that data.

## 1. Before you start

1. **Run the program from read-only media.** It needs no installation and no network. Two functions use the network: **Look up hash online**, only when you choose it, and the daily check for newer YARA rules, which you can turn off. Without a network both only say that they could not connect.
2. **Compare the checksum of the program** with `SHA256SUMS.txt` and with a value received another way. A list on the same media detects damage, not a replaced disc.

   ```powershell
   Get-FileHash D:\difiro.exe, D:\difiro-gui.exe -Algorithm SHA256
   ```

3. **Decide which rights you need.** An administrator sees more, but raising the rights leaves traces in the system. The program never asks for them on its own.
4. **Write down** the time, the account and how the program was started. Inserting media, signing in and starting any program changes a running system.
5. **Keep results on separate media,** not on the examined disk.

## 2. The start screen

Start `difiro-gui.exe`. There are three ways in:

| Choice | What it does | Keys |
| --- | --- | --- |
| **View this system** | Shows the running computer without creating an evidence session. | Ctrl+1 |
| **Collect evidence** | Saves the chosen categories as a session with checksums. | Ctrl+2 |
| **Open** | Opens a saved session or a file. | Ctrl+O |

The status bar shows whether daily rule updates are enabled. Change this in **Settings > Rule updates** (Alt+T, R). Apply saves the startup preference beside the program without checking for updates. Use **Rules** for a manual update. **Help > About DiFiro** lists the version, architecture, network use and artwork credits. In a small window the system details move above the three actions. **Restart as administrator** is disabled when already elevated. **Other tools** opens the separate tool chooser.

## 3. View this system

**View this system** starts with Processes and automatically reads 40 categories, including the MFT and timeline. You can use the current table while the others load. The status bar shows progress. Large sources can take time and use substantial memory.

**Scan** opens the scan commands. **Full scan** selects Full examination in Collect evidence. Check the destination and original file setting before starting. The profile includes 44 categories. Handle search and Content search need a name or pattern. Open either category, enter the search and use Save as evidence to repeat that search in a new session.

For a live scan, select a scanner on the left. Set a target, check the rules or search parameters, then choose **Start scan**. In a small window use the button above the results. Right-click a process, file, drive or folder to work with that selection. **Stop scan** requests a stop at the next checkpoint. Counts describe progress, not the percentage of the drive covered. Open **Rules** to manage versions and updates.

- **Another drive** in the Go menu shows the MFT, USN journal, $LogFile, shadow copies or deleted files of another NTFS drive. These categories start with the system drive.
- **Category counts** appear on the left, in the Go menu and in Ctrl+G. An ellipsis means the reading is pending. The number counts current entries in the first populated table before filtering, excluding headings and closed rows. Related tabs may overlap, so their counts are kept separate.
- **0** means an empty result. An asterisk marks a partial result. For example, **0\*** means no entries were returned from the part that could be read. **Read failed** means the last attempt failed. Open the category for details. Counts respect each source's limits.
- **From file** requires a disk image, memory image or hibernation file. **Choose set** requires an indicator set and input files. Opening a saved session never starts a live scan.
- **Search** with Ctrl+Shift+F covers the tables available when you run it. Repeat the search after loading finishes to include later results.
- **Filter** with Ctrl+F. Click a column header to sort. The panes below the table show the details of the selected row.
- **Processes, connections and services** refresh every 2 seconds when selected. Space pauses and resumes automatic readings. A read already in progress may finish. Set the interval in **View**. Press F5 to refresh the selected category.
- **A field without a value gives the reason:** Not collected, Not checked, Read failed, No entries, Not applicable, None, Partial result or Not elevated.
- **Select a process** to see more in the lower pane: **General** (account, integrity level, program file with its signature and SHA-256), **DLLs**, **Threads**, **Handles**, **Memory** and **Windows**. The same list is in the right-click menu under **Details**. DiFiro only reads: it does not end or change processes.
- **Command lines are not shown**, only their length, because they can hold passwords. **Show command line…** in the menu of a process reads the command line of this one process and shows it in a window. It is not written to evidence, tables or the log.
- **Find text in memory…** in the menu of a process looks for words or bytes in its memory, or lists every text of a chosen length. The result can hold passwords and private data, so it stays in the window and is never saved as evidence.
- **Create memory dump…** writes the memory of one process to a new minidump file (`.dmp`) and shows its SHA-256. The file can be opened with WinDbg or other analysis tools. It can hold passwords, keys and documents: keep it like the most sensitive evidence. DiFiro does not stop the process, so parts of the file can come from slightly different moments.
- **The memory of `lsass.exe` and `lsaiso.exe` stays closed** for both functions, because it keeps the credentials of signed-in users. A process whose program cannot be named is refused too.
- **Look up hash online…** in the menu of a file or a process asks whether a file is known. Only its SHA-256 is sent, never the file or its name. Without a key DiFiro asks [CIRCL hashlookup](https://www.circl.lu/services/hashlookup/). With your own VirusTotal key it also asks VirusTotal. The key is optional, is kept only in memory and is not saved. The services see the network address of the computer and may keep the question, so in a sensitive case ask from another computer. A free VirusTotal key is limited to 500 questions a day and is [not for commercial use](https://docs.virustotal.com/reference/public-vs-premium-api). "Not known" does not mean safe. It needs TLS 1.2, which Windows XP, Vista and their servers do not have.
- **Save program file…** in the menu of a process copies its program from the disk and shows the SHA-256.
- **Used By** in the lower pane of a file lists the processes that use it.
- **Find handle or DLL…** in **Scan** searches every process for a name: open files, registry keys, mutexes and other named objects, loaded DLLs and mapped files. DiFiro leaves itself out. Run it as administrator to see more processes.
- **Check memory** in the menu of a process, or **Check memory of every process** in **Scan**, looks for foreign or changed code. It lists executable memory without a program file, writable program code, threads that start outside program files, a main program that is not the started file, and program code that differs from its file on disk, with the place that a jump leads to. DiFiro reads the memory for this comparison and shows at most 16 bytes of changed code. A finding is not proof of an attack: browsers, .NET, security products and compatibility fixes also make or change code in memory. The list of processes and files that could not be read is under the table.
- **Scan memory with YARA rules** in the menu of a process, or the same command for every process in **Scan**, checks running programs with a rule file, a folder of rules or your rule sets. The result lists the process, the rule, and the address, length and place of every match, but never the matched bytes, because memory can hold passwords and private data. The memory of `lsass.exe`, which keeps the credentials of signed-in users, is not scanned. DiFiro skips its own process. Security products hold the same texts as the rules and can match too. The time limit is 5 minutes for one process and 15 minutes for all of them; what was not read is listed.
- **YARA rules come with DiFiro** and are chosen from the start as `DiFiro rules`. They hold DiFiro's own rules and the public sets of Florian Roth (Signature Base), ReversingLabs, ESET, Google and Bart Blaze, listed with their versions under **Rule sets** and with their licences under **Help**. You can choose a file or a folder of your own rules instead.
- **Newer rules are fetched once a day** when the window opens, from the public [difiro-rules](https://github.com/Guid-Lab/difiro-rules) repository on GitHub. Only the names of the files are asked for: nothing about the computer or the case is sent, but GitHub sees the network address. New versions are saved in `Rule sets\Updates` beside the program, so nothing is saved when it runs from read-only media, and the built-in rules stay in use. On a computer that must not connect to the internet turn **Update shipped rules daily** off in **Rules** before you connect it to a network. A download is checked against the SHA-256 list of the same repository. This finds damage, not a repository taken over by somebody else.
- **Enter** opens a folder, a registry key or a mail store. **Backspace** goes back up.

The live view is not evidence. To keep what you see, choose **Save as evidence…**. The program reads the computer again and always creates a new session.

**Restart as administrator…** in the **File** menu opens the same place with more rights. If you refuse the Windows prompt, the open window stays as it was.

**Actions** (Alt+A) lists operations for the selection. **Go** includes the nine category groups. Use Alt and the menu letter, arrows, Enter and Esc to navigate. Categories start expanded. Use **View > Expand all category groups** to reopen them.

**Settings > Integrations** (Alt+T, I) controls online hash lookup in this window. CIRCL needs no key. To include VirusTotal, enable it, enter your API key and choose Apply. DiFiro masks the input, keeps the key in memory for this run and leaves the field blank when you return. Choose Remove key and Apply to forget it. Disabling online lookup also removes the key on Apply. Changing settings sends no hash. Choose **Actions > Look up hash online** to calculate or enter a SHA-256 locally. Check the digest and recipients. Cancel is the default. Only **Send SHA-256** submits the reviewed digest. The VirusTotal key goes only to VirusTotal.

## 4. Collect evidence

1. **Choose a profile.** Changing profiles updates the checkboxes. **Custom selection** keeps the current checks for you to edit.

   - **Quick triage** selects 10 categories, including system state, Prefetch and the Security and System event logs.
   - **Incident response** selects 30 categories, adding sources such as the registry, browser history and mail.
   - **Full examination** selects 44 of 46 categories. It includes **Virtual disks** and **Timeline**. It also checks process memory, runs YARA on accessible processes and local fixed drives, reads file metadata, lists rule sets and examines NTFS records, shadow copies and deleted files. It looks for file signatures in free space on the Windows drive. **Handle search** and **Content search** require a search term or pattern.

   **Timeline in Full examination** uses reports already saved in this session. DiFiro checks their sizes and SHA-256 checksums before using them. Missing or changed inputs leave gaps in the timeline. Check the reported gaps before drawing conclusions.

   **Timeline in a custom collection** uses saved reports when the selection includes **System** and **Timeline** comes last. Otherwise it reads the sources again. The live Timeline also reads the sources directly.

2. **Check the case, the operator and the folder.** DiFiro proposes a case name based on the computer and UTC date, the current user and a destination. **Save to** lists suggested folders and free space. DiFiro prefers a suitable non-system drive holding the program, then removable drives, then **Documents\DiFiro**. Saving on the examined computer changes its disk. Select **Browse…** for another folder. If a drive disappears, choose a destination again. Enter in the folder list only opens or closes the list.
3. **Read the Rights and Availability columns.** A category that needs an administrator is not collected without those rights.
4. **Decide about the original files.** Incident response and Full examination also save them, see below.
5. **Select Start collection.** For Full examination, review the destination, original file option and complete list before confirming. **Stop** requests cancellation. Some readers must finish their current work. Completed reports stay in the session.
6. **Copy the SHA-256 at once** and keep it outside the session folder: in the paper record or on other media.

**That checksum is the most important number of the whole job.** Without it nobody can show later that the material is the same. Do not compute it again from the examined folder, because such a value also matches a replaced session.

The scrollable queue shows every chosen category from the start. The top bar counts finished categories against the original scope. Only **Collected** gets a check mark. **Partial** includes a missing original even if the table was read. **Failed** indicates an unsuccessful attempt. **Skipped** does not advance the bar. Saving and verifying the session appear separately.

The second bar follows the current step. Where possible it measures processes, files or bytes for a single copy. Remaining time is approximate and uses only recent progress in that step. If the total is unknown the bar moves without a percentage. Use elapsed time when the pace is uneven or the estimate is unavailable.

| Result | Meaning |
| --- | --- |
| Collection complete | Every chosen category was read in full |
| Collection complete, with gaps | At least one category was read in part or not at all. The table gives the reason |
| Collection stopped | You stopped it. The remaining categories are listed as not collected |
| Collection failed | No session was created. The message gives the reason |

### Original files

The session can hold byte copies of the files behind the tables, so that another tool can read them again. They are in the `originals` folder, in the same tree as on the drive, for example `originals\C\Windows\System32\winevt\Logs\System.evtx`.

| Category | Files |
| --- | --- |
| Event logs | The `.evtx` files of the chosen channels, on Windows XP the `.Evt` files |
| Prefetch, Amcache, SRUM | The `.pf` files, `Amcache.hve` (on Windows 7 `RecentFileCache.bcf`) and the SRUM database, with their logs |
| Shortcuts, Jump Lists | The files of every user |
| Registry, USB, Shellbags | `SYSTEM`, `SOFTWARE`, `DEFAULT` and the hives of the users, with their transaction logs |
| Browsers | The history databases of Chrome, Edge, Firefox and related browsers |
| MFT, USN journal, $LogFile | The files of NTFS itself, in Full examination |

- **Nothing in the copies is hidden.** They can hold passwords, for example in a logged command line or in the registry. Keep the session like the most sensitive evidence, or clear **Save the original files too** before you start. Quick triage does not save them.
- **Never copied:** `SAM`, `SECURITY`, `ntds.dit`, cookies, saved passwords and the key files of Windows and browsers.
- **Files that Windows keeps open** are read from the volume, which needs an administrator. Such a copy has the state on the disk. Changes that Windows still kept in memory are missing, and the newest events or registry values can be absent. The report says so at each file.
- **The report lists every file** with its times, size, SHA-256, the way it was copied and the reason when there is no copy. **Table read from the copy** shows whether the table of the session was read from the saved bytes. The tables of event logs, the registry, browsers, the MFT and the journals are read from the running system, a moment after the copy, so small differences are normal.
- **The copies take space.** Event logs, the registry and the MFT can have several gigabytes together. A file that does not fit is listed as not copied and the collection goes on.

A session folder contains `session.json`, `index.json`, `report.html`, the `reports` folder and, when chosen, the `originals` folder. The checksum file sits beside the session folder and uses its name followed by `.sha256`.

Starting with collection format 2, `categories.json` preserves the exact profile definitions used at collection time. The actual selection and any scope limits are in `session.json`. DiFiro checks the saved rules against the manifest and the start record. Format 1 sessions still open without a rules file. Their original rules cannot be recovered from the checksum alone. Format 3 adds the original files, formats 1 and 2 still open. Older builds cannot open sessions of a newer format.

## 5. Open and check a session

1. Choose **Open** and point to the session folder.
2. Enter the SHA-256 you kept. The program fills in the value from the `.sha256` file when it exists. That file only detects accidental damage, so compare it with your own record.
3. The program checks every file before it shows anything. A changed, missing or extra file is refused.

The saved session opens in the same tables as the live view. **Open report** shows the printable page.

When a check is refused, do not repair the material. Put it aside, write down the message and use another copy.

## 6. The same from the console

Every command below writes JSON and ends with a code. Part 8 explains the codes.

```powershell
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
$difiro = 'D:\difiro.exe'

# What the program would fill in
& $difiro evidence plan
"Code $LASTEXITCODE"

# Collect
$r = & $difiro evidence collect --profile quick --case CASE-1 --operator 'Operator A' --folder E:\Evidence | ConvertFrom-Json
"Code $LASTEXITCODE"
$session = $r.result.folder
$sha = $r.result.manifest_sha256
"$session  $sha"

# Check
$r = & $difiro evidence check $session $sha | ConvertFrom-Json
"Code $LASTEXITCODE  $($r.error)"
```

| Task | Command |
| --- | --- |
| Collect chosen categories only | `evidence collect --categories processes,connections` |
| Collect one folder | `evidence collect --only files:C:\Work` |
| Collect without the original files | `evidence collect --profile incident --originals off` |
| Show a live table | `table live connections --filter 443 --sort State` |
| Show also the columns that are hidden at first | `table live modules:PID --columns all`, `--columns "Name,Load Time (UTC),Loaded By"` |
| Show a table of a session | `table SESSION_DIR SHA256 processes` |
| List the metadata of files in a folder | `table live filemeta:C:\Work` |
| Find text in files | `table live "contentsearch:text invoice\|C:\Work"` |
| Find bytes in files | `table live "contentsearch:hex 4D 5A ?? 00\|C:\Work"` |
| Check files with YARA rules or an indicator set | `table live "yara:D:\rules\|C:\Work"` |
| Check files with the rules that come with DiFiro | `table live "yara:DiFiro rules\|C:\Work"` |
| Update the rules that come with DiFiro | `ruleset update` |
| Turn the daily check for newer rules off or on | `ruleset update --automatic off`, `ruleset update --automatic on` |
| Update a computer without a network | Download a ZIP from <https://github.com/Guid-Lab/difiro-rules> on another computer, then use `ruleset add` |
| Keep a rule set, or add a new version of it | `ruleset add D:\new-rules.zip --name "Office rules" --source "Our team"` |
| Go back to an older version | `ruleset use office-rules 2026.12.26` |
| List rule sets, their versions and files | `table live rulesets` |
| Check files with the rule sets in use | `table live "yara:C:\DiFiro\Rule sets\|C:\Work"` |
| Metadata, bytes or strings of one file | `table live metadata:C:\a.exe`, `table live hex:0x200:C:\a.exe`, `table live strings:C:\a.exe` |
| Details of one process | `table live process:PID`, `modules:PID`, `assemblies:PID` (.NET modules, also those loaded from memory), `threads:PID`, `stacks:PID` (threads that wait, read without stopping them), `waits:PID` (what threads wait for, who holds it, deadlocks, from Windows Vista), `handles:PID`, `memorymap:PID`, `windows:PID`, `job:PID`, `environment:PID` (names only). `modules` also tells why, when and for which module a DLL was loaded, from Windows 8 |
| Make, model, serial numbers, firmware, memory modules and TPM version of the computer | `table live system/hardware` |
| Domain membership, logon sessions and Kerberos tickets (no keys, no ticket contents) | `table live domain`, `table live domain/logons`, `table live domain/tickets` |
| Group Policy applied to this computer and its users | `table live domain/gpos`, `gp-extensions`, `gp-processing`, `gp-scripts`, `gp-groups` |
| Local Group Policy files: Registry.pol, scripts, preferences (stored passwords only as a count) | `table live domain/gp-settings`, `table live domain/gp-files` |
| Which processes use a file | `table live holders:C:\Work\a.docx` |
| Which processes use a file, key, mutex or DLL with this name | `table live "handlesearch:report.docx"` |
| Check the memory of one process, or of every process, for foreign code | `table live memorycheck:PID`, `table live memorycheck:all` |
| Scan the memory of one process, or of every process, with YARA rules | `table live "yaramemory:D:\rules\|PID"`, `table live "yaramemory:D:\rules\|all"` |
| Show the command line of one process | `command-line PID` |
| Find words or bytes in the memory of a process, or list all texts of at least 10 characters | `table live "memorytext:text invoice\|PID"`, `table live "memorytext:hex 4D 5A ?? 00\|PID"`, `table live "memorytext:all 10\|PID"` |
| Save the memory of a process | `memory-dump PID D:\process.dmp` |
| Ask online services about a SHA-256 or a file | `hash-lookup C:\a.exe`, with a VirusTotal key on the standard input: `hash-lookup C:\a.exe --key-stdin` |
| Save a part of a file | `bytes-save C:\a.exe 0x200 4096 D:\part.bin` |
| Save a deleted file from its $MFT record (Entry and Sequence of the Fragments tab) | `deleted-save C: 20-3 D:\file.bin`, for another stream with `--stream NAME` |
| Save a Recycle Bin file or folder | `recycled-save "C:\$Recycle.Bin\SID\$RABC123.txt" D:\file.txt` |
| Search the free clusters of a drive for deleted files, by their signatures | `table live "carved:\|C:"`, only one type with `--filter PNG` |
| Search a raw image, all of it | `table live "carved:\|D:\disk.img\|whole"`, from an offset with `\|whole\|0x100000` |
| Records of deleted files left outside the $MFT, areas searched, signatures used | `table live "carved/lostrecords:\|C:"`, `carved/carvedareas`, `carved/carvedset` |
| Save a file found by its signature (Offset and Signature of the list) | `carved-save C: 0x1F400000 difiro-common/png D:\file.png` |
| Search with your own signatures | `signatures-save D:\own.json`, edit it, then `table live "carved:D:\own.json\|C:"` and `carved-save … --set D:\own.json` |
| Program and library licences | `notices` |

In the window, select a row of the Recycle Bin or Fragments tab in **Deleted files** and choose **Save deleted file** in the Actions menu or the menu of the row.

A deleted file goes only to another drive than the examined one, because a new file could overwrite free clusters there. Next to the new file, `NEW_FILE.difiro.json` records the source, the SHA-256 and the origin of every part. Clusters that another file uses now are not copied: the new file has zeros there, the description lists the gaps, and the command ends with code 6. A result without gaps means that no cluster is in use now, not that the content is unchanged. On an SSD with TRIM the free clusters are usually empty. Files that hold passwords or keys, such as registry hives of accounts and browser login databases, are not saved.

**Search for deleted files** in the Scan menu finds files by their content when no record is left. The list shows three separate results: whether the clusters are free, whether the structure of the format is consistent, and whether the end of the file is known. Such a file has no name, no times and no owner, and it is taken to lie in one piece, so a file that was stored in several pieces is found only up to the first gap. A damaged file stays in the list. The search reads the drive or image and writes nothing. It stops after 15 minutes or 64 GB and shows the offset for the next search. Raw images and fixed VHD files are read. E01, VHDX, dynamic VHD, VMDK and QCOW are refused, so convert them to a raw image first.

The signatures of the program cover 28 formats, among them pictures, PDF, ZIP and Office files, SQLite, registry hives, event logs, programs and mail stores. TIFF, MP3, OGG, FLAC, MKV, WMV, RTF, EML and ICO are not included. **Save built-in signatures** in the Rules menu writes them to a file. Edit a copy, give the set another id and add it with **Add or update rule set**. The set, its version and its SHA-256 are kept with the result.

`difiro.exe` without arguments prints the full syntax and ends with code 64.

## 7. When something is missing

For every gap write down five things:

1. **What:** the category or the item.
2. **The message,** word for word.
3. **When and on which account.**
4. **What was done next,** for example repeated as an administrator in a new session.
5. **What is not known.** Write "It was not established whether the file existed before", not "the file did not exist".

A trace of execution or a name in the registry does not prove who did something or that it was harmful. The program does not read passwords, cookie values, tokens or keys.

## 8. Codes

| Code | Meaning | What to do |
| --- | --- | --- |
| 0 | Done within its scope | Continue |
| 2 | Session saved, no external reference yet | Keep the checksum outside the session and run `review` |
| 3 | Read or write error, or the target exists | Check the path and choose a new folder |
| 4 | Refused: data, plan or checksum do not match | Do not repair the material, write down the message |
| 5 | Incomplete session | Describe every gap as in part 7 |
| 6 | Correct, with a limited scope or a partial result | Copy the limits from the report to your record |
| 7 | Stopped on request | Keep the checksum and resume as in part 9 |
| 8 | Not enough space, or the limit is too low | Change the media or the limit |
| 9 | Free space cannot be determined | Use a local disk |
| 64 | Wrong command syntax | Compare the entry with this guide |

## 9. Collecting listed files from a plan

Use this mode when the scope is a fixed list of files, for example from a decision. The program collects nothing outside the plan. In the window it is under **File**, **Other tools…**.

**Prepare the plan.** Save it as UTF-8 without a byte order mark. One plan holds up to 32 items.

```powershell
$source = 'C:\Exercise\source'
$plan = 'E:\Work\plan.json'
$session = 'E:\Work\session'
$utf8 = New-Object Text.UTF8Encoding $false
$n = 0
$items = foreach ($f in Get-ChildItem $source -File | Sort-Object Name) {
  $n++
  [ordered]@{
    case_id = 'CASE-1'; session = 'S-01'; operator = 'Operator A'
    authority = 'Exercise on synthetic data'; host = 'LAB'
    source_id = "P-$n"; source_name = $f.Name; profile = 'file-bytes-v1'; size = [long]$f.Length
  }
}
$text = ConvertTo-Json ([ordered]@{ schema = 'difiro.batch/1'; plans = @($items) }) -Depth 8
[IO.File]::WriteAllText($plan, $text, $utf8)
```

| Step | Command | Expected code |
| --- | --- | --- |
| Check the plan and the space | `preflight SOURCE PLAN SESSION` | 0 |
| Collect | `collect SOURCE PLAN SESSION --plan-sha256 PLAN_SHA` | 2 |
| Check and write a report | `review SESSION INDEX_SHA REPORT.html` | 6 |
| Check the report later | `check-report SESSION INDEX_SHA REPORT.html RECORD_SHA` | 6 |
| Stop with an empty marker file | `collect … --stop-file FILE` | 7 |
| Resume in a new folder | `resume STOPPED STOPPED_SHA SOURCE NEW_SESSION` | 2 |
| Confirm the resumed session | `check-resume NEW NEW_SHA STOPPED STOPPED_SHA` | 6 |
| Read what survived a power loss | `recover SESSION PLAN_SHA` | 5 |
| Hand over | `chain-issue SESSION INDEX_SHA ISSUE.json ENTRY.json` | 6 |
| Accept or refuse | `chain-respond SESSION INDEX_SHA ENTRY.json ENTRY_SHA ANSWER.json` | 6 |
| Show the history | `chain-audit SESSION INDEX_SHA ENTRY.json ENTRY_SHA --response ANSWER_SHA --html HISTORY.html` | 6 |

The program ties the statements of both sides to the checksum of the session. It does not confirm who the people are. That is what the signature on the paper record is for.

## 10. Sessions and reports of older versions

- **Older sessions open as before.** They were made with Polish texts, and the program shows them in English.
- **Older HTML reports are checked** against the recorded SHA-256 and the evidence. The older page layout is not drawn again, and the program says so.
- **Keep the program together with the material.** Only the same version draws an identical page.

## 11. What to keep in your record

The checksum and the version of the program, the account and the rights, the times, the checksum of every session and report, all codes and all gaps. A code of 0, 2 or 6 does not mean that there are no traces or no incident. It says only what the program checked.
