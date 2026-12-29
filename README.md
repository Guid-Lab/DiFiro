<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/DiFiro-on-dark.svg">
  <img src="assets/DiFiro-on-light.svg" alt="DiFiro" width="270">
</picture>

# Windows evidence collection

DiFiro lets you inspect a running Windows system, collect selected artifacts to a separate drive and check the saved session later. The portable Windows app and command line share the same collection and verification code.

**Alpha · For isolated labs with synthetic data.** DiFiro reads the actual computer you run it on. The lab notice does not anonymize the data. Use a disposable Windows VM and keep client data out of it.

[Windows releases](https://github.com/Guid-Lab/DiFiro/releases) · [Operator guide](docs/operator-guide.md) · [Build from source](docs/build.md) · [Rule sets](https://github.com/Guid-Lab/difiro-rules)

## Try a first collection

1. Download the **x64** package for 64-bit Windows or **x86** for 32-bit Windows. Compare its SHA-256 with the release checksums and verify the publisher of both executables before running them.
2. Extract the ZIP. Start `difiro-gui.exe` and choose **Collect evidence**. For a first run, select **Quick triage** and a folder on a separate drive.
3. Review the selected categories and permissions. Choose **Start collection**. Check any partial, skipped or failed steps before relying on the report.
4. Save the manifest SHA-256 separately. Choose **Open**, select the session and verify it against the value you kept. A checksum stored only beside the session could be replaced with it.

![A Windows 11 lab run with three of six steps finished. The memory check is partial and the YARA memory scan is still reading processes.](docs/images/collection.png)

*The first bar counts finished categories. The second tracks the current step. In this example, only two of the three finished categories were collected in full.*

## Choose the scope

| Profile | Default categories | What to expect |
| --- | ---: | --- |
| Quick triage | 10 | System state, Prefetch and selected event logs. Original file copies are off by default. |
| Incident response | 30 | Adds sources including registry, browser history and mail. Original file copies are on by default. |
| Full examination | 44 | Adds file and memory scans, NTFS artifacts, virtual disks and a timeline built from session reports. Original file copies are on by default. |

**Handle search** and **Content search** need a search term. A full examination still has scope limits. It does not create a complete disk image.

For a preview without a saved session, choose **View this system**. Starting the app changes the running system. Collecting from a preview reads the source again, so the results may differ.

## From PowerShell

Preview the collection settings, then run a small lab collection. Replace `E:\Evidence` with a folder on your output drive.

```powershell
.\difiro.exe evidence plan
.\difiro.exe evidence collect --profile quick --case LAB-01 --operator 'Lab operator' --folder E:\Evidence
```

Record the returned session folder and manifest SHA-256. The [command-line walkthrough](docs/operator-guide.md#6-the-same-from-the-console) covers verification, JSON output and exit codes.

## What leaves the computer?

The GUI checks GitHub for newer rules once a day by default. Use **Settings → Rule updates** to turn this off. For a fully offline first run, disconnect the lab VM before launching the program.

Online hash lookup is optional. Before sending a SHA-256, review its recipients. CIRCL needs no key. VirusTotal uses the key you enter for the current run. The file stays local.

<details>
<summary>See the integration settings</summary>

![Settings for CIRCL and VirusTotal with an empty API key field](docs/images/integrations.png)

</details>

## Read the results carefully

- **Session contents.** JSON reports, a readable HTML report, a manifest and checksums. Original copies can contain sensitive data, including text omitted from the tables. Keep sessions private.
- **Coverage.** A live event log can change during collection. Records still in memory may be missing from the copy on disk. A successful integrity check verifies saved material against the supplied checksum. It cannot establish that every source record was captured.
- **Limits.** A category report above 512 MiB can interrupt collection. The x86 build requires individual files smaller than 4 GiB. Review scan coverage and rule errors before interpreting zero hits.
- **Feedback.** Include the version, Windows build, architecture and steps to reproduce with synthetic data. Keep keys, system identifiers, logs and evidence files out of public issues.

## Licenses

DiFiro code is available under the [MIT license](LICENSE). See [artwork credits](assets/README.md), [dependency notices](docs/biblioteki.md), [reference sources](docs/plan/licencje.tsv) and the [licenses of bundled rules](https://github.com/Guid-Lab/difiro-rules/tree/8b198c95f9c03514aa286a28f3120341abca7335). Third-party rules retain their own terms.
