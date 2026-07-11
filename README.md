# Windows Event Log Triage with Chainsaw

Offline analysis of suspicious Windows process activity using **Chainsaw**, **Sysmon Event Logs**, and **Sigma detection rules** on Kali Linux.

## Executive Summary

A Windows endpoint was suspected of executing a suspicious MSI package. A Sysmon EVTX file was provided for offline investigation to determine whether the installation produced unusual child processes or post-execution discovery activity.

Manual process analysis identified the following execution chain:

```text
msiexec.exe
└── MSI4FFD.tmp
    └── cmd.exe
        └── whoami.exe
```

Chainsaw's built-in rules returned no detections. However, Sigma-based hunting identified the execution of `whoami.exe` as **Local Accounts Discovery**.

The `whoami` command is not inherently malicious. Its investigative significance came from the surrounding process ancestry: it was launched by `cmd.exe`, which had been created by a temporary executable launched through `msiexec.exe`.

> **Analyst verdict: Suspicious — escalation recommended**

---

## Investigation Scenario

A Windows workstation was suspected of executing a potentially malicious MSI package.

A Sysmon EVTX file was provided for offline triage. The investigation focused on identifying:

- Processes created during the recorded activity
- Parent-child process relationships
- Command-shell execution
- User or account discovery activity
- Chainsaw and Sigma detections
- Evidence supporting or opposing escalation

No malware was downloaded or executed during this investigation. Only an exported Windows Event Log file was analyzed.

---

## Investigation Objectives

The analysis aimed to answer the following questions:

1. Which processes were executed?
2. Which parent process launched each child process?
3. Did the installer create a suspicious temporary executable?
4. Did the temporary executable launch a command shell?
5. Did the command shell execute discovery commands?
6. Did Chainsaw or Sigma detect the activity?
7. Did the available evidence justify escalation?

---

## Tools and Technologies

| Component | Details |
|---|---|
| Analysis platform | Kali Linux |
| Primary tool | Chainsaw 2.16.0 |
| Evidence type | Windows Event Log (`.evtx`) |
| Event provider | Microsoft-Windows-Sysmon |
| Event channel | Microsoft-Windows-Sysmon/Operational |
| Relevant event type | Sysmon Event ID 1 — Process Creation |
| Detection content | Chainsaw built-in rules and SigmaHQ Windows rules |
| Framework | MITRE ATT&CK |

---

## Evidence Information

| Property | Value |
|---|---|
| Evidence file | `Exec_sysmon_meterpreter_reversetcp_msipackage.evtx` |
| Approximate size | 68 KB |
| Endpoint | `IEWIN7` |
| Event provider | Microsoft-Windows-Sysmon |
| Evidence format | Microsoft Windows Event Log |
| SHA-256 | `328ec1b4b6c531af991a2de2221900ec93db1853f7446f61c7e3c9bf9bf052e3` |

The evidence originated from the public [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) repository.

The EVTX file itself is not included in this repository. The original public source and SHA-256 hash are provided so the analyzed evidence can be independently located and verified.

---

## Investigation Methodology

The analysis followed this workflow:

1. Confirmed the evidence filename, size, format, and SHA-256 hash.
2. Searched the EVTX file for Sysmon Event ID 1 process-creation events.
3. Reviewed process images, command lines, users, integrity levels, and hashes.
4. Correlated process IDs with parent process IDs.
5. Reconstructed the execution chain.
6. Ran Chainsaw's built-in detection rules.
7. Ran SigmaHQ Windows rules through Chainsaw.
8. Validated the Sigma alert against the underlying Sysmon event.
9. Reviewed the matching Sigma rule metadata.
10. Mapped the detected behavior to MITRE ATT&CK.
11. Documented false-positive considerations and investigation limitations.
12. Produced an analyst verdict and recommended response actions.

---

## Investigation Timeline

| Timestamp (UTC) | Event ID | Process | Parent Process | Analyst Interpretation |
|---|---:|---|---|---|
| 2019-04-30 22:48:59 | 1 | `VSSVC.exe` | `services.exe` | Appears consistent with normal Windows Volume Shadow Copy Service activity |
| 2019-04-30 22:49:08 | 1 | `MSI4FFD.tmp` | `msiexec.exe` | Temporary executable launched through Windows Installer |
| 2019-04-30 22:49:09 | 1 | `cmd.exe` | `MSI4FFD.tmp` | Temporary installer executable spawned a command shell |
| 2019-04-30 22:52:27 | 1 | `whoami.exe` | `cmd.exe` | User-discovery command executed from the command shell |

---

## Reconstructed Process Chain

```text
C:\Windows\System32\msiexec.exe
└── C:\Windows\Installer\MSI4FFD.tmp
    └── C:\Windows\System32\cmd.exe
        └── C:\Windows\System32\whoami.exe
```

This process chain was reconstructed from the `Image`, `ProcessId`, `ParentImage`, and `ParentProcessId` fields in the Sysmon process-creation events.

---

## Manual Event Analysis

### Event 1: Windows service activity

The first event showed:

```text
services.exe → VSSVC.exe
```

`VSSVC.exe` is the Microsoft Volume Shadow Copy Service executable. The available fields did not connect this event to the suspicious execution chain, so it was treated as likely normal service activity.

### Event 2: MSI temporary executable

The second event showed:

```text
msiexec.exe → C:\Windows\Installer\MSI4FFD.tmp
```

Relevant details included:

| Field | Value |
|---|---|
| Timestamp | `2019-04-30 22:49:08.604` |
| Process | `C:\Windows\Installer\MSI4FFD.tmp` |
| Command line | `"C:\Windows\Installer\MSI4FFD.tmp"` |
| Parent process | `C:\Windows\System32\msiexec.exe` |
| Parent command line | `C:\Windows\system32\msiexec.exe /V` |
| User | `IEWIN7\IEUser` |
| Integrity level | High |
| Process ID | `3680` |
| Parent process ID | `2080` |

Temporary executables can be created during legitimate MSI installations. Therefore, the file location alone did not establish malicious activity. The behavior of the temporary executable required further examination.

### Event 3: Command-shell creation

The third event showed:

```text
C:\Windows\Installer\MSI4FFD.tmp
→ C:\Windows\System32\cmd.exe
```

Relevant details included:

| Field | Value |
|---|---|
| Timestamp | `2019-04-30 22:49:09.276` |
| Process | `C:\Windows\System32\cmd.exe` |
| Command line | `cmd` |
| Parent process | `C:\Windows\Installer\MSI4FFD.tmp` |
| User | `IEWIN7\IEUser` |
| Integrity level | High |
| Process ID | `2892` |
| Parent process ID | `3680` |

A temporary installer executable spawning a command shell is unusual and increased the investigative significance of the activity.

### Event 4: User-discovery command

The fourth event showed:

```text
cmd.exe → whoami.exe
```

Relevant details included:

| Field | Value |
|---|---|
| Timestamp | `2019-04-30 22:52:27.588` |
| Process | `C:\Windows\System32\whoami.exe` |
| Command line | `whoami` |
| Parent process | `C:\Windows\System32\cmd.exe` |
| User | `IEWIN7\IEUser` |
| Integrity level | High |
| Process ID | `1372` |
| Parent process ID | `2892` |

The `whoami` utility identifies the user associated with the current execution context.

It is a legitimate Windows command and may be used by administrators, users, scripts, or installation software. It is also commonly observed during post-exploitation discovery when an operator or automated payload attempts to determine the identity and privileges of the current session.

---

## Automated Detection Results

### Chainsaw built-in rules

Chainsaw successfully processed the EVTX evidence using its built-in detection content.

| Result | Value |
|---|---:|
| Rules loaded | 127 |
| Rules not loaded | 1 |
| EVTX files processed | 1 |
| Detections | 0 |

The absence of a built-in-rule detection did not establish that the activity was benign.

Manual review still identified an unusual process chain. This demonstrates why analysts should not rely entirely on a single automated detection source.

### Sigma-only hunt

The Sigma hunt produced one detection.

| Result | Value |
|---|---:|
| Sigma rules loaded | 2,290 |
| Sigma rules not loaded | 113 |
| EVTX files processed | 1 |
| Detections | 1 |

### Combined Chainsaw and Sigma hunt

The combined hunt loaded both the Chainsaw built-in rules and the SigmaHQ Windows rules.

| Result | Value |
|---|---:|
| Detection rules loaded | 2,417 |
| Detection rules not loaded | 114 |
| EVTX files processed | 1 |
| Detections | 1 |

The combined hunt returned the same Sigma detection associated with `whoami.exe`.

---

## Sigma Detection

| Field | Value |
|---|---|
| Detection title | `Local Accounts Discovery` |
| Detection time | `2019-04-30 22:52:27` |
| Severity | Low |
| Event provider | Microsoft-Windows-Sysmon |
| Event ID | 1 |
| Record ID | 10154 |
| Endpoint | `IEWIN7` |
| Process | `C:\Windows\System32\whoami.exe` |
| Command line | `whoami` |
| Parent process | `C:\Windows\System32\cmd.exe` |
| User | `IEWIN7\IEUser` |
| Integrity level | High |

The Sigma rule matched because `whoami.exe` can be used to identify the current user.

The detection was classified as low severity because this command frequently appears in legitimate activity. The surrounding parent-child process relationships increased its significance in this investigation.

---

## Sigma Rule Information

| Property | Value |
|---|---|
| Rule title | `Local Accounts Discovery` |
| Sigma rule ID | `502b42de-4306-40b4-9596-6f590c81f073` |
| Rule file | `proc_creation_win_susp_local_system_owner_account_discovery.yml` |
| Status in the examined YAML source | `test` |
| Severity | `low` |
| Created | `2019-10-21` |
| Modified | `2025-10-20` |
| Authors | Timur Zinniatullin, Daniil Yugoslavskiy, oscd.community |

The rule detects several local-user and system-owner discovery methods, including:

- `whoami.exe`
- `quser.exe`
- `qwinsta.exe`
- WMI user-account queries
- `cmdkey.exe /l`
- `net user`
- Commands examining the Windows Users directory

### Rule metadata observation

Chainsaw displayed the rule status as `experimental`, while the YAML rule in the local Sigma checkout showed `test`.

This metadata difference was documented rather than treated as an investigative finding. The rule title, identifier, detection logic, severity, and ATT&CK tags were verified directly from the YAML source.

---

## MITRE ATT&CK Mapping

The Sigma rule contained the following ATT&CK tags:

| Tactic | Technique | Technique ID |
|---|---|---|
| Discovery | System Owner/User Discovery | `T1033` |
| Discovery | Account Discovery: Local Account | `T1087.001` |

For the observed `whoami` event, **T1033 — System Owner/User Discovery** was the most directly applicable mapping because the command identifies the user associated with the current session.

The broader Sigma rule also includes **T1087.001 — Account Discovery: Local Account** because it detects additional commands that enumerate local accounts.

---

## False-Positive Considerations

The `whoami` command is not malicious by itself.

Possible legitimate explanations include:

- An administrator verifying the current account
- A user checking their execution context
- A troubleshooting or installation script
- Authorized endpoint-management software
- Inventory or compliance automation

The activity became suspicious because:

1. `whoami.exe` was launched by `cmd.exe`.
2. `cmd.exe` was launched by a temporary executable.
3. The temporary executable was located in `C:\Windows\Installer`.
4. The temporary executable was launched by `msiexec.exe`.
5. The processes executed with high integrity.
6. The discovery command followed the creation of the temporary executable and command shell.

This demonstrates why alerts should be evaluated using execution context rather than command names alone.

---

## Analyst Assessment

> **Verdict: Suspicious — escalation recommended**

The available evidence showed an unusual sequence in which:

1. `msiexec.exe` launched a temporary executable.
2. The temporary executable launched `cmd.exe`.
3. The command shell executed `whoami.exe`.
4. Sigma identified the final event as user or local-account discovery activity.
5. The recorded processes executed with high integrity.

The Sigma detection alone did not confirm compromise. However, the combination of the temporary executable, command-shell creation, discovery activity, and suspicious parent-child relationships justified escalation.

The activity was consistent with possible post-execution discovery behavior.

---

## Limitations

The investigation was limited by the available evidence:

- Only one EVTX file was analyzed.
- The evidence contained only four Sysmon process-creation events.
- No Sysmon Event ID 3 network-connection events were available.
- No DNS, proxy, firewall, or packet-capture evidence was available.
- No Windows Security authentication logs were available.
- No PowerShell operational logs were available.
- No Microsoft Defender or EDR telemetry was available.
- The original MSI package was not available.
- The temporary executable was not available for static or dynamic analysis.
- A Sigma match identifies matching behavior but does not independently prove malicious intent.
- The available evidence could not confirm the complete scope or impact of the activity.

---

## Recommended Next Steps

1. Retrieve additional Sysmon events from the endpoint for the surrounding period.
2. Review Sysmon Event ID 3 network-connection activity.
3. Review DNS, proxy, firewall, and packet-capture evidence.
4. Obtain and analyze the original MSI package.
5. Obtain and analyze `C:\Windows\Installer\MSI4FFD.tmp`.
6. Calculate and search for the MSI and temporary-file hashes.
7. Review Microsoft Defender or EDR alerts and telemetry.
8. Review Windows authentication events for `IEWIN7\IEUser`.
9. Search other endpoints for the same execution chain.
10. Review additional commands launched through `cmd.exe`.
11. Investigate possible service, scheduled-task, file, or registry persistence.
12. Determine whether the endpoint communicated with an external destination.

---

## Investigation Evidence

### 1. Chainsaw version

Chainsaw version 2.16.0 was used to conduct the offline Windows Event Log analysis.

![Chainsaw version](screenshots/01-chainsaw-version.png)

### 2. Evidence integrity verification

The evidence filename, approximate size, SHA-256 hash, and Windows Event Log format were verified before analysis.

![Evidence integrity verification](screenshots/02-evidence-integrity.png)

### 3. MSI temporary executable

Sysmon Event ID 1 showed `msiexec.exe` launching the temporary executable:

```text
C:\Windows\Installer\MSI4FFD.tmp
```

The event also showed that the process executed under `IEWIN7\IEUser` with high integrity.

![MSI temporary executable](screenshots/03a-msi-temporary-executable.png)

### 4. Command-shell creation

A subsequent Sysmon Event ID 1 showed the temporary MSI executable launching:

```text
C:\Windows\System32\cmd.exe
```

This parent-child relationship was one of the primary reasons the activity was considered suspicious.

![Command shell process creation](screenshots/03-sysmon-process-creation.png)

### 5. Chainsaw built-in-rule results

Chainsaw loaded 127 built-in detection rules and successfully processed the EVTX file.

The built-in rules returned zero detections, demonstrating that the absence of an automated alert does not necessarily mean the underlying activity is benign.

![Chainsaw built-in rule results](screenshots/04a-chainsaw-built-in-rules.png)

### 6. Sigma detection summary

The combined hunt identified one Sigma detection titled `Local Accounts Discovery`.

The detection was associated with `whoami.exe` and classified as low severity.

![Sigma detection summary](screenshots/04-chainsaw-sigma-detection1.png)

### 7. Sigma event details

The detailed event output showed:

- Command line: `whoami`
- User: `IEWIN7\IEUser`
- Integrity level: High
- Parent process: `C:\Windows\System32\cmd.exe`
- Event ID: 1
- Record ID: 10154

These fields connected the discovery command to the suspicious execution chain.

![Sigma detection details](screenshots/04-chainsaw-sigma-detection2.png)

### 8. Final findings summary

The final analyst summary documents the evidence, process chain, built-in-rule results, Sigma detection, ATT&CK mapping, verdict, and investigation limitations.

![Final findings summary](screenshots/05-findings-summary.png)

---

## Commands Used

### Verify Chainsaw

```bash
chainsaw --version
```

### Verify evidence integrity

```bash
ls -lh evidence/
sha256sum evidence/*.evtx
file evidence/*.evtx
```

### Search for Sysmon Event ID 1

```bash
chainsaw search \
-t 'Event.System.EventID: =1' \
evidence/
```

### Run Chainsaw built-in rules

```bash
chainsaw hunt evidence/ \
-r tools/chainsaw-src/rules/ \
--metadata \
--full
```

### Run SigmaHQ Windows rules

```bash
chainsaw hunt evidence/ \
-s tools/sigma/rules/windows/ \
--mapping tools/chainsaw-src/mappings/sigma-event-logs-all.yml \
--metadata \
--full
```

### Run the combined hunt

```bash
chainsaw hunt evidence/ \
-s tools/sigma/rules/windows/ \
--mapping tools/chainsaw-src/mappings/sigma-event-logs-all.yml \
-r tools/chainsaw-src/rules/ \
--metadata \
--full
```

### Locate the matching Sigma rule

```bash
grep -Ril "title: Local Accounts Discovery" \
tools/sigma/rules/windows/
```

---

## Key Takeaways

- Automated detections must be validated against the underlying event.
- Legitimate Windows utilities can become suspicious because of their execution context.
- Parent-child process relationships are important during endpoint triage.
- A zero-detection result from one ruleset does not prove that activity is benign.
- Sigma detections should be reviewed for severity, status, false positives, and ATT&CK mappings.
- Detection severity should not be interpreted without considering surrounding telemetry.
- Analyst conclusions should separate observed facts from assumptions.
- Limited evidence should result in a measured assessment rather than an unsupported claim of compromise.

---

## Repository Structure

```text
chainsaw-windows-event-log-triage/
├── README.md
└── screenshots/
    ├── README.md
    ├── 01-chainsaw-version.png
    ├── 02-evidence-integrity.png
    ├── 03a-msi-temporary-executable.png
    ├── 03-sysmon-process-creation.png
    ├── 04a-chainsaw-built-in-rules.png
    ├── 04-chainsaw-sigma-detection1.png
    ├── 04-chainsaw-sigma-detection2.png
    └── 05-findings-summary.png
```

---

## References

- [Chainsaw](https://github.com/WithSecureLabs/chainsaw)
- [SigmaHQ](https://github.com/SigmaHQ/sigma)
- [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
- [MITRE ATT&CK T1033 — System Owner/User Discovery](https://attack.mitre.org/techniques/T1033/)
- [MITRE ATT&CK T1087.001 — Account Discovery: Local Account](https://attack.mitre.org/techniques/T1087/001/)

---

## Disclaimer

This investigation was performed for educational and defensive-security purposes using publicly available Windows event-log evidence.

No malicious software was executed during the analysis.
