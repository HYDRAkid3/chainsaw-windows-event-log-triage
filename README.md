# Windows Event Log Triage with Chainsaw

Offline investigation of suspicious Windows process activity using **Chainsaw**, **Sysmon event logs**, and **Sigma detection rules** on Kali Linux.

## Executive Summary

A Windows endpoint was suspected of executing a suspicious MSI package. A Sysmon EVTX file was provided for offline analysis to determine whether the installation resulted in unusual child processes or post-execution discovery activity.

The investigation identified the following process chain:

```text
msiexec.exe
└── MSI4FFD.tmp
    └── cmd.exe
        └── whoami.exe
```

Chainsaw's built-in rules did not generate a detection. However, Sigma-based hunting identified the execution of `whoami.exe` as **Local Accounts Discovery**.

Although `whoami.exe` is a legitimate Windows utility, its execution became suspicious because it was launched from a command shell created by a temporary MSI executable.

> **Analyst verdict: Suspicious — escalation recommended**

---

## Investigation Scenario

A Windows workstation was suspected of executing a potentially malicious MSI package.

A Sysmon EVTX file was collected and provided for offline analysis. The purpose of the investigation was to determine:

- Which processes were executed
- Which parent process launched each child process
- Whether a suspicious command shell was created
- Whether user or account discovery occurred
- Whether Chainsaw or Sigma rules detected the behavior
- Whether the available evidence justified escalation

No malware was executed during this investigation. Only an exported Windows Event Log file was analyzed.

---

## Tools and Technologies

| Component | Details |
|---|---|
| Analysis platform | Kali Linux |
| Primary tool | Chainsaw 2.16.0 |
| Evidence type | Windows Event Log (`.evtx`) |
| Log provider | Microsoft-Windows-Sysmon |
| Event channel | Microsoft-Windows-Sysmon/Operational |
| Detection content | Chainsaw built-in rules and SigmaHQ Windows rules |
| Framework | MITRE ATT&CK |

---

## Evidence Information

| Property | Value |
|---|---|
| Evidence file | `Exec_sysmon_meterpreter_reversetcp_msipackage.evtx` |
| Approximate file size | 68 KB |
| Endpoint | `IEWIN7` |
| Event provider | Microsoft-Windows-Sysmon |
| SHA-256 | `328ec1b4b6c531af991a2de2221900ec93db1853f7446f61c7e3c9bf9bf052e3` |

The evidence sample originated from the public
[EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
repository.

The original EVTX file is not included in this repository. The hash is provided so the analyzed evidence can be independently identified and verified.

---

## Investigation Methodology

The analysis followed these steps:

1. Verified the evidence filename, size, format, and SHA-256 hash.
2. Searched for Sysmon Event ID 1 process-creation events.
3. Reviewed process images, command lines, users, hashes, and integrity levels.
4. Correlated process IDs and parent process IDs.
5. Reconstructed the process execution chain.
6. Ran Chainsaw's built-in detection rules.
7. Ran SigmaHQ Windows detection rules through Chainsaw.
8. Validated the Sigma detection against the underlying Sysmon event.
9. Mapped the detected behavior to MITRE ATT&CK.
10. Documented false-positive considerations, limitations, and recommended response actions.

---

## Investigation Timeline

| Timestamp (UTC) | Event ID | Process | Parent Process | Analyst Interpretation |
|---|---:|---|---|---|
| 2019-04-30 22:48:59 | 1 | `VSSVC.exe` | `services.exe` | Appears consistent with normal Windows service activity |
| 2019-04-30 22:49:08 | 1 | `MSI4FFD.tmp` | `msiexec.exe` | Temporary executable launched through Windows Installer |
| 2019-04-30 22:49:09 | 1 | `cmd.exe` | `MSI4FFD.tmp` | Temporary installer executable spawned a command shell |
| 2019-04-30 22:52:27 | 1 | `whoami.exe` | `cmd.exe` | User-discovery command executed from the command shell |

---

## Process-Chain Analysis

The event-log evidence showed the following execution sequence:

```text
C:\Windows\System32\msiexec.exe
└── C:\Windows\Installer\MSI4FFD.tmp
    └── C:\Windows\System32\cmd.exe
        └── C:\Windows\System32\whoami.exe
```

### 1. MSI execution

`msiexec.exe` launched a temporary executable located at:

```text
C:\Windows\Installer\MSI4FFD.tmp
```

Temporary files may be created during legitimate MSI installations. Therefore, the location alone was not sufficient to classify the activity as malicious.

The behavior of the temporary executable required further review.

### 2. Command-shell creation

The temporary executable launched:

```text
C:\Windows\System32\cmd.exe
```

Relevant details included:

- User: `IEWIN7\IEUser`
- Integrity level: High
- Process ID: `2892`
- Parent process ID: `3680`
- Parent process: `C:\Windows\Installer\MSI4FFD.tmp`

An installer-related temporary executable spawning a command shell is unusual and increased the severity of the activity.

### 3. User-discovery command

The command shell later executed:

```text
whoami
```

The resulting process was:

```text
C:\Windows\System32\whoami.exe
```

The `whoami` command identifies the account associated with the current execution context.

Although the command is legitimate, it is also commonly used during post-exploitation discovery to determine the privileges and identity of a compromised session.

---

## Automated Detection Results

### Chainsaw built-in rules

Chainsaw successfully processed the evidence using its built-in detection rules.

| Result | Value |
|---|---:|
| Rules loaded | 127 |
| Rules not loaded | 1 |
| EVTX files processed | 1 |
| Detections | 0 |

The absence of built-in-rule detections did not establish that the activity was benign.

Manual process-chain analysis still identified unusual parent-child relationships. This demonstrates why analysts should not rely entirely on a single automated ruleset.

### Sigma detection

The Sigma hunt produced one detection.

| Field | Value |
|---|---|
| Detection title | `Local Accounts Discovery` |
| Detection time | `2019-04-30 22:52:27` |
| Severity | Low |
| Event ID | 1 |
| Record ID | 10154 |
| Endpoint | `IEWIN7` |
| Process | `C:\Windows\System32\whoami.exe` |
| Command line | `whoami` |
| Parent process | `C:\Windows\System32\cmd.exe` |
| User | `IEWIN7\IEUser` |
| Integrity level | High |

The rule matched the execution of `whoami.exe`.

The detection was low severity because `whoami` is frequently used for legitimate purposes. The surrounding process ancestry increased its investigative significance.

---

## Sigma Rule Information

| Property | Value |
|---|---|
| Rule title | `Local Accounts Discovery` |
| Rule ID | `502b42de-4306-40b4-9596-6f590c81f073` |
| Rule file | `proc_creation_win_susp_local_system_owner_account_discovery.yml` |
| Current source status | `test` |
| Severity | `low` |
| Created | `2019-10-21` |
| Modified | `2025-10-20` |

The rule detects several user and local-account discovery methods, including:

- `whoami.exe`
- `quser.exe`
- `qwinsta.exe`
- `net user`
- WMI user-account queries
- `cmdkey.exe /l`
- Commands that examine the Windows Users directory

Chainsaw displayed the rule status as `experimental`, while the current Sigma YAML source showed `test`. The detection logic and ATT&CK tags were verified directly from the current Sigma rule.

---

## MITRE ATT&CK Mapping

| Tactic | Technique | Technique ID |
|---|---|---|
| Discovery | System Owner/User Discovery | `T1033` |
| Discovery | Account Discovery: Local Account | `T1087.001` |

For the observed `whoami` execution, **T1033 — System Owner/User Discovery** is the most directly applicable technique.

The broader Sigma rule also includes **T1087.001 — Account Discovery: Local Account** because it detects commands such as `net user` and WMI account enumeration.

---

## False-Positive Analysis

The `whoami` command is not inherently malicious.

Possible legitimate explanations include:

- An administrator checking the current account
- A troubleshooting script verifying execution context
- An installation script validating privileges
- Authorized inventory or endpoint-management software

The event became suspicious because:

1. `whoami.exe` was launched by `cmd.exe`.
2. `cmd.exe` was launched by a temporary executable.
3. The temporary executable was located in `C:\Windows\Installer`.
4. The temporary executable was launched through `msiexec.exe`.
5. The processes ran with high integrity.
6. The user-discovery command occurred shortly after the command shell was created.

This illustrates why detection alerts must be evaluated using surrounding process and execution context.

---

## Analyst Assessment

> **Verdict: Suspicious — escalation recommended**

The evidence demonstrated an unusual execution chain in which an MSI-related temporary executable launched a command shell, followed by the execution of a user-discovery command.

The Sigma detection alone was not sufficient to confirm compromise. However, the combination of the following factors justified escalation:

- Temporary MSI executable
- Command-shell creation
- User-discovery activity
- High-integrity execution
- Suspicious parent-child process relationships

The activity was consistent with possible post-execution discovery behavior.

---

## Limitations

The investigation was limited by the available evidence:

- Only one EVTX file was analyzed.
- The file contained only four Sysmon process-creation events.
- No Sysmon network-connection events were available.
- No DNS, proxy, firewall, or packet-capture evidence was available.
- No Windows authentication logs were available.
- No Microsoft Defender or EDR telemetry was available.
- The original MSI package was not available.
- The temporary executable was not available for static or dynamic analysis.
- A Sigma match identifies matching behavior but does not independently prove malicious intent.

---

## Recommended Next Steps

1. Retrieve additional Sysmon logs for the surrounding time period.
2. Review Sysmon Event ID 3 network-connection events.
3. Review DNS, proxy, firewall, and packet-capture evidence.
4. Obtain and analyze the original MSI package.
5. Obtain and analyze `C:\Windows\Installer\MSI4FFD.tmp`.
6. Review Microsoft Defender or EDR alerts.
7. Review authentication events for `IEWIN7\IEUser`.
8. Search for the temporary-file hash across other endpoints.
9. Review additional commands launched through `cmd.exe`.
10. Investigate whether the process chain created persistence through services, scheduled tasks, files, or registry keys.

---

## Investigation Evidence

### Chainsaw version

Chainsaw version 2.16.0 was used for the analysis.

![Chainsaw version](screenshots/01-chainsaw-version.png)

### Evidence integrity verification

The filename, file size, SHA-256 hash, and Windows Event Log format were verified before analysis.

![Evidence integrity](screenshots/02-evidence-integrity.png)

### Sysmon process-creation event

Sysmon Event ID 1 showed `cmd.exe` being launched by the temporary MSI executable.

![Sysmon process creation](screenshots/03-sysmon-process-creation.png)

### Sigma detection summary

Chainsaw identified the `Local Accounts Discovery` Sigma detection for the execution of `whoami.exe`.

![Sigma detection summary](screenshots/04-chainsaw-sigma-detection1.png)

### Sigma event details

The detailed event showed the command line, user, integrity level, process identifier, and `cmd.exe` parent process.

![Sigma detection details](screenshots/04-chainsaw-sigma-detection2.png)

### Final investigation summary

The final summary combines the evidence, process chain, Sigma detection, MITRE ATT&CK mapping, verdict, and limitations.

![Findings summary](screenshots/05-findings-summary.png)

---

## Commands Used

### Verify the Chainsaw installation

```bash
chainsaw --version
```

### Verify evidence integrity

```bash
ls -lh evidence/
sha256sum evidence/*.evtx
file evidence/*.evtx
```

### Search for Sysmon process-creation events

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

### Run Chainsaw and Sigma rules together

```bash
chainsaw hunt evidence/ \
-s tools/sigma/rules/windows/ \
--mapping tools/chainsaw-src/mappings/sigma-event-logs-all.yml \
-r tools/chainsaw-src/rules/ \
--metadata \
--full
```

---

## Key Takeaways

- Automated detections must be validated against the underlying event.
- Legitimate Windows utilities can become suspicious because of their execution context.
- Parent-child process relationships are important during endpoint triage.
- Zero detections from one ruleset does not prove that activity is benign.
- Sigma alerts should be reviewed for severity, status, false positives, and ATT&CK mappings.
- Analyst conclusions should clearly separate observed facts from assumptions.
- Limited evidence should result in a measured conclusion rather than an unsupported claim of compromise.

---

## Repository Structure

```text
chainsaw-windows-event-log-triage/
├── README.md
└── screenshots/
    ├── README.md
    ├── 01-chainsaw-version.png
    ├── 02-evidence-integrity.png
    ├── 03-sysmon-process-creation.png
    ├── 04-chainsaw-sigma-detection1.png
    ├── 04-chainsaw-sigma-detection2.png
    └── 05-findings-summary.png
```

---

## References

- [Chainsaw](https://github.com/WithSecureLabs/chainsaw)
- [SigmaHQ](https://github.com/SigmaHQ/sigma)
- [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
- [MITRE ATT&CK T1033](https://attack.mitre.org/techniques/T1033/)
- [MITRE ATT&CK T1087.001](https://attack.mitre.org/techniques/T1087/001/)

---

## Disclaimer

This investigation was performed for educational and defensive-security purposes using publicly available Windows event-log evidence.

No malicious software was executed during the analysis.
