# SIEM Detection Lab — Splunk Enterprise
> A hands-on detection engineering lab using Splunk Enterprise and the Boss of the SOC (BOTS) dataset. Detection rules are written in SPL, mapped to MITRE ATT&CK, and documented with false positive analysis and tuning recommendations.

---

## Objective

This lab demonstrates practical SIEM-based threat detection skills including:
- Writing and tuning **SPL (Splunk Processing Language)** detection rules
- Mapping detections to **MITRE ATT&CK** tactics and techniques
- Analysing real-world attack data from the **Boss of the SOC (BOTS)** dataset
- Documenting false positive considerations and remediation context

---

## Environment

| Component | Details |
|-----------|---------|
| SIEM Platform | Splunk Enterprise (Free License) |
| Dataset | Boss of the SOC (BOTS) v1 & v2 — Splunk's open SOC training dataset |
| Operating System | [ windows 11 |
| Deployment | Local VM / standalone installation |

### About the BOTS Dataset
Boss of the SOC is a free, publicly available dataset created by Splunk containing real-world attack scenarios including phishing, malware, command-and-control, brute force, and data exfiltration. It is widely used for SOC analyst training and detection engineering practice.

---

## MITRE ATT&CK Coverage Map

| Tactic | Technique | Detection Rule | Status |
|--------|-----------|----------------|--------|
| Credential Access | T1110 — Brute Force | Multiple Failed Logins Followed by Success | ✅ Complete |
| Initial Access | T1566 — Phishing | Suspicious Email Attachment Detected | ✅ Complete |
| Execution | T1059.001 — PowerShell | Encoded PowerShell Command Execution | ✅ Complete |
| Command & Control | T1071 — C2 over HTTP | Outbound Connection to Known Malicious IP | ✅ Complete |
| Persistence | T1136 — Create Account | New Local Administrator Account Created | ✅ Complete |
| Exfiltration | T1048 — Exfiltration Over Alternative Protocol | Large Outbound Data Transfer Detected | ✅ Complete |

---

## Detection Rules

Each detection is documented with the SPL query, data sources, MITRE mapping, screenshots, and tuning guidance.

| # | File | Technique | Severity |
|---|------|-----------|----------|
| 1 | [T1110 — Brute Force](detections/T1110-brute-force.md) | Multiple Failed Logins → Success | High |
| 2 | [T1566 — Phishing](detections/T1566-phishing.md) | Suspicious Email Attachment | High |
| 3 | [T1059.001 — PowerShell](detections/T1059-powershell-encoded.md) | Encoded PowerShell Execution | High |
| 4 | [T1071 — C2 over HTTP](detections/T1071-c2-http.md) | Outbound to Malicious IP | Critical |
| 5 | [T1136 — Create Account](detections/T1136-new-admin-account.md) | New Local Admin Account | Medium |
| 6 | [T1048 — Exfiltration](detections/T1048-data-exfiltration.md) | Large Outbound Data Transfer | High |

---

## Repository Structure

```
siem-detection-lab/
│
├── README.md                          ← This file
│
├── /detections                        ← One file per detection rule
│   ├── T1110-brute-force.md
│   ├── T1566-phishing.md
│   ├── T1059-powershell-encoded.md
│   ├── T1071-c2-http.md
│   ├── T1136-new-admin-account.md
│   └── T1048-data-exfiltration.md
│
├── /screenshots                       ← Alert firing screenshots per detection
│   ├── T1110-alert-fired.png
│   ├── T1566-alert-fired.png
│   ├── T1059-alert-fired.png
│   ├── T1071-alert-fired.png
│   ├── T1136-alert-fired.png
│   └── T1048-alert-fired.png
│
└── /setup
    └── splunk-lab-setup.md            ← How to replicate this environment
```

---

## Detection Rule Template

Every detection in `/detections` follows this structure:

```markdown
## Detection: [Name]

**MITRE ATT&CK Technique:** T[ID] — [Name]
**Tactic:** [Tactic]
**Data Source:** [e.g. Windows Security Event Logs, Sysmon, Network logs]
**Severity:** Critical / High / Medium / Low

---

### What This Detects
[2–3 sentences explaining the threat behaviour being detected
and why it is suspicious in a real enterprise environment]

### SPL Query
[paste SPL here]

### Screenshot
![Detection firing](../screenshots/TXXXX-alert-fired.png)

### Alert Logic Explained
[Walk through the key parts of the SPL and why each
component is necessary]

### False Positive Considerations
- [Scenario 1 that could trigger this legitimately]
- [Scenario 2]
- [How to reduce FP rate — whitelisting, threshold tuning]

### Tuning Recommendations
- [How to adjust threshold for noisy environments]
- [Fields to whitelist]
- [How to enrich the alert with additional context]

### Remediation Context
- [What an analyst should do when this fires]
- [Escalation path]
- [Containment actions]
```

---

## Sample Detection — T1110 Brute Force

Below is a complete example of one detection rule, showing the format used across all rules in this lab.

---

### Detection: Multiple Failed Logins Followed by Successful Authentication

**MITRE ATT&CK Technique:** T1110 — Brute Force  
**Tactic:** Credential Access  
**Data Source:** Windows Security Event Logs (Event ID 4625 — Failed Login, Event ID 4624 — Successful Login)  
**Severity:** High  

---

#### What This Detects
Identifies accounts that experience 5 or more failed login attempts within a 10-minute window, followed by a successful authentication. This pattern is consistent with a brute force or password spray attack where an attacker eventually guesses valid credentials.

#### SPL Query

```spl
index=wineventlog EventCode=4625
| bucket _time span=10m
| stats count as failed_attempts by _time, user, src_ip
| where failed_attempts >= 5
| join user [
    search index=wineventlog EventCode=4624
    | stats count as success_count by user, src_ip
    | where success_count >= 1
]
| table _time, user, src_ip, failed_attempts, success_count
| sort - failed_attempts
```

#### Alert Logic Explained
- `EventCode=4625` captures failed Windows login events
- `bucket _time span=10m` groups events into 10-minute windows
- `stats count` counts failed attempts per user per window
- `where failed_attempts >= 5` filters to accounts with 5+ failures
- The `join` correlates against successful logins (4624) for the same user
- Result: only accounts that failed multiple times AND then succeeded are surfaced

#### False Positive Considerations
- Users returning from leave who forget updated passwords
- Service accounts with expired or recently rotated credentials
- Helpdesk staff testing account lockout policies
- **Mitigation:** Whitelist known service accounts using `| where user!="svc_*"`

#### Tuning Recommendations
- Raise threshold to 10 failures in noisy environments with many remote workers
- Add `src_ip` to the join to ensure same-source brute force is detected
- Correlate with account lockout events (EventCode 4740) to confirm severity

#### Remediation Context
- Confirm whether the successful login was legitimate by checking geolocation of `src_ip`
- If external IP — escalate immediately, consider account suspension
- If internal IP — check with user, could be legitimate forgotten password
- Review subsequent activity from that account post-login for lateral movement indicators

---

## Lab Setup Guide

See [/setup/splunk-lab-setup.md](setup/splunk-lab-setup.md) for full instructions on:
- Installing Splunk Enterprise free license
- Downloading and ingesting the BOTS dataset
- Configuring index settings for Windows Event Logs
- Enabling Sysmon for enriched endpoint telemetry

---

## Skills Demonstrated

- **SPL query writing** — stats, join, bucket, eval, rex, transaction commands
- **Detection engineering** — translating MITRE ATT&CK techniques into actionable detection logic
- **Alert tuning** — false positive analysis, threshold adjustment, whitelisting
- **SOC analyst workflow** — triage context, escalation path, remediation guidance
- **Documentation** — structured, interview-ready explanation of each detection

---

## References

- [Splunk Boss of the SOC (BOTS) Dataset](https://github.com/splunk/botsv1)
- [MITRE ATT&CK Framework](https://attack.mitre.org)
- [Splunk SPL Reference](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference)
- [Windows Security Event IDs — Microsoft Docs](https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/security-auditing-overview)
- [Sysmon Configuration Guide — SwiftOnSecurity](https://github.com/SwiftOnSecurity/sysmon-config)

---

*Maintained by Srikanth Muppidi — Cyber Security Analyst*  
*Hyderabad, India | muppidi.s@outlook.com*
