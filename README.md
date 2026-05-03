SIEM Detection Lab — Splunk Enterprise

A hands-on detection engineering lab using Splunk Enterprise and the Boss of the SOC (BOTS) dataset. Detection rules are written in SPL, mapped to MITRE ATT&CK, and documented with false positive analysis and tuning recommendations.


Objective
This lab demonstrates practical SIEM-based threat detection skills including:

Writing and tuning SPL (Splunk Processing Language) detection rules
Mapping detections to MITRE ATT&CK tactics and techniques
Analysing real-world attack data from the Boss of the SOC (BOTS) dataset
Documenting false positive considerations and remediation context


Environment
ComponentDetailsSIEM PlatformSplunk Enterprise (Free License)DatasetBoss of the SOC (BOTS) v1 & v2 — Splunk's open SOC training datasetOperating System[Your OS — e.g. Windows 10 / Ubuntu 22.04]DeploymentLocal VM / standalone installation
About the BOTS Dataset
Boss of the SOC is a free, publicly available dataset created by Splunk containing real-world attack scenarios including phishing, malware, command-and-control, brute force, and data exfiltration. It is widely used for SOC analyst training and detection engineering practice.

MITRE ATT&CK Coverage Map
TacticTechniqueDetection RuleStatusCredential AccessT1110 — Brute ForceMultiple Failed Logins Followed by Success✅ CompleteInitial AccessT1566 — PhishingSuspicious Email Attachment Detected✅ CompleteExecutionT1059.001 — PowerShellEncoded PowerShell Command Execution✅ CompleteCommand & ControlT1071 — C2 over HTTPOutbound Connection to Known Malicious IP✅ CompletePersistenceT1136 — Create AccountNew Local Administrator Account Created✅ CompleteExfiltrationT1048 — Exfiltration Over Alternative ProtocolLarge Outbound Data Transfer Detected✅ Complete

Detection Rules
Each detection is documented with the SPL query, data sources, MITRE mapping, screenshots, and tuning guidance.
#FileTechniqueSeverity1T1110 — Brute ForceMultiple Failed Logins → SuccessHigh2T1566 — PhishingSuspicious Email AttachmentHigh3T1059.001 — PowerShellEncoded PowerShell ExecutionHigh4T1071 — C2 over HTTPOutbound to Malicious IPCritical5T1136 — Create AccountNew Local Admin AccountMedium6T1048 — ExfiltrationLarge Outbound Data TransferHigh

Repository Structure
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

Detection Rule Template
Every detection in /detections follows this structure:
markdown## Detection: [Name]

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

Sample Detection — T1110 Brute Force
Below is a complete example of one detection rule, showing the format used across all rules in this lab.

Detection: Multiple Failed Logins Followed by Successful Authentication
MITRE ATT&CK Technique: T1110 — Brute Force
Tactic: Credential Access
Data Source: Windows Security Event Logs (Event ID 4625 — Failed Login, Event ID 4624 — Successful Login)
Severity: High

What This Detects
Identifies accounts that experience 5 or more failed login attempts within a 10-minute window, followed by a successful authentication. This pattern is consistent with a brute force or password spray attack where an attacker eventually guesses valid credentials.
SPL Query
splindex=wineventlog EventCode=4625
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
Alert Logic Explained

EventCode=4625 captures failed Windows login events
bucket _time span=10m groups events into 10-minute windows
stats count counts failed attempts per user per window
where failed_attempts >= 5 filters to accounts with 5+ failures
The join correlates against successful logins (4624) for the same user
Result: only accounts that failed multiple times AND then succeeded are surfaced

False Positive Considerations

Users returning from leave who forget updated passwords
Service accounts with expired or recently rotated credentials
Helpdesk staff testing account lockout policies
Mitigation: Whitelist known service accounts using | where user!="svc_*"

Tuning Recommendations

Raise threshold to 10 failures in noisy environments with many remote workers
Add src_ip to the join to ensure same-source brute force is detected
Correlate with account lockout events (EventCode 4740) to confirm severity

Remediation Context

Confirm whether the successful login was legitimate by checking geolocation of src_ip
If external IP — escalate immediately, consider account suspension
If internal IP — check with user, could be legitimate forgotten password
Review subsequent activity from that account post-login for lateral movement indicators


Lab Setup Guide
See /setup/splunk-lab-setup.md for full instructions on:

Installing Splunk Enterprise free license
Downloading and ingesting the BOTS dataset
Configuring index settings for Windows Event Logs
Enabling Sysmon for enriched endpoint telemetry


Skills Demonstrated

SPL query writing — stats, join, bucket, eval, rex, transaction commands
Detection engineering — translating MITRE ATT&CK techniques into actionable detection logic
Alert tuning — false positive analysis, threshold adjustment, whitelisting
SOC analyst workflow — triage context, escalation path, remediation guidance
Documentation — structured, interview-ready explanation of each detection


References

Splunk Boss of the SOC (BOTS) Dataset
MITRE ATT&CK Framework
Splunk SPL Reference
Windows Security Event IDs — Microsoft Docs
Sysmon Configuration Guide — SwiftOnSecurity


Maintained by Srikanth Muppidi — Cyber Security Analyst
Hyderabad, India | muppidi.s@outlook.com
