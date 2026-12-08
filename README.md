
# 



# 🛡️ Linux Endpoint Threat Simulation & Detection Engineering Lab (Auditd + Atomic Red Team + Wazuh)

## 📌 Project Overview
Out of the box, Linux endpoints provide minimal visibility into granular command-line execution, and default SIEM configurations often classify suspicious system calls as low-severity noise. 

In this project, I engineered an end-to-end **Adversary Emulation and Detection Engineering pipeline** on Ubuntu Linux using **Auditd**, **Atomic Red Team**, and **Wazuh SIEM**. Rather than relying on default configurations, I closed kernel-level visibility gaps, simulated real-world MITRE ATT&CK techniques, diagnosed rule-matching behavior, and authored custom high-severity Wazuh detection rules.



---

## 🧠 Engineering Mindset & Problem-Solving Approach
A SOC analyst cannot defend against attacks they cannot see—nor can they respond effectively if critical threats are buried in Level 0–3 informational logs. Throughout this lab, I followed a structured defensive workflow:
1. **Identify Visibility Blind Spots:** Recognized that Wazuh runs in user space and requires `auditd` syscall monitoring (`execve`) to capture process arguments and CLI commands.
2. **Practice Safe Adversary Emulation:** Executed targeted MITRE ATT&CK tests via PowerShell Core (`pwsh`) on Ubuntu using strict `-Cleanup` hygiene to preserve system stability and ensure repeatable testing.
3. **Validate & Tune Detections:** Used `wazuh-logtest` to trace why `/etc/shadow` access initially fell into Wazuh's silent base rule (`rule.id: 80700`, Level 0), then engineered a custom child rule (`rule.id: 100105`, Level 12) mapped to **MITRE ATT&CK `T1003.008`**.

---

## 🏗️ Lab Architecture

```text
+-----------------------------------------------------------------------+

|                     UBUNTU LINUX ENDPOINT & SIEM                      |
|                                                                       |
|  [ Atomic Red Team (pwsh) ]                                           |
|     │  Simulates MITRE ATT&CK Techniques (T1082, T1003.008, T1110)    |
|     ▼                                                                 |
|  [ Linux Kernel & Auditd ]                                            |
|     │  Captures EXECVE syscalls (-a exit,always -F arch=b64 -S execve) |
|     │  Writes to /var/log/audit/audit.log                             |
|     ▼                                                                 |
|  [ Wazuh Agent / Logcollector ]                                       |
|     │  Ingests audit.log via <localfile> configuration in ossec.conf  |
|     ▼                                                                 |
|  [ Wazuh Manager Analysis Engine ]                                    |
|     │  Decodes auditd fields -> Matches Base Rule 80700               |
|     │  Triggers Custom Rule 100105 (Level 12 - High Severity)         |
|     ▼                                                                 |
|  [ Wazuh Dashboard & AI-SOAR Webhook ]                                |
|        Visualizes MITRE T1003.008 Alerts & Forwards Level 7+ JSON     |
+-----------------------------------------------------------------------+
```

---

## 📂 Repository Contents
* `configs/wazuh.rules` — Custom `auditd` rule enabling 64-bit `execve` syscall auditing (`-k audit-wazuh-c`).
* `configs/local_rules.xml` — Custom Wazuh XML detection rule (`rule.id: 100105`, Level 12) alerting on `/etc/shadow` credential dumping (`T1003.008`).
* `images/` — Step-by-step screenshots documenting telemetry setup, simulation, rule engineering, and dashboard validation.

---

## 📸 Step-by-Step Implementation & Visual Walkthrough

### 1. Enabling Kernel-Level Telemetry (`auditd`)
To capture command-line arguments and process executions on Ubuntu, I installed and enabled `auditd` and configured `execve` syscall auditing.
* ![Auditd Service Status](images/01-auditd-status.png)
* **What this shows:** `auditd.service` active and running on the Ubuntu VirtualBox host, confirming kernel-level audit rules are loaded.

### 2. Integrating `auditd` Logs into Wazuh (`ossec.conf`)
Next, I configured the Wazuh logcollector to monitor `/var/log/audit/audit.log` in real time.
* ![Wazuh ossec.conf Integration](images/02-ossec-conf-audit.png)
* **What this shows:** The `<localfile>` configuration block inside `/var/ossec/etc/ossec.conf` ingesting `audit` format logs alongside an AI-SOAR webhook integration (`level > 7`).

### 3. Adversary Emulation with Atomic Red Team (`pwsh`)
Using PowerShell Core on Ubuntu, I cloned Red Canary's Atomic Red Team repositories and executed targeted discovery and credential access tests with `-Cleanup` enabled.
* ![Atomic Red Team Execution](images/03-atomic-red-team-execution.png)
* **What this shows:** Execution and automatic artifact cleanup for MITRE ATT&CK techniques (such as `T1082` System Information Discovery and `T1003.008` Credential Dumping) directly from the Ubuntu CLI.

### 4. Detection Engineering (`local_rules.xml`)
Initial simulations were silently grouped under Wazuh's default `auditd` rule (`80700`, Level 0). I authored a custom child rule (`100105`) to elevate `/etc/shadow` access to **Level 12 (High Severity)**.
* ![Custom Wazuh Local Rules](images/04-local-rules-xml.png)
* **What this shows:** Custom XML rule `100105` inside `/var/ossec/etc/rules/local_rules.xml` inheriting from `<if_sid>80700</if_sid>`, matching `/etc/shadow`, and tagging MITRE ATT&CK ID `T1003.008`.

### 5. Wazuh Dashboard Overview (High-Severity Detection Spike)
After restarting `wazuh-manager` and re-running `T1003.008`, the custom rule immediately elevated the simulated credential access into High Severity alerts.
* ![Wazuh Overview Dashboard](images/05-wazuh-overview-dashboard.png)
* **What this shows:** The Wazuh Overview dashboard reflecting **4 High Severity alerts (Rule level 12 to 14)** alongside Medium and Low severity telemetry.

### 6. Threat Hunting & Event Filtering (`rule.id: 100105`)
Using the Wazuh Threat Hunting module, I filtered specifically for my custom rule ID to verify alert fidelity and eliminate background noise.
* ![Threat Hunting Events Filter](images/06-threat-hunting-events.png)
* **What this shows:** Four isolated hits for `rule.id: 100105` (`High Severity: Sensitive credential file (/etc/shadow) accessed via CLI (MITRE T1003.008)`) at Level 12.

### 7. Deep-Dive Log Triage & MITRE ATT&CK Enrichment
Finally, I inspected the expanded event document to validate the underlying raw `auditd` log fields and MITRE ATT&CK framework mapping.
* ![Document Details Inspection](images/07-document-details.png)
* **What this shows:** Full JSON/field breakdown confirming `location: /var/log/audit/audit.log`, `rule.level: 12`, `rule.mitre.id: T1003.008`, `rule.mitre.tactic: Credential Access`, and `rule.mitre.technique: /etc/passwd and /etc/shadow`.

---

## 🚀 Key Takeaways & Value for SOC Operations
* **Proactive Validation:** Security controls must be tested continuously against adversary behaviors rather than assumed effective.
* **Alert Fatigue Reduction:** Tuning noisy base rules (`level="0"`) into targeted, MITRE-mapped high-severity detections ensures analysts focus on genuine threats.
* **Automation-Ready Telemetry:** Enriching alerts with structured MITRE IDs and severity levels enables downstream SOAR / AI triage pipelines to prioritize incidents accurately.


