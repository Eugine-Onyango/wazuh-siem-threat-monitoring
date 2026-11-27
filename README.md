# Wazuh SIEM Deployment & Threat Monitoring Lab

End-to-end **Security Operations Center (SOC)** homelab demonstrating centralized Linux log ingestion, custom SIEM detection engineering, MITRE ATT&CK threat mapping, SOC Tier 1 alert triage, and sub-second automated containment with **Wazuh Active Response**.

---

## Architecture & Lab Environment

All systems run inside an isolated VirtualBox `NatNetwork` (`10.0.2.0/24`) lab segment:

```mermaid
flowchart LR
    subgraph Lab["Isolated VirtualBox Lab Network (10.0.2.0/24)"]
        Tester["Kali Linux 2025.3\n10.0.2.15\nAuthorized Audit Host"]
        Target["Ubuntu 24.04 LTS\n10.0.2.3\nOpenSSH + UFW + Wazuh Agent (005)"]
        SIEM["Wazuh SIEM v4.14.4\n10.0.2.4\nManager + Indexer + Dashboard"]
    end

    Tester -- "1. Port Recon & Auth Testing" --> Target
    Target -- "2. Encrypted Telemetry (1514/TCP)" --> SIEM
    SIEM -- "3. Active Response Firewall Block (0.8s)" --> Target
```

| Host | OS / Version | IP Address | Role |
| :--- | :--- | :--- | :--- |
| **SIEM Server** | Wazuh v4.14.4 (Manager, Indexer, Dashboard) | `10.0.2.4` | Log decoding, rule correlation, MITRE ATT&CK mapping, Active Response |
| **Monitored Endpoint** | Ubuntu 24.04.4 LTS (`Ubuntu-SSH`) | `10.0.2.3` | Target server running OpenSSH, UFW firewall, and Wazuh Agent `005` |
| **Audit / Test Host** | Kali Linux 2025.3 | `10.0.2.15` | Controlled network discovery and SSH authentication testing |

---

## Repository Structure

- [`configs/local_decoder.xml`](./configs/local_decoder.xml) — Custom Wazuh decoder parsing Ubuntu 24.04 `systemd-journald` UFW kernel block events.
- [`configs/local_rules.xml`](./configs/local_rules.xml) — Custom correlation rules (`100200` & `100201`, Level 10) mapped to **MITRE ATT&CK `T1046`** (*Network Service Discovery*).
- [`configs/active_response_ossec.xml`](./configs/active_response_ossec.xml) — Wazuh Manager Active Response policy triggering `firewall-drop` for 180 seconds upon high-severity SSH authentication failure bursts.
- [`reports/SOC-Incident-Report-001.md`](./reports/SOC-Incident-Report-001.md) — Completed SOC Tier 1 incident triage report documenting indicators, compliance mappings, and containment verification.
- [`screenshots/`](./screenshots/) — Step-by-step visual verification from deployment to automated IP quarantine.

---

## Implementation & Detection Walkthrough

### 1. Wazuh SIEM Deployment & Endpoint Enrollment
Deployed the Wazuh v4.14.4 stack (Manager, OpenSearch Indexer, Filebeat, and Dashboard) and enrolled the Ubuntu 24.04 endpoint (`Ubuntu-SSH`, Agent ID `005`) over ports `1515/tcp` (enrollment) and `1514/tcp` (real-time telemetry).

![Active Wazuh Agent Overview](./screenshots/03-wazuh-agent-active-green-donut.png)

Verified live `journald` and PAM telemetry streaming immediately upon privilege escalation (`sudo`) activity (`Rule 5403`):

![Live Ubuntu Events in Wazuh](./screenshots/04-ubuntu-live-sudo-events.png)

---

### 2. Network Reconnaissance Detection Engineering (`MITRE T1046`)
Out of the box, Linux silently drops probes to closed ports without writing to `journald`, leaving host-based SIEM agents blind to port scans. To close this visibility gap:
1. Enabled **UFW** firewall logging on Ubuntu (explicitly permitting `22/tcp` first), shifting unpermitted ports from `closed (reset)` to `filtered (no-response)`.
2. Authored a custom child decoder ([`local_decoder.xml`](./configs/local_decoder.xml)) and frequency-based correlation rule ([`local_rules.xml`](./configs/local_rules.xml)) triggering **Rule `100201` (Level 10)** when a single source IP generates multiple UFW block events within 60 seconds.

![Nmap Service Scan Verification](./screenshots/05-kali-nmap-scan-ubuntu.jpg)

![Wazuh Custom Nmap Port Scan Alert](./screenshots/06-wazuh-nmap-port-scan-alert.jpg)

---

### 3. SSH Authentication Abuse Detection & MITRE ATT&CK Mapping (`MITRE T1110`)
Tested repeated invalid SSH authentication attempts from `10.0.2.15` against the `Ubuntu-SSH` endpoint and verified Wazuh's multi-stage severity escalation:
- **Rule `5760` (Level 5):** Individual SSH authentication failure.
- **Rule `2502` (Level 10):** Repeated PAM authentication misses.
- **Rule `5763` (Level 10):** High-confidence SSH brute-force alert (`MITRE T1110` — *Credential Access / Brute Force*).

![Wazuh SSH Brute-Force Alerts](./screenshots/08-wazuh-ssh-brute-force-alerts.jpg)

![MITRE ATT&CK Dashboard](./screenshots/09-wazuh-mitre-attack-dashboard.png)

---

### 4. SOC Alert Triage & Compliance Mapping
Inspected raw alert telemetry for **Rule `5763`** (`frequency: 8`, source IP `10.0.2.15`, target account `eugene`) alongside built-in regulatory mappings (**PCI DSS** `10.2.4` / `11.4`, **NIST SP 800-53** `SI.4` / `AU.14` / `AC.7`, **GDPR** `IV_35.7.d`, and **HIPAA** `164.312.b`), documented in [`SOC-Incident-Report-001.md`](./reports/SOC-Incident-Report-001.md).

![Rule 5763 Alert Telemetry](./screenshots/10-wazuh-alert-5763-document-details.png)

---

### 5. Automated Containment With Wazuh Active Response (`0.8s` Quarantine)
Transitioned the lab from passive detection (IDS) to automated prevention (IPS) by configuring Wazuh **Active Response** ([`active_response_ossec.xml`](./configs/active_response_ossec.xml)) to invoke `firewall-drop` on `Ubuntu-SSH` whenever **Rule `5763`** triggers:
- **`11:04:09.7`:** Rule `5763` (Level 10) detected repeated SSH authentication failures from `10.0.2.15`.
- **`11:04:10.5` (`0.8 seconds` later):** **Rule `651`** confirmed `Host Blocked by firewall-drop Active Response`, dropping all traffic from `10.0.2.15` (`100% packet loss` verified on ICMP and TCP `22`).

![Active Response Rule 651 Confirmation](./screenshots/12-wazuh-active-response-rule-651.png)

![Host Quarantine Verification](./screenshots/11-kali-blocked-by-active-response.png)

---

## Key Operational Troubleshooting Solved
- **SIEM Storage Exhaustion Recovery:** Diagnosed a `wazuh-manager` startup failure (`[Alerts index pattern] timeout` in the Dashboard) caused by 100% root partition utilization (`/var/ossec/queue/vd` consuming 19.2 GB on a 25 GB virtual disk). Tuned `<vulnerability-detection>`, reclaimed 19.2 GB (reducing disk usage from `100%` to `23%`), cleared OpenSearch read-only flood-stage blocks, and restored full pipeline health across Manager, Filebeat, Indexer, and Dashboard.
