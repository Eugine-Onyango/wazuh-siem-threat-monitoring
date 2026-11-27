# SOC Incident Report #001 — Multi-Stage Network Recon & SSH Brute-Force

- **Analyst:** Eugene Onyango (Junior SOC Analyst Lab)
- **Date:** November 27, 2026
- **Classification:** True Positive — Authorized Lab Attack Simulation
- **Severity:** High (Wazuh Level 10)
- **Current Status:** Contained (Attacker failed to gain access)

## 1. Executive Summary
Wazuh SIEM detected a two-stage attack originating from host `10.0.2.15` targeting Ubuntu server `Ubuntu-SSH` (`10.0.2.3`). The attacker first performed an Nmap TCP port scan (`MITRE T1046`) to identify open services, discovering OpenSSH on port `22/tcp`, and subsequently launched an automated Hydra SSH dictionary brute-force attack (`MITRE T1110`) against user account `eugene`. All password attempts failed (`0` successful logins).

## 2. Key Indicators & Alert Evidence
| Field | Value |
| :--- | :--- |
| **Attacker Source IP (`srcip`)** | `10.0.2.15` (Kali Linux) |
| **Target Host (`agent.name`)** | `Ubuntu-SSH` (`10.0.2.3`, Agent ID `005`) |
| **Targeted Account (`dstuser`)** | `eugene` |
| **Stage 1 Recon Rule** | Rule `100201` (Level 10) — `Possible Nmap Network Port Scan` (`MITRE T1046`) |
| **Stage 2 Brute-Force Rule** | Rule `5763` (Level 10) — `sshd: brute force trying to get access` (`MITRE T1110`) |
| **Did Attacker Compromise Host?** | **No** (`0` successful logins from `10.0.2.15` post-attack) |

## 3. Compliance Controls Triggered (Security+ GRC Link)
- **NIST SP 800-53:** `SI.4` (System Monitoring), `AU.14` (Session Audit), `AC.7` (Unsuccessful Logon Attempts)
- **PCI DSS:** `10.2.4` (Invalid logical access attempts), `11.4` (Intrusion detection)
- **GDPR / HIPAA:** `IV_35.7.d`, `164.312.b`

## 4. Recommended Remediation (Completed in Sprint 6.3)
1. Enable automated IP blocking via **Wazuh Active Response (`firewall-drop`)** upon triggering Rule `5763`.
2. Enforce SSH public-key authentication and disable password-based SSH logins in production.
