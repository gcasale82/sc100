# Endpoint Security Architecture

## Key concepts

**Server security requirements**
- Organize into categories: identity/access, network security, data protection, backup/recovery, vulnerability management, security monitoring, configuration management. Make requirements measurable (e.g., "critical patches within 14 days, emergency within 48 hours").
- **MCSB v2**: 12 security domains (adds AI Security), MITRE ATT&CK mappings, maps to NIST SP 800-53 Rev.5, PCI-DSS v4, CIS Controls v8.1, NIST CSF v2.0, ISO 27001:2022, SOC 2.
- **Endpoint Security (ES) domain**: ES-1 EDR (subcontrols: ES-1.1 deployment, ES-1.2 XDR integration, ES-1.3 automation), ES-2 modern anti-malware, ES-3 anti-malware/signature updates. Applies to Windows/Linux across Azure, AWS, GCP, on-premises. Defender for Servers implements ES-1/ES-2 via Defender for Endpoint.

**Platform hardening**
- Windows: AD/GPO/Kerberos, Defender Antivirus (real-time + cloud-delivered), Windows LAPS, SMB encryption + disable SMBv1, BitLocker.
- Linux: Defender for Endpoint (anti-malware, EDR, vulnerability assessment), SSH key-based auth + no root sign-in, SELinux (RHEL-based) / AppArmor (Ubuntu/SUSE), iptables least privilege, signed packages, ACLs.

**Deployment environments**
- Azure VMs: Defender for Servers, Trusted launch (Secure Boot + vTPM), NSGs, Bastion, managed identities, disk encryption (ADE / server-side CMK / encryption at host), Confidential VMs (hardware memory encryption).
- AWS/GCP: Azure Arc + Defender for Cloud multicloud connectors autodiscover EC2/Compute Engine VMs and install the Azure Connected Machine agent at scale.
- On-premises: Azure Arc = full Plan 2 functionality. Direct MDE onboarding fallback: Plan 1 = all features; Plan 2 = Plan 1 features + premium Defender Vulnerability Management, but **no** agentless scanning, FIM, JIT VM access, or OS configuration assessment (Arc required).

**Defender for Servers plans**
- Both plans: EDR (MDE), agent-based vulnerability assessment, regulatory compliance assessment.
- Plan 2 only: agentless scanning (vulnerabilities, secrets, malware), FIM (MDE agent near real-time + agentless 24-hour cadence; replaces Log Analytics agent), JIT VM access (Azure + AWS only, not GCP), OS config assessment vs MCSB baselines, OS update assessment with Azure Update Manager, premium Defender VM (Defender portal only), 500 MB/day free ingestion (requires AMA).
- Remediation SLAs: critical 7 days, high 30, medium 90. Immutable/offline backups (MCSB BR domain).

**Mobile devices and clients**
- Three requirement areas: endpoint protection, hardening, data protection; ES-1/2/3 apply.
- Corporate-owned = MDM (full enrollment, encryption enforcement, full remote wipe); BYOD = MAM-only (app containerization, selective wipe, privacy boundaries).
- Mobile threat defense (MDE): web protection, network protection, vulnerability assessment (iOS + Android); jailbreak detection (iOS); root detection + malware scanning (Android). Integrate with Conditional Access via threat-level threshold.
- App protection tiers: L1 = PIN, encryption, selective wipe; L2 = + block copy-paste, min OS, block rooted; L3 = + block screen capture, MTD integration, block unmanaged keyboards.
- Windows clients: Windows Hello for Business, Credential Guard (UEFI lock), BitLocker + TPM, VBS + Secure Boot, WDAC, ASR rules, block SMBv1, SMB signing, disable LLMNR, tamper protection.
- **Intune = single management plane**: enrollment (Windows Autopilot, Apple Business Manager, Android Enterprise), MDE connector → risk-based compliance → Conditional Access blocking; security baselines (Windows, MDE, Edge) + configuration profiles; app protection policies assigned to user groups without enrollment.

**IoT and embedded systems**
- STRIDE threat modeling; four protection areas: asset, connection, edge, cloud security.
- Identity: HSM/TPM hardware root of trust; X.509 certificates (most secure for IoT Hub), TLS 1.2+, CRLs; DPS zero-touch provisioning (TPM + X.509 attestation); IoT Hub identity registry.
- Constrained/legacy devices: Azure IoT Edge gateway (authenticates on behalf, protocol translation, local workloads); Azure Sphere guardian modules (Ethernet/serial/BLE) for legacy devices.
- Network: segmentation/micro-segmentation with NGFW, dedicated IoT segments, assume breach; air-gapped = physical separation, on-prem sensors, manual updates.
- Updates: OTA signed firmware, rollback, staged rollout; Device Update for IoT Hub (A/B updates).
- Standards: IEC 62443, NIST SP 800-183.

**Defender for IoT for OT/ICS**
- Components: OT network sensors (on-prem, SPAN ports/TAPs), Azure portal (central management), device inventory.
- DPI on 100+ protocols (Modbus, OPC-UA, BACnet, DNP3, proprietary SCADA); ML behavioral baselines, no signatures; Horizon ODE SDK for custom dissectors.
- Deployments: cloud-connected (single pane, automatic threat intel, Sentinel/XDR), air-gapped (NERC CIP/nuclear; manual threat intel, syslog/API SIEM), hybrid. Legacy on-premises management console no longer supported — integrate air-gapped sensors via APIs/syslog.
- Detection: asset discovery (PLCs, RTUs, HMIs, engineering workstations), vulnerabilities (CVEs, Telnet/FTP, unauthorized connections), threats (unauthorized PLC changes, recon, living-off-the-land, C2, policy violations).
- Sites = physical locations; zones = functional areas; sensors capture east-west (in-zone) and north-south (between zones) traffic; place at core switches, IT/OT DMZ, Purdue model boundaries.
- Licensing per committed devices.

**Security baselines**
- Principles: assume standard users without admin rights; enforce only settings mitigating current threats; defaults only when likely insecure.
- Servers: Security Compliance Toolkit (GPO); Windows Server 2025 → OSConfig (PowerShell, Windows Admin Center, Azure Policy; 300+ settings; on-prem + Arc co-management). Dedicated DC settings for domain controllers.
- Intune client baselines: Windows 10/later (25H2), MDE (24H1), Microsoft 365 Apps (2306), Edge (139), Windows 365 (24H1). Assign to device groups, not user groups; adopt new versions within 90 days.
- Customization only for LOB conflict, broken business function, or regulatory mandate; document + compensating controls + security approval + annual review. Never weaken: Credential Guard/VBS, BitLocker, Defender AV real-time, network protection/SmartScreen, SMBv1 disabled.
- Monitoring: weekly review, <5% noncompliance, 72-hour drift remediation; Policy Analyzer (SCT) for servers; quarterly assessments; Defender for Cloud compliance dashboard; Azure Machine Configuration for Arc servers.

**Secure remote access**
- Azure Bastion: PaaS broker, RDP/SSH over TLS 443, no public IPs or exposed 3389/22; AzureBastionSubnet (min /26). SKUs: Developer (free, shared pool, single VM, no peering), Basic (dedicated, fixed capacity), Standard (native client, IP-based connections, custom ports, file transfer, shareable links), Premium (+ session recording, private-only deployment).
- Hub-and-spoke: one Bastion in hub serves peered spokes; requires Reader on Bastion + hub vNet, else per-spoke deployment. Virtual WAN: cannot deploy in vWAN hub; deploy in a spoke (Standard/Premium + IP-based connection).
- JIT VM access: requires Defender for Servers Plan 2; ports closed by default, opened on request for a time window from specified IPs, auto-restored.
- P2S VPN: OpenVPN/IKEv2/SSTP (Windows only); Entra ID authentication recommended (SSO + Conditional Access). S2S VPN for persistent site connectivity; ExpressRoute for private dedicated connectivity with S2S VPN failover.
- Microsoft Entra Private Access (Global Secure Access SSE): per-app Zero Trust VPN alternative (FQDN/IP/port/protocol), enforces Conditional Access at the network layer, works for legacy apps.
- Conditional Access = Zero Trust policy engine across all remote access paths; with Entra ID Protection for risk-based automated responses.

**Windows LAPS**
- Addresses: pass-the-hash, lateral traversal, credential persistence (automatic rotation).
- Scenarios: Entra joined → Entra ID backup (Intune); AD-joined clients → AD backup (GPO); AD domain controllers → DSRM password (AD only); hybrid joined → either directory (one at a time).
- Entra ID backup: always encrypted, RBAC + custom roles/administrative units, Conditional Access on recovery, Entra audit logs; no password history, no DSRM.
- AD backup: attributes on computer objects, ACLs, optional CNG DPAPI AES-256 encryption (DFL 2016+, recommended), password history (requires encryption), DSRM, password expiration-date tampering protection.
- Both: account tampering protection; post-authentication actions (reset + sign-out, reboot, terminate processes); built-in admin targeted by RID, not name.
- Licensing: feature free; AD backup no license; Entra backup requires Entra ID Free or higher; Intune/Conditional Access may need more.
- Legacy LAPS deprecated as of Windows 11 23H2 (MSI blocked on newer OS); emulation mode for migration; same AD schema attributes; can run side-by-side targeting different accounts.
- Platforms: Windows 11 23H2+/Server 2025 native; Windows 10/11 21H2–22H2/Server 2019/2022 with April 2023 update. Not supported on Entra registered devices or non-Windows.

## When to use what

| Requirement / scenario | Service or solution | Why |
|---|---|---|
| EDR + anti-malware on all servers (any cloud/on-prem) | Defender for Servers (implements ES-1/ES-2 via MDE) | Baseline detection across Windows/Linux |
| Agentless scanning, FIM, JIT, OS config assessment | Defender for Servers Plan 2 | Capabilities exclusive to Plan 2 |
| Baseline protection for standard workloads | Defender for Servers Plan 1 | EDR + agent-based vulnerability assessment without overprovisioning |
| AWS/GCP server management | Azure Arc + multicloud connectors | Autodiscovery and agent install at scale |
| On-prem server where Arc isn't feasible | Direct MDE onboarding | Plan 1 full; Plan 2 partial (no agentless/FIM/JIT/OS config) |
| Corporate-owned devices | MDM enrollment via Intune | Full configuration, encryption, full remote wipe |
| BYOD | MAM (Intune app protection) | Data containerization without enrollment, selective wipe |
| Block compromised mobile devices | MTD (MDE) + Conditional Access | Threat-level threshold blocks access until resolved |
| Constrained/legacy IoT devices | IoT Edge gateway / Azure Sphere guardian modules | Gateway authenticates on behalf; guardian for Ethernet/serial/BLE legacy |
| Zero-touch device onboarding | Azure IoT Hub DPS | TPM/X.509 attestation at scale |
| OT/ICS monitoring (PLCs, no agents possible) | Defender for IoT sensors (SPAN/TAP, DPI) | Agentless, passive, 100+ industrial protocols, no production impact |
| Air-gapped OT environment | Defender for IoT air-gapped sensors | Full local functionality, meets NERC CIP |
| Enterprise IoT (printers, smart TVs, VoIP) | Defender for Endpoint via Defender XDR | Extends discovery/alerts to enterprise IoT |
| Proprietary OT protocol | Horizon ODE SDK | Custom dissector development |
| Windows Server 2025 hardening | OSConfig | PowerShell/WAC/Azure Policy; Arc co-management |
| Older Windows Server hardening | SCT baselines (GPO) | Domain-joined GPO deployment |
| Arc-connected server baseline audit | Azure Machine Configuration | Guest configuration auditing |
| RDP/SSH to Azure VMs without public IPs | Azure Bastion | TLS 443 broker, no exposed management ports |
| Session recording / private-only Bastion | Premium SKU | Only tier with recording and no public IP |
| Time-bounded management port opening | JIT VM access (Plan 2) | Auto-closes ports, restricts source IPs |
| Individual remote user network access | P2S VPN with Entra ID auth | Conditional Access integration |
| Persistent datacenter connectivity | S2S VPN / ExpressRoute (+ S2S failover) | IPsec tunnel / private dedicated line |
| VPN replacement for per-app legacy access | Microsoft Entra Private Access | Per-app scoping + Conditional Access at network layer |
| Local admin passwords, cloud-managed devices | Windows LAPS → Entra ID backup | RBAC, Conditional Access, always encrypted |
| Local admin passwords + DSRM, on-prem | Windows LAPS → AD backup | Password history, DSRM, ACL-based access |

## Design patterns and best practices
- Tier-based plan selection: Plan 1 baseline for all servers; Plan 2 for sensitive, internet-facing, or critical workloads.
- Defense in depth for VM access: Bastion (secure channel) + JIT (time-bounded ports).
- Dual-layer mobile protection: device compliance (if enrolled) + app protection policies, so data stays protected even if device management is bypassed.
- Assume breach for IoT: segment networks, encrypt all communications, emit device health signals to Conditional Access.
- Compensating controls for legacy/brownfield devices: network monitoring, gateway-based protection, isolation.
- Baselines as foundation, layered with platform-specific configuration profiles.
- Centralized logging: Bastion, VPN Gateway, and Global Secure Access diagnostics → Log Analytics.
- Every specification includes scope, measurable statements, exception process with compensating controls, verification methods, and annual review cadence.

## Exam traps
- **Defender for Servers Plan 1 vs Plan 2** → agentless scanning, FIM, JIT VM access, and OS config/update assessment are Plan 2 only; EDR and agent-based vulnerability assessment are in both.
- **JIT VM access on GCP** → not available; JIT is Azure and AWS only.
- **Direct MDE onboarding with Plan 2** → no agentless scanning, FIM, JIT, or OS config assessment; those require Azure Arc.
- **SELinux vs AppArmor** → SELinux for RHEL-based distributions; AppArmor for Ubuntu/SUSE.
- **MDM vs MAM** → corporate-owned = MDM enrollment; BYOD = MAM without enrollment with selective wipe only.
- **Jailbreak vs root detection** → jailbreak detection = iOS; root detection and malware scanning = Android only.
- **Defender for IoT vs Defender for Endpoint for IoT** → OT/constrained devices = Defender for IoT agentless network sensors; enterprise IoT (printers, smart TVs, VoIP) = MDE integration.
- **FIM mechanism** → MDE agent (near real-time) + agentless scanning (24-hour cadence), not the Log Analytics agent (replaced approach).
- **Bastion in Virtual WAN** → cannot deploy in a vWAN hub; deploy in a spoke with Standard/Premium + IP-based connection.
- **Bastion SKU features** → session recording and private-only = Premium; native client, IP-based connections, custom ports, file transfer = Standard.
- **Bastion hub-spoke RBAC** → Reader required on both the Bastion resource and the hub vNet; if unacceptable, deploy per-spoke.
- **P2S protocols** → SSTP is Windows-only; OpenVPN/IKEv2 are cross-platform; Entra ID auth enables Conditional Access.
- **Windows LAPS backup directory** → password history and DSRM = AD only; Conditional Access on recovery and always-on encryption = Entra ID only.
- **LAPS account targeting** → built-in administrator identified by RID, not by name.
- **Legacy LAPS** → deprecated as of Windows 11 23H2; Windows LAPS doesn't require it and uses the same AD schema attributes.
- **LAPS device support** → not for Entra registered (only joined/hybrid joined) or non-Windows platforms.
- **OSConfig vs SCT** → OSConfig for Windows Server 2025 (and Arc co-management); SCT GPO for older versions.
- **Baseline assignment** → device groups, not user groups.
- **Air-gapped OT management** → legacy on-premises management console no longer supported; integrate sensors via APIs/syslog.
- **MCSB v2** → supersedes v1; 12 domains including AI Security; ES-1 = EDR, ES-2 = modern anti-malware, ES-3 = signature updates.
