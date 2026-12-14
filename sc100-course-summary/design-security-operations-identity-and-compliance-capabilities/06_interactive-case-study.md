# Zero Trust case study: Contoso Healthcare Solutions (hybrid identity & threat resilience)

## Key concepts
- Hybrid environment (legacy on-prem + cloud) with fragmented identity, access control, and incident response.
- Zero Trust replaces perimeter-based defenses, which fail in hybrid environments.
- Core gaps after a ransomware incident:
  - Legacy VPN remote access without adaptive controls or device posture checks.
  - Outdated tape-based backups vulnerable to ransomware.
  - Fragmented authentication (internal + external users) blocking uniform Conditional Access and MFA.
  - Siloed, manual incident response with limited visibility.
- Remediation theme: unified identity governance + coordinated threat response.

## When to use what
| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Replace legacy VPNs with identity-based remote access | Microsoft Entra Private Access + Application Proxy | Enforces identity-based access controls; VPN lacked device posture checks/session controls, enabling lateral movement and data exfiltration |
| Ransomware-resilient backups | Azure Backup with immutable vaults + anomaly detection | Tape backups lack modern detection and recovery safeguards |
| Centralized, AI-assisted detection and response | Microsoft Sentinel + Defender XDR + Security Copilot | Manual, siloed IR delays containment and remediation |
| Compliance baselines across hybrid workloads | Azure Arc + Azure Policy | Extends and enforces consistent policy on-prem and in cloud |
| Automate identity governance and access reviews | Microsoft Entra Lifecycle Workflows + Entitlement Management | Fragmented identity prevents consistent MFA/Conditional Access enforcement |

## Design patterns and best practices
- Identity-based access instead of network-perimeter VPN for remote access.
- Consistent policy enforcement for all users (internal and external) via unified identity.
- Defense-in-depth for ransomware: immutable, anomaly-monitored backups.
- Centralize security operations; augment with AI assistance.
- Apply compliance baselines uniformly across hybrid estate.
- Automate identity lifecycle and access reviews to remove manual processes.

## Exam traps
- **Legacy VPN replacement** → Entra Private Access (+ Application Proxy), not network/firewall hardening.
- **Ransomware backup protection** → Azure Backup immutable vaults + anomaly detection, not tape or standard backups.
- **Inconsistent MFA/Conditional Access** → unified identity governance (Entra), not per-app authentication fixes.
- **Siloed incident response** → Sentinel + Defender XDR + Security Copilot (centralized, AI-assisted), not departmental playbooks.
- **Hybrid compliance enforcement** → Azure Arc + Azure Policy together (Arc extends reach to on-prem; Policy enforces baselines).
- **Lifecycle Workflows vs Entitlement Management** → Lifecycle Workflows automate identity governance; Entitlement Management streamlines access reviews.
