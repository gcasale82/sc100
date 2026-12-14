# Woodgrove Bank Case Study: Hybrid Identity & Data Security

## Key concepts
- **Scenario**: Financial institution, hybrid identity environment.
- **Core gaps**: fragmented provisioning, unmanaged guest access, siloed monitoring, weak data governance.
- **Situation assessment**:
  - Decentralized identity provisioning → stale and overprivileged accounts.
  - Self-service guest invitations without role restrictions or expiration.
  - Uniform MFA without contextual triggers → user fatigue and frequent lockouts.
  - Siloed monitoring → delayed detection of suspicious activity.
  - Sensitive data stored/shared unclassified in guest-accessible environments.
- **Resulting threats**:
  - Privilege escalation and unauthorized access (long-lived, overprivileged accounts).
  - Expanded external threat surface (unmanaged guest access).
  - Credential abuse and insider threats (no contextual MFA, no automated provisioning).
  - Data leaks (no classification, no DLP), undetected due to fragmented monitoring.
- **Solution stack (Zero Trust aligned)**:
  - Microsoft Entra Privileged Identity Management (PIM) → manage standing privileges.
  - Microsoft Purview Information Protection + DLP → classify and protect sensitive data.
  - Microsoft Defender for Identity + Microsoft Sentinel → unified visibility and incident response.
- **Architecture principles**: automation, policy-driven controls, telemetry correlation across cloud and on-premises.

## When to use what
| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Long-lived, overprivileged accounts; privilege escalation risk | Entra Privileged Identity Management | Manages/eliminates standing privileges |
| Unclassified sensitive data, guest-accessible shares | Purview Information Protection + DLP | Classification plus leak prevention |
| Delayed detection, siloed monitoring, incident response | Defender for Identity + Microsoft Sentinel | Unified visibility and telemetry correlation across cloud and on-prem |
| User fatigue and lockouts from always-on MFA | Contextual (risk/condition-based) MFA | Triggers authentication challenges only when context warrants |
| Stale accounts from manual provisioning | Automated, policy-driven provisioning | Removes stale/overprivileged accounts |
| Unmanaged guest invitations | Governance controls with role restrictions and expiration | Limits external threat surface |

## Design patterns and best practices
- Apply **Zero Trust** across hybrid identity: assume breach, verify explicitly, least privilege.
- Integrate identity governance, data protection, and monitoring into one architecture rather than siloed tools.
- Automate identity lifecycle to prevent stale and overprivileged accounts.
- Correlate telemetry from cloud and on-premises systems for real-time threat visibility.
- Combine classification (Purview IP) with enforcement (DLP) — classification alone does not stop leaks.
- Pair detection (Defender for Identity) with centralized response (Sentinel).

## Exam traps
- **Standing privileges vs. just-in-time access** → Entra PIM is the answer for eliminating standing/overprivileged privileged accounts.
- **Defender for Identity vs. Microsoft Sentinel** → Defender for Identity detects identity-based threats; Sentinel provides unified, cross-cloud/on-prem telemetry correlation and incident response (SIEM/SOAR role).
- **Purview Information Protection vs. DLP** → Information Protection classifies and labels data; DLP prevents sharing/exfiltration — the case study requires both.
- **Uniform MFA vs. contextual MFA** → uniform enforcement causes fatigue and lockouts; the fix is contextual triggers, not removing MFA.
- **Guest access risk** → unmanaged self-service invitations without role restrictions or expiration expand the external attack surface; governance controls, not more monitoring alone, address it.
