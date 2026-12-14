# Hybrid Endpoint and Infrastructure Security — Litware Inc. Case Study

## Key concepts
- Litware Inc.: global manufacturer, 40+ sites, hybrid IT/OT environment, fragmented security due to regional autonomy.
- Situation gaps:
  - Decentralized endpoint management → inconsistent patching, delayed remediation.
  - OT/IoT on flat networks with default credentials and legacy protocols; uptime prioritized over security.
  - Regional cloud deployments without centralized governance → visibility and configuration gaps.
  - Telemetry processed locally in disparate SIEM tools → no enterprise-wide threat correlation.
  - Telemetry flows over public internet → data exposure, reduced control.
- Resulting threats:
  - Malware entry via unmanaged endpoints.
  - Lateral movement via OT/IoT (default credentials, flat networks).
  - Exploitation of misconfigured cloud resources.
  - Third-party risk from unmanaged contractor devices.
  - Detection blind spots from siloed telemetry and regional skill disparities.
  - Exposure of telemetry/operational data via public internet paths.
- Solution pillars: unified visibility and governance, secure edge integration, cross-domain threat correlation, operational continuity in industrial environments.

## When to use what
| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Unified endpoint management and compliance enforcement | Microsoft Intune + Defender for Endpoint | Centralizes management; addresses unmanaged endpoints and inconsistent patching |
| OT environment monitoring without impacting uptime | Defender for IoT | Agentless, protocol-aware monitoring of OT systems |
| Extend governance and threat protection to hybrid/on-premises infrastructure | Azure Arc + Defender for Cloud | Covers decentralized regional deployments and misconfigured resources |
| Secure telemetry routing and cloud integration | IoT Hub, IoT Edge, Private Endpoints | Removes public internet exposure of sensitive telemetry |
| Centralized threat correlation and response across IT, OT, cloud | Microsoft Sentinel + Defender XDR | Eliminates siloed SIEM blind spots; cross-domain correlation |

## Design patterns and best practices
- Apply Zero Trust principles across hybrid IT/OT/cloud domains.
- Centralize governance to counter regional autonomy and decentralized provisioning.
- Use agentless monitoring in OT to preserve operational continuity.
- Route telemetry through private connectivity (Private Endpoints) instead of public internet.
- Correlate telemetry from all domains (IT, OT, cloud) in a single SIEM/XDR layer.
- Enforce compliance on all endpoints, including third-party/contractor devices.

## Exam traps
- **OT/IoT monitoring requirement** → Defender for IoT (agentless, protocol-aware), not Defender for Endpoint (agent-based, for managed IT endpoints).
- **Telemetry over public internet** → Private Endpoints for secure routing, not just encryption of public paths.
- **Siloed regional SIEMs / blind spots** → Microsoft Sentinel for centralized correlation, not additional regional tools.
- **On-premises/hybrid servers outside Azure** → Azure Arc + Defender for Cloud, not native Azure-only governance.
- **Flat OT networks with default credentials** → network segmentation and protocol-aware monitoring, not endpoint agent deployment that risks uptime.
