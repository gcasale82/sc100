# Security Posture Management: Defender for Cloud, Secure Score, Arc, EASM, Exposure Management

## Key concepts

**Defender for Cloud = CNAPP** (Cloud-Native App Protection Platform): CSPM + cloud workload protection (CWP) + DevSecOps, across Azure, AWS, GCP, on-premises.

**Microsoft cloud security benchmark (MCSB)**
- Default security initiative, auto-assigned when Defender for Cloud is enabled on an Azure subscription.
- 12 security domains: Network (NS), Identity (IM), Privileged Access (PA), Data Protection (DP), Asset Management (AM), Logging & Threat Detection (LT), Incident Response (IR), Posture & Vulnerability (PV), Endpoint Security (ES), Backup & Recovery (BR), DevOps Security (DS), AI Security (AI).
- Controls + subcontrols with control ID and platform-specific guidance for Azure, AWS, GCP.
- Maps to NIST SP 800-53, CIS Controls, PCI-DSS → unified standard for multicloud.
- MCSB v2 (preview): 420+ Azure Policy built-in definitions, risk/threat-based guidance.
- Assessment flow: resource discovery → Azure Policy evaluation → recommendation generation → secure score.
- AWS/GCP assessed via native cloud connectors; findings normalized into one recommendation framework mapped to MCSB.
- Azure service security baselines = MCSB controls mapped to service-specific settings (Storage, SQL, AKS); use to define expected configuration in deployment templates.
- Regulatory compliance dashboard: add PCI-DSS, ISO 27001, SOC 2, NIST SP 800-53; custom initiatives via Azure Policy. Best practice: MCSB as operational baseline + regulatory standards layered for reporting.

**Secure scores (4 models)**
| Score | Domain | Portal | Calculation/source |
|---|---|---|---|
| Microsoft Secure Score | Identity, devices, apps, data | Defender portal (security.microsoft.com) | Entra, Defender for Endpoint, Cloud Apps, M365 |
| Cloud Secure Score | Multicloud posture | Defender portal → Exposure Management → Initiatives | Risk-based: recommendation severity + asset risk factors (internet exposure, data sensitivity, lateral movement) + asset criticality |
| Classic Secure Score | Cloud posture | Azure portal → Defender for Cloud | Control-based: (healthy/total resources) × control max points, summed |
| Exposure Secure Score | Device/endpoint posture | Defender portal → Exposure Management | Defender for Endpoint |

- Classic controls: Remediate vulnerabilities, Enable encryption at rest/in transit, Manage access and permissions, Enable endpoint protection, Restrict unauthorized network access, Apply adaptive application control.
- Preview recommendations do NOT affect secure score.
- Views: overview dashboard, per-subscription page, management group view (exec reporting), recommendations page (potential score increase).
- Secure Score Over Time workbook: weekly trends, baselines, regression detection. Continuous export to Log Analytics (KQL, Power BI); REST API for programmatic retrieval.
- AWS/GCP resources contribute to the same score.

**CSPM tiers**
| Capability | Foundational | Defender CSPM |
|---|---|---|
| Cost | Free | Paid |
| Attack path analysis / cloud security explorer (graph queries) | No | Yes |
| Governance workflows (owners, due dates) | No | Yes |
| Regulatory standards beyond MCSB | No | Yes (PCI-DSS, ISO 27001, SOC 2, custom) |
| Agentless scanning (vulns, secrets, malware) | No | Yes |
| Sensitive data discovery (Purview integration) | No | Yes |
| CIEM (over-permissioned identities) | No | Yes |

**CWP plans** (enable per workload present; subscription-level enablement auto-protects new resources)
- Defender for Servers Plan 1: EDR (Defender for Endpoint) + agent-based vulnerability scanning. Plan 2 adds: agentless scanning, just-in-time VM access, file integrity monitoring, OS baseline assessment. Common: Plan 2 production, Plan 1 dev.
- Cross-cloud plans: Servers and Containers (AKS, EKS, GKE, Arc clusters). Azure-native only: Storage, App Service, Key Vault, Resource Manager, APIs (API Management), Cosmos DB, open-source relational DBs (PostgreSQL/MySQL/MariaDB), AI Services (Microsoft Foundry).
- Foundational plans (subscription-wide, minimal config): Defender for Resource Manager (control plane threats), Defender for Key Vault (unusual secret/key access) → enable broadly on all production subscriptions.
- Alert routing: Defender XDR unified incidents; export to Sentinel/Event Hubs/Log Analytics; Logic Apps automation; suppression rules for false positives.

**Azure Arc** — prerequisite for Defender for Cloud on non-Azure resources; projects servers, Kubernetes, SQL Server, VMware VMs into Azure Resource Manager.
- Connectivity: direct outbound 443, proxy, Arc gateway (reduces endpoints to eight), Private Link (ExpressRoute/VPN, no public internet).
- At-scale onboarding: Group Policy, Configuration Manager, Ansible, multicloud connector (AWS EC2 autoprovisioning incl. Arc agents), GCP OS Configuration agent. Use service principal with Azure Connected Machine Onboarding role, scoped to resource groups.
- Agent controls: extension allowlist, Monitor mode (observability only), azcmagent CLI.
- Defender integration: Servers (MDE, VA, JIT), Kubernetes (Defender sensor + Azure Policy extension), SQL (extension auto-deploys on Arc onboarding).
- Servers must reconnect at least every 30 days; Arc K8s supports GitOps while disconnected. Managed identity for authentication; metadata stored in the region chosen at onboarding (data residency).
- Tag `ArcSQLServerExtensionDeployment: Disabled` prevents automatic SQL Server Arc connection.

**Defender EASM** — outside-in discovery of internet-facing assets (domains, hosts, IPs, web pages, SSL certs, ASNs/WHOIS) from seeds.
- Seeds: domains, IP blocks, hosts, email contacts, ASNs, WHOIS org names. Discovery groups per business unit/brand/acquisition; weekly recurrence recommended; exclusions for non-owned entities.
- Asset states: **Approved Inventory** (owned; daily scanning; only state counted in dashboards and billing), Dependency (third-party), Monitor Only (partners/franchisees), Candidate (needs ownership review), Requires Investigation (weak confidence).
- Defender CSPM includes lightweight EASM integration at no extra cost (internet-exposure validation); dedicated EASM resource for full asset-level analysis.
- Data connections: Log Analytics (Sentinel incidents, playbooks), Azure Data Explorer (custom KQL, Power BI, retention), Security Copilot (natural-language queries).
- 8 dashboards: Overview, Inventory Changes, Attack Surface Summary, Security Posture, Data Protection Compliance, OWASP Top 10, CWE Top 25, CISA Known Exploits.
- Pricing = billable assets (Approved Inventory); 30-day free trial for new resources.

**Microsoft Security Exposure Management** — unified posture across endpoints, identities, cloud, external surface.
- Components: attack paths, attack surface (enterprise exposure graph + attack surface map), security insights (recommendations, metrics, events), initiatives.
- Data sources: Defender for Endpoint, Identity, Cloud Apps, Defender for Cloud, Entra ID, EASM.
- Attack paths: auto-generated, dynamic, terminate at **critical assets** (predefined: domain controllers, certificate authorities; plus custom classifications). **Choke points** = convergence of multiple paths; **blast radius** = downstream impact of compromise. Hybrid paths span on-prem ↔ cloud (requires Defender for Cloud CSPM).
- Metrics: progress 0–100, affected assets, recommendations, weight. Events: alerts when scores drop.
- Initiative types: workload (endpoint/identity/cloud), horizontal threat (ransomware, BEC), threat analytics, Zero Trust, external attack surface (EASM). Elements: score, target score, metrics, recommendations, events.
- Remediation priority: 1) choke points on paths to critical assets → 2) high-risk attack paths (known exploits, external entry) → 3) initiative score gaps vs targets → 4) low-scoring metrics.

## When to use what

| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Unified multicloud security baseline | MCSB | Platform-specific controls for Azure, AWS, GCP; maps to NIST/PCI-DSS/CIS |
| Compliance reporting beyond MCSB | Regulatory compliance dashboard / Defender CSPM | Adds PCI-DSS, ISO 27001, SOC 2, custom initiatives |
| Risk-prioritized posture metric | Cloud Secure Score (Defender portal) | Weights by severity, asset criticality, exposure |
| Control-based score per subscription/MG | Classic Secure Score (Azure portal) | Ratio of healthy resources per control |
| Proactive risk hunting, CIEM, agentless scanning, sensitive data discovery | Defender CSPM | Advanced CSPM tier capabilities |
| Free baseline assessment | Foundational CSPM | Basic visibility at no cost |
| Block noncompliant deployments at creation | Azure Policy deny effects | Preventive enforcement; Azure only — AWS/GCP are detective-only |
| AWS coverage of all current + future accounts | AWS organization-level connector | Auto-coverage; can autoprovision Arc on EC2 |
| On-prem servers/K8s/SQL under Defender for Cloud | Azure Arc | Prerequisite for non-Azure resource protection |
| EDR on servers | Defender for Servers Plan 1 | MDE integration + agent-based VA |
| JIT access, FIM, agentless scanning, OS baseline | Defender for Servers Plan 2 | Adds capabilities beyond Plan 1 |
| Control-plane / secret-vault anomaly detection | Defender for Resource Manager / Key Vault | Foundational, subscription-wide plans |
| External asset discovery (shadow IT, forgotten infra) | Defender EASM | Attacker's outside-in view |
| Lightweight internet-exposure validation inside CSPM | EASM integration in Defender CSPM | Included at no extra cost; limited detail |
| End-to-end attack paths across domains | Security Exposure Management | Correlates endpoint, identity, cloud, external data |
| Maximum-impact remediation | Choke points | One fix eliminates multiple attack paths |
| Private Arc connectivity | Azure Private Link | Traffic via ExpressRoute/VPN, no public internet |
| Minimize firewall endpoints for Arc | Arc gateway | Reduces required endpoints to eight |
| Automated response to CWP alerts | Logic Apps | E.g., isolate VM, rotate credentials |

## Design patterns and best practices
- Scope first: document every environment (Azure, AWS, GCP, on-prem/edge), resource types, constraints — drives connector, tier, agent, and governance decisions.
- Tiered CSPM: Foundational everywhere; Defender CSPM on subscriptions with critical workloads or sensitive data.
- Tiered CWP: enable plans only where workloads exist; prioritize high-risk (regulated data, internet-facing, compliance-mandated) → medium (internal, prod-data copies) → lower (test, ephemeral).
- Agent strategy by risk: agentless for broad dev/test coverage; agents (AMA/Defender for Endpoint) for production with sensitive data (enables JIT, adaptive application control).
- Org-level connectors (AWS/GCP) for broad coverage; account/project-level for scope limits or per-account plans.
- Governance: align subscriptions/accounts/projects to ownership boundaries; graduated RBAC (Security Reader, Security Admin, Contributor); integrate recommendations into Azure DevOps/ServiceNow ticketing.
- Documented exceptions for non-applicable controls: control, reasoning, compensating controls, review cadence, stakeholder approval.
- Report layered: management group level for executives, subscription level for operations; use one score model consistently.
- Arc: dedicated resource groups by environment/location, consistent tags (owner, environment, compliance, cost), Azure Policy assignments at proper scope.
- EASM: start from Microsoft's prebuilt attack surface; weekly discovery; regularly promote Candidates; keep unconfirmed assets out of Approved Inventory to control cost; separate discovery groups for acquisitions.
- Exposure Management: classify critical assets before relying on attack paths; ensure all Defender workloads licensed; use device group scoping in large orgs; mark key initiatives as favorites.
- Continuous cycle: discover assets/paths → prioritize by critical-asset risk → remediate via initiatives → validate via score trends (14-day trends).

## Exam traps
- **Cloud Secure Score vs Classic Secure Score** → Cloud = Defender portal, risk-based (criticality, exposure); Classic = Azure portal, control-based healthy/total ratio. Pick one model for reporting.
- **Microsoft Secure Score vs Cloud Secure Score** → Microsoft Secure Score covers identity/devices/apps/data; cloud infrastructure posture = Cloud/Classic Secure Score from Defender for Cloud.
- **Foundational vs Defender CSPM** → attack path analysis, cloud security explorer, CIEM, agentless scanning, governance workflows, extra compliance standards exist ONLY in Defender CSPM.
- **Servers Plan 1 vs Plan 2** → Plan 1 = EDR + agent-based VA; agentless scanning, JIT, FIM, OS baseline = Plan 2 only.
- **EASM integration vs standalone EASM** → Defender CSPM integration = lightweight, no extra cost; full asset-level analysis requires a dedicated EASM resource.
- **Azure vs AWS/GCP enforcement** → deny-effect preventive blocking is Azure-only via Azure Policy; AWS/GCP get detective recommendations only.
- **Log Analytics gateway as Arc proxy** → NOT supported; use proxy, Arc gateway, or Private Link.
- **Billable EASM assets** → only Approved Inventory counts toward billing and dashboards; keep unconfirmed assets as Candidate.
- **Attack paths without critical assets** → paths terminate at critical assets; without classification they don't reflect business risk. Cloud attack paths additionally require Defender CSPM.
- **Choke point vs blast radius** → choke point = where multiple paths converge (fix once, kill many paths); blast radius = downstream impact if one asset is compromised.
- **Agentless vs agent-based** → agentless = APIs/disk snapshots, no software, restricted environments; agents = runtime telemetry, JIT VM access, adaptive application control.
- **MCSB vs service security baseline** → MCSB = cross-cloud benchmark; baseline = MCSB controls mapped to one Azure service's settings.
- **Preview recommendations** → excluded from secure score calculation.
- **Defender for Resource Manager / Key Vault** → foundational subscription-wide plans, not workload-specific; enable across all production subscriptions.
- **Arc connectivity** → servers must reconnect at least every 30 days; use service principal (not interactive auth) for at-scale onboarding.
