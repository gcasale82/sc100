# SecOps Architecture: Monitoring, Logging, XDR/SIEM, SOAR & MITRE Coverage

## Key concepts

**SecOps mission and structure**
- Objective: detect, respond to, and recover from active attacks; reactive response + proactive hunting for attacks that slipped past detections.
- Zero Trust = trust-by-exception → every request needs attestation → more signals/alerts for SOC analysts → requires integrated SIEM, SOAR, XDR, posture management, and AI in unified experiences.
- MCRA (Microsoft Cybersecurity Reference Architecture): end-to-end Zero Trust design guidance with SecOps/SOC diagrams for hybrid and multicloud.
- Three outcomes: incident management (react, hunt, coordinate legal/comms), incident preparation (build "muscle memory"), threat intelligence (gather, process, disseminate).
- SOC tiers: **Triage (T1)** high-volume alert processing, resolves common incidents; **Investigation (T2)** multi-source correlation, business-critical alerts, builds repeatable fixes for T1; **Hunt (T3)** proactive hunting of sophisticated attacks, forensics escalation, matures controls.
- Modernization: SOC elevated to business risk management; metrics shift from "time to detect" to **MTTA** (mean time to acknowledge) and **MTTR** (mean time to remediate); AI copilots accelerate investigation; hypothesis-driven hunting; formalized nontechnical incident coordination; business context (user/device risk scores, data sensitivity, isolation boundaries).
- Key relationships to build before incidents: IT operations, threat intelligence, security architecture, insider risk program, legal/HR, communications, risk organization, industry associations/vendors.

**Monitoring (hybrid/multicloud)**
- Monitoring = real-time "what's happening now"; logging = "what happened" for compliance/forensics.
- **Azure Arc**: projects non-Azure resources into Azure Resource Manager; Azure Policy across Azure, on-prem, AWS EC2, GCP VMs; cloud-based inventory; requires outbound HTTPS 443.
- **Azure Monitor**: metrics, VM insights, container insights (Arc-enabled Kubernetes for AKS/EKS/GKE), dashboards/workbooks; same Azure Monitor agent (AMA) + data collection rules (DCRs) for Azure VMs and Arc servers.
- DCRs: define what telemetry to collect and where to send it; consistent collection, real-time routing, transformation/filtering before ingestion.
- Alert types: **metric** (near-real-time, static/dynamic ML thresholds), **log search** (KQL across servers), **activity log** (Azure resource operations, service health); action groups notify, run runbooks, invoke Logic Apps.
- **Defender for Cloud**: continuous security monitoring across Azure/AWS/GCP; Defender plans (Servers, Containers, Databases); auto-provisions Arc + AMA agents to AWS EC2/GCP VMs; alerts integrate with Monitor and Sentinel.
- **Defender for AI Services**: jailbreak/prompt injection (incl. ASCII smuggling), credential theft via model interactions, sensitive data exposure, wallet attacks (excessive resource consumption for financial damage); monitors Azure OpenAI and Azure AI Model Inference; alerts flow to Defender XDR portal.
- **Defender portal**: single pane of glass, correlated incidents, real-time dashboards; reduces MTTD; convergence point for infrastructure + M365 productivity monitoring.
- Resilience: agent heartbeat alerts; AMA caches data locally during disconnection and syncs; Private Link for Log Analytics keeps telemetry off public internet; latency affects workspace placement.
- Azure Lighthouse: centralized multi-tenant/subsidiary management with data sovereignty.

**Centralized logging and auditing**
- Auditing = tracking user/admin activity for accountability and regulatory requirements.
- Two security data domains converging in Sentinel: **infrastructure** (VMs, containers, networks, AI services — Azure Monitor, Defender for Cloud, Activity logs; agent-based, high volume) vs **productivity** (email, identity, Copilot — Purview Audit, Defender XDR, Entra ID logs; service-based, user-focused).
- MCSB controls: LT-3 enable logging, LT-4 network logging, LT-5 centralize storage/analysis with data owners and retention, LT-6 retention per compliance.
- **Log Analytics workspace** = central repository; Sentinel is a security solution running on top of it.
- Azure Monitor log types: resource logs (diagnostic settings per resource), Activity logs (automatic; diagnostic settings to route to workspace), platform metrics, guest OS logs (AMA + DCR: Windows events, Syslog, custom text, IIS).
- Diagnostic settings destinations: Log Analytics (KQL/Sentinel), storage account (cheap archival), event hub (external SIEM), partner solutions.
- Sentinel connector types: diagnostic-settings-based, AMA-based, API/service-to-service (Defender XDR, Entra ID, Office 365), Logs Ingestion API (custom/third-party).
- Sentinel storage tiers: **Analytics** (interactive; 30-day default, 90 days free for Sentinel solution tables, up to 2 years at cost) vs **Data lake** (up to 12 years; Parquet open format, single copy, storage/compute separation, KQL + Jupyter, activity auditing). Auto-mirroring to data lake at no extra cost when retention matches.
- Data lake analytics: KQL jobs (async, can promote data to analytics tier), summary rules (scheduled 20-min–24-hr aggregation bins), search jobs (long-running scans up to 1 year), Jupyter notebooks (ML).
- **Microsoft Purview Audit**: Standard = 180 days; Premium = 1 year for Exchange/SharePoint/Entra ID, up to 10 years with add-on, high-value forensic events (MailItemsAccessed, SearchQueryInitiated).
- AI/Copilot auditing: Microsoft copilots included in Audit Standard; connected AI apps (Entra-registered) and third-party AI apps billed pay-as-you-go; records include sensitivity labels, jailbreak flags, agent identity metadata; feeds DSPM for AI; Premium relevant for EU AI Act retention.
- From March 31, 2027, Sentinel available only in the Defender portal.

**XDR and SIEM**
- **XDR**: unified security incident platform using AI + automation across endpoints, identities, cloud apps, email, OT (deep coverage of productivity domain).
- **SIEM**: collects, aggregates, normalizes, analyzes org-wide telemetry near real-time (broad coverage of both domains).
- Defender XDR products: Defender for Identity, Defender for Office 365, Defender for Endpoint, Defender for IoT (OT), Defender Vulnerability Management, Defender for Cloud Apps (SaaS), Defender for Cloud (Azure/AWS/GCP); auto-correlates alerts into incidents.
- **Microsoft Sentinel**: cloud-native SIEM + security platform for agentic defense; 350+ connectors; components: data lake (12-year retention, single copy open format), graph (attack paths from compromised entities to critical assets), hosted MCP server (natural-language/agent tooling), Content Hub (rules, playbooks, workbooks).
- AI detection: UEBA behavioral baselines, ML anomaly detection, threat intelligence/IOC correlation, attack chain detection from low-fidelity signals.
- Security Copilot: incident summarization, guided investigation, natural-language queries (instead of KQL), script analysis, report generation; only analyzes data present in the workspace.
- Defender portal unifies SIEM + SOAR + XDR + exposure management + cloud security + TI + generative AI; Sentinel–Defender XDR connection gives shared data, unified incidents, and attack disruption signals in Sentinel.
- Analytics rule types: **scheduled** (KQL; frequency vs cost), **NRT** (sub-minute, limited sources), **Microsoft security** (auto incidents from Defender alerts; filter duplicates), **ML behavior analytics** (needs baseline data), **threat intelligence rules** (IOC matching).

**SOAR**
- Purpose: automate recurring enrichment, response, remediation to handle alert overload.
- Unified SOAR in Defender portal: **automation rules** (tag/assign/close incidents, create tasks, trigger playbooks), **playbooks** (Azure Logic Apps multi-step workflows), **Action Center** (approval workflows).
- Automation rule triggers: incident created, incident updated, alert created (Scheduled/NRT rules only); up to 10 minutes from alert to rule execution.
- Playbook use cases: enrichment, bi-directional ticketing sync (ServiceNow, Jira), Teams/Slack notifications, containment response; Logic Apps hosting: **Standard** (single-tenant, high-volume, predictable pricing) vs **Consumption** (multitenant, pay-per-execution).
- Defender-native automation: **AIR** = virtual T1/T2 analyst investigating alerts (devices, email, identities), verdicts malicious/suspicious/no threats; **automatic attack disruption** = real-time containment of high-confidence XDR signals (ransomware, BEC) by isolating devices, disabling users, blocking IPs.
- Permissions: Sentinel runs playbooks via a dedicated service account; grant Microsoft Sentinel Automation Contributor on the playbook resource group.

**Security workflows**
- Incident lifecycle: detection → triage → investigation → containment → remediation → recovery → post-incident review.
- Design: tiered L1/L2/L3 escalation with handoff criteria, severity-based SLAs, automation boundaries, documentation requirements, lessons-learned feedback; incident tasks for collaboration; ownership and external communication templates; KPIs (MTTD/respond/resolve).
- Threat intelligence lifecycle: collection → processing → analysis → dissemination → feedback; detection rules with expiration dates matching indicator confidence decay.
- Threat hunting: hypothesis development, cadence, data access (long-term retention), documentation, knowledge sharing; stages: planning (MITRE gaps) → execution (queries, bookmarks, UEBA entity pages) → operationalization (convert hunts to detection rules) → measurement; Sentinel **Hunts** manages end-to-end.
- Security Copilot per stage: triage summaries, investigation queries/script analysis, Threat Hunting Assistant + KQL from natural language, response guidance, executive reporting.

**MITRE ATT&CK**
- Public knowledge base of attacker tactics (goals) and techniques (methods), built from real-world observations.
- Matrices: **Enterprise** (Windows, macOS, Linux, network, containers), **Cloud** (Azure, AWS, GCP, M365, Google Workspace, SaaS, IaaS, IdPs — integrated within Enterprise), **Mobile** (iOS, Android), **ICS** (OT, SCADA).
- Sentinel MITRE page: active coverage matrix (scheduled + NRT rules), **simulated coverage** (available but unconfigured: Content Hub templates, convertible hunting queries), SOC optimization recommendations (High/Medium/Low scoring, spider charts, threat scenario view, AI tagging and risk-based recommendations in preview).
- Usage: tag analytics rules and hunting queries; techniques auto-added to incidents for attack-stage context.
- **MITRE ATLAS**: AI-specific attacks — ML artifact reconnaissance, adversarial examples, backdoored ML models, model/training data extraction, ML evasion and denial of service.

## When to use what

| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Manage/govern on-prem, AWS, GCP, edge | Azure Arc | Projects non-Azure resources into ARM; Azure Policy + Azure Monitor everywhere |
| Real-time health/performance visibility | Azure Monitor (metrics, VM/container insights) | Answers "what's happening now" |
| Historical analysis, compliance, forensics | Log Analytics workspaces | Durable record answering "what happened" |
| Multicloud threat detection | Microsoft Defender for Cloud | Continuous monitoring + auto-provisioning of Arc/AMA agents |
| Protect Azure OpenAI / AI Model Inference | Defender for AI Services | Jailbreak, credential theft, wallet attack alerts in Defender XDR portal |
| Cross-domain correlation, detection, hunting | Microsoft Sentinel (SIEM) | 350+ connectors, unified incidents, both data domains |
| Deep detection across identity/email/endpoint/SaaS | Microsoft Defender XDR | Coordinated XDR across productivity workloads |
| Simple incident handling at scale | Automation rules | Tag/assign/close/tasks without a playbook |
| Complex multi-step response with integrations | Playbooks (Logic Apps) | Conditional logic, ServiceNow/Jira/Teams connectors |
| Automatic alert investigation | AIR (Defender XDR) | Virtual T1/T2 analyst with verdicts and remediation |
| Machine-speed containment of high-confidence attacks | Automatic attack disruption | Isolate devices, disable users, block IPs in real time |
| Real-time detection and investigation | Sentinel Analytics tier | Interactive querying, alerting, all Sentinel features |
| Retention up to 12 years / high-volume low-value logs | Sentinel data lake tier | Cost-effective cold storage, Parquet, KQL jobs |
| Breach investigation of email access / regulatory retention | Audit (Premium) | MailItemsAccessed, SearchQueryInitiated, up to 10 years |
| 100+ GB/day ingestion or customer-managed keys | Dedicated cluster | Performance + CMK |
| MSSP / multi-tenant centralized management | Azure Lighthouse | Cross-tenant access preserving sovereignty |
| Evaluate detection gaps and maturity | Sentinel MITRE page + ATT&CK matrices | Active + simulated coverage, SOC optimization scoring |
| Threat modeling for AI systems | MITRE ATLAS | AI/ML-specific attack techniques |
| OT/ICS environment monitoring | Defender for IoT + Sentinel | ICS matrix mapping, OT analytics rules/workbooks |

## Design patterns and best practices

**Monitoring**
- Establish a primary cloud platform as the enterprise control plane; one unified toolset across clouds; extend governance to on-prem/multicloud/edge; design for data residency.
- Deploy agents at scale: Azure Policy remediation tasks (Arc servers), Defender for Cloud auto-provisioning (AWS/GCP connectors); find gaps with Azure Resource Graph queries.
- Use Azure Policy "Deploy diagnostic settings" effect for consistent resource logging; heartbeat alerts for offline agents; VPN/ExpressRoute/private endpoints; latency-aware workspace placement.

**Logging**
- Prefer a single workspace (Azure Monitor + Sentinel together): best correlation, cost savings via commitment tiers, simpler management; use table-level RBAC for sensitive tables; place the Sentinel workspace in a dedicated subscription.
- Workspace patterns: single (max correlation), separate security/operational (isolation, 90-day free Sentinel retention), regional (sovereignty), dedicated cluster (scale/CMK).
- Multitenant logging: distributed (workspace per tenant + Lighthouse), centralized (provider tenant), hybrid (summary rules/Logic Apps export); diagnostics-based connectors can only send to workspaces in the same tenant; Defender portal supports primary + secondary workspaces.
- Data tiering: primary security data → analytics (90 days–2 years); secondary (firewall/proxy/NetFlow) → data lake + summary rules (1–7 years); compliance data → analytics mirrored to lake (7–10 years); verbose low-value logs → data lake only.

**Detection and response**
- Integrate XDR + SIEM; prioritize high-fidelity alerts; enable automatic attack disruption; unify incident management; integrate threat intelligence; ensure comprehensive data collection to maximize Security Copilot.
- Detection engineering: map rules to MITRE ATT&CK, layer rule-based + ML + TI detections, prioritize industry-relevant techniques, plan ongoing tuning; track coverage percentage as a maturity metric.

**SOAR**
- Start with high-value, low-risk use cases (clear procedures, low false positives); human approval steps for high-impact actions (account disablement, network isolation); binary decision criteria; watchlists + reliable TI; augment rather than replace analysts.
- MSSP patterns: centralized (provider tenant, Lighthouse, IP protection), distributed (per-tenant, sovereignty), hybrid (core playbooks central, customizations local).

**Workflows and coverage**
- Define automation boundaries by action impact; post-incident reviews feed detection improvements; TI feedback loops improve indicator quality; convert successful hunts into detection rules.
- Coverage method: map current detections → identify gaps → prioritize by risk → improve incrementally; use ATT&CK as a common language with stakeholders.

## Exam traps

- **Monitoring vs logging** → monitoring = real-time "what's happening now"; logging = durable record "what happened" for compliance/forensics.
- **XDR vs SIEM** → XDR = deep, coordinated defense across key workloads (productivity domain); SIEM = broad collection/correlation of org-wide telemetry (both domains).
- **SIEM vs SOAR** → SIEM detects and correlates; SOAR automates enrichment/response/remediation.
- **Automation rules vs playbooks** → rules = simple incident handling (tag/assign/close/tasks); playbooks = complex multi-step Logic Apps workflows.
- **Incident-trigger vs alert-trigger automation rules** → incident triggers run on both Sentinel and Defender XDR incidents; alert triggers only on Sentinel alerts.
- **AIR vs automatic attack disruption** → AIR investigates alerts and determines verdicts; attack disruption contains high-confidence attacks in real time (isolate/disable/block).
- **Analytics tier vs data lake tier** → analytics = interactive real-time detection (30 days default / 90 free for Sentinel tables / 2 years max); data lake = up to 12 years cost-effective retention.
- **Audit Standard vs Premium** → Standard = 180 days; Premium = 1 year (10 with add-on) plus MailItemsAccessed/SearchQueryInitiated.
- **Diagnostic settings vs DCRs** → diagnostic settings collect Azure resource logs; DCRs define AMA collection from VMs/Arc servers (what to collect, where to send).
- **Resource-context vs table-level RBAC** → resource-context = app teams query logs only for their resources; table-level = hide specific tables (e.g., SecurityEvent) from nonsecurity users.
- **Enterprise vs Cloud matrix** → Cloud is integrated within Enterprise but focuses on cloud-native techniques.
- **MITRE ATT&CK vs ATLAS** → ATT&CK = enterprise/cloud/mobile/ICS attacker tactics; ATLAS = AI/ML-specific attacks.
- **Standard vs Consumption Logic Apps** → Standard = single-tenant, high-volume, predictable pricing; Consumption = multitenant, pay-per-execution.
- **MTTA vs MTTR** → MTTA measures responsiveness (acknowledge); MTTR measures remediation speed.
- **Defender for Cloud vs Defender XDR** → Defender for Cloud = multicloud (Azure/AWS/GCP) workload security; Defender XDR = M365 productivity domain XDR.
- **KQL jobs vs search jobs vs summary rules** → KQL jobs = async queries that can promote data to analytics tier; search jobs = long-running scans up to 1 year; summary rules = scheduled aggregations (20-min–24-hr bins).
- **T1 vs T2 vs T3** → T1 triages high-volume alerts; T2 investigates/correlates and handles business-critical alerts; T3 hunts proactively and supports forensics.
