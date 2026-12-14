# Security Posture for Productivity, Collaboration, and Data Workloads

## Key concepts

**Microsoft Secure Score**
- Numerical posture measurement in the Microsoft Defender portal; higher = more recommended actions implemented. Not an absolute measure of breach likelihood.
- Purposes: **report** posture, **improve** (visibility/guidance), **benchmark** vs similar orgs (KPIs).
- Updates near-real time; syncs daily. Each action ≤ 10 points; partial points by completion percentage (50/100 MFA users = 5 points).
- Products: Exchange Online, SharePoint Online, Entra ID, Defender for Endpoint/Identity/Office, Defender for Cloud Apps, Purview Information Protection, Teams, App governance; non-Microsoft SaaS via Defender for Cloud Apps (Okta, Salesforce, ServiceNow, GitHub, Citrix ShareFile, Docusign, Zoom).
- Categories: **Identity, Device, Apps, Data**.
- Metrics: **Planned score** (after planned actions), **Current license score** (max with existing licenses), **Achievable score** (licenses + accepted risk); historical trend; benchmarks.
- Action attributes: rank (points remaining, difficulty, user impact, complexity), score impact, points achieved, status (To address, Planned, Risk accepted, Resolved through third party, Resolved through alternate mitigation, Completed), category, product.

**Microsoft Security Exposure Management (MSEM)**
- Unified posture view across endpoints, cloud resources, external attack surfaces; Secure Score = baseline/benchmark, MSEM = deeper contextual analysis.
- Capabilities: Recommendations (adds Defender for Cloud sources), Exposure insights, Metrics (group by asset category), Initiatives (e.g., ransomware scenario), Attack paths (incl. hybrid on-prem↔cloud), Enterprise exposure graph (cross-workload queries, attack surface map), Critical asset management.
- **Defender Vulnerability Management** resides within MSEM: unified vulnerability view (Defender for Cloud + Endpoint), risk-based prioritization, separate misconfiguration vs vulnerability views.
- Data connectors: ServiceNow CMDB, Tenable, Qualys, Rapid7, Wiz, Palo Alto Prisma — normalized into the enterprise exposure graph, revealing new attack paths.

**AI posture dimensions**
- **DSPM AI observability**: inventories AI apps/agents, flags high-risk agents, reports sensitive interactions.
- **Microsoft Security Dashboard for AI**: executive view aggregating AI risk signals from Entra, Defender, Purview (identity governance, threat protection, data classification, AI regulation compliance).

**Microsoft Defender for Office 365** (builds on EOP: anti-malware, anti-spam, anti-spoofing, ZAP)
- **Plan 1 (prevention/detection)**: Safe Attachments (sandbox detonation; extends to SharePoint, OneDrive, Teams), Safe Links (time-of-click URL verification), anti-phishing (impersonation protection), Real-time detections.
- **Plan 2 (investigation/automation)**: adds Threat Explorer, AIR (auto-remediation: soft-delete emails, disable accounts), Attack simulation training, Threat Trackers, advanced hunting (KQL) + XDR incident integration.
- Preset security policies = Microsoft-recommended baseline.
- Feeds signals into Microsoft Defender XDR for cross-domain correlation.

**Microsoft Defender for Cloud Apps** (CASB)
- Four areas: **Shadow IT discovery** (31,000+ app catalog, 90+ risk indicators → sanction/monitor/block), **SSPM** (feeds Secure Score), **Information protection** (Purview integration: labels, download blocks, collaborator removal), **App governance** (OAuth apps: unused apps, expired credentials, overprivileged apps).
- **Conditional Access App Control**: reverse proxy + Entra Conditional Access; session policies (block downloads on unmanaged devices, step-up reauth, label on download, block unlabeled uploads, scan uploads vs Threat Intelligence).
- UEBA: impossible travel, unusual download volumes, suspicious inbox rules.
- **Generative AI category**: 1,000+ AI apps scored on same risk factors; shadow AI discovery; unsanctioned apps auto-blocked on Defender for Endpoint–onboarded devices; session controls for sanctioned AI apps; Copilot threat detections (e.g., risky IP access) into XDR.

**Microsoft Intune**
- **MDM**: full control of enrolled devices (passwords, VPN, certificates); Windows, macOS, iOS/iPadOS, Android, Linux; Windows Autopilot for provisioning.
- **MAM**: app protection policies without enrollment (BYOD); prevent copy to personal apps, require PIN, block saving to personal storage; works with Intune, non-Microsoft MDM, or no MDM.
- App protection framework: Level 1 basic (all devices), Level 2 enhanced (sensitive data), Level 3 high (high-risk users, material loss).
- **Endpoint security policies** (separate from configuration/compliance): Antivirus, Disk encryption (BitLocker/FileVault), Firewall, EDR, Attack surface reduction, Account protection (Windows Hello for Business, Credential Guard, LAPS), App Control for Business (WDAC).
- **Security settings management**: extends endpoint security policies to Defender-onboarded devices not enrolled in Intune.
- **Compliance + Conditional Access**: Intune evaluates → status to Entra ID → CA grants/blocks. Device-based and app-based CA (app-based uses app protection policies).
- Actions for noncompliance: notify, remote lock, mark noncompliant, retire (remove corporate data).
- Security baselines; Mobile Threat Defense partner adds device threat level as compliance signal.

**Microsoft Purview data security**
- Classification: **SITs** (300+ built-in, custom regex/keywords), **EDM** (hashed exact match, eliminates false positives), **trainable classifiers** (ML: contracts, resumes, source code; pretrained + custom). Dashboard: content explorer, activity explorer.
- **Sensitivity labels**: encryption (usage rights), content markings, container protection (Groups/Teams/SharePoint privacy, external sharing, guest access). Label policies: defaults, justification on downgrade. Auto-labeling: client-side (Office apps) and service-side (at rest: SharePoint, OneDrive, Exchange).
- **DLP locations**: Exchange, SharePoint/OneDrive, Teams, Windows/macOS endpoints, non-Microsoft SaaS (via Defender for Cloud Apps), Fabric/Power BI, on-premises repositories. Conditions: SITs, labels, classifiers; actions: block, audit, policy tips; severity levels distinguish accidental sharing vs exfiltration.
- **Endpoint DLP**: block USB copy, print, upload to unauthorized cloud.
- **DKE**: two keys (customer on-prem + Azure); Microsoft never has access; content excluded from all service processing (search, eDiscovery, AI). **Customer Key**: root keys for Exchange, SharePoint, OneDrive, Teams; services still process content.
- **Information Barriers**: block two-way communication between Entra-attribute segments across Teams, SharePoint, OneDrive; conflict-of-interest scenarios.
- **DSPM**: objective-based unification of Purview solutions; answers what data / where / who access / how protected; one-click policies; extends to third-party SaaS/IaaS (GCP, Snowflake, Databricks) and partners (Varonis, Cyera, BigID, OneTrust); native AI observability.
- **Adaptive Protection**: Insider Risk Management risk levels dynamically adjust DLP and Conditional Access enforcement.

**Microsoft 365 Copilot data security**
- Copilot runs in user identity/tenant context; semantic index respects access boundaries; returns only data the user has at least **view** permission for. Existing oversharing weaknesses are amplified.
- DSPM objective: **Prevent data exposure in Microsoft 365 Copilot and agent interactions** — data risk assessments, one-click policies, AI observability.
- Labels: encrypted labels require **VIEW + EXTRACT** usage rights for Copilot to return content; without EXTRACT, Copilot references item with link only. Copilot Chat displays highest-priority label of response data. New Word/PowerPoint content inherits source label. **DKE items excluded entirely**.
- DLP for Copilot location: block SITs in prompts; block labeled files/emails from response content (citations may remain). Applies to Copilot, Copilot Chat, Word/Excel/PowerPoint, prebuilt agents.
- Insider Risk Management **risky AI usage template**: detects sensitive data in Copilot prompts/responses + generative AI website browsing; feeds Adaptive Protection.
- **Audit**: unified audit log metadata (user, timestamp, app, referenced files + labels, prompt-response record); content via eDiscovery; flows to DSPM activity explorer.
- **eDiscovery**: prompts/responses stored in user mailbox; query `Item class > Contains any of > Copilot activity`.
- **Data Lifecycle Management**: retention policies for **Microsoft Copilot Experiences** location; autoapply retention labels with cloud attachments option including Copilot.
- **Communication compliance**: monitor Copilot prompts/responses for regulatory/conduct violations.
- **Compliance Manager**: AI regulatory templates (EU AI Act, NIST AI RMF); DSPM recommendation "Get guided assistance to AI regulations".

**MCSBv2 alignment**
- PV domain: PV-1 secure configs, PV-2 audit/enforce (drift), PV-5 vulnerability assessments, PV-6 rapid remediation. Maps to NIST SP 800-53, PCI-DSS v4, CIS Controls v8.1, ISO 27001:2022.
- ES domain (all "Must have"): ES-1 EDR, ES-2 modern anti-malware, ES-3 signature updates. Intune also supports IM (compliance + CA), DP (app protection, encryption), AM (inventory).

## When to use what

| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Baseline posture measurement and benchmarking | Microsoft Secure Score | Numeric score, categories, benchmarks vs similar orgs |
| Attack paths, cross-workload risk, hybrid analysis | Microsoft Security Exposure Management | Contextual analysis beyond Secure Score; enterprise exposure graph |
| Unified vulnerabilities across endpoints + cloud | Defender Vulnerability Management in MSEM | Single view, risk-based prioritization in Defender portal |
| Ingest third-party security/asset data | MSEM data connectors | ServiceNow, Tenable, Qualys, Rapid7, Wiz, Prisma normalized into graph |
| Prevent phishing, zero-day malware, BEC in email | Defender for Office 365 Plan 1 | Safe Attachments, Safe Links, anti-phishing |
| Investigation, auto-remediation, user training | Defender for Office 365 Plan 2 | Threat Explorer, AIR, attack simulation training |
| Shadow IT and SaaS visibility | Defender for Cloud Apps | Cloud discovery, 31,000+ app catalog, risk scores |
| Real-time session control on unmanaged devices | Conditional Access App Control | Reverse proxy bridges identity decisions with data protection |
| Govern OAuth apps with data access | App governance | Tracks unused/overprivileged apps, credentials |
| Full control of org-owned devices | Intune MDM | Enrollment, configuration, certificates |
| Protect corporate data on BYOD | Intune MAM | App protection policies without enrollment |
| Secure Defender-onboarded devices not enrolled in Intune | Security settings management | Extends endpoint security policies to unenrolled devices |
| Block access from noncompliant devices | Compliance policies + Conditional Access | Compliance status in Entra ID drives grant/block |
| Classify exact known data (employee/patient records) | EDM-based SITs | Hashed match against actual data, no false positives |
| Classify unstructured content (contracts, source code) | Trainable classifiers | ML detects what patterns can't |
| Persistent protection on individual items | Sensitivity labels | Encryption, markings, container settings travel with content |
| Label content at rest without user action | Service-side auto-labeling | Applies in SharePoint, OneDrive, Exchange |
| Enforce sharing rules across locations | DLP policies | Org-level rules with block/audit/notify actions |
| Stop USB/print/cloud-upload exfiltration | Endpoint DLP | Extends DLP to device actions |
| Regulatory demand for customer-only decryption | Double Key Encryption | Microsoft can never decrypt; content excluded from services |
| Key control without losing service functionality | Customer Key | Root key control; services still process content |
| Conflict-of-interest segregation | Information Barriers | Blocks communication between segments in Teams/SharePoint/OneDrive |
| Find and fix oversharing before Copilot | DSPM data risk assessments | Identifies exposed SharePoint sites, one-click policies |
| Stop Copilot returning highly confidential content | Labels requiring EXTRACT right / DLP for Copilot | Without EXTRACT, Copilot can't return content; DLP blocks SITs in prompts and labeled items in responses |
| Detect risky Copilot/generative AI usage | Insider Risk Management risky AI usage template | Signals feed Adaptive Protection risk scoring |
| Retain/delete Copilot interactions | Retention policies (Microsoft Copilot Experiences) | Applies retention schedule to interaction data |
| Legal hold on Copilot exchanges | eDiscovery (Item class = Copilot activity) | Prompts/responses stored in user mailbox |
| Compliance against AI regulations | Compliance Manager AI templates | EU AI Act, NIST AI RMF assessments |

## Design patterns and best practices
- Combine Secure Score (baseline/benchmark) with MSEM (attack paths, cross-workload analysis).
- Compare current score vs current license score: gaps = quick wins without extra spending.
- Enable SSPM recommendations for SaaS apps connected via Defender for Cloud Apps.
- Use risk acceptance workflow to document intentionally deferred controls; mark third-party mitigations as "Resolved through third party".
- Phase rollouts for high user-impact actions; communicate to affected teams.
- Use preset security policies as Defender for Office 365 baseline; verify Safe Attachments/Safe Links across Exchange, SharePoint, OneDrive, Teams.
- Focus Conditional Access App Control on high-risk scenarios: unmanaged devices, guest sessions.
- Layer endpoint security policies + compliance policies + Conditional Access for defense in depth; start from Intune security baselines.
- Classification first: deploy SITs/classifiers before DLP and labels.
- Label taxonomy: 4–6 parent labels + sublabels; too granular confuses users, too simple fails to differentiate.
- Combine service-side auto-labeling (persistent protection) with DLP (real-time enforcement).
- Reserve DKE for the most restricted content only.
- Plan Information Barriers segmentation during design phase in regulated environments.
- Use DSPM as the operational dashboard for data security posture and Copilot readiness.
- Assess oversharing (DSPM + SharePoint Advanced Management data access governance) before enabling Copilot for user groups.
- Enable auditing and retention policies for Copilot before deployment.
- Create separate DLP rules for Copilot prompt-SIT blocking and label exclusion — can't combine conditions in one rule, but can coexist in one policy.

## Exam traps
- **Trap** Secure Score vs MSEM → Secure Score = numeric baseline/benchmark; MSEM = contextual depth (attack paths, exposure graph, initiatives, critical assets).
- **Trap** "Achievable score" vs "Current license score" → license score = max with existing licenses; achievable = licenses + accepted risk.
- **Trap** Defender for Office 365 Plan 1 vs Plan 2 → Plan 1 = prevention (Safe Attachments/Links, Real-time detections); Plan 2 = investigation/automation (Threat Explorer, AIR, attack simulation).
- **Trap** Real-time detections vs Threat Explorer → Plan 1 vs Plan 2 replacement with richer investigation.
- **Trap** MDM vs MAM → MDM = enrolled devices, full control; MAM = app-level data protection, works without enrollment (BYOD), even with non-Microsoft MDM.
- **Trap** DKE vs Customer Key → DKE = Microsoft never holds a key, content invisible to all services (search, eDiscovery, Copilot); Customer Key = root key control, services still function.
- **Trap** SIT vs EDM vs trainable classifier → pattern matching vs hashed exact match (false-positive elimination) vs ML for content without patterns.
- **Trap** Client-side vs service-side auto-labeling → Office apps during editing vs content at rest in SharePoint/OneDrive/Exchange.
- **Trap** Sensitivity labels vs DLP → labels = persistent protection on individual items; DLP = organizational sharing/transfer rules across locations.
- **Trap** Copilot and encrypted labels → needs both VIEW and EXTRACT rights; without EXTRACT, Copilot can cite with a link but not return content.
- **Trap** DKE content and Copilot → fully excluded from Copilot processing.
- **Trap** Copilot DLP rule conditions → SIT-in-prompt and label-in-response cannot combine in one rule but can coexist in the same policy.
- **Trap** Unsanctioned AI/SaaS apps → blocked only on devices onboarded to Defender for Endpoint.
- **Trap** "Resolved through third party" → score reflects it, but Microsoft has no visibility into implementation completeness.
- **Trap** Security settings management scope → devices onboarded to Defender for Endpoint but NOT enrolled in Intune.
- **Trap** Copilot access model → permission-based (user's existing view permissions); semantic index enforces identity boundaries — fixing oversharing is the control, not Copilot itself.
- **Trap** Copilot audit vs eDiscovery → metadata in unified audit log; actual prompt/response content only via eDiscovery (stored in user mailbox).
- **Trap** App protection policy framework levels → Level 2 = sensitive/confidential data; Level 3 = high-risk users / material loss.
