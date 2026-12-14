# Translating Compliance Requirements into Security Controls

## Key concepts

**Shared responsibility model**
- Responsibilities shift by service model (IaaS/PaaS/SaaS), but you are always responsible for data, endpoints, identity management, and access controls.
- For each requirement (e.g., "encryption at rest"), determine what Microsoft provides by default vs. what you must configure.
- Microsoft Compliance site areas: Regulatory & industry compliance (GDPR, DORA, certifications); Service assurance (SOC reports, ISO certifications, pen test results, Risk Assessment Guide for Microsoft Cloud); Service-specific compliance (Azure, Dynamics 365, Purview).

**Cloud Adoption Framework Govern methodology (4-step cycle)**
1. Assess compliance risks — by geography, industry, data types; document control requirements, audit/reporting obligations, penalties.
2. Document governance policies — business risk + policy statement + technical guidance.
3. Enforce with technical controls — Azure Policy, management groups, Defender for Cloud, Purview.
4. Monitor and refine — compliance dashboard, alerts, policy updates as regulations change.

**Zero Trust → compliance mapping**

| Principle | Compliance application |
|---|---|
| Verify explicitly | Access control (ISO 27001 A.9.2), authentication (NIST 800-53 IA) |
| Least privilege | Segregation of duties (SOX), RBAC (PCI-DSS 7.1) |
| Assume breach | Incident detection (NIST 800-53 IR), logging, breach notification |

Pillars: Identity, Devices, Network, Applications, Data, Infrastructure.

**Control types**
- Preventive — Azure Policy deny effects: block before deployment.
- Detective — Defender for Cloud assessments: find existing gaps.
- Corrective — Policy remediation tasks: auto-fix noncompliant resources.

**AI compliance**
- AI-specific challenges: probabilistic outputs, training-data bias/privacy, opacity, continuous evolution.
- Regulations: EU AI Act (risk-based classification, transparency, conformity assessments for high-risk AI); ISO/IEC 42001:2023 (AI management system); NIST AI RMF 1.0 (US voluntary, lifecycle); ISO/IEC 23894:2023 (AI risk management processes).
- Compliance areas: data protection/privacy, transparency/explainability, human oversight/accountability, content safety/responsible use.
- Microsoft tools: Purview Compliance Manager (EU AI Act, ISO 42001, NIST AI RMF assessments); Defender for Cloud Apps (discover/assess AI apps by compliance risk); Azure AI Content Safety (guardrails); Purview (classify/protect AI training and inference data).
- Microsoft embeds the Responsible AI Standard; M365 Copilot is ISO/IEC 42001 certified; Transparency Notes published. You remain responsible for how you configure and use the services.

**Microsoft Purview portfolio**

| Area | Solutions |
|---|---|
| Data security | Information Protection, DLP, Insider Risk Management, Information Barriers, Privileged Access Management, Data Security Investigations |
| Data governance | Data Map, Unified Catalog |
| Data compliance | Compliance Manager, Audit, Communication Compliance, eDiscovery, Data Lifecycle Management, Records Management |

- Information Protection: sensitive information types (built-in/custom patterns); trainable classifiers (learn org-specific content from examples); sensitivity labels (encryption travels with document, access restrictions, visual markings, automatic application).
- DLP: conditions (SITs/labels/patterns), locations (Exchange, SharePoint, OneDrive, Teams, devices, non-Microsoft cloud apps, on-premises, Fabric/Power BI, M365 Copilot), actions (audit-only → block with override → full restriction); integrates with labels.
- Audit: Standard = 180-day retention, basic search/export; Premium = custom retention up to 10 years (add-on license), intelligent insights, higher API bandwidth.
- eDiscovery: legal holds, targeted search, export for regulatory review.
- Records Management: file plans, retention labels, disposition reviews.
- Insider Risk Management: M365 + third-party signals; policies for data theft, security violations, policy violations; thresholds balance detection sensitivity vs. investigation capacity.
- AI extensions: DSPM (preview) — visibility for AI apps/agents, discover sensitive data exposed to AI; labels protect data referenced by AI apps (users need VIEW + EXTRACT usage rights for AI to return encrypted content); DLP blocks sharing with unmanaged AI apps (endpoint + inline web traffic policies); IRM "Risky AI usage" template detects prompt injection and unauthorized access.
- Compliance Manager: orchestration layer; 360+ templates (PCI-DSS, HIPAA, CCPA, LGPD, EU AI Act, ISO 42001); maps controls to solutions, tracks improvement actions, generates audit evidence; integrates with Defender for Cloud for Azure/AWS/GCP.

**Azure Policy**
- Components: policy definitions (JSON rules), initiatives (grouped policies), assignments (scope), exemptions (time-limited, documented).
- Effects:
  - Preventive: Deny (blocks create/update), DenyAction (blocks lifecycle actions, e.g., delete).
  - Detective: Audit (activity log warning), AuditIfNotExists (audits missing related resource).
  - Corrective: Modify (adds/updates/removes properties), DeployIfNotExists (deploys missing related resource), Append (adds properties at creation/update).
  - Operational: Disabled (phased rollout testing), Manual (attestation-based).
- Evaluation order: disabled → append/modify → deny → audit → manual → auditIfNotExists → denyAction.
- Overlapping policies at multiple scopes = cumulative most restrictive.
- Built-in initiatives: MCSB maps to CIS Controls, NIST SP 800-53, PCI-DSS, ISO 27001, NIST CSF v2.0, NIS2, DORA.
- Timing: new assignment applies ~5 min; resource changes reflected ~15 min; full evaluation cycle every 24 h; on-demand via REST/CLI/PowerShell.
- Compliance states: Compliant, Non-compliant, Exempt, Conflicting, Error, Unknown (manual effect, attestation required), Protected (denyAction).
- Remediation tasks: only DeployIfNotExists and Modify; use managed identities; test in nonproduction first.
- AI workload governance: private endpoints for Azure AI Services, disable local auth in favor of Entra ID, customer-managed keys, SKU restrictions; EU AI Act initiative.
- Azure Arc extends Policy to resources outside Azure.

**Defender for Cloud**
- Capabilities: regulatory compliance dashboard, security recommendations, secure score, continuous export, workflow automation.
- MCSB auto-assigned as default initiative; domains include Network Security, Identity Management, Data Protection; MCSB v2 (preview) adds AI Security domain.
- Assessment types: automated (~every 12 h), manual (attestations/procedures), shared responsibility (Azure only).
- Multicloud: native connectors onboard AWS accounts and GCP projects; assign the same standards for unified reporting.
- Integrations: compliance data flows into Purview Compliance Manager (infrastructure + data + M365 application compliance); continuous export to Log Analytics (history, custom reports) or Event Hubs (SIEM).
- Evidence: PDF compliance reports (point-in-time, organized by control, pass/fail/manual attestation); historical posture in Log Analytics.
- Workflow automation via Logic Apps: ITSM tickets, Automation runbooks, owner notifications; triggers on status changes, new noncompliant resources, score drops.

## When to use what

| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Translate regulations into enforceable policies | CAF Govern methodology | Structured assess → document → enforce → monitor cycle |
| Block noncompliant configs before deployment | Azure Policy Deny / DenyAction | Preventive control for immediate-risk requirements |
| Visibility into existing compliance gaps | Defender for Cloud / Audit effect | Detective control; flexibility with oversight |
| Auto-fix noncompliant existing resources | Remediation tasks (DeployIfNotExists, Modify) | Corrective control; consistent configuration at scale |
| Classify and protect sensitive data | Purview Information Protection | SITs, trainable classifiers, labels with traveling encryption |
| Prevent unauthorized data sharing | Purview DLP | Monitors M365, endpoints, cloud apps; label-integrated |
| Audit trails of user/admin activity | Purview Audit (Standard/Premium) | 180 days vs. up to 10 years retention |
| Legal holds / regulatory investigations | Purview eDiscovery | Preserve, collect, export content |
| Recordkeeping and disposition | Purview Records Management | File plans, retention labels, disposition reviews |
| Insider threat detection | Purview Insider Risk Management | Cross-signal risky activity policies |
| Govern AI app usage and data exposure to AI | Purview DSPM (preview); Defender for Cloud Apps | Visibility and risk management for AI apps/agents |
| Guardrails against harmful AI content | Azure AI Content Safety | Detects and filters harmful content |
| Central compliance tracking and evidence | Purview Compliance Manager | 360+ templates, improvement actions, multicloud via Defender for Cloud |
| Continuous infrastructure compliance assessment | Defender for Cloud regulatory compliance dashboard | MCSB default; automated assessments ~12 h |
| Multicloud compliance (AWS/GCP) | Defender for Cloud connectors | Unified dashboard across providers |
| Hybrid/on-premises policy governance | Azure Arc + Azure Policy | Consistent governance outside Azure |
| Controls that cannot be auto-evaluated | Policy Manual effect | Attestation-based compliance state |
| Phased policy rollout | Audit mode first, then Deny; Disabled effect for testing | Assess impact before enforcement |
| Policy reuse across scopes | Management groups + parameters + initiatives | Inheritance and consistent enforcement |

## Design patterns and best practices
- Minimum viable governance baseline: assign regulatory initiatives (MCSB, PCI-DSS, ISO 27001) → build management group hierarchy → foundational policies (tagging, allowed regions, encryption, network security) → dashboards and alerts.
- Assign broad policies at root/platform management groups; workload-specific at landing zone/application levels; exclusions sparingly with documented justification.
- Policy as Code: custom definitions in source control, deployed via CI/CD.
- Exception process: documented business justification, compensating controls, expiration dates, tracked and audited.
- Evidence collection: diagnostic logging on all resources, retention per regulation, Defender for Cloud exports, audit trails of access/config changes; generate and archive PDF compliance reports before audit periods.
- Purview integration: labels drive DLP; classification enables records management; automate classification and enforcement.
- AI governance: align with existing governance/risk frameworks (no separate track); build compliance in from project start; design for regulatory evolution; document design, training data, testing, and operations.
- Track secure score and compliance percentage trends to demonstrate continuous improvement.

## Exam traps
- **Audit vs. Deny effect** → Audit = detective (warning event, no blocking); Deny = preventive (blocks deployment). Deny only where noncompliance creates immediate risk.
- **AuditIfNotExists vs. DeployIfNotExists** → AuditIfNotExists only reports a missing related resource; DeployIfNotExists deploys it (corrective).
- **Deny vs. DenyAction** → Deny blocks creation/update; DenyAction blocks lifecycle actions (e.g., delete) on existing resources (state = Protected).
- **Modify vs. Append** → Modify adds/updates/removes properties and supports remediation tasks; Append only adds properties at creation/update — no remediation of existing resources.
- **Manual vs. Disabled effect** → Manual = attestation required (state Unknown); Disabled = evaluation turned off for phased rollout testing.
- **Exempt vs. Unknown state** → Exempt = excluded via policy exemption; Unknown = manual effect awaiting attestation.
- **Audit (Standard) vs. Audit (Premium)** → Standard = 180-day retention, basic search/export; Premium = custom retention up to 10 years (add-on license), intelligent insights, higher API bandwidth.
- **SITs vs. trainable classifiers** → SITs = pattern-based detection; trainable classifiers = learn organization-specific content from examples.
- **Defender for Cloud vs. Defender for Cloud Apps** → Defender for Cloud = infrastructure compliance assessment (MCSB, dashboards); Defender for Cloud Apps = discover/assess/manage AI and cloud apps by compliance risk.
- **Compliance Manager vs. Defender for Cloud dashboard** → Compliance Manager = orchestration layer aggregating infrastructure + data + M365 application compliance; Defender for Cloud = the infrastructure compliance data source feeding it.
- **EU AI Act vs. ISO/IEC 42001 vs. NIST AI RMF vs. ISO/IEC 23894** → EU AI Act = binding EU regulation (risk-based classification, conformity assessments); ISO 42001 = voluntary AI management system standard; NIST AI RMF = voluntary US lifecycle risk framework; ISO 23894 = AI risk management process guidance.
- **Shared responsibility assessments** → compatible with Azure only.
- **MCSB** → auto-assigned by default in Defender for Cloud; MCSB v2 (preview) adds the AI Security domain.
- **Assessment timing** → Defender for Cloud automated assessments ~every 12 h; Azure Policy full evaluation cycle every 24 h; new assignments apply ~5 min; resource changes ~15 min.
- **Overlapping policies** → cumulative most restrictive; two deny policies at different scopes both block.
- **AI + sensitivity labels** → AI apps return encrypted content only if the user holds VIEW and EXTRACT usage rights.
