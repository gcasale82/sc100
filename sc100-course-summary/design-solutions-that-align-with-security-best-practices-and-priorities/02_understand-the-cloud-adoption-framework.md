# Security Strategy and Frameworks (CAF, Landing Zones, WAF, DevSecOps, AI)

## Key concepts

**Microsoft Cloud Adoption Framework (CAF)**
- Full lifecycle framework: best practices, documentation, tools for cloud adoption.
- Methodologies:
  - Foundational (sequential): **Strategy** (business goals/ROI) → **Plan** (stakeholder-aligned plan) → **Ready** (enterprise-ready environments) → **Adopt** (production workloads).
  - Operational (parallel, continuous): **Govern** (control, compliance, cost), **Secure** (protect workloads), **Manage** (operational excellence).
- Scenarios: AI adoption, AI agent adoption (org-wide data architecture for agents at scale).

**CAF Secure methodology**
- Not a standalone phase — an **overlay** across all CAF phases (security in parallel with each).
- Core principles: **CIA Triad** + **Zero Trust**.
  - Confidentiality: encryption, identity controls, access policies, segmentation, classification.
  - Integrity: hashing, signing, immutable storage, version control, secure update supply chains.
  - Availability: redundancy, fault isolation, autoscaling, backup, DR.
- Zero Trust: **Verify explicitly / Least privilege (JIT/JEA) / Assume breach**.
- Four key strategy areas: security posture modernization, incident preparedness and response, CIA Triad strategies, security posture sustainment.
- Security roles: cloud service provider (shared responsibility), infra/platform teams, security architecture & engineering, SecOps/SOC, GRC, security education.

**Azure landing zones**
- Standardized, Microsoft-recommended environment architecture (not a service you deploy) — a concept (blueprint) + a deployment (management groups, policies, networking via IaC).
- **8 design areas**: billing/Entra tenant, identity & access, resource organization, network topology & connectivity, security, management, governance, platform automation & DevOps.
- **Platform landing zone** (deployed once; shared services: management groups, central security/governance, hub networking, logging) vs. **application landing zones** (deployed many times, usually subscriptions; inherit guardrails).
- Reference architecture deploys: Defender for Cloud, Microsoft Sentinel, Azure DDoS Network Protection (optional), Azure Firewall, WAF, Entra PIM; default policies (HTTPS storage, SQL audit/encryption, no IP forwarding, no inbound RDP, NSG on subnets).
- Security applied at **management group level** → new subscriptions inherit protections automatically.

**Microsoft cloud security benchmark (MCSB)**
- High-impact, vendor-agnostic security controls for most Azure services; **12 security domains**; controls include security principle, risk mitigated, MITRE ATT&CK mapping, industry-standard mapping.
- Bridges frameworks: CAF Govern (policy foundation), landing zones (policy initiative enabled by default with CSPM), WAF (service security baselines).

**Well-Architected Framework (WAF)**
- Focus: **workload excellence** (CAF = journey; landing zones = foundation; WAF = workloads).
- Five pillars: Reliability, Security, Cost Optimization, Operational Excellence, Performance Efficiency — security decisions must balance tradeoffs across pillars.
- Layers: pillars → workload guidance (incl. AI) → service guides.
- Tools: **Azure Well-Architected Review** (self-assessment; dedicated AI workload assessment), **Azure Advisor** (resource-level recommendations by pillar).
- Security pillar: 5 design principles — plan security readiness, protect confidentiality, protect integrity, protect availability, sustain/evolve posture. Guidance layers: security foundation → protect assets → validate/improve.
- Security design review checklist **SE:01–SE:12** (baseline, supply chain, data classification, segmentation, IAM, network isolation, encryption, hardening, secrets, monitoring, security testing, incident response).

**Shared responsibility**
- Moving IaaS → PaaS → SaaS shifts more responsibility to provider; organization **always retains**: data classification/protection, identity & access management, application-level security, regulatory compliance.
- AI shared responsibility model: SaaS AI (e.g., M365 Copilot) — Microsoft manages model/infra/platform safety; PaaS (Azure OpenAI) — customer adds model selection, prompt engineering, app-level safety; custom models — customer owns full AI stack. Customer always owns data governance, access management, compliance, output review.

**Security strategy evaluation and design**
- Gap analysis across three scopes: **Strategy (CAF Secure)**, **Platform (MCSB + CSPM)**, **Workload (WAF checklist + Well-Architected Review)**.
- Automated assessment: CSPM (**secure score** weighted by risk; **regulatory compliance** vs. NIST SP 800-53, PCI-DSS v4, CIS, ISO 27001, HITRUST, CMMC), Well-Architected Review, resource-level recommendations.
- Prioritization: risk level, blast radius (platform gaps first), compliance obligations, quick wins.
- Strategy phases: Foundation → Compliance → Workload → Optimization; review cadences (quarterly, post-incident, pre-major-change).
- New strategy needed when: no documented strategy, on-prem-only strategy, major transformation, regulatory change.
- Strategy components (CAF Secure): posture modernization, incident preparedness, confidentiality, integrity, availability, sustainment; plus governance (policy-as-code, compliance mapping, exception management, secure dev lifecycle) and AI workload security.
- Organizational readiness: evolve mindset (perimeter → identity-centric, assume breach), align teams/roles, executive sponsorship.

**Solution recommendation areas** (capability → Microsoft example)
- Identity & access: Entra ID, Conditional Access, PIM, workload identity federation.
- Network: VNet + NSGs, Azure Firewall, Private Link, WAF, DDoS Protection.
- Data protection: Microsoft Purview (classification/labeling/DLP), Key Vault (HSM), Azure Backup immutable vaults.
- Monitoring/threat detection: Microsoft Sentinel (SIEM/UEBA/SOAR), Defender XDR.
- CSPM: Defender for Cloud (secure score, compliance, attack path analysis), Defender Vulnerability Management.
- Governance: Azure Policy, management groups, Azure Resource Graph.
- App security: GitHub Advanced Security (CodeQL SAST, Dependabot SCA, secret scanning), Key Vault, Defender for Containers.
- AI security: Azure AI Content Safety, PyRIT red teaming.

**DevSecOps**
- CAF innovation security four-stage model: **secure the design** (threat modeling, IDE plugins, precommit hooks, peer review) → **secure the code** (repo vulnerability scanning) → **secure the pipeline** (build/release automation) → **secure operations** (infra scanning, pen testing).
- Shift-left: threat modeling during planning, automated scanning in CI, fixes during development, security as continuous feedback.
- Pipeline controls (MCSB): SAST, DAST, supply chain security (dependency scanning, SBOM), IaC security (colocate IaC with code, CSPM template scanning, deny settings).
- Platform hardening: RBAC via centralized identity, branch permissions, code reviews, **workload identity federation (never user accounts)**, secrets in dedicated management, IaC-based subscription vending.
- Sustainment: vulnerabilities into dev backlogs, MITRE ATT&CK for threat models, metrics (MTTD, secure score trends), changes only via IaC.

**Secure AI adoption**
- AI-specific risks: prompt injection, data leakage, model inversion, jailbreaking, training data poisoning, model theft.
- Risk frameworks: **MITRE ATLAS** (adversary tactics for AI), **OWASP Generative AI risks**, **NIST AI RMF** (Govern/Map/Measure/Manage).
- Protections: AI asset inventory, managed identities, VNet isolation, secure API/MCP endpoints, protect training data and model weights, access controls on inference endpoints, monitor exfiltration.
- Detection: prompt injection/jailbreak patterns, anomalous query patterns, model behavior changes; integrate AI alerts into SIEM and IR playbooks.
- Responsible AI principles: fairness, reliability & safety, privacy & security, inclusiveness, transparency, accountability.

## When to use what

| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Align cloud adoption to business goals | CAF Strategy/Plan methodologies | Measurable business goals and ROI |
| Secure, governed, scalable environment foundation | Azure landing zone | Subscriptions inherit controls from day one |
| Enforce security at scale across subscriptions | Azure Policy at management group level | Deny/audit/auto-remediate; automatic inheritance |
| Baseline security controls for Azure services | Microsoft cloud security benchmark (MCSB) | Prescriptive, vendor-agnostic control catalog; default CSPM initiative |
| Continuous posture scoring and compliance dashboards | Microsoft Defender for Cloud (CSPM) | Secure score, regulatory compliance, attack path analysis |
| Centralized SIEM/SOAR/UEBA | Microsoft Sentinel | Log aggregation, correlation, automated playbooks |
| Endpoint/identity/email threat detection with automated response | Microsoft Defender XDR | XDR coverage beyond cloud workloads |
| JIT privileged elevation and access reviews | Microsoft Entra PIM | Least privilege, approval workflows, audit history |
| Secrets-free automated pipeline deployments | Workload identity federation | Eliminates stored credentials |
| Data classification, labeling, DLP | Microsoft Purview | Classification drives downstream protection |
| Key management with HSM backing | Azure Key Vault | Centralized, audited key lifecycle |
| Ransomware-resistant backups | Azure Backup with immutable vaults | Immutable recovery points |
| SAST/SCA/secret scanning in pipelines | GitHub Advanced Security (CodeQL, Dependabot) | Shift-left, CI/CD integration |
| Private connectivity to PaaS | Azure Private Link | Eliminates public internet exposure |
| Workload-level self-assessment | Azure Well-Architected Review (+ AI workload assessment) | Maps to SE:01–SE:12 checklist |
| Resource-level configuration recommendations | Azure Advisor | Recommendations categorized by pillar |
| AI input/output filtering | Azure AI Content Safety | Prompt injection and data leakage defense |
| AI red teaming | PyRIT | Adversarial simulation of AI attacks |
| AI adversary technique knowledge base | MITRE ATLAS | AI-specific counterpart to ATT&CK |
| Structured AI risk management | NIST AI RMF | Govern/Map/Measure/Manage functions |

## Design patterns and best practices

- Design security **with** the landing zone (inherit management group policies), not layered on afterward.
- Policy strategy: **deny** prevents insecure deployments; **audit** gives visibility without blocking; **deploy-if-not-exists** auto-remediates drift.
- Brownfield: roll out policies in **audit mode first**, phase remediation by risk; greenfield: embed controls and IaC guardrails before workloads.
- Long-term log retention: export platform activity logs to centralized Log Analytics; archive beyond two years to **immutable storage** (note: Entra ID P1/P2 reports retain only 30 days).
- Explicitly document platform vs. workload security boundaries (identity, network, monitoring scope, policy flexibility, IR handoffs) — ambiguity creates gaps.
- Phase solution roadmap: Foundation (identity, network, CSPM, SIEM, policy) → Workload protection → Advanced capabilities (attack path analysis, AI security, SOAR).
- Map gaps to correct scope: strategy gaps → CAF Secure; platform gaps → landing zone controls; workload gaps → WAF SE checklist patterns.
- Enforce Zero Trust across six pillars: identities, devices, applications, data, infrastructure, networks.
- Exceptions need governance: risk acceptance criteria, approval authority, time-bound expiration, compensating controls.
- Feed incident retrospectives and vulnerability trends into policy updates and backlog refinement (sustainment feedback loops).

## Exam traps

- **Trap: "Deploy Azure landing zone" as a service** → it's an architecture/concept; you deploy an environment (management groups, policies, networking) following the blueprint.
- **Trap: CAF Secure as a sequential phase** → it's an overlay applied in parallel across all CAF phases.
- **Trap: CAF vs. WAF scope** → CAF = organization's adoption journey/governance; WAF = individual workload quality; landing zones = platform foundation.
- **Trap: Secure score vs. regulatory compliance dashboard** → secure score = risk-weighted open recommendations; regulatory compliance = mapping to standards (PCI-DSS, ISO 27001, etc.).
- **Trap: Well-Architected Review vs. Azure Advisor** → Review = architecture self-assessment; Advisor = recommendations on deployed resource configurations.
- **Trap: MITRE ATT&CK vs. MITRE ATLAS** → ATT&CK = traditional attacks; ATLAS = attacks targeting AI systems.
- **Trap: PaaS AI (Azure OpenAI) responsibility** → customer owns model selection, prompt engineering, app-level safety controls — not just Microsoft.
- **Trap: Zero Trust as a product** → it's a set of principles (verify explicitly, least privilege, assume breach) applied across pillars.
- **Trap: Platform vs. workload gap fix** → apply workload-level fixes only to workload gaps; platform gaps need landing zone controls (check blast radius).
- **Trap: Pipeline authentication** → use workload identity federation / service identities, never user accounts.
- **Trap: Entra ID report retention** → 30 days for P1/P2 reports; long-term retention requires exporting to Log Analytics/immutable storage.
- **Trap: Availability in security strategy** → WAF covers availability mainly via Reliability pillar, but security strategy must explicitly address DoS, ransomware, destructive attacks.
