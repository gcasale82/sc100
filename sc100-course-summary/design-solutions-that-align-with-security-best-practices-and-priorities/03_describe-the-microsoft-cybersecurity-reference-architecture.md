# Security Architecture Frameworks: MCRA, MCSB, and Zero Trust Adoption

## Key concepts

**Microsoft Security Adoption Framework (SAF)**
- Structured approach to end-to-end security modernization: strategy, governance, architecture, operations; grounded in Zero Trust; built for hybrid multicloud.
- Components: CISO Workshop (executive learnings), MCRA (technical blueprint), business guidance for modernization, common security antipatterns.
- SAF = strategy/process (roadmap); MCRA = target architecture (destination).

**Microsoft Cybersecurity Reference Architecture (MCRA)**
- Technical architectures for end-to-end security using Zero Trust across the "hybrid of everything" estate: legacy IT, multicloud, IoT, OT, AI.
- Provides: technical diagrams (Microsoft 365, Azure, AWS, GCP, non-Microsoft apps), capability descriptions with ScreenTips (presentation mode), best practice guidance.
- Diagram topics: capabilities, Zero Trust user access, SecOps/SOC, OT, multicloud/cross-platform, attack chain coverage, infrastructure and development security, security organizational functions.
- Use cases: target architecture template (most common), compare/assess existing capabilities (discover already-owned tech), learn the portfolio, identify integration points, build cybersecurity knowledge.

**AI security — two concerns**
- Securing AI systems: protect models, training data, AI apps from model theft, data poisoning, prompt injection.
- Using AI for security: enhance detection/operations (e.g., Microsoft Security Copilot).

**Microsoft Cloud Security Benchmark v2 (MCSB, preview; supersedes v1)**
- High-impact security recommendations for Azure, AWS, GCP; prescriptive best practices with configuration settings monitorable across clouds.
- Inputs: Cloud Adoption Framework (CAF), Azure Well-Architected Framework (WAF), Secure Future Initiative (SFI), AWS Well-Architected, CIS, NIST, PCI-DSS.
- Terminology hierarchy: **Security Domain** (high-level grouping, 12 domains) → **Security Control** (technology-agnostic requirement, e.g., DP-1) → **Security Subcontrol** (granular guidance) → **Baseline** (controls tailored to a scenario/framework; v2 baselines not yet available).
- 12 domains: Network (NS), Identity (IM), Privileged Access (PA), Data Protection (DP), Asset Management (AM), Logging/Threat Detection (LT), Incident Response (IR), Posture/Vulnerability (PV), Endpoint (ES), Backup/Recovery (BR), DevOps (DS), AI Security (AI).
- Each control includes: Azure Policy links, security principle, risk to mitigate, MITRE ATT&CK TTPs, implementation guidance, implementation example, criticality level, control mapping (CIS, NIST, PCI, ISO).
- Service baselines: Azure only; describe service behavior, available security features, recommended configurations.

**MCSB v2 AI controls (AI-1 → AI-7)**
- AI-1 approved models (centralized model registry, provenance); AI-2 multi-layered content filtering (input, processing, output); AI-3 safety meta-prompts (system instructions override user input → resist prompt injection); AI-4 least privilege for agent functions (sandboxing, short-lived scoped tokens); AI-5 human-in-the-loop for critical actions; AI-6 monitoring/detection (jailbreak, prompt injection, exfiltration via AI); AI-7 continuous AI red teaming (simulate prompt injection, jailbreaking, data poisoning).
- AI threat intelligence frameworks: MITRE ATLAS, OWASP Top 10 for LLM.

**Zero Trust**
- A strategy, not a product. Eliminates the assumption that anything inside the network is safe.
- Principles: **verify explicitly** (all data points: identity, location, device health, anomalies), **least privilege** (JIT/JEA, risk-based adaptive policies), **assume breach** (minimize blast radius, segment, end-to-end encryption, analytics).
- Seven pillars: identities, endpoints, applications, data, infrastructure, network, visibility/automation/orchestration. The 7th pillar collects signals from the other six for integrated detection and automated response. Pillars are designed simultaneously (e.g., Conditional Access merges user risk + device compliance + app sensitivity).

**Zero Trust adoption framework**
- Five lifecycle phases: Define strategy → Plan → Ready → Adopt → Govern and manage.
- Five business scenarios: rapidly modernize security posture; secure remote/hybrid work; identify and protect sensitive data; prevent/reduce business damage from breach; meet regulatory/compliance requirements.
- Start with **rapidly modernize security posture** — builds capacity (alignment, buy-in, risk assessment, repeatable process) that accelerates all other scenarios.
- Strategy alignment via two approaches: **risk-based** (top risks from tabletop exercises/ISO assessments) or **defensive** (survey estate, estimate business damage from data loss/breach/access loss/compliance failure).
- Security hygiene (Microsoft Digital Defense Report 2022): 98% of attacks stopped by MFA for all, least privilege, XDR, keeping systems updated, data classification/encryption.
- Privileged access early: separate admin accounts, PIM (JIT with approval), PAWs (isolated from email/browsing), emergency access accounts (hardware token, regularly tested).
- Adopt phase: stagger objectives in parallel workstreams (flywheel).
- Govern: Microsoft Security Exposure Management Zero Trust initiative tracks metrics per scenario; supplement with MTR, % compliant accounts/devices, privileged accounts meeting requirements.

**Threat categories (insider / external / supply chain)**
- Attack chain = typical sequence leading to damage; design layered defenses per category.
- Insider: legitimate access misused (leaks, IP theft, fraud). Controls: least privilege, UEBA, DLP, separation of duties.
- External: balance investment across identify, protect, detect, respond, recover. Controls: layered preventive + detective, XDR + SIEM, SOAR, IR plans, OT adaptation (safety first, passive detection, isolate unpatchable legacy).
- Supply chain: compromise of trusted vendors/software bypasses perimeter. Controls: code signatures, checksums, SBOM, CI/CD tamper monitoring, third-party risk assessment, time-limited vendor access, isolate external integrations (API gateways).
- Common threads: assume breach, continuous monitoring, rapid response.

## When to use what

| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Target security architecture template / gap analysis | MCRA | Diagrams cover full modern estate; identify gaps vs. current state |
| Security modernization strategy and roadmap | SAF | Provides strategy, governance, process; MCRA is its architecture component |
| Secure Azure + AWS + GCP with one framework | MCSB | Prescriptive controls monitorable across multiple cloud platforms |
| Compliance premapped to CIS/NIST/PCI | MCSB | Controls already mapped to industry benchmarks |
| Evaluate a service before onboarding to cloud catalog | MCSB / service baselines | Baselines describe behavior, features, recommended configurations |
| Track Zero Trust maturity per business scenario | Microsoft Security Exposure Management | Zero Trust initiative with metrics, affected assets, recommendations |
| Just-in-time administrative access | Privileged Identity Management (PIM) | Time-limited elevation with approval workflows |
| Sensitive administrative tasks | Privileged Access Workstation (PAW) | Isolated from email/web — highest-risk activities |
| Personal/BYOD devices | MAM + CASB session controls | App-level protection; limit downloads on unmanaged devices |
| Remote access replacing legacy VPN | ZTNA | Zero Trust network access instead of perimeter VPN |
| Ransomware-resilient backups | Soft delete + immutable storage | Protect and validate backup/recovery data |
| Multi-stage attack detection | XDR | Shares signals across endpoints, identity, cloud apps, email |
| Broad correlation across all log sources | SIEM | Centralized visibility; retain logs 90+ days with tamper protection |
| Automate containment (isolate machine, disable account) | SOAR | Reduces manual effort, accelerates response |
| Anomalous user behavior (off-hours, bulk downloads) | UEBA | Detects insider threat patterns |
| AI model governance | AI-1 + centralized model registry | Only formally verified, approved models deployed |
| Resist prompt injection | AI-3 safety meta-prompts | System instructions prioritized over user inputs |
| Critical AI actions on external systems | AI-5 human-in-the-loop | Human validation before high-risk execution |
| Find AI vulnerabilities proactively | AI-7 continuous AI red teaming | Simulate injection, jailbreak, poisoning before attackers do |
| Verify third-party software before deployment | SBOM, signatures, checksums (DS-2) | Supply chain integrity; bypass-proof perimeter |

## Design patterns and best practices

- Use the three frameworks in unison: **Zero Trust** = strategic mindset; **MCRA** = breadth (how domains interconnect); **MCSB** = operational controls with measurable outcomes.
- Domains reinforce each other: strong identity shrinks endpoint attack surface; network segmentation limits blast radius; data protection survives perimeter breach; detection closes the loop.
- Identity is the foundation of Zero Trust: centralize the identity provider as the policy engine; MFA for all, block legacy authentication, passwordless where possible.
- Conditional Access evaluates every request in real time from user role, device compliance, location, risk.
- Defense-in-depth for networks: segmentation, firewalls/WAF, DDoS protection, JIT management ports, TLS everywhere, private endpoints for PaaS, monitor DNS for C2.
- DevSecOps: embed SAST, dependency and secret scanning in CI/CD; quality gates before deployment; managed identities with least privilege; vaults for secrets.
- Data: discover → classify → label → protect; DLP across email, collaboration, storage, endpoints; row-level security and column encryption; TLS 1.2+.
- Posture: secure score/CSPM with assigned owners; policy-as-code embedded in IaC; periodic audits and threat modeling updates.
- Overlapping controls across insider/external/supply chain create defense in depth — the categories intersect (external attacker compromises supplier, moves laterally with insider credentials).
- OT: prioritize safety, passive network detection, isolate legacy systems.

## Exam traps

- **Trap** MCRA vs. MCSB → MCRA = architecture diagrams showing how capabilities fit together; MCSB = security controls and configuration recommendations to operationalize them.
- **Trap** SAF vs. MCRA → MCRA is a component *of* SAF; SAF supplies strategy and process.
- **Trap** Security control vs. baseline → control = technology-agnostic requirement; baseline = controls tailored to a specific service/scenario; service baselines exist for Azure only.
- **Trap** MCSB v1 vs. v2 → v2 (preview) supersedes v1; v2 baselines not yet available.
- **Trap** XDR vs. SIEM → XDR = high-fidelity alerts on covered assets; SIEM = broad correlation across all sources; neither alone is complete — integrate both.
- **Trap** EDR vs. XDR → EDR covers endpoints only; XDR correlates endpoints, identity, cloud apps, email.
- **Trap** Securing AI vs. using AI for security → protecting models/training data vs. enhancing detection (Security Copilot).
- **Trap** AI-2 vs. AI-3 → content filtering validates content at all stages; safety meta-prompts are system instructions that resist prompt injection.
- **Trap** PIM vs. PAW → PIM = just-in-time elevation; PAW = isolated workstation for sensitive tasks.
- **Trap** MDM vs. MAM → MDM for corporate devices; MAM for personal/BYOD.
- **Trap** ZTNA vs. VPN → ZTNA replaces legacy VPN for remote access.
- **Trap** Zero Trust is a strategy, not a product.
- **Trap** Seventh pillar → visibility/automation/orchestration collects signals from the other six pillars; it is not a standalone data source.
- **Trap** Risk-based vs. defensive strategy alignment → risk-based starts from identified top risks (tabletop/ISO); defensive surveys the estate and estimates business damage per area.
- **Trap** Adoption sequencing → start with "rapidly modernize security posture" scenario; objectives are staggered in parallel, not completed sequentially.
