# Security Best Practices, Zero Trust, and Microsoft Frameworks

## Key concepts
- **Best practices**: proven approaches; forms = exact instructions, high-level principles, reference-architecture guidelines. Embedded in MCRA, MCSB, CAF, WAF.
- **Antipattern**: common mistake with negative outcomes; opposite of best practice.
- **Zero Trust**: a security *strategy*, not a product. Assumes breach; verifies every request as if from an uncontrolled network. "Never trust, always verify." End-to-end philosophy across the whole organization.
- **Three Zero Trust principles**:
  - *Verify explicitly*: authenticate/authorize on all data points (identity, location, device health, service/workload, data classification, anomalies).
  - *Least privilege access*: JIT/JEA, risk-based adaptive policies; limits blast radius.
  - *Assume breach*: minimize blast radius, segment, end-to-end encryption, analytics for visibility/detection.
- **Six technology pillars** (each = source of signal + control plane + resource to defend):
  | Pillar | Focus |
  |---|---|
  | Identities | Control plane; strong authentication, compliant/typical access |
  | Endpoints | Device health/compliance across IoT, BYOD, partner, cloud/on-prem |
  | Data | Classify, label, encrypt; protect even outside controlled environments |
  | Applications | Discover shadow IT, in-app permissions, real-time access gating |
  | Infrastructure | Version/config assessment, JIT access, telemetry to block risky behavior |
  | Network | Segmentation, threat protection, end-to-end encryption, prevent lateral movement |
  - **7th pillar**: visibility, automation, orchestration — integrates signals/alerts from all pillars.
- **CAF**: 7 methodologies — Strategy, Plan, Ready, Adopt (foundational, sequential) + Govern, Secure, Manage (operational).
- **WAF**: 5 pillars — Reliability, Security, Cost Optimization, Operational Excellence, Performance Efficiency.
- **MCRA**: part of the Security Adoption Framework (SAF); covers "hybrid of everything" (legacy IT, multicloud, IoT, OT, AI); includes antipatterns, diagrams, Zero Trust standards/role mapping.
- **MCSBv2**: 12 security domains — NS, IM, PA, DP, AM, LT, IR, PV, ES, BR, DS, **AI (new in v2)**. Numbered controls/subcontrols (e.g., NS-1, NS-1.1) with security principle, risk analysis, MITRE ATT&CK mapping. Maps to NIST, PCI-DSS v4, CIS Controls v8.1; 420+ Azure Policy built-ins; monitored via Defender for Cloud regulatory compliance dashboard. Built on CAF, WAF, CIS Controls, NIST SP 800-53, PCI-DSS, ISO 27001.
- **Zero Trust adoption framework**: adapts CAF lifecycle to Zero Trust across the entire digital estate; requires C-suite buy-in (security = shared business responsibility).
  - 5 phases: Define strategy → Plan → Ready → Adopt → Govern and manage.
  - Business scenarios: Rapidly modernize security posture (starting point — builds capacity/hygiene for all others), Secure remote and hybrid work, Identify and protect sensitive business data, Prevent or reduce business damage from a breach, Meet regulatory and compliance requirements.
  - Each objective = independent technical project through the lifecycle; staggered in parallel.

## When to use what
| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Adopt the cloud securely across the organization | CAF | Organizational-level lifecycle guidance |
| Improve quality of one workload | WAF | Workload-level design across 5 pillars |
| Starting template / reference for security architecture | MCRA | Reference diagrams, end-to-end Zero Trust architecture |
| Specific controls + compliance mapping | MCSB | Prescriptive controls, domains, regulatory mapping, Azure Policy |
| Phased business-driven Zero Trust transformation | Zero Trust adoption framework | Strategy-level lifecycle with business scenarios |
| Portfolio-level improvement via centralized controls | CAF (not WAF) | WAF is per-workload only |
| Monitor control compliance | Defender for Cloud regulatory compliance dashboard | MCSB compliance monitoring |

## Design patterns and best practices
- Follow best practices unless there's a specific reason not to; they're proven.
- Adapt to your context, but don't over-customize to the point of losing original value (e.g., granting MFA/passwordless exceptions to highest-impact accounts undermines the practice).
- Architect's role: embed best practices into architecture/policy; advise leaders (processes, culture), technical teams (implementation, enabling capabilities), and other owners (enterprise/IT architects, app owners, developers).
- Treat all frameworks as one system: ZT adoption framework + CAF = strategy/lifecycle; MCRA = reference architecture; WAF = workload design; MCSB = controls and compliance monitoring.

## Exam traps
- **"Zero Trust product to purchase"** → it's a strategy/philosophy, not a product or service.
- **CAF vs WAF** → CAF = organization/cloud adoption journey; WAF = individual workload quality.
- **MCRA vs MCSB** → MCRA = architecture diagrams/templates; MCSB = prescriptive controls mapped to compliance standards.
- **Six vs seven Zero Trust pillars** → six technology pillars; visibility/automation/orchestration is the seventh, tying them together.
- **MCSB domains** → AI Security is the new domain in v2 (12 total).
- **Broken accountability antipattern** → holding *security teams* accountable for patch outcomes; correct model shares accountability so other teams don't deprioritize maintenance.
- **"Wait for patch perfection"** → antipattern; correct practice is patching regularly + building resilience.
- **Patching scope** → not just OS/servers/workstations; also containers, applications, firmware, IoT/OT.
- **Over-customization** → unique patch criteria or MFA exceptions for top accounts = antipattern, even if framed as adaptation.
- **ZT adoption framework phases vs CAF methodologies** → 5 phases (Define strategy, Plan, Ready, Adopt, Govern and manage) vs CAF's 7 methodologies.
- **First Zero Trust business scenario** → Rapidly modernize security posture; it builds the capacity all other scenarios depend on.
