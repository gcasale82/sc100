#Sec design pattern1
# SC-100 — Logic & Pattern Notes (built from sc100-2, sc100-practise1, sc100-review-1)

## 0. How these notes are organised
1. Governance, Policy, Compliance (Azure Policy, landing zones, Compliance Manager, Purview governance)
2. Defender for Cloud & Posture (CSPM plans, server plans, secure score, workflow automation, multicloud)
3. Identity (Entra ID, hybrid, lockout, ID Protection, workload identities, external identities)
4. Conditional Access & Authentication Context (incl. SharePoint site scoping, CAE, device filters)
5. Zero Trust Network Access & SSE (Global Secure Access, Private Access, Internet Access, tenant restrictions)
6. Privileged Access, PAW, RaMP/MCRA security levels
7. Data Protection & Encryption (Key Vault, CMK/CPK, TDE, Always Encrypted, encryption scopes, storage hardening)
8. Microsoft 365 / Purview (labels, DLP, AI prompts, Information Barriers, Insider risk, Priva)
9. Defender for Cloud Apps (session vs access policies) & Defender for Office 365
10. Network & Hybrid connectivity (ExpressRoute, Hybrid Connections, Bastion, peering, VNet Manager)
11. SecOps (Sentinel vs Defender XDR, connectors, analytics vs automation vs playbooks, MITRE, multi-tenant)
12. Backup, Ransomware & Resilience (MUA/Resource Guard, soft delete, PIN, immutability, lifecycle)
13. Applications, DevOps, Containers, AI security (SAST/DAST, GHAS, Dependabot, Flux, AKS patching, WAF, APIM)
14. VERIFICATION LOG (corrections, ambiguities, 2026 updates)

## 1. Exam blueprint (verify before booking)
SC-100 skills measured **as of 21 Oct 2026**; English version updates **19 Jan 2027**:
1. Design solutions aligning with security best practices and priorities — 20–25%
2. Design security operations, identity, and compliance capabilities — 25–30%
3. Design security solutions for infrastructure — 25–30%
4. Design security solutions for applications and data — 20–25%
New/emphasised items in the current guide: **AI security (MCSB-aligned AI solutions, data used in AI workloads, secure AI adoption), agent identities (Entra Agent ID), Entra Internet Access / Private Access evaluation, MCSB, RaMP-style prioritisation, Defender EASM, Security Exposure Management**.
Source: https://learn.microsoft.com/credentials/certifications/resources/study-guides/sc-100

## 2. The five "frames" examiners reuse
| Frame | What it gives you | Where it appears |
|---|---|---|
| Zero Trust (Verify explicitly / Least privilege / Assume breach) | Answers to "which control fits ZT" | CA, PIM, JIT, segmentation, DLP, CAE |
| MCRA | Security **levels** (Enterprise / Specialized / Privileged), attack paths, SSE | "which security level for this role" |
| MCSB (v2) | Control families (NS, IM, PA, DP, AM, LT, IR, PV, ES, AI) | "which benchmark/control covers X" |
| CAF (Strategy→Plan→Ready→Adopt→Govern) | Landing zones, subscription democratisation, DevSecOps | "which methodology/landing zone" |
| WAF (Security pillar) | "Monitor system security, plan incident response" etc. | SIEM/Sentinel design questions |
| RaMP | Order of work: **user access & productivity → modern security operations → data, compliance & governance**; 2026 AI-enabled RaMP adds 10 steps (collaborate → recover → respond → prevent) | "which initiative first" |

## 3. Answer-selection heuristics (the real "logic")
1. **"Minimize administrative effort"** → choose the *managed, integrated* option: built-in connector, plan-level integration (e.g. Defender for Servers → Defender for Endpoint), single pane (Defender portal), policy initiative instead of per-resource config.
2. **"Minimize cost"** → PaaS/SaaS > IaaS; free/Foundational tier > paid; one shared service (one Bastion, one Firewall) with peering; consumption/serverless; avoid Premium v2/Premium unless a named feature requires it (zone redundancy, VNet injection, cross-geo).
3. **"Maximize security / prevent bypass"** → raise the *authority layer*: security admin rules > NSG; policy Deny > audit; dedicated connector group/subscription/tenant > shared default; CMK/CPK > Microsoft-managed; separate admin account/device > same account.
4. **"Must not be able to view data"** → **encryption where the actor lacks the key** (Always Encrypted, customer-provided keys, CMK in a vault they can't read). Masking (DDM) is *not* a security boundary for db_owner/sysadmin.
5. **"Only during X / time-limited"** → SAS start/expiry, PIM/JIT, access package with expiration, immutability/retention windows.
6. **"No inbound ports / no VPN / over the internet"** → outbound-only agents: Hybrid Connections, Private Access connectors, Azure Arc, AMA, Defender sensors.
7. **"Third-party cloud / on-premises"** → Azure Arc (+ Defender for Cloud multicloud connectors, AWS CloudTrail, GCP).
8. **"Identity-based authentication where possible"** → Entra ID RBAC / managed identity / user-delegation SAS over account keys; Entra Kerberos / Entra DS over storage keys for SMB.
9. **"Cross-tenant / partner / subsidiaries"** → B2B collaboration (guests) vs B2B direct connect (Teams shared channels, no guest) vs cross-tenant access policy (trust settings) vs Azure Lighthouse (subscriptions) vs GDAP (CSP).
10. **"Data residency"** → region-bound resources: Sentinel workspace per region; Key Vault per geography; Defender for Cloud regional workspaces.
# 1. Governance, Azure Policy, Compliance

## Pattern A — "Enforce organisational standards / restrict regions / prevent non-compliant config"
**Answer: Azure Policy (assignment of a definition or initiative).**
- *Preventive* = effect **Deny** (evaluated at create/update → "ensure an evaluation occurs during creation or when a resource is updated").
- *Detective* = **Audit**; *remediation* = **DeployIfNotExists / Modify** + remediation task.
- Scope can be management group / subscription / RG; **exclusions and exemptions** live on the **assignment**, not the definition.
- "Only West Europe or North Europe" → built-in **Allowed locations** policy.
- "Defender for Cloud says storage firewall/VNet/private link/public access should be restricted" → remediate/automate via **Azure Policy** (Defender for Cloud recommendations *are* Azure Policy assessments).
- Traps: Azure Policy does **not** replace RBAC (permissions) and does **not** do network filtering; it cannot delete/modify data-plane objects (e.g. NSG rules content) unless a Modify/DINE effect is designed.

## Pattern B — "New Azure resources must follow a prescriptive architecture / MCSB PV-1 / isolate platform vs app"
**Answer: Azure landing zones (platform landing zone + application landing zones).**
- Platform LZ = central team owns identity, networking, management, security subscriptions.
- Application LZ = one or more subscriptions per app/workload, delegated to the workload team.
- Landing zone = the *implementation* of CAF Ready + MCSB controls; Azure Machine Configuration only audits inside machines; JIT provisioning is an access concept.

## Pattern C — "Assess compliance against ISO 27001 / CIS / NIST / HIPAA; dashboard; manual + automated assessments"
**Answer: Microsoft Defender for Cloud – Regulatory compliance dashboard** (standards are Azure Policy initiatives; manual controls are attested in the dashboard).
- "Automatically remediate compliance assessments" → **workflow automation** (Logic Apps trigger: *regulatory compliance assessment created/triggered*).
- "Exclude a test RG from assessment" → **edit the Azure Policy assignment** (scope/exclusion) for the standard initiative.
- "Track progress on ISO 27001 improvement actions" (Microsoft 365 side) → **Microsoft Purview Compliance Manager**.

## Pattern D — "Multicloud (Azure + AWS + GCP): evaluate data security & compliance, auto-monitor, recommended improvement actions"
**Answer: Microsoft Defender for Cloud (integrated with Purview Compliance Manager).**
- Mechanism: Defender for Cloud does the resource-level testing (Azure/AWS/GCP) and surfaces signals in Compliance Manager improvement actions; Compliance Manager gives cloud-specific implementation guidance. **Compliance Manager alone cannot test AWS/GCP resources.**
- Traps: "Defender CSPM plan" is about posture (attack paths, cloud security explorer, CIEM, DSPM); compliance *standards* need at least one paid plan on the subscription where the multicloud connector lives.

## Pattern E — "Discover/classify data across the estate" vs "prioritise alerts on sensitive data"
- Connect/scan/classify Azure data sources → **Microsoft Purview Data Map** (scans, classifications, sensitivity labels on assets).
- Triage Defender for Cloud alerts/recommendations by sensitivity → **Defender for Cloud** (uses Purview classifications & labels to prioritise).
- 2026 note: classic Purview data-governance features are in maintenance/retiring into Fabric (new governance accounts blocked, maintenance through 12 Nov 2027); **Purview data security/compliance capabilities (incl. Data Map scanning, DLP, DSPM) are NOT retiring**. Data Map still answers "connect Azure sources and scan/classify".

## Pattern F — "Find and manage personal data when a user makes a request"
**Answer: Microsoft Priva Subject Rights Requests** (automation, workflows, insights for DSARs).

## Pattern G — "Centralise cross-tenant subscriptions / SOC without maintaining guest accounts / data residency"
- **Azure Lighthouse** = delegated subscription onboarding (cross-tenant ARM management, Sentinel cross-workspace).
- **Sentinel workspace segmentation** = by **region + Entra tenant** (workspaces are region-bound; data residency and tenant boundary).
- Traps: B2B and B2C are identity features, not subscription integration; Lighthouse does not by itself give you identity — it delegates Azure resources.

## Pattern H — "Log and audit data integrity & confidentiality"
**Encrypt log data in transit and at rest** (plus retention/immutability, RBAC, Purview Audit). Integrity+confidentiality of logs = encryption + access control + retention, not "enable more connectors".
# 2. Defender for Cloud — Posture, Plans, Score

## CSPM: what is free vs paid (high-yield)
**Foundational CSPM (free):** asset inventory, secure score, security recommendations, **Microsoft cloud security benchmark (MCSB)**, **multicloud coverage (AWS/GCP connectors)**, **centralized policy management**, data export, workflow automation, workbooks.
**Defender CSPM (paid):** **attack path analysis**, **cloud security explorer**, agentless scanning (machines), **CIEM** (identity permissions/role assignments across Azure/AWS/GCP), DSPM for data, AI security posture, risk prioritisation.
- Question style: "Which TWO capabilities are free?" → *multicloud coverage* + *centralized policy management*.
- "Which plan gives full cloud security explorer / attack paths / review role assignments across multicloud?" → **Defender CSPM**.
- Traps: attack path analysis and security explorer *populate vulnerabilities* only when agentless scanning is on (needs Subscription Owner to enable Defender CSPM + agentless); "Not evaluated" recommendations now get severity-based risk (2026 change) and affect score.

## Secure score (2026 update)
- Two scoring models exist: **Classic secure score** (Azure portal) and **risk-based Cloud secure score** (Defender portal, GA May 2026). They can show different percentages — for audit, record portal/model/scope/date.
- Legacy **grouped recommendations were removed 31 Jul 2026**; individual recommendations now drive scoring. Remediation guidance moves to **Risk view**.
- "Controls to increase secure score" → preventive + detective controls that map to security controls (e.g. Azure Firewall, WAF, MFA, JIT).
- "AKS recommendations missing from secure score" → enable **Defender for Containers** + **autoprovisioning** (deploys the sensor; gives KSPM/workload recommendations).

## Defender for Servers P1 vs P2 (memorise the split)
| Feature | P1 | P2 |
|---|---|---|
| Defender for Endpoint P2 (EDR) for servers | ✅ | ✅ |
| Agent-based vulnerability assessment (Defender VM) | ✅ | ✅ |
| Agentless scanning (VA, malware, secrets, posture) | ❌ | ✅ |
| File integrity monitoring | ❌ | ✅ |
| **Just-in-time VM access** | ❌ | ✅ |
| OS baseline/misconfiguration assessment (MCSB), OS updates assessment | ❌ | ✅ |
| Regulatory compliance dashboard | ❌ | ✅ (or any paid plan) |
| 500 MB/day free ingestion | ❌ | ✅ |
- "100 Linux/Windows VMs with Defender for Servers Plan 1 → identify not onboarded / missing critical updates / risky apps" → **Defender Vulnerability Management** (agent-based is supported in P1).
- "Agentless scanning on every VM" → **P2** (or Defender CSPM agentless scanning).
- "RDP open 3 hours only via portal" → **JIT VM access** (P2) — trap: JIT is not available on P1.
- "On-prem servers must appear in Defender for Cloud" → **Defender for Servers plan** (auto-integrates MDE) + Azure Arc for non-Azure machines. Enabling the plan is the *min-effort* answer vs deploying AMA manually.
- 2026 change: Defender for Servers **no longer auto-onboards Windows workstation OSes (incl. AVD hosts)** — use Defender for Endpoint onboarding + workstation licensing. Relevant to the AVD question.

## Other plans → which service
| Requirement | Plan / service |
|---|---|
| Vulnerability scans / attacks against App Service web apps | **Defender for App Service** |
| Discover newly deployed internet-facing apps and their exposure | **Defender EASM** (external attack surface) |
| SQL on-prem/VM vulnerability + ATP | **Defender for SQL (on machines) / Defender for Databases** |
| Container/K8s posture + registry + runtime | **Defender for Containers** (+ autoprovisioning) |
| OT/ICS/PLCs/HMIs, agentless, no config change | **Defender for IoT** (passive network sensors / OT sensors) |
| IoT Edge devices at scale | **Defender for IoT** |
| Storage threat detection + sensitivity | **Defender for Storage** |
| AWS/GCP VM + control-plane coverage | **Defender for Cloud multicloud connectors** |
| Enforce Azure Policy on AWS/GCP VMs | **Azure Arc** (Arc-enabled servers) |

## Posture patterns
- "Unified inventory, governance and security across on-prem + Azure, central Azure-based platform" → **Azure Arc**.
- "Evaluate security posture of VMs in a third-party cloud" → **Azure Arc + Defender for Cloud**.
- "Attack paths / security insights / initiatives, exposure management" → **Microsoft Security Exposure Management** (integrated into Defender portal).
- "Compare with benchmarks and set KPIs, recommend improvements" (M365) → **Microsoft Secure Score** (M365) — for cloud workloads it's Defender for Cloud secure score.
- "Detect vulnerability scans of apps" → Defender for App Service; "newly deployed apps vulnerable" → Defender EASM (see verification log caveat).

## Triage & automation
- **Workflow automation** (Defender for Cloud) triggers Logic Apps on: recommendation created, alert created, **regulatory compliance assessment changed**.
- Manual assessment remediation = **Attest** in the compliance dashboard; automated = remediate resource (or DINE/Modify policy).
# 3. Identity — Hybrid, Protection, Workload IDs, External

## Hybrid identity & password attacks
**Core rule (verified):** Microsoft Entra smart lockout must be *tighter* than AD DS, not looser:
- Entra **lockout threshold < AD DS threshold** (docs suggest AD DS 2–3× higher, e.g. Entra 10 / AD DS 20).
- Entra **lockout duration > AD DS duration** (Entra is in **seconds**, AD DS in minutes).
- Purpose: attackers get filtered in the cloud before they can lock out on-prem accounts (password spray / brute force).
- Defaults: 10 failed attempts (3 in US Gov), 60 s, escalating; customisation needs Entra ID P1.
- **Leaked credentials detection requires Password Hash Sync** (ID Protection can only see leaked creds if hashes are in the cloud). PTA does *not* support bad-hash tracking.
- **AD FS federated**: brute force at the federation service → **Extranet Smart Lockout** (AD FS 2016+). This is why some items answer "Extranet smart lockout" — only valid in a federated design. (See verification log.)

## Threat detection split (very high yield)
| Threat target | Service |
|---|---|
| Microsoft Entra ID (risky users, risky sign-ins, leaked creds) | **Microsoft Entra ID Protection** |
| On-premises AD DS (recon, DC sync, Kerberoasting, honeytokens, sensitive group changes) | **Microsoft Defender for Identity** |
| Both, correlated + XDR | **Microsoft Defender XDR** (Defender for Identity alerts flow to Sentinel via the Defender XDR connector) |
- "Mark a group sensitive + alert on change, min effort" → **Defender for Identity** (Sensitive tag on AD group; no custom SIEM rules).
- "Expose accounts as bait" → **honeytoken entity tags** (Defender for Identity).
- "Detect fake cached credentials planted on clients" → **Defender for Endpoint deception rules** (decoy credentials → detection → Sentinel rule).

## Workload identities (service principals)
- Risky sign-ins/activities by service principals, min cost → **Microsoft Entra ID Protection** + **Microsoft Entra Workload ID Premium** licence.
- Risk-based Conditional Access for workload identities: **identity type = service principal**, **signal source = Entra ID Protection**.
- App must authenticate without embeddable credentials (dev used the service account directly) → **managed identity**.
- Multi-tenant app used by another tenant → **service principal in the consuming tenant** (app object lives in home tenant; every tenant where it's used needs a service principal).
- SaaS app that supports Entra auth → **Microsoft Entra enterprise application** (gallery/SSO config), not a new app registration.
- App1 via **My Apps portal** + request access → **enterprise application** + **access package (Entra ID Governance)**.

## External identities (choose the right capability)
| Requirement | Capability |
|---|---|
| Partner users access SPO/App1, represented as guests | **B2B collaboration** |
| Teams shared channels, must NOT be guests | **B2B direct connect** |
| Two-way trust, enforce MFA/device compliance across tenants | **Cross-tenant access policy** (inbound/outbound trust settings) |
| Customer-facing app with its own directory | **Microsoft Entra External ID (external tenant)** — not a workforce tenant feature |
| Partners self-onboard to access packages without creating guests manually | **Connected organization** (entitlement management) |
| Non-admins create access packages | **Catalog** (delegate catalog owner/creator) |
| Approvals required on access packages | **Entitlement management** (access package policy with approvers) |
| Cross-cloud (commercial ↔ Azure Government) B2B | Enable **Microsoft cloud settings** in both tenants + allow the partner in tenant restrictions |

## Tenant restrictions v2 / universal tenant restrictions (GSA)
- **Authentication plane** = all apps that authenticate with Entra ID (Microsoft + partner apps).
- **Data plane** = SharePoint Online, Exchange Online, Microsoft Graph (plus Teams/OneDrive/Forms anonymous access blocking in preview).
- Nuance: with **GSA universal tenant restrictions**, signalling gives auth-plane protection on all platforms but **data-plane protection for Microsoft Graph only**; data-plane for SPO/EXO requires Windows device enforcement (GPO/Intune) or proxy signalling. (Source file said "data plane = SPO + EXO only" — see verification log.)
- Cross-cloud partner: allow the specific partner tenant (do NOT allow all), and enable the other cloud in *both* tenants.

## Verified ID
- **Quick setup requires a registered custom domain** (else advanced setup). Quick setup uses a **Microsoft-managed shared signing key**, 2 RPS/tenant, credential validity ≤ 6 months; no Key Vault, no UAMI needed.

## B2C / External ID tenant security
- Identity-related attacks → **Conditional Access with user flows/custom policies** + **smart account lockout** in Azure AD B2C (CA needs B2C P1/P2).

## LAPS (Windows LAPS)
- Rotates/backs up **local administrator** passwords → prevents pass-the-hash/lateral movement; supports Entra-joined, hybrid, AD DS.
- Also manages **DSRM** account on domain controllers — **DSRM backup only to AD DS**, requires **password encryption enabled** (DFL 2016+ and DCs 2019+), never to Entra ID.
- Requirements mapping: "password changes automatically every 60 days" → LAPS rotation; "encrypted store" → LAPS password encryption; "prevent manual change" → LAPS policy; "store in contoso.com" → AD DS backup.
- Traps: LAPS is *not* JIT access; it does not grant rights. It's the answer for "administrative access only when needed" only in the sense of unique, retrievable, rotated local admin passwords.
# 4. Conditional Access, Authentication Context, CAE

## Building blocks
- **Target resources** = cloud apps / actions / **authentication context** / GSA traffic profiles.
- **Grant controls** are ANDed; **Block** cannot be combined with MFA in the same policy → separate policies are required (classic trap: "3 policies, 2 device filters").
- **Device filters** (rule syntax) are the way to include/exclude by attribute, e.g. `device.extensionAttribute1 -eq "SecureWorkstation"`.
- **Authentication context** = a label (c1–c25) that a resource (SharePoint site, app, MDCA session) requests, so CA can be evaluated at that moment → used for **step-up authentication**.

## Pattern: CA for one SharePoint site only (sequence question)
Mechanism (verified):
1. Create an **authentication context** (e.g. c1).
2. Create/publish a **sensitivity label** that references that authentication context (label → Protection settings → Conditional Access / authentication context), and apply the label to **Site1**.
3. Change **Policy1** so its target resource is the **authentication context**, not "SharePoint Online".
- Exam sequence given in your file: create auth context → modify Policy1 target → configure label for Site1. Operationally both orders work (a CA policy pointing at an unused auth context does nothing), but the **mechanism** is: label binds site → site requests auth context → CA policy targeting that context applies. Never leave Policy1 targeting SharePoint Online.
- Same pattern for **Defender for Cloud Apps step-up authentication on download** ("based on the predefined form" → **document fingerprinting SIT**; "step-up" → add **authentication context** to the session policy's "Require step-up authentication" action).

## Continuous Access Evaluation (CAE)
- Supported for **Exchange Online, SharePoint Online, Teams, Microsoft Graph** (question: "both SharePoint Online and Exchange Online" → correct, but Teams/Graph are also in scope).
- CAE = near-real-time revocation of tokens (user disabled, password change, location change, high user risk) instead of waiting for token expiry.

## Device trust patterns
- "Only Windows 10/11 devices may access Entra resources" → CA policy **block** with device filter **exclude** Windows 10/11.
- "Group1 can use Azure Service Management API only with MFA from SecureWorkstation device" → **separate** CA policy (MFA grant) because a block control cannot be combined; device filter excludes `extensionAttribute1 != SecureWorkstation`.
- "Only Intune-compliant devices can sign in to Dropbox" → **MDCA access policy** (not session policy).
- "Compliant + no malware risk before regaining access" → **Intune compliance** + **Defender for Endpoint device risk**; Entra CA consumes both.
- "Early Windows 11 builds blocked from Microsoft 365" → **Intune compliance policy (minimum OS version)** + **CA require compliant device**.
- "CAPolicy1 allows only workload identities from trusted locations" → workload identity CA (service principals) uses **named locations**; combine with **risk-based CA (ID Protection)** for workload identities.

## Authentication hardening
- Phishing-resistant MFA (FIDO2/passkeys/Windows Hello) is the RaMP/Zero Trust recommendation; "strong MFA" ≠ SMS.
- Conditional Access needs Entra ID P1; risk-based needs P2 (ID Protection).
- **PIM** = JIT role activation, approvals, MFA on activation, access reviews → least privilege for admin roles.
# 5. SSE: Global Secure Access, Private Access, Internet Access

## The three traffic profiles (know which one answers the question)
| Profile | Carries | Use for |
|---|---|---|
| **Microsoft traffic** | Microsoft 365 (Exchange/SharePoint/Teams/Common), Entra auth traffic (hidden, always on) | tenant restrictions, compliant network, source IP restoration |
| **Internet Access** | general internet + **third-party SaaS** | SWG, web content filtering, CA for any internet/SaaS app |
| **Private Access** | private/on-prem apps published through **private network connectors** (Quick Access or per-app) | ZTNA replacement for VPN, MFA/CA per app, RDP/SSH/SMB/FTP |

## Patterns
- "500 Windows devices, GSA client deployed, manage access to third-party SaaS with Entra credentials" → **Internet access forwarding profile** (+ CA policy). Trap: Microsoft profile only covers Microsoft services; Private Access only covers private resources.
- "Branch offices (10) with GSA web filtering, no client on devices" → **remote network via IPsec tunnel** (CPE → GSA). Client not required behind CPE.
- "Filter gambling/adult content on Windows 11 M365 E5 devices" → **Defender for Endpoint web content filtering** (no GSA client/licence assumed). Alternative/updated: **Entra Internet Access web content filtering** via security profile + CA (needs GSA).
- "Web content filtering policy + security profile must apply to users" → **a Conditional Access policy** linking the security profile (session control "Use Global Secure Access security profile"). The **baseline security profile** applies to all internet traffic without CA (catch-all, lowest priority).
- "On-prem app + users over internet + CA enforcement" → **Microsoft Entra Private Access** (FTP, RDP, SSH, any TCP/UDP). Trap: Application Proxy is HTTP/HTTPS web apps only; VPN is not identity-aware.
- "On-prem AD servers via GSA Private Access, high availability, min components" → **one Quick Access app** (publishes a set of IP/FQDN:port) + **2 private network connectors** in one connector group (2 = minimum HA; 3 preferred).
- "App Proxy for on-prem app + redundancy + latency + ExpressRoute" → **dedicated connector group in the app's site with ≥2 connectors** (pins traffic to local connectors) + **ExpressRoute Microsoft peering + Premium add-on** for connector→service traffic crossing geographies. Connectors only need outbound 443 to `*.msappproxy.net`, `*.servicebus.windows.net` (+ CRL URLs 80/443); they never need inbound ports.
- Connector sizing/HA: 8 GiB/4 vCPU per connector, keep <70% utilisation, at least 2 per group, spread across outbound paths, no TLS inspection on connector traffic.

## Traps
- Private peering ≠ Microsoft peering: private peering reaches **VNet private IPs**; Microsoft peering reaches **Microsoft public endpoints (M365, Entra, Azure PaaS public IPs)**. Application Proxy/Global Secure Access traffic uses Microsoft public endpoints.
- ExpressRoute **standard SKU** = same geopolitical region only; **Premium add-on** = global connectivity + M365 connectivity + higher route limits (4k→10k) + more VNet links. If the tenant/service is in another geography → Premium.
- Source IP anchoring: if a SaaS app requires an allow-list, put connectors where the egress IP is controlled (Azure VNet) — 2+ connectors.
- Universal tenant restrictions (GSA) → see §3.
# 6. Privileged Access, PAW, MCRA levels, RaMP

## MCRA / privileged-access security levels (verified mapping)
| Role / persona | Level | Key controls |
|---|---|---|
| Standard user / information worker | **Enterprise** | Managed device, security baseline, strong MFA, allow most web |
| **Developer of business-critical systems**, sensitive business roles, executives, workload-specific admins, helpdesk | **Specialized** | No local admin, no BYOD enrolment, app execution control (audit→enforce), apps only via MEM, deny-default URLs |
| Entra admins, Domain/Enterprise Admins, DC admins, tenant/global admins, local admins of HVAs | **Privileged** | Dedicated PAW, deny-by-default web, app control enforced, separate accounts/devices, JIT, heavy monitoring |
- Trap: "Privileged access workstation (PAW)" question describing restricted local admin, limited web, task-specific apps → **Privileged** level.
- **Users of privileged workstations must NOT be local administrators on them**; a separate group manages the devices.

## RaMP
- **Three areas**: ① user access & productivity, ② modern security operations, ③ data, compliance & governance.
- **Top priority** = **user access and productivity** (validate trust for identities, endpoints, apps, network).
- **Integrated SecOps deployment objectives** (verified order): **I. Establish visibility → II. Enable automation → III. Enable additional protection and detection controls.**
- 2026 addition: **AI-enabled-attacks RaMP = 10 steps in 4 phases** (Collaborate → Recover → Respond → Prevent): cross-team process, agentic operating model, minimum viable company/BCP, define critical systems, harden, take & validate backups, IR retainer + surge, exercises, phishing-resistant MFA, fund continuous remediation. Order is deliberate: recovery/response before prevention.

## Patterns
- "Minimize impact if attacker owns a Windows 11 device; categorize devices by use" → device profiles Enterprise/Specialized/Privileged (Intune security profiles).
- "Admin access to Windows computers only when needed" → **Windows LAPS** (unique rotating local admin) and/or **PIM/JIT** for roles.
- "Least privilege features in Azure (MCRA)" → **JIT access** + **risk-based access policies** (not data classification/segmentation — those belong to other ZT principles).
- "RDP server on-prem, minimize developer latency, Zero Trust" → **Azure Virtual Desktop** (session hosts near users) + **Azure Firewall** (restrict outbound) + **CA with MFA and named locations**. (Pattern: move the entry point into Azure next to users, inspect egress, identity-gate the session.)
- "Privileged workstations: only Group2 in local Administrators" → yes, only the managing group; privileged users get no admin rights on their own PAW.
- "Service account password/PIN hygiene for admins" → PIM + passwordless + PAW; LAPS for local accounts.
# 7. Data Protection & Encryption

## Key management decision tree
| Requirement | Answer |
|---|---|
| Company-managed keys, full lifecycle, HSM-backed for SQL | **TDE with customer-managed key in Azure Key Vault / Managed HSM** |
| Keys must **stay on-premises / not persisted in Azure** | **Customer-provided keys (CPK) on Blob requests** (Azure does not store them) |
| Keys held in customer's vault, cross-tenant vault | **CMK with user-assigned managed identity** (mandatory when vault is in another tenant) |
| Monthly key rotation required | **Customer-managed key + Key Vault rotation policy** (Storage checks daily for new version and auto-updates if "auto-update version" is on) |
| Finest granularity for Blob | **Encryption scope at container or blob level** (per-blob = finest; in ADLS Gen2 a blob is a file → "file") |
| Finest granularity for Azure Files | **Account level only** (no encryption scopes) |
| Double encryption | **Infrastructure encryption** (account or scope; immutable once set) |
| Table/Queue CMK | Must be enabled **at account creation** |

**Key Vault prerequisites (memorise):** **soft delete (on by default, cannot be disabled) + purge protection (must be explicitly enabled)**. Required by Storage, SQL TDE, Backup, and encryption scopes. Key must be RSA/RSA-HSM 2048/3072/4096 (SQL DB also accepts AES-256 symmetric in KV Premium/Managed HSM; SQL MI requires RSA).
**Permission model:** Key Vault **RBAC role "Key Vault Crypto Service Encryption User"** (docs recommend RBAC over access policies); or access policy with get/wrapkey/unwrapkey.
**BYOK sequence (Storage):** ① create managed identity (system-assigned ok for existing account; **user-assigned required when configuring at creation**) and assign to storage account → ② grant that identity key permissions on the vault (RBAC role/access policy) → ③ configure Storage encryption with customer-managed key.

## SQL: choose the right protection
| Requirement | Control |
|---|---|
| "Even DBAs/privileged accounts must not read column values" | **Always Encrypted** (client-side; keys never in SQL) |
| "Mask values for app users / non-privileged users" | **Dynamic data masking** — NOT a boundary: db_owner/sysadmin/CONTROL can see unmasked data |
| Encryption at rest of DB + backups + logs | **TDE** (AES-256 DEK; CMK or Microsoft-managed) |
| Encryption in transit | TLS |
- Traps: DDM + Always Encrypted cannot be on the same column; DDM doesn't prevent inference/brute-force from ad-hoc queries; Always Encrypted limits cross-DB joins, replication, LIKE/range queries (deterministic vs randomized).
- "Minimise patching + DDM + lowest cost" → **Azure SQL Database** (PaaS). If you need instance-scoped features (SQL Agent, cross-DB queries, linked servers, CLR) → **Azure SQL Managed Instance**.
- "Vulnerability scanning of on-prem SQL instances" → **Defender for Cloud (Defender for SQL on machines / Defender for Databases)**.

## Storage hardening & authorisation
- Restrict to a fixed set of public IPs → **storage firewall (network rules)**; VNet-only → service endpoints/private endpoint; "public access should be disallowed" → `AllowBlobPublicAccess = false` + policy.
- "Prevent modification/deletion of the storage account" → **resource lock**; "prevent blob version deletion for 90 days" → **immutability policy** (version-level WORM), not soft delete/snapshots/versioning.
- "Shared key access abused to extract keys" → disable **shared key access** (`AllowSharedKeyAccess=false`) → enforce Entra ID auth.
- "Time-limited vendor access to specific blobs without making them public" → **SAS** (prefer **user delegation SAS** for Blob, signed with Entra creds, supports start/expiry; account SAS/service SAS use the account key).
- "SMB access to shares + Entra auth + time-limited blob access" → **Microsoft Entra Domain Services (Kerberos for SMB)** for Files + **user delegation SAS** for Blob. Updated alternative: **Microsoft Entra Kerberos** (cloud-only identities supported; no DC network needed for cloud-only).
- Only **one identity source** per storage account for SMB (AD DS, Entra DS, or Entra Kerberos).
- "Access defined by tags" → **ABAC with blob index tags** (role assignment condition on tags).
- Storage workloads that support Entra ID data-plane auth: **Blob, ADLS Gen2 (also Files via Entra Kerberos, Queues/Tables)**; **Azure Disk does not**.
- "Automatically copy blobs to another region + Microsoft-managed keys" → **RA-GRS** (async geo-replication; all accounts encrypted at rest with Microsoft-managed keys by default).
- "ADLS Gen2 CMK" → encryption scopes are supported with HNS; cross-tenant CMK not supported with NFS/SFTP.

## Key Vault design pattern
- "Limit blast radius if an environment/region is compromised" → **one vault per app + environment + region** (not per tenant/subscription, not per secret).
- "Protect vaults/secrets from permanent deletion" → **soft delete + purge protection**.
- **3 apps × 3 environments, separate teams → 9 subscriptions and 9 key vaults** (isolation per app/env; also per region if multi-region).
- "MUA/Resource Guard" is for Backup vaults, not Key Vault.
# 8. Microsoft 365 / Purview: Labels, DLP, AI, Barriers

## Labels & DLP
- "Prevent sharing Highly Confidential outside the org across workloads" → **Purview DLP policy using the label + block actions** (not Audit, eDiscovery, or Compliance Manager).
- "Prevent PII sharing in SharePoint with 1M+ documents" → **DLP policies + sensitivity label policies** (auto-labelling at scale; DLP enforces).
- "Prevent uploading unlabelled files that contain sensitive content" (SPO) → **Defender for Cloud Apps session policy** "Control file upload (with inspection)" + label/content inspection + Block (Purview DLP for SPO is the alternative; the question asks "policy type, service" → session policy + MDCA).
- "Block uploads to third-party websites but allow OneDrive for Business" → **Endpoint DLP, location = Devices** (scoped cloud-service domains).
- "Block AI prompts containing confidential data + scan prompts to third-party AI sites" → **Purview DLP** (Endpoint DLP for browser paste/upload, Microsoft 365 Copilot/Copilot Chat location, Edge browser DLP, Network Data Security for non-Edge) and **devices must be onboarded to Purview** before endpoint DLP can inspect.
- Traps: Purview Audit records, eDiscovery holds, Compliance Manager scores — none of them **block**.
- DSPM for AI gives visibility/one-click policies; it is not a substitute for DLP enforcement.

## Information Barriers (IB)
Hard rules (verified):
1. Policies are **one-directional** — to block A↔B you need two policies.
2. **A segment can have only one policy** assigned.
3. Users can belong to **multiple segments (max 10)** only outside *Legacy* mode (Legacy: 1 segment per user, 250 segments max).
4. Scoped directory search in Teams must be enabled before defining policies.
5. Policies must be set Active **and** applied (`Start-InformationBarrierPoliciesApplication`).
- Counting question ("2 departments + external communications → segments/policies"): the source key is **4 segments / 4 policies**. Derivation logic: segments = Dept A, Dept B, External, plus a general/"all other employees" segment; policies = A→B, B→A, A→External, B→External (one per segment, one direction each). If your stem says "minimise", check whether an **Allow** policy (allow a segment to communicate only with itself) reduces the count to 2/2 — that is stricter than required. See verification log: this item is key-dependent, the *rules* are what matter.

## Teams & M365 workload protection
- Ransomware against Teams: **channel messages → Exchange Online Protection (EOP)** (messages live in hidden Exchange mailboxes); **channel files → SharePoint/OneDrive files restore / version history**.
- "Identify users downloading unusually large numbers of files from SharePoint (exfiltration)" → **Defender for Cloud Apps**.
- "Block Teams messages with malicious content" → **Defender for Office 365** (Safe Links/Attachments, anti-phishing, Teams protection).
- "Protect internal apps with SSO via Application Proxy" → publish via **App Proxy**; SSO methods **SAML** (or header-based) and **Kerberos (KCD)** for Windows-integrated auth (requires domain-joined connectors).
- "Monitor/control SPO and EXO data in real time" → **Entra Conditional Access + Defender for Cloud Apps**.

## Purview data governance
- Data Map = scan/classify/catalogue; Compliance Manager = improvement actions/assessments; Priva = subject rights requests & privacy risk; DSPM = posture over sensitive data; Insider Risk Management = behavioural risk; eDiscovery = legal.
- 2026: classic Data Map/Unified Catalog governance capabilities are being consolidated into Fabric (maintenance mode to 12 Nov 2027) — but Data Map scanning/classification used by security scenarios is unaffected.
# 9. Defender for Cloud Apps (MDA/MDCA)

## Access policy vs session policy (the #1 discriminator)
| Need | Policy type |
|---|---|
| **Block or allow the sign-in itself** (device compliance, unmanaged device, native client, location) | **Access policy** |
| **Allow the session but restrict actions** (download, upload, copy, print, label on download, step-up auth, block malware) | **Session policy** (Conditional Access App Control) |
| Discover/assess apps, shadow IT, OAuth apps, unusual behaviour, exfiltration patterns | **App governance / Cloud Discovery / anomaly detection** (no policy needed) |

## Session policy mechanics (verified)
- Requires the app to be SAML/Entra-integrated (or onboarded) for Conditional Access App Control; Edge gets in-browser protection; other browsers are proxied (`*.mcas.ms`).
- Controls: block download/upload with inspection, protect on download (apply label/encryption), **require step-up authentication** (redirects to Entra CA for re-evaluation using an **authentication context**), block malware (Threat Intelligence), monitor only, block activities.
- **Limits/traps:** content inspection only for files **< 30 MB and < 1M characters**; files encrypted with co-authoring labels can't be read; Teams external B2B users not covered; "Always apply the selected action even if data cannot be scanned" changes behaviour for large/encrypted files.
- "Label applied in real time when a user downloads from SPO" → **session policy** (protect on download).
- "Step-up authentication triggered on download based on a predefined form" → **document fingerprinting SIT** + authentication context in the session policy.
- "Only Intune-compliant devices can sign in to Dropbox" → **access policy**.

## App governance / inventory
- "Detect unusual behaviour, inventory apps, identify unauthorised apps, compliance of 100+ apps" → **Defender for Cloud Apps** (31,000+ SaaS catalogue, risk scores, anomaly detection, OAuth app governance).
- "SSO for internal apps + real-time control of SPO/EXO" → App Proxy + CA + MDCA.
# 10. Network & Hybrid Connectivity

## Connectivity selection table
| Requirement | Answer | Why |
|---|---|---|
| Web app → on-prem SQL, **no VPN/ExpressRoute**, fewest internet-exposed endpoints | **App Service Hybrid Connections** | Outbound TCP host:port only, HCM agent on-prem, no inbound firewall hole, no gateway. Traps: no UDP, no dynamic ports (FTP passive), no LDAP/AD domain join; one host:port per connection |
| Web app (region A) → SQL on VMs in region B private IP | **Regional VNet integration + VNet peering** (global peering). If the SQL is on-prem or cross-premises → **VPN Gateway / ExpressRoute** (see verification log: source said "Azure VPN gateway") |
| VMs reachable only via Bastion, prevent NSG bypass | **Azure Virtual Network Manager security admin rules** | Admin rules evaluated **before** NSGs; **Deny** stops traffic (NSG allow cannot override); priority 1–4096; one security admin config per region; exempt subnets incl. AzureBastionSubnet, GatewaySubnet, AzureFirewallSubnet |
| Two VNets, different regions, connect without VPN | **VNet peering** | One Bastion in hub serves peered VNets in the same region; 2 disconnected peering groups need 2 Bastion subnets/deployments |
| ASE web apps + ExpressRoute, minimise on-prem-exposed IPs | **Force ASE egress through Azure Firewall** (UDR on ASE subnet → firewall; on-prem allow-lists one IP) | Centralised egress + inspection; ASE requires UDR for 0.0.0.0/0 except management/ASE-required routes |
| RDP/SSH to VMs with **Entra authentication**, no public IP, no file transfer | **Azure Bastion (Standard+)** | Portal/browser sessions don't support file transfer; native client/tunnelling (which enables file transfer) is Standard+ and must stay disabled; Entra login requires Entra-enabled VMs. Traps: JIT ≠ Entra auth; NSG can't provide it |
| VMs accessible from internet only for support, on request, from any public IP, brute-force protection, min effort | **JIT VM access** (Defender for Servers P2) | NSG kept closed; opens temporary high-priority allow to the requester's **current public IP** (supplied at request time); auto-reverts |
| Storage accessible only from 20 internet app servers | **Storage firewall rules** (allow public IPs) | Service endpoints/private endpoints only work from VNets |
| Branch offices (many sites) → SSE/zero trust | **GSA remote network (IPsec tunnel)** | Client not needed behind CPE |
| Legacy VPN replacement for on-prem apps | **Entra Private Access** | Per-app CA, outbound-only connectors |
| Hub/spoke WAF at the edge, global | **WAF on Azure Front Door** | Global edge inspection before VNet entry. Regional + VNet-integrated → Application Gateway WAF |
| Protect against SQLi/XSS | **WAF** (App Gateway or Front Door) | Not NSG, not Defender for Cloud |
| API set segmentation + rate limits per group, min effort/cost | **APIM Standard v2 + products** | Products group APIs, subscriptions, and developer groups; `rate-limit`/`quota` policy scope = product |
| On-prem server, ZTNA with CA for FTP/RDP/SSH | **Entra Private Access** | Any TCP/UDP; App Proxy is HTTP-only |

## ExpressRoute facts to memorise
- Standard SKU: **within one geopolitical region**; **Premium add-on**: global connectivity, Microsoft 365 connectivity, 10k routes, more VNet links, Global Reach across regions.
- **Private peering** → VNet private IPs; **Microsoft peering** → Microsoft public endpoints (M365, Entra, PaaS public IPs). NAT/public IPs required for Microsoft peering.
- Circuits in the same peering location can be linked to a VNet (max 4); FastPath bypasses the gateway.
- Traps: "nearest peering location" ≠ "nearest Azure region" — cross-geo traffic needs Premium; Global Reach needs Premium when circuits are in different geos.

## Zero Trust network patterns
- Segmentation: micro-segmentation (NSG/ASG, Azure Firewall, VNet Manager admin rules), not "one big VNet".
- Inspection: Azure Firewall (L3–L7, IDPS in Premium, threat-intel filtering, FQDN tags), WAF at edge, DDoS Protection.
- Private access: Private Link/private endpoints for PaaS (note: private endpoints are for PaaS, not for IaaS SQL VMs; Bastion is for interactive RDP/SSH, not app→DB traffic).
