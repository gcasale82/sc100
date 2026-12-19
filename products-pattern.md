Verified licensing/limits against current Microsoft Learn docs. Here is your single reference file — every tool in `microsoft-tools.txt`, with why it exists, licensing, differences, when to use it, and the exam trap for each.

---

## 📄 `sc100-microsoft-security-tools-master-reference.md`

# SC-100 Master Reference — Microsoft Security Tools: Why, Licensing, Differences & When to Use

> **Role framing:** written as a Microsoft security architect + cloud engineer + tutor. Every entry answers five questions the SC-100 exam actually asks: *What problem does this solve? What license enables it? What does it **not** do (vs. the look-alike product)? When do I pick it in an architecture? What is the distractor?*
> **Exam baseline:** skills measured as of **October 21, 2026** — Domain 1: Best practices & priorities (20–25%) · Domain 2: Security operations, identity & compliance (25–30%) · Domain 3: Infrastructure (25–30%) · Domain 4: Applications & data (20–25%).
> **Currency note:** licensing/bundling changed materially in 2025–2026 (see §8). Plan names verified against Microsoft Learn; **always re-check the pricing page before committing a customer** — SC-100 tests *which plan*, not *which dollar*.

---

## 0. How to read this file

| Symbol | Meaning |
|---|---|
| **Why** | The architectural problem the product exists to solve |
| **License** | Minimum plan / bundle that turns the feature on |
| **Limits** | Hard boundaries — these become answer options |
| **When** | Design trigger ("if the stem says X, choose Y") |
| **⚡ Trap** | The subtle distractor vs. the correct answer |

**Study order if short on time:** §1 (Defender plans) → §2 (Entra) → §5 (Sentinel) → §6 (network/governance) → §3 (Purview) → §4 (Intune) → §7 (DevSecOps) → §7.1 disambiguation matrices → §9 trap list.

---

## 1. Product map (one picture)

```mermaid
flowchart TB
    subgraph ID["IDENTITY — Microsoft Entra"]
        EID["Entra ID Free / P1 / P2"]
        EID --> CA["Conditional Access"]
        EID --> IPR["ID Protection"]
        EID --> PIM["PIM"]
        EID --> PROXY["Application Proxy"]
        EID --> DS["Domain Services"]
        EID --> EXT["External ID / B2C"]
        EID --> WID["Workload ID"]
        GSA["Global Secure Access"] --> IA["Internet Access (SWG)"]
        GSA --> PA["Private Access (ZTNA)"]
    end

    subgraph XDR["SECURITY OPERATIONS — Defender + Sentinel"]
        DX["Defender XDR<br/>(correlation layer)"]
        MDE["MDE"] --> DX
        MDI["MDI"] --> DX
        MDO["MDO"] --> DX
        MDA["MDA"] --> DX
        MDC["Defender for Cloud<br/>CSPM + CWPP"] --> DX
        SEN["Microsoft Sentinel<br/>SIEM/SOAR"] --> DX
        DX --> EH["Event Hubs"] --> SIEM3["Third-party SIEM"]
    end

    subgraph DATA["DATA & COMPLIANCE — Purview"]
        IP["Information Protection"]
        DLP["DLP / Endpoint DLP"]
        IB["Information Barriers"]
        CM["Compliance Manager"]
        DM["Data Map"]
        DSPM["DSPM for AI"]
    end

    subgraph INFRA["INFRASTRUCTURE & NETWORK"]
        ARC["Azure Arc"] --> MDC
        KV["Key Vault"]
        AFW["Azure Firewall"]
        WAF["WAF (App Gateway / Front Door)"]
        FD["Azure Front Door"]
        ASE["App Service Environment"]
        AVD["Azure Virtual Desktop"]
        AP["Azure Policy"]
    end

    subgraph END["ENDPOINT"]
        INT["Intune"] --> EPM["Endpoint Privilege Management"]
        INT --> MDE
    end
```

---

## 2. Section 1 — Microsoft Defender XDR Suite & Defender for Cloud

### 2.0 The single most important structural fact

> **Defender XDR is not a SKU you buy.** It is the *correlation and portal layer* that lights up from the component licenses you own (MDE, MDO, MDI, MDA, Entra ID Protection, Defender for Cloud, MDVM). **Defender for Cloud** is a separate Azure-native CNAPP bought per **resource/plan**, not per user. Mixing these two purchasing models is the #1 licensing trap in Domain 3.

### 2.1 Defender family — one-glance comparison

| Product | Protects | Unit of licensing | Minimum useful plan | Not the same as |
|---|---|---|---|---|
| **Defender XDR** | Cross-domain correlation, incidents, hunting | none (inherited) | ≥1 workload license | Sentinel (SIEM) · Defender for Cloud |
| **Defender for Cloud** | Azure/AWS/GCP/Arc posture + workloads + DevOps | per resource / per plan (Azure subscription) | Foundational CSPM (free) → Defender CSPM (paid) | Entra ID · Sentinel |
| **Defender for Endpoint** | PCs/servers EDR | per user (P1/P2) or per server OSE | **P2** for EDR/AIR/hunting | Intune (management, not detection) |
| **Defender for Identity** | On-prem AD DS, AD FS, AD CS, Entra Connect | per user (standalone or E5/EMS E5) | full product (no tiers) | Entra ID Protection (cloud identity) |
| **Defender for Office 365** | Exchange Online, SharePoint, OneDrive, Teams | per user | **P1** (prevent) / **P2** (hunt + automations) | Exchange Online Protection (built-in), Purview DLP |
| **Defender for Cloud Apps** | SaaS + OAuth apps (CASB) | per user | standalone / E5 / EMS E5 | Entra Internet Access (network egress) |
| **Defender for Servers** | VMs (Azure/AWS/GCP/Arc) | per server, P1/P2 | P1 (EDR) / **P2** (agentless, FIM, JIT) | Defender for Endpoint for Servers (standalone) |
| **Defender for Containers** | AKS/EKS/GKE/Arc K8s + registries | per vCore (K8s) / per image | single plan | Defender CSPM container posture |
| **Defender for App Service** | App Service runtime threats | per App Service compute instance | single plan, no onboarding | Azure WAF (L7 filtering) |
| **Defender EASM** | Internet-facing attack surface (outside-in) | per **approved** asset (host:IP, domain, IP) | 30-day trial then paid | Defender CSPM (inside-out posture) |
| **Defender Vulnerability Management** | Assets, CVEs, remediation | per user (clients) / included on servers | core vs **premium** | Qualys/Rapid7 BYOL scanners |
| **Defender CSPM** | Advanced posture, attack paths, CIEM | per billable resource | paid Defender CSPM | Foundational CSPM (free) |

### 2.2 Tool-by-tool cards

#### 1.2.1 Microsoft Defender XDR
- **Why:** Kills the "four consoles, four incidents" problem — one incident queue, one graph, one hunting schema across endpoint/email/identity/SaaS/cloud. Enables **automatic attack disruption** (containment across products) and cross-product hunting.
- **License:** No standalone SKU. Lights up from MDE/MDO/MDI/MDA/Entra ID Protection/Defender for Cloud licenses (typically Microsoft 365 E5, **Microsoft Defender Suite** — formerly "M365 E5 Security" — or component add-ons).
- **Limits:** Correlates only products you are licensed for. Advanced hunting raw data ≈ **30 days** history. It is **not** a log lake — long-term retention and third-party logs belong to Sentinel.
- **When:** Any design requiring "single incident across identity + email + endpoint + SaaS", automated disruption, or SecOps consolidation → **Defender portal + Defender XDR**.
- **⚡ Trap:** *"License Microsoft Defender XDR to get cross-domain incidents"* → wrong. You license the components; XDR is the integration. Also: *"Defender XDR replaces Sentinel"* → wrong; XDR = Microsoft telemetry, Sentinel = SIEM/SOAR for everything.

#### 1.2.2 Microsoft Defender for Cloud
- **Why:** Azure-native CNAPP in three parts: **CSPM** (posture, Secure Score, MCSB, regulatory compliance), **CWPP** (workload protection plans for servers, containers, storage, databases, App Service, AI services, APIs), **DevSecOps** (code-to-cloud). Multicloud via AWS/GCP connectors; on-prem via **Azure Arc**.
- **License:** **Foundational CSPM is free** (Secure Score, MCSB recommendations, basic Azure DevOps recommendations). Every advanced capability is a paid plan enabled per subscription/AWS account/GCP project.
- **Limits:** Posture (CSPM) is **not prevention** — it evaluates and recommends; enforcement comes from Azure Policy/NSGs/Entra. Alert export to Sentinel/SIEM is free of charge; **raw logs are billable**.
- **When:** Any multicloud/hybrid posture + workload protection requirement, or MCSB/regulatory alignment ("evaluate and validate alignment with benchmarks using Defender for Cloud" is literally a skills-measured bullet).
- **⚡ Trap:** *"Defender for Cloud protects Azure AD identities"* → no, that is Entra ID Protection (+ Defender for Identity for on-prem). *"Turn on Defender for Cloud to get attack paths"* → attack paths and CIEM require the **paid Defender CSPM** plan.

#### 1.2.3 Microsoft Defender for Endpoint (MDE)
- **Why:** Prevent → detect → investigate → respond on endpoints. **P1** = next-gen AV, attack surface reduction rules, device control, manual response, centralized portal, cross-platform. **P2** adds **EDR, automated investigation & response (AIR), threat & vulnerability management, advanced hunting, threat analytics/intelligence, sandbox (deep analysis), Threat Experts, Secure Score for devices**.
- **License:** P1 in **M365 E3 / A3 / G3**; P2 in **M365 E5 / A5 / G5**, **Microsoft Defender Suite**, standalone. **Defender for Business** (SMB) ≈ P1 + some P2 features.
- **Limits:** Server protection requires server licensing (Defender for Servers or MDE for Servers OSE). Device **risk score** feeds Intune compliance → Conditional Access (this is the SC-100 integration question).
- **When:** Any endpoint EDR/XDR design, attack-disruption, device-risk-driven Conditional Access, deception (decoy accounts/lures in the Defender portal).
- **⚡ Trap:** *"Enable MDE Plan 1 for advanced hunting / automated investigation"* → those are **P2**. *"MDE replaces Intune"* → MDE detects/responds; Intune configures and enforces compliance.

#### 1.2.4 Microsoft Defender for Identity (MDI)
- **Why:** Detects AD DS identity attacks: reconnaissance, credential access (DCSync, pass-the-hash/ticket, AS-REP roasting), lateral movement, domain dominance (DCShadow, golden/diamond ticket), plus identity **posture assessments** (dormant privileged accounts, unconstrained delegation, AD CS weaknesses).
- **License:** per-user, standalone or in **EMS E5**, **M365 E5/A5/G5**, Defender Suite.
- **Limits:** Needs **sensors on domain controllers / AD FS / AD CS / Entra Connect**; behavioral detections need a learning period (known attacks alert immediately). Detections that depend on the **Sensitive** tag won't fire for untagged custom privileged groups — tag them (Exchange servers auto-tagged). Managed domain (Entra Domain Services) has no sensors — it is Microsoft-managed.
- **When:** Hybrid identity with on-prem AD DS in scope, AD CS attack-path protection, honeytoken strategy (decoy accounts that must never authenticate).
- **⚡ Trap:** *"MDI covers cloud-only users and Azure AD sign-ins"* → that is Entra ID Protection. *"MDI works on Entra Domain Services"* → no. *"MDI alerts on Exchange Organization Management changes by default"* → only after tagging that group sensitive.

#### 1.2.5 Microsoft Defender for Office 365 (MDO)
- **Why:** Email & collaboration protection beyond Exchange Online Protection: anti-phishing with impersonation protection, **Safe Attachments** (detonate in sandbox, incl. SharePoint/OneDrive/Teams), **Safe Links** (time-of-click), ZAP, tenant allow/block lists, user-reported messages.
- **License:** **P1** — now included in **M365/Office 365 E3 from July 1, 2026**, Business Premium; **P2** — M365 E5/A5/G5, Defender Suite, standalone. **P2-only:** Threat Explorer (Explorer) vs P1's Real-time detections, Threat Trackers, Campaigns, **AIR**, advanced hunting on email/Teams, **Attack simulation training**, **Priority account protection**.
- **Limits:** Safe Links/Attachments only act on **enabled policies**; MDO does **not** cover on-prem Exchange; **DLP and retention are Purview**, not MDO. Attack simulation training requires a P2/E5 license for **every targeted user**, not just the admin.
- **When:** Phishing/BEC/quishing defence, "protect priority accounts", "run phishing simulations and training" (→ P2), Teams message protection.
- **⚡ Trap:** *"Configure DLP in Defender for Office 365"* → DLP is Purview. *"Defender for Office 365 Plan 1 gives Attack simulation training / AIR"* → P2.

#### 1.2.6 Microsoft Defender for Cloud Apps (MDA)
- **Why:** CASB: **Cloud Discovery** (shadow IT from traffic logs), **app connectors** (API-based visibility/control in sanctioned SaaS), **file policies**, **threat detection** (impossible travel, mass download, ransomware, suspicious OAuth), **Conditional Access App Control** (reverse-proxy session controls: block download, protect on download, block copy/print), **App Governance** (add-on, for OAuth app risk/permissions).
- **License:** standalone or in **EMS E5 / M365 E5 / Defender Suite / Purview Suite**. **Conditional Access App Control requires Entra ID P1.** Automatic client-side labeling needs AIP P2.
- **Limits:** App Control works only for apps onboarded with **SAML/OIDC + Entra** (session proxy), needs **Defender for Cloud Apps** license; it is app-aware but **not** a general internet egress filter (that's **Entra Internet Access**) and doesn't stop traffic on unmanaged devices unless browser-based access is used.
- **When:** SaaS governance ("block download from SharePoint Online for unmanaged devices" → CA App Control), OAuth consent/phishing investigation (with App Governance), shadow-IT discovery.
- **⚡ Trap:** *"Use Defender for Cloud Apps to inspect all outbound internet traffic"* → that is **Entra Internet Access (secure web gateway)**. *"App Governance is included by default"* → it's an add-on capability within MDA licensing.

#### 1.2.7 Microsoft Defender for Servers
- **Why:** Server workload protection in Defender for Cloud. **P1** = MDE P2-level protection for supported OS (EDR, AV, ASR) → agent-based vulnerability assessment. **P2** adds **agentless machine scanning** (vulnerabilities, malware, secrets), **file integrity monitoring**, **JIT VM access**, regulatory compliance dashboard, **premium Defender Vulnerability Management**, OS config/update assessments against MCSB, network map, **500 MB/day data ingestion benefit**, Defender for DNS alerts.
- **License:** per server, enabled in Defender for Cloud (Azure/AWS/GCP/Arc-connected). Existing **MDE for Servers** standalone licenses give a discount.
- **Limits:** Machine onboarding matters: **Azure Arc** for on-premises/AWS/GCP gives full P2; **direct MDE-agent onboarding gives Plan 1 capability** (plus premium TVM). JIT doesn't support classic VMs or Firewall Manager–managed firewalls.
- **When:** Hybrid/multicloud server security baseline, JIT management port access, FIM, server vulnerability management.
- **⚡ Trap:** *"Enable Defender for Servers Plan 1 to get agentless scanning / FIM / JIT"* → all **P2**. *"Plan 2 works the same for on-prem servers without Arc"* → no.

#### 1.2.8 Microsoft Defender for Containers
- **Why:** Container/Kubernetes security: **image vulnerability assessment** (ACR, Docker Hub, JFrog, CI/CD), **posture** (Kubernetes baseline, Azure Policy for K8s), **runtime threat detection** (Defender sensor DaemonSet + cloud signals), Kubernetes discovery/environment hardening.
- **License:** Defenders for Containers plan (per vCore for clusters); replaces the deprecated **Defender for AKS** and **Defender for ACR** plans (new enablement blocked).
- **Limits:** Non-Azure clusters require **Azure Arc-enabled Kubernetes**; components differ for AKS vs Arc vs EKS/GKE; agentless container posture for inventory/attack paths comes from **Defender CSPM** (agentless container posture extension).
- **When:** "Protect AKS and scan images", "detect crypto-mining in containers", "K8s admission/misconfiguration".
- **⚡ Trap:** *"Enable Defender for AKS/ACR"* → deprecated; answer is **Defender for Containers**. *"Defender for Containers provides attack path analysis"* → that's **Defender CSPM**.

#### 1.2.9 Microsoft Defender for App Service
- **Why:** Detects runtime threats against App Service-hosted web apps/APIs (suspicious outbound communication, phishing content hosted on your app, data-exfiltration patterns, anomalous process/command activity).
- **License:** Defender for App Service plan in Defender for Cloud; billed per **compute instance** across App Service plan tiers; **no agent or onboarding** needed.
- **Limits:** It is **not a WAF** and doesn't do request filtering/OQSPWASP blocking (→ Azure WAF on Front Door/App Gateway); it isn't a scanner for your code (→ Defender for DevOps/GHAS); diagnostic logs should be enabled for investigation.
- **When:** Any internet-facing App Service/Function that needs runtime threat detection on top of WAF.
- **⚡ Trap:** *"Defender for App Service blocks SQL injection"* → WAF blocks; Defender detects. *"Requires Arc or agent installation"* → no.

#### 1.2.10 Microsoft Defender External Attack Surface Management (Defender EASM)
- **Why:** **Outside-in** discovery of what you expose on the internet — unknown subdomains, dev/staging hosts, expired certs, exposed services, subsidiary and third-party assets. Recursive discovery from seeds (domains, IP ranges, ASN, WHOIS org, emails), "always-on inventory", attack surface insights, integration with Defender CSPM attack paths and Security Exposure Management initiatives.
- **License:** Azure resource, **30-day free trial**, then billed on **billable assets only** = assets in the **Approved Inventory** state (host:IP combos, domains, IPs). Integration with **Defender CSPM includes EASM data by default** (no separate EASM license needed for the integrated capability).
- **Limits:** It discovers — it does not remediate or scan internally; it cannot see private resources; results depend on seed quality.
- **When:** "We don't know what internet-facing assets we have / subsidiaries / shadow cloud", M&A due diligence, pre-attack-surface reduction.
- **⚡ Trap:** *"EASM requires agents on assets"* → no, outside-in. *"EASM is the same as Defender CSPM"* → CSPM is inside-out posture; the two are complementary and integrated.

#### 1.2.11 Microsoft Defender Vulnerability Management (MDVM)
- **Why:** Continuous asset discovery, **risk-based** vulnerability prioritization (exposure, exploitability, threat intelligence, business criticality), remediation tracking, software inventory, security baselines assessment, certificate/hardware/firmware assessment, block vulnerable apps.
- **License:** Servers: included with **Defender for Servers** (core in P1, **premium in P2**). Clients: **MDVM add-on** for MDE P2 users. Standalone MDVM plans exist.
- **Limits:** **Agentless** vulnerability scanning = Defender for Servers **P2**. BYOL third-party scanners: **Qualys** and **Rapid7** only — and no paid Defender for Cloud plan is required to see their findings. "Windows authenticated scan" is deprecated.
- **When:** "Prioritize the 5 CVEs that matter, not the 5,000", patch prioritization, Defender Vulnerability Management–driven Intune remediation tasks.
- **⚡ Trap:** *"Enable MDVM to scan servers agentlessly"* → agentless = Servers **P2**. *"Vulnerability management requires Defender for Cloud"* → standalone MDVM exists.

#### 1.2.12 Microsoft Defender CSPM
- **Why:** The paid posture tier: **attack path analysis** (internet → sensitive asset), **Cloud Security Explorer**, **CIEM / Permissions Management** (right-size entitlements across Azure/AWS/GCP), **agentless scanning for machines**, **sensitive data discovery** (Purview SITs), **serverless protection**, **agentless container posture**, DevOps code-to-cloud context, risk prioritization.
- **License:** Defender CSPM plan per billable resource; free **Foundational CSPM** has no attack paths, no CIEM, no agentless scanning, no data security posture, no code-to-cloud.
- **Limits:** CIEM is a **component of Defender CSPM** — **Microsoft Entra Permissions Management is being deprecated**; don't propose it as the CIEM answer. Permissions Creep Index metric is being retired (activity-based CIEM instead).
- **When:** "Show me an attack path from an exposed VM to a sensitive database", "find overprivileged AWS/GCP identities", "rank fixes by risk".
- **⚡ Trap:** *"Buy Entra Permissions Management for multicloud CIEM"* → use Defender CSPM. *"Enable Defender for Servers to get attack paths"* → no.

---

## 3. Section 2 — Microsoft Entra (Identity & Access Management)

### 3.0 Tier ladder (memorize this — most identity questions are decided here)

| Capability | Free | P1 | P2 |
|---|---|---|---|
| SSO, user/group mgmt, basic reports, security defaults | ✔ | ✔ | ✔ |
| **Conditional Access** | ✘ | ✔ | ✔ |
| Dynamic groups, SSPR **writeback**, group writeback, cloud join | ✘ | ✔ | ✔ |
| **Application Proxy** | ✘ | ✔ | ✔ |
| **Entra ID Protection** (risk policies, risky users/sign-ins) | limited reports | limited reports | ✔ |
| **PIM** (JIT roles, approvals) | ✘ | ✘ | ✔ |
| **Access Reviews**, Entitlement Management (baseline) | ✘ | ✘ | ✔ |
| **ID Governance add-on** (lifecycle workflows, access packages advanced, PIM for Groups, ML reviews) | ✘ | ✘ | needs ID Governance |
| **Entra Suite** = ID P1/P2 prerequisite + **Private Access + Internet Access + ID Governance + ID Protection + Verified ID** | — | requires P1 | — |

### 3.1 Entra tool cards

#### 2.1.1 Microsoft Entra ID (formerly Azure AD)
- **Why:** The identity provider and policy engine for everything: workforce, external, workload, device identities. No security control in Microsoft cloud can be enforced without a token issued here.
- **License:** Free with any Microsoft cloud subscription; **P1** in M365 E3 / EMS E3 / Business Premium; **P2** in M365 E5 / Defender Suite / EMS E5. **Entra Suite** stacks network access + governance on P1/P2.
- **Limits:** It is not AD DS — no Kerberos/LDAP for legacy apps (→ Domain Services), no GPO, flat structure (no OUs); Administrative Units scope administration, not data.
- **When:** Default design anchor for every scenario.
- **⚡ Trap:** *"Use a second tenant per business unit"* → use **Administrative Units**; *"On-prem AD group policy applies to Entra-only objects"* → migrate to Intune settings catalog.

#### 2.1.2 Microsoft Entra ID Protection
- **Why:** Risk scoring for **users** (e.g., leaked credentials → always **High**; Microsoft Entra threat intelligence), **sign-ins** (anonymous IP, impossible travel, password spray, token anomalies), and **workload identities** (service principal risk). Feeds risk-based Conditional Access and provides remediation (risk policies, self-service password reset).
- **License:** **Entra ID P2** (or Entra Suite). Workload-identity details and **CA for workload identities** need **Workload Identities Premium**.
- **Limits:** Detection ≠ enforcement — **enforcement is Conditional Access** with risk conditions. Leaked credential detection for hybrid users requires **password hash synchronization**, and only matches leaks found **after** PHS is enabled. **Managed identities are out of scope** for workload risk.
- **When:** "Block/require MFA/reset password based on user or sign-in risk", "detect risky service principals", "leaked credentials".
- **⚡ Trap:** *"ID Protection blocks sign-ins by itself"* → CA risk policies / Identity Protection policies (which are CA policies). *"Enable PHS only for SSO; risk detection works without it"* → leaked creds need PHS.

#### 2.1.3 Microsoft Entra Conditional Access (CA)
- **Why:** The Zero Trust **policy decision point at token issuance**: who (user, group, **workload identity**), what (target resources/cloud apps, authentication context), under which conditions (sign-in/user risk, device platform, compliance/hybrid join, location/named locations, client app type, device filter), then **grant** (MFA, compliant device, app protection policy, authentication strength, terms of use, approved client app) or **session** controls (sign-in frequency, persistent browser, Defender for Cloud Apps / App Control, compliant network with GSA).
- **License:** **Entra ID P1** (Business Premium included). Risk conditions require P2. CA for workload identities requires **Workload Identities Premium**.
- **Limits:** Evaluated at **token issuance** — live session revocation is **CAE**; CA has **no effect on managed identities**; a CA policy assigned to a group containing a service principal is **not enforced** for that SP (assign directly); grant control for workload identities is **Block only**; exclude break-glass accounts; start in **report-only**.
- **When:** MFA enforcement, device compliance gating, block legacy auth, risk-based access, tenant restrictions via GSA "compliant network".
- **⚡ Trap:** *"Reduce token lifetime to revoke access quickly"* → **CAE**. *"Assign CA to a group of service principals"* → no; select service principals as workload identities.

#### 2.1.4 Microsoft Entra Privileged Identity Management (PIM)
- **Why:** Eliminates standing privilege: **eligible** role assignments, activation with **MFA + justification + approval**, time-bound, notifications, audit, **access reviews** of privileged assignments, PIM for **groups** (ID Governance) and **Azure resource roles** (subscriptions/management groups) as well as Entra roles.
- **License:** **Entra ID P2**; advanced features (PIM for Groups, ML reviews) with **Entra ID Governance**.
- **Limits:** PIM governs **Entra roles and Azure RBAC** — it does **not** make on-prem AD groups eligible or perform just-in-time elevation on a workstation (that's **Intune EPM**); it does not approve **network** ports (that's **JIT VM access** in Defender for Cloud).
- **When:** "Admins must activate Global Administrator just-in-time with approval", "no permanent Owner on the subscription", "quarterly review of privileged role assignments".
- **⚡ Trap:** *"Use PIM so users can elevate an app on Windows"* → EPM. *"PIM opens RDP for 2 hours"* → JIT VM access. *"PIM is included in P1"* → P2.

#### 2.1.5 Microsoft Entra Application Proxy
- **Why:** Publish **on-premises HTTP/HTTPS web apps** to remote users without inbound firewall ports or VPN. Connector (outbound only) on Windows Server; **pre-authentication** in Entra; SSO via SAML/header-based/KCD/IWA; Conditional Access applies.
- **License:** **Entra ID P1**; external users covered by the **MAU** model; connectors need at least one P1 in the tenant.
- **Limits:** **Web protocols only** (HTTP/HTTPS) — no TCP/UDP, no SMB/RDP/SQL; the user is browser-based; not for non-integrated legacy auth; some apps need HTTP/2 disabled on the connector host.
- **When:** "Publish the internal HR portal to remote staff with MFA and no VPN".
- **⚡ Trap:** *"Use Application Proxy for an RDP/SQL line-of-business app"* → **Entra Private Access** (ZTNA, any port/protocol, needs GSA client). *"Application Proxy needs a VPN"* → no.

#### 2.1.6 Microsoft Entra Domain Services
- **Why:** Managed AD **domain services in Azure** — domain join, GPO, **LDAP/LDAPS, Kerberos/NTLM** — for lift-and-shift legacy apps, without running domain controllers. Managed domain is **standalone**, with **one-way sync from Entra ID**; multi-DC/replica sets, Microsoft patches and backs up.
- **License:** Per-hour per SKU (Standard/Enterprise/Premium) — Azure consumption, not a per-user license. **AAD DS password hash sync** must be enabled for on-prem-synced users; cloud-only users must **change their password** once so Kerberos/NTLM hashes exist.
- **Limits:** You do **not** get Domain Admin; no schema extension; LDAP **writes only for objects created in the managed domain**; cannot install Entra Connect on it; not a substitute for on-prem AD; harden by disabling NTLM v1/TLS 1.0/RC4, enabling LDAP signing/channel binding/Kerberos armoring.
- **When:** "App needs LDAP bind and Kerberos; migrate it to Azure; no on-prem connectivity".
- **⚡ Trap:** *"Extend the on-prem domain into Azure with Domain Services"* → no, standalone domain (forest trust is the only bridge). *"Use Domain Services as a tier-0 domain for Entra admins"* → never.

#### 2.1.7 Microsoft Entra Workload ID
- **Why:** Governs **non-human identities**: app registrations, **service principals**, **managed identities**, workload identity federation. Provides **CA for workload identities**, **ID Protection workload risk**, app governance (with MDA), service principal sign-in logs, and secret/certificate hygiene.
- **License:** **Workload Identities Premium** for CA for workload identities and full risky-workload reporting. **Managed identities cost nothing** and require no license.
- **Limits:** CA for workload identities covers only **single-tenant service principals registered in your tenant** — not Microsoft apps, not third-party multitenant SaaS, not managed identities. Grant control = **Block** only. CAE for workload identities = **Microsoft Graph only**.
- **When:** "Block a service principal from outside our IP ranges", "respond to a risky service principal", "remove secrets from pipelines (use workload identity federation / managed identity)".
- **⚡ Trap:** *"Apply CA to a managed identity"* → impossible; govern managed identities with **access reviews** and least-privilege RBAC. *"Workload identity federation still stores a secret"* → it removes stored credentials.

#### 2.1.8 Microsoft Entra External ID / Azure AD B2C
- **Why:** **CIAM** for customer/partner-facing apps. *External ID* = external tenant (recommended, dedicated tenant for customers/consumers) + **B2B collaboration** in the workforce tenant. Features: user flows, custom policies (B2C Identity Experience Framework), social/federated IdPs, **smart lockout**, MFA, conditional access (with premium add-ons), tenant restrictions/cross-tenant settings.
- **License:** **MAU billing — first 50,000 MAU free**; premium add-ons (P1/P2 features) for CA/ID Protection; **SMS MFA is billable and not available as first factor**; add-ons have no free tier.
- **Limits:** B2C remains supported but External ID external tenant is the strategic path for new CIAM; **B2B direct connect is not supported across Microsoft clouds**; MAU counts **unique users authenticating per month** (all guest users).
- **When:** "Millions of consumers signing up", "customer app with social IdP and self-service password reset", "partner collaboration".
- **⚡ Trap:** *"Use Conditional Access for customers in the workforce tenant"* → separate external tenant; *"Custom policies = user flows"* → user flows are the simple builder, custom policies are the extensible XML path.

#### 2.1.9 Microsoft Entra Internet Access / Global Secure Access (GSA)
- **Why:** **Security Service Edge (SSE)** delivered via the Global Secure Access client: **Internet Access** = identity-aware **secure web gateway** for internet + SaaS traffic (plus a **Microsoft traffic** profile for M365 optimization, **tenant restrictions v2** enforcement, source-IP restoration, universal Conditional Access on the tunnel); **Private Access** = **ZTNA** for private IPs/FQDNs (Quick Access + per-app, TCP/UDP) — the VPN replacement with per-app CA.
- **License:** **Entra Suite** or standalone **Internet Access** / **Private Access**; prerequisite **Entra ID P1 or P2**. **Internet Access for Microsoft services** is included with Entra ID P1/P2.
- **Limits:** Requires the **client on managed devices** (not for unmanaged/partner browsers); a **compliant network** CA policy is what prevents bypass; **Private Access can't be targeted by universal CA** — target the individual GSA enterprise apps; overlaps with Defender for Cloud Apps session controls (pick one path per flow, don't double-proxy).
- **When:** "Retire VPN", "inspect all outbound internet/SaaS egress by identity", "enforce tenant restrictions on managed devices".
- **⚡ Trap:** *"Use Internet Access to reach an internal SQL server"* → Private Access. *"GSA works in the browser with no client"* → it's client-based (unmanaged devices → Defender for Cloud Apps browser controls). *"Private Access needs a VPN"* → it replaces it.

---

## 4. Section 3 — Microsoft Purview (Data Security, Governance & Compliance)

### 4.0 Decision frame

```mermaid
flowchart LR
    Q1{"Is the question about WHO may<br/>talk to WHOM?"} -->|yes| IB["Information Barriers<br/>(segments, Teams/SharePoint/OneDrive)"]
    Q1 -->|no| Q2{"Is it about CONTENT leaving<br/>a channel/device?"}
    Q2 -->|yes| DLP["Purview DLP / Endpoint DLP"]
    Q2 -->|no| Q3{"Is it about LABELING/encrypting<br/>the content itself?"}
    Q3 -->|yes| IP["Sensitivity labels<br/>(Information Protection)"]
    Q3 -->|no| Q4{"Is it about DISCOVERING where<br/>sensitive data lives?"}
    Q4 -->|yes| DM["Data Map / DSPM / Content Explorer"]
    Q4 -->|no| Q5{"Is it about PROVING compliance<br/>to an auditor?"}
    Q5 -->|yes| CM["Compliance Manager"]
    Q5 -->|no| AI["DSPM for AI<br/>(AI app/agent interactions)"]
```

### 4.1 Purview tool cards

#### 3.1.1 Microsoft Purview Information Protection
- **Why:** Classify and protect with **sensitivity labels**: encryption (user-defined rights, Double Key Encryption), visual marking, content marking, **auto-labeling** (service-side for SharePoint/OneDrive/Exchange; client-side for Office), **container labels** (Teams/sites/groups), label inheritance into new content and **Copilot** answers, DLP uses labels as conditions.
- **License:** core labels in E3/Business Premium; **auto-labeling, advanced encryption/DKE, container labels, label analytics → M365 E5 / Purview Information Protection**.
- **Limits:** Labels do not stop data at rest being read by someone with access — they constrain **usage**; encrypted content with user-defined permissions limits downstream services (e.g., Copilot, eDiscovery).
- **When:** "Classify and encrypt on creation", "auto-label credit card data in SharePoint", "protect Copilot grounding data".
- **⚡ Trap:** *"Sensitivity labels block sharing"* → the **blocking** is DLP; labels apply protection/encryption and are conditions for DLP. *"Container labels protect Teams chats"* → they protect the site/group.

#### 3.1.2 Microsoft Purview DLP / Endpoint DLP
- **Why:** Prevent exfiltration of sensitive content across **Exchange, SharePoint, OneDrive, Teams chats/channels, endpoint devices (Endpoint DLP), cloud apps (via MDA), on-prem scanner, Copilot/AI locations**. Actions: audit, policy tips, **block**, **restrict access (encrypt)**, override with justification. Supports **Adaptive Protection** (risk-based, from Insider Risk Management).
- **License:** E5/A5/G5, Purview Suite; Teams DLP needs the Microsoft Communications DLP service; **Endpoint DLP requires devices onboarded to Purview** (or Defender for Endpoint onboarded); browser/network DLP (Edge) needs extension/SSE configuration.
- **Limits:** Needs onboarding + tuning; **simulation/test-with-policy-tips first** (otherwise false positives break business); DLP evaluates **content**, not relationships (→ IB); it does not classify at rest by itself (→ labels/Data Map).
- **When:** "Block card numbers pasted in Teams", "prevent USB copy of labeled files", "warn users before they send PII externally".
- **⚡ Trap:** *"Enable DLP and immediately block everything"* → design is simulate → tune → enforce. *"Endpoint DLP works on unmanaged personal devices"* → no, onboarding required.

#### 3.1.3 Microsoft Purview Compliance Manager
- **Why:** Turns regulatory text into **assessments → improvement actions → compliance score**, with Microsoft-managed actions, implementation guidance, evidence storage, and **automated testing** signals from Secure Score, **Defender for Cloud** (Azure/AWS/GCP), Purview solutions (DLP, IP, IRM, Communication Compliance, DLM) and connectors (Salesforce, Zoom).
- **License:** included with M365/Office 365 subscriptions; **premium assessment templates** require E5/Purview or are purchased as add-ons.
- **Limits:** It **assesses and evidences**, it does **not enforce** (Azure Policy/DLP do) and it does **not certify** the organization; Microsoft-managed actions count toward your score.
- **When:** "Prepare GDPR/NIST/CIS evidence for auditors", "score our compliance posture", "map MCSB and local privacy law to controls".
- **⚡ Trap:** *"Compliance Manager remediates non-compliant settings"* → no. *"Compliance Manager = Microsoft Secure Score"* → Secure Score measures Microsoft 365 security configuration; Compliance Manager measures regulatory control coverage (it *consumes* Secure Score signals).

#### 3.1.4 Microsoft Purview Information Barriers (IB)
- **Why:** Prevent conflict-of-interest / wall-crossing: **segments** + **block/allow policies** that constrain **communication and collaboration** between groups in **Teams** (chats, channels, meetings, people-picker lookup) and **SharePoint/OneDrive**.
- **License:** Purview E5/A5/G5 or Purview suite (users in *Assigned Segments* need licenses).
- **Limits:** **Two-way restrictions only** (allow-one-way not supported); **does not cover Exchange Online email** (→ mail flow rules); **no cross-tenant IB**; requires **scoped directory search** enabled in Teams before defining policies; independent from eDiscovery compliance boundaries; doesn't inspect content.
- **When:** "Trading desk and research must not see each other", "deal team walled from the rest of the bank", "restrict a SharePoint site to one segment".
- **⚡ Trap:** *"Use IB to block emails between departments"* → mail flow rules. *"IB blocks a Teams message containing a card number"* → **DLP**.

#### 3.1.5 Microsoft Purview Content Explorer
- **Why:** Investigate **where** sensitive data currently exists — search/aggregate items with sensitive information types or labels across Exchange, SharePoint, OneDrive, Teams, and (with connectors) other repositories; drill into items and see label/SIT matches.
- **License:** E5/Purview compliance; access roles required (Content Explorer list/viewer).
- **Limits:** Shows **current state** (what is there now) — **Activity Explorer** shows **what users did**; Content Explorer is investigative/forensic, not an enforcement or reporting engine; large tenants need filters to be usable.
- **When:** "Find every file containing national ID numbers before launching DLP", "show the auditor where SSNs live", "post-incident exposure scoping".
- **⚡ Trap:** *"Content Explorer blocks downloads"* → no, it's read-only visibility. *"Use Content Explorer to see who downloaded a file"* → **Activity Explorer**.

#### 3.1.6 Microsoft Purview Data Map
- **Why:** The metadata backbone: automated **scanning & classification** across Azure (Storage/ADLS, SQL, Synapse, Cosmos), on-prem and multicloud via integration runtime (SHIR), producing assets, classifications (SITs/custom), glossary, and **lineage**; feeds Data Catalog, DLP scoping, and **Defender for Cloud sensitive data discovery** for cloud data security posture.
- **License:** Azure consumption: **1 capacity unit = 25 operations/sec + 10 GB metadata**, autoscale 1→10 CU, billed hourly; scanning/classification metered separately. (Some Purview features need M365 E5/Purview for the compliance side.)
- **Limits:** Scans **metadata**, not content (classification is on samples/metadata patterns); does not protect data; **important 2026 context:** Purview *data governance* (Unified Catalog & classic governance, incl. Data Map governance experience) is being **retired/consolidated into Microsoft Fabric** (maintenance through **Nov 12, 2027**); **Purview data security & compliance is not affected**.
- **When:** "Discover and classify data across the estate", "build lineage", "feed sensitive-data posture into Defender for Cloud".
- **⚡ Trap:** *"Data Map prevents exfiltration"* → no (DLP/encryption do). *"Purview is being retired"* → only the **data governance/catalog** capabilities are being consolidated into Fabric; DLP, IP, DSPM, eDiscovery, compliance are unaffected.

#### 3.1.7 Microsoft Purview DSPM for AI
- **Why:** Discover **AI apps and agents** in use, monitor **prompts/responses** for sensitive data, quantify oversharing risk, and generate **one-click policies** to protect AI interactions (DLP for AI, capture interactions, detect sensitive info shared via network/browser, sensitivity labels for Copilot grounding data). Replaces the "classic" DSPM for AI.
- **License:** M365 E5 / Purview Suite / E7-class compliance licensing; Copilot users need Copilot licenses; enterprise **Data Governance (Purview)** is required for Fabric/Security Copilot scenarios.
- **Limits:** It is **posture + recommendation**; **enforcement** comes from DLP/Insider Risk; third-party AI site visibility requires **device onboarding + browser extension** (or SSE network integration for network-level detection); Edge policy config needed for browser enforcement.
- **When:** "Users paste confidential data into ChatGPT/consumer AI", "govern Microsoft 365 Copilot grounding data", "inventory agents and their sensitive interactions".
- **⚡ Trap:** *"DSPM for AI blocks prompts"* → DLP blocks. *"DSPM for AI works without auditing"* → **Purview auditing must be enabled**. *"DSPM for AI sees third-party AI sites without device onboarding"* → not for endpoint/browser coverage.

---

## 5. Section 4 — Microsoft Intune & Endpoint Management

### 4.1 Microsoft Intune
- **Why:** The **management plane** for the Zero Trust "device" pillar: MDM (config, compliance), **MAM/app protection policies** (BYOD without enrollment), endpoint security profiles (AV, ASR, firewall, EDR onboarding, disk encryption), patch management, app deployment, and **compliance signal to Conditional Access**.
- **License:** **Plan 1** = base UEM; **Plan 2** adds Remote Help + Advanced Analytics; **Intune Suite** adds **EPM, Cloud PKI, Enterprise App Management, firmware OTA, specialized devices, Tunnel for MAM**. Bundled in M365 E3/E5/E7, EMS. Compliance **enforcement** additionally requires **Entra ID P1+** (CA).
- **Limits:** Intune does not detect threats (→ MDE); it does not grant elevation (→ EPM); compliance ≠ secure (compliance policies read MDE risk score for that).
- **When:** Every device-trust design: "only compliant devices can access M365" → **Intune compliance → Entra CA require compliant device**; conditional launch of apps → app protection policies.
- **⚡ Trap:** *"Intune blocks access"* → Intune marks noncompliant; **Conditional Access blocks**. *"App protection policies need enrollment"* → MAM works on unenrolled BYOD. *"MDE risk blocks sign-in"* → risk → Intune compliance policy (risk threshold) → CA.

### 4.2 Microsoft Intune Endpoint Privilege Management (EPM)
- **Why:** Enables standard users to run **approved** apps/installers/drivers with elevated rights — removes standing local admin. Rules = **detection** (file hash, publisher certificate, file name/path, version, product) + **elevation action** (automatic, **user-confirmed**, **support-approved**) + **child process behavior**; audit-only mode and elevation reporting for unmanaged elevations.
- **License:** **Intune add-on** — standalone EPM, or **Intune Suite**, or M365 E5/E7 bundle (Suite capabilities distributed into M365 tiers starting **July 2026**: E3 gets Plan 2/Remote Help/Analytics; E5/E7 adds EPM, Cloud PKI, Enterprise App Management). **Windows only.**
- **Limits:** Rules need an **elevation settings policy** to activate EPM on the device; **one of file hash or certificate is mandatory**; hash = strongest, **file name/path = weakest**; **"allow child processes to run elevated"** bypasses rule evaluation *including deny rules*; **max 100 rules per policy**; automatic elevation should be used sparingly.
- **When:** "Developers need to run a diagnostics tool as admin twice a week", "remove local admin from all users without blocking installers".
- **⚡ Trap:** *"Use AppLocker/WDAC so standard users can install the app"* → AppLocker controls execution, not elevation. *"Use LAPS to let users install software"* → LAPS manages/rotates the local admin password. *"Add users to Administrators via GPO"* → the anti-pattern EPM replaces. *"Use a filename-only rule for setup.exe in Downloads"* → trivial to bypass.

---

## 6. Section 5 — SIEM & Security Analytics

### 6.1 Microsoft Sentinel
- **Why:** Cloud-native **SIEM + SOAR** on a Log Analytics workspace: connectors (Content hub solutions), **analytics rules** (Scheduled, NRT, Microsoft security, Fusion), **automation rules → playbooks (Logic Apps)**, workbooks, watchlists, UEBA, ASIM normalization, incident/case management, **data lake tier** for long-term data; now the **SIEM in the Microsoft Defender portal** (unified SOC) with shared incident queue and advanced hunting.
- **License:** **Azure consumption**, not a per-user license: **pay-as-you-go** (analytics tier per GB) or **commitment tiers ≥100 GB/day** (increase anytime; lower after the 31-day period), plus retention/Data Lake tier charges, plus Logic Apps costs for playbooks. **Free data:** Defender alerts/incidents (XDR, MDC, MDE, MDI, MDO, MDA), Office 365 audit logs, Azure Activity, Entra ID Protection alerts, SentinelHealth. The M365 E5/A5/F5/G5 **Sentinel benefit** covers a portion of Defender/XDR data.
- **Limits:** Requires a **Log Analytics workspace**; when **onboarded to the Defender portal**, incidents are created there so **Sentinel incident-creation rules must be disabled** and the **Defender XDR connector is automatic** (per-product alert connectors are disconnected); alert-triggered automation rules support **only the Run playbook** action; playbooks need explicit permissions to their resource group; Sentinel is not a proxied network control.
- **When:** "Correlate Microsoft + third-party logs", "automate triage", "keep Splunk but send Microsoft telemetry via **Event Hubs**", "one incident queue for SOC".
- **⚡ Trap:** *"Microsoft 365 E5 includes Sentinel for free"* → the license gives data benefits; Sentinel itself is Azure-billed. *"Keep Sentinel's incident creation rules after onboarding to the Defender portal"* → creates conflicts. *"Send alerts to Splunk via diagnostic settings from Sentinel directly"* → **data export rule → Event Hubs → Splunk add-on**.

---

## 7. Section 6 — Azure Infrastructure & Network Security

### 7.0 Network protection chooser

```mermaid
flowchart TD
    S{"What are we protecting?"} -->|"Inbound HTTP/S app, single region"| AGW["Application Gateway v2 + WAF"]
    S -->|"Inbound HTTP/S app, global / multi-region"| FD["Azure Front Door + WAF (Premium for managed rules + Private Link origin)"]
    S -->|"Outbound / east-west L3-L7, FQDN & TLS inspection"| AFW["Azure Firewall (Premium for IDPS + TLS inspection)"]
    S -->|"Private access to PaaS"| PE["Private Endpoint (+ private DNS)"]
    S -->|"App Service must reach VNet"| VI["VNet Integration (outbound only)"]
    S -->|"Isolation from the shared platform"| ASE["App Service Environment v3 (ILB)"]
    S -->|"User → app/network access by identity"| GSA["Global Secure Access: Internet Access (SWG) / Private Access (ZTNA)"]
```

### 7.1 Azure Arc
- **Why:** Projects **non-Azure resources** — servers (Windows/Linux), Kubernetes clusters, data services, SQL Server — into Azure Resource Manager so **Azure Policy (machine configuration), Defender for Cloud (full Defender for Servers P2), Azure Monitor, Update Manager, and RBAC** work uniformly. Also the required control plane for **Defender for Containers on non-Azure K8s**.
- **License:** Arc itself is free (Azure resource); you pay for the services you enable (Defender plans, Log Analytics, policy guest configuration for Arc servers may be charged per server).
- **Limits:** Requires the Arc agent on the machine and **outbound 443** (no inbound); Arc is not AD domain join and not a management replacement for on-prem AD; a **direct MDE agent onboarding gives only Plan 1-level** Defender for Servers features.
- **When:** "Protect AWS/GCP/on-prem servers with Defender for Servers", "apply Azure Policy guest baselines to datacenter servers", "single inventory for multicloud".
- **⚡ Trap:** *"Enable Defender for Servers P2 and install the MDE agent directly for agentless scanning on-prem"* → use **Arc**. *"Arc requires VPN/ExpressRoute"* → outbound only.

### 7.2 Azure Key Vault
- **Why:** Central SaaS secret store: **secrets** (passwords, connection strings), **keys** (encryption keys for SQL TDE/CMK, storage, disk encryption), **certificates** (TLS with auto-renewal and App Gateway/Front Door integration). Control plane via **RBAC** or vault access policies; data plane audited.
- **License:** Azure consumption, Standard (software, **FIPS 140 Level 1**) vs **Premium** (HSM-protected keys, FIPS 140-3 **Level 3**) vs **Managed HSM** (single-tenant HSM pool, Level 3, dedicated).
- **Limits:** Not a general-purpose database; **soft-delete is always on** (recoverable, 90 days default) and **purge protection cannot be disabled once enabled**; vault names are globally unique; do not store secrets in code/configs — use **managed identities** wherever possible.
- **When:** "Rotate database credentials without redeploying", "CMK for SQL", "certificate lifecycle", "remove secrets from pipelines".
- **⚡ Trap:** *"Enable purge protection after deleting keys"* → must be enabled **before**; it's irreversible. *"Key Vault Premium is the only way to get HSM"* → Managed HSM is the dedicated single-tenant option. *"Store application secrets in a storage account because Key Vault is unavailable in this region"* → use another region's vault or managed identity.

### 7.3 Azure Firewall
- **Why:** Managed, cloud-native **stateful** network firewall for hub-and-spoke / secured virtual hub (Virtual WAN): 5-tuple + **FQDN/application rules** (SNI-based), NAT (DNAT/SNAT), service tags / FQDN tags, DNS proxy, threat-intelligence filtering, forced tunneling, central policy via **Azure Firewall Manager**.
- **License:** Azure consumption by SKU + data processed. **Basic** (≤250 Mbps, TI alert-only, no DNS proxy/web categories), **Standard** (≤30 Gbps, TI alert+deny, DNS proxy, web categories), **Premium** (≤100 Gbps, **IDPS, TLS inspection, full URL filtering, advanced categories, PCI DSS**). Upgrade Standard→Premium is in place; downgrade requires redeployment.
- **Limits:** It's network-layer (L3–L4 with app awareness) — **not** an HTTP request-level WAF; **JIT VM access does not support firewalls managed by Azure Firewall Manager** and needs the firewall in the same VNet; TLS inspection is compute heavy (test throughput).
- **When:** Centralized egress control, hub inspection, FQDN allow/deny for all workloads, IDPS/TLS inspection for regulated environments.
- **⚡ Trap:** *"Use Azure Firewall Standard basics to inspect TLS for malware"* → **Premium**. *"Use Azure Firewall to block SQL injection on the web app"* → **WAF**. *"Azure Firewall Basic blocks known malicious IPs"* → alert only.

### 7.4 Azure Web Application Firewall (WAF on Application Gateway / Front Door)
- **Why:** L7 HTTP(S) filtering against OWASP Top 10: managed rule sets (DRS/CRS), custom rules (rate limiting, geo-filtering, header checks), bot protection, per-site/per-URI policies, exclusions, Detection vs **Prevention** mode.
- **License:** Included with **Application Gateway v2 (WAF_v2)** or **Front Door** (custom rules in Standard; **managed rule sets + bot protection require Front Door Premium**).
- **Limits:** WAF only protects HTTP/HTTPS (no benefit for internal-only non-HTTP workloads); **legacy WAF configuration on App Gateway is being retired → use WAF policies**; Front Door Standard has no managed rules; App Gateway WAF is **regional**, not global; WAF fronts the app, it does not protect the origin from direct attack (needs Private Link origin or FDID header check).
- **When:** "PCI DSS requires a WAF in front of the payment site", "block injection/XSS at the edge", "rate-limit credential stuffing".
- **⚡ Trap:** *"Use a Network Security Group instead of WAF for SQL injection"* → NSGs are L3/L4. *"Enable WAF on Azure Firewall"* → HTTP rules are on App Gateway/Front Door. *"Front Door Standard with managed rule sets"* → Premium only.

### 7.5 Azure Front Door
- **Why:** Global HTTP(S) entry point: anycast edge (190+ PoPs), global L7 load balancing (latency/failover), CDN caching, TLS offload, **WAF**, health probes, path-based routing, Private Link origins, mutual TLS to clients.
- **License:** Azure consumption by **Standard** or **Premium** tier. Premium = managed WAF rule sets, bot protection, **Private Link origin**, more advanced rules.
- **Limits:** Not a firewall for non-HTTP; **does not support mTLS to origins** (client→Front Door mTLS only); WAF policies are **not inherited** across profile/domain/route scopes; the origin must verify traffic (Private Link or `AzureFrontDoor.Backend` service tag + **`X-Azure-FDID`** header).
- **When:** Multi-region web apps, global acceleration, "put a WAF in front of a globally distributed app", "hide the origin".
- **⚡ Trap:** *"Front Door Standard with Private Link origin"* → **Premium**. *"Allow Front Door by hard-coding its IPs"* → use the **service tag** (`AzureFrontDoor.Backend`), plus FDID validation. *"Front Door replaces Application Gateway when the app is in one region and needs L7 routing inside a VNet"* → App Gateway.

### 7.6 Azure App Service Environment (ASE)
- **Why:** **Fully isolated, single-tenant** App Service deployment injected into your VNet. **ILB ASE** gives private, non-public inbound (private DNS); apps scale on **Isolated v2/v4** plans; GPO-level corporate networking for the stamp; **no VNet Integration needed** because the app is already in the VNet.
- **License:** Isolated v2 SKUs; an **empty** ASE is billed as one Windows I1v2 instance until instances exist; dedicated host deployment has extra cost and limited regions; zone redundancy available; **no separate stamp fee** in v3 pricing model.
- **Limits:** Subnet must be large (**/24** recommended); a single ASE v3 supports ~200 instances (Iv2 plan up to 100); maintenance upgrade preference is a trade-off; it's not a WAF and doesn't replace private endpoints for **PaaS-to-PaaS** isolation.
- **When:** "Regulatory requirement: no shared tenancy, app fully inside our VNet", "outbound tied to a fixed dedicated IP", "legacy app requires domain join and access to on-prem resources".
- **⚡ Trap:** *"Use VNet Integration to make App Service private inbound"* → VNet Integration is **outbound only**; inbound private = **private endpoint** or **ILB ASE**. *"ASE v3 requires configuring VNet integration"* → unnecessary. *"ASE is the cheapest way to get private access to an App Service"* → private endpoint on multitenant App Service is far cheaper; ASE is for isolation.

### 7.7 Azure Virtual Desktop (AVD)
- **Why:** Desktop/app virtualization for all users, and a **controlled administrative platform**: **privileged access workstations (PAWs)/secure jump hosts** where admins perform tier-0 tasks from a compliant, isolated session — reverse-connect means **no inbound RDP ports**, and access is gated by Conditional Access + Intune compliance.
- **License:** Host pool type pooled vs personal; session hosts require entitlement: **Windows 11/10 Enterprise (multi-session) are licensed via M365 E3/E5/A3/A5/F3, Business Premium, Windows E3/E5, or Windows VDA per user**; **external commercial users = per-user access pricing** (enroll Azure subscription); **Windows Server** session hosts need **RDS CALs** + SA or RDS user subscriptions (per-user access pricing not available).
- **Limits:** AVD doesn't create isolation by itself (network/storage still shared); FSLogix for profiles; Entra-joined session hosts need their own SSO/auth configuration; it's not "Azure Bastion" — Bastion is the lightweight PaaS jump host.
- **When:** "Admins must run tier-0 tooling from a hardened, ephemeral cloud desktop", "VDI for contractors with no data on local disk".
- **⚡ Trap:** *"Use AVD instead of a firewall to isolate network traffic"* → no. *"External users need Windows VDA licenses"* → **per-user access pricing**. *"Windows Server session hosts can use per-user access pricing"* → not supported.

### 7.8 Azure Event Hubs
- **Why:** High-throughput, partitioned **event ingestion** platform (AMQP, Kafka, HTTPS): the standard pattern for **exporting security telemetry to a third-party SIEM** (Sentinel **data export rules**, Defender XDR streaming API, Azure Monitor diagnostic settings → Event Hubs → Splunk), event-driven automation, streaming to storage (Capture), and real-time anomaly pipelines.
- **License:** Azure consumption by **Throughput Unit / Processing Unit** (Basic, Standard, Premium, Dedicated); Capture is chargeable; **private endpoints** supported for network isolation.
- **Limits:** It's a pipe, not a store or query engine (retention ≤90 days max, typically 1 day); it does **not** parse or enrich; not a SIEM; Kafka surface ≠ full Kafka.
- **When:** "Keep Splunk as enterprise SIEM while adopting Defender/Sentinel", "send Defender for IoT alerts to a partner SIEM", "central event backbone".
- **⚡ Trap:** *"Query Event Hubs with KQL"* → Log Analytics/Sentinel. *"Use Service Bus for high-volume telemetry"* → Service Bus is messaging/queues, Event Hubs is streaming. *"Export Sentinel to Splunk via Sentinel's Log Analytics API only"* → the architectural answer is **data export → Event Hubs**.

### 7.9 Azure Policy
- **Why:** The **guardrail engine**: definitions → initiatives (e.g., MCSB, regulatory) → assignments at management groups/subscriptions/resource groups; **effects**: `deny` (block creation/change), `audit`, `append`, `modify` (tags/aliases for existing resources with **remediation tasks**), `deployIfNotExists` (remediate by deploying resources), `auditIfNotExists`, `disabled`, `manual`; exemptions; compliance reporting in Defender for Cloud.
- **License:** Free with Azure. **Azure Policy guest configuration** (machine configuration) needs Arc-enabled servers for on-prem; **regulatory compliance dashboard** requires a paid Defender for Cloud plan.
- **Limits:** `modify`/`deployIfNotExists` require a **managed identity** on the assignment and **`roleDefinitionIds`** (full role resource IDs, at least Contributor/Tag Contributor operations); `append` cannot fix existing resources; **`modify` tagging requires `mode: indexed`**; policy evaluates ARM control plane — it doesn't see inside VMs (→ machine configuration).
- **When:** "Enforce encryption/tags/region restrictions on all new resources", "remediate existing resources to a baseline", "map MCSB PV-1 to policy", "ensure diagnostic settings are always on (DINE)".
- **⚡ Trap:** *"Use Append to add tags to existing resources"* → **Modify + remediation task** (Deny doesn't remediate either). *"Policy can fix roles itself on first evaluation"* → needs managed identity + remediation. *"Azure Policy = Defender for Cloud"* → posture assessment vs enforcement.

---

## 8. Section 7 — DevSecOps & Development Tools

### 7.1 Microsoft Threat Modeling Tool
- **Why:** Design-time security review: build a **Data Flow Diagram** (external entities, processes, data stores, data flows, **trust boundaries**), auto-generate threats by **STRIDE** per element, triage with mitigations/out-of-scope, produce a report as an SDL artifact.
- **License:** Free desktop tool (Microsoft, Windows); no Azure license.
- **Limits:** **Not a scanner**, not a pen test, no runtime view; needs the design (DFD) to be accurate; the value is the conversation + mitigations, revisited when the architecture changes. STRIDE = Spoofing, Tampering, Repudiation, Information disclosure, DoS, Elevation of privilege.
- **When:** "Review a new architecture for security flaws before development begins", "business-critical third-party app due diligence", "design an authentication flow".
- **⚡ Trap:** *"Run the Threat Modeling Tool in the release pipeline against production"* → design-time only. *"STRIDE is a vulnerability scanner taxonomy"* → design-level threat categories.

### 7.2 Azure Repos / Azure DevOps
- **Why:** The DevSecOps platform: Git repos (**Azure Repos**), **Pipelines** (CI/CD), Boards, Artifacts, Test Plans; integrates **SAST/DAST/SCA/IaC/secret scanning** via marketplace extensions and the **Microsoft Security DevOps task (`MicrosoftSecurityDevOps@1`)**; findings surface in **Defender for Cloud → DevOps security** for code-to-cloud context.
- **License:** Azure DevOps Basic (free for small teams, per-user extras); **code/secret/dependency scanning findings in Azure DevOps require GitHub Advanced Security for Azure DevOps (GHAzDO)**; **IaC scanning** works via the Microsoft Security DevOps extension without GHAS; Azure Policy/defender for Cloud DevOps connectors are free (Defender CSPM adds code-to-cloud/attack-path context).
- **Limits:** Azure Pipelines is not a security product — controls live in gates; a scan that isn't a **gate** is only a report; Azure DevOps ≠ GitHub (separate licensing for GHAS vs GHAzDO).
- **When:** "Block PRs with critical SAST findings", "scan Bicep/Terraform before deploy", "show security findings in the developer's workflow".
- **⚡ Trap:** *"Enable GitHub Advanced Security for Azure DevOps to get IaC scanning"* → IaC works without it; GHAS is for **code/secret/dependency**. *"Connecting Azure DevOps to Defender for Cloud requires GHAzDO"* → connector is free; findings depth depends on GHAS.

### 7.3 Dependabot (GitHub Advanced Security)
- **Why:** **Software composition analysis (SCA)**: detects vulnerable open-source dependencies (Dependabot **alerts**), opens PRs to upgrade to safe versions (**Dependabot security updates**), scheduled **version updates**; keep SBOM/manifest hygiene; supply-chain risk reduction.
- **License:** GitHub-native: free for public repos; private repos require **GitHub Advanced Security (GHAS, now also bundled as GitHub Secret Protection & Code Security plans)**; in **Azure DevOps** it arrives via **GHAzDO**. Defender for Cloud shows dependency findings via the DevOps connector.
- **Limits:** Dependabot is **dependency-based** — it is **not SAST** (that's CodeQL) and not a container image scanner (Defender for Containers/registry scanning); it doesn't fix code logic or runtime config; PRs can be many → needs grouping/auto-merge policy.
- **When:** "Log4Shell-class exposure — which repos use the vulnerable version?", "automate patching of npm/NuGet/PyPI dependencies", "supply-chain risk (SCA) gate in the pipeline".
- **⚡ Trap:** *"Dependabot finds SQL injection in our code"* → SAST (CodeQL/SonarQube). *"Dependabot scans the container image"* → Defender for Containers / registry scanning. *"Dependabot works on Azure Repos for free"* → needs GHAzDO.

---

## 9. Cross-product disambiguation matrices (the highest-yield pages)

### 9.1 "Which Defender plan?" chooser

```mermaid
flowchart TD
    A{"What asset?"} -->|"Identity: cloud"| B["Entra ID Protection<br/>(P2)"]
    A -->|"Identity: on-prem AD"| C["Defender for Identity"]
    A -->|"Email / Teams / SharePoint"| D["Defender for Office 365<br/>P1 vs P2"]
    A -->|"SaaS / OAuth apps"| E["Defender for Cloud Apps"]
    A -->|"Endpoints"| F["Defender for Endpoint<br/>P1 vs P2"]
    A -->|"Servers"| G["Defender for Servers P1/P2<br/>(Arc for hybrid)"]
    A -->|"Containers / K8s"| H["Defender for Containers"]
    A -->|"App Service runtime"| I["Defender for App Service"]
    A -->|"Storage / DB / AI"| J["Defender for Storage / Databases / AI services"]
    A -->|"Internet exposure"| K["Defender EASM"]
    A -->|"Posture + paths + CIEM"| L["Defender CSPM"]
```

### 9.2 "Which tool for which requirement?" (memorize the right column)

| Requirement (exam phrasing) | Correct answer | Classic distractor |
|---|---|---|
| "Real-time revocation of live sessions when a password changes" | **CAE** | shorten token lifetime |
| "Block a risky service principal" | **CA for workload identities** (Block only, Workload Identities Premium) | CA on a group containing the SP |
| "Protect a managed identity" | **Access reviews + least-privilege RBAC** | CA for workload identities |
| "Publish on-prem web app, no VPN, SSO" | **Entra Application Proxy** | Private Access / Internet Access |
| "Replace VPN for any TCP/UDP private app, per-app CA" | **Entra Private Access** | Application Proxy |
| "Stop users bypassing corporate controls on third-party tenants" | **Tenant restrictions v2** | B2B outbound settings |
| "Legacy LDAP/Kerberos app in Azure" | **Entra Domain Services** | AD DS on VMs (only if full AD needed) |
| "Detect DCSync on-prem" | **Defender for Identity** | Entra ID Protection |
| "Detect leaked hybrid credentials" | **PHS + Entra ID Protection** | federation only |
| "Cross-domain incident correlation" | **Defender XDR** | Sentinel |
| "Keep existing SIEM, add Microsoft telemetry" | **Event Hubs export** | replace Sentinel connectors |
| "Automate incident triage in Sentinel" | **Automation rule → playbook** | analytics rule |
| "Detect attacker credential access on endpoints" | **Defender XDR deception (decoys/lures)** | MDI honeytoken (AD accounts only) |
| "Attack path from internet to sensitive DB" | **Defender CSPM attack path analysis** | Defender for Servers |
| "Multicloud entitlement right-sizing" | **Defender CSPM — CIEM** | Entra Permissions Management (deprecated) |
| "Agentless VM scanning, FIM, JIT" | **Defender for Servers P2** | Plan 1 / MDE P2 |
| "Discover unknown internet-facing assets" | **Defender EASM** | Defender CSPM inside-out finding |
| "Block DBA from reading a column" | **Always Encrypted** | TDE / DDM / RLS |
| "Restore files encrypted in place" | **Versioning + Files Restore** | Recycle Bin |
| "Isolate two departments' Teams/SharePoint" | **Information Barriers** | DLP |
| "Block card numbers pasted in Teams" | **Purview DLP (Teams location)** | Information Barriers |
| "Prove GDPR/NIST coverage" | **Compliance Manager** | Microsoft Secure Score |
| "Where does sensitive data live now?" | **Content Explorer** | Activity Explorer |
| "Stop a standard user from needing local admin" | **Intune EPM** | AppLocker / LAPS |
| "Privileged role is eligible only, act on demand" | **PIM** | JIT VM access |
| "Open RDP only on approval for 2 hours" | **JIT VM access (Defender for Cloud)** | PIM |
| "Secure admin access plane with no public IP" | **Azure Bastion / AVD PAW** | open NSG rule |
| "Inspect outbound TLS for malware" | **Azure Firewall Premium** | Standard |
| "Global web app with WAF + hiding origin" | **Front Door Premium + WAF + Private Link origin** | App Gateway WAF (regional) |
| "Single-region L7 LB with WAF" | **Application Gateway WAF v2** | Front Door |
| "Isolation from shared App Service multi-tenancy" | **ASE v3 (ILB)** | VNet integration |
| "Private inbound to an App Service" | **Private endpoint** | VNet integration |
| "App Service reaching SQL privately (outbound)" | **VNet integration** | Service endpoint / private endpoint |
| "Serve internal users from a VM without public RDP" | **Bastion / AVD host pool** | RDP + NSG |
| "Screen Source code before merge" | **SAST (CodeQL/GHAS)** | DAST |
| "Test the running staging site" | **DAST** | SAST |
| "Vulnerable npm package" | **Dependabot (SCA)** | CodeQL |
| "Design-level flaw review" | **Threat Modeling Tool (DFD + STRIDE)** | penetration test |
| "Secrets leaked in Git history" | **Secret scanning (GHAS/GHAzDO)** | Dependabot |
| "Scan Terraform/Bicep before deploy" | **IaC scanning (Microsoft Security DevOps)** | runtime policy |
| "Classify and encrypt on creation" | **Sensitivity labels (Information Protection)** | DLP |
| "Monitor prompts sent to ChatGPT" | **DSPM for AI + DLP for AI** | Defender for Cloud Apps |
| "Detect unmanaged OT without touching it" | **Defender for IoT SPAN/TAP sensor** | active scanning / agents |

### 9.3 Defender for Office 365 vs Defender for Cloud Apps vs Entra Internet Access

| Need | MDO | MDA | Internet Access |
|---|---|---|---|
| Email phishing/links/attachments | ✔ | — | — |
| SaaS app discovery/shadow IT | — | ✔ | partial (web categories via SWG) |
| Session controls in a sanctioned SaaS app | — | ✔ (CA App Control, needs Entra P1) | — |
| Block OAuth-consented malicious app | — | ✔ + App Governance | — |
| Egress filtering by URL category for all internet | — | — | ✔ |
| Block download from unmanaged device | — | ✔ (browser session) | — |

### 9.4 Storage & data protection matrix

| Requirement | Answer | Out-of-scope distractor |
|---|---|---|
| Protect data at rest for the whole database | **TDE** | Always Encrypted is column-level |
| Hide plaintext from DBA/cloud admin | **Always Encrypted** (client-side) | DDM (masking), RLS |
| Range/LIKE queries on encrypted columns | Always Encrypted **with secure enclaves** | deterministic AE |
| Mask values for non-privileged users | **Dynamic Data Masking** | encryption |
| Filter rows per user | **Row-level security** | DDM |
| Readable secondary region during outage | **RA-GRS / RA-GZRS** | GRS (secondary unreadable) |
| Automatic regional replication, no app changes | **GRS/GZRS + Microsoft-managed keys** | CMK adds dependencies |
| Recover accidentally deleted vault/keys | **Soft delete (always on) + purge protection (cannot be undone)** | — |

---

## 10. Licensing bundle decoder (what turns on what)

| Bundle / plan | Security-relevant contents (high level) |
|---|---|
| **Microsoft 365 E3** | Entra ID P1, Intune P1, **Defender for Office 365 P1 (from July 1, 2026)**, Defender for Endpoint P1, Purview core (labeling basics, DLP policy basics), **from July 2026 Intune Plan 2 + Remote Help + Advanced Analytics** |
| **Microsoft 365 E5** | All E3 + **Entra ID P2** (CA risk + PIM), **Defender for Endpoint P2**, **Defender for Office 365 P2**, **Defender for Identity**, **Defender for Cloud Apps**, **Purview E5** (DLP, IP auto-labeling, IRM, eDiscovery, Compliance Manager premium), **Intune Suite capabilities (EPM, Cloud PKI, Enterprise App Management) from July 2026** |
| **Microsoft Defender Suite** (ex-"M365 E5 Security") | Entra ID P2, MDE P2, MDO P2, MDI, MDA — without Purview |
| **Microsoft Purview Suite** | DLP, Information Protection, Compliance Manager, IB, DSPM, eDiscovery etc. |
| **Enterprise Mobility + Security (EMS) E5** | Entra ID P2, Defender for Identity, Defender for Cloud Apps, Intune, AIP P2 |
| **Microsoft 365 Business Premium (SMB)** | Entra ID P1, Intune, Defender for Business, Defender for Office 365 P1, Purview basic |
| **Microsoft Entra Suite** (requires Entra ID P1/P2) | **Private Access + Internet Access + ID Governance + ID Protection + Verified ID (premium)** |
| **Entra ID Governance** | Lifecycle workflows, entitlement management advanced, access reviews advanced, PIM for Groups, ML reviews (on top of P2) |
| **Intune add-ons / Suite** | **EPM**, Remote Help, Advanced Analytics, **Microsoft Cloud PKI**, Enterprise App Management, firmware OTA, Tunnel for MAM (standalone add-on or Suite; also distributed into M365 tiers from July 2026) |
| **Azure consumption (no per-user license)** | Defender for Cloud plans, Defender CSPM, Defender for Servers/Storage/Containers/App Service, Defender EASM assets, **Sentinel**, Azure Firewall, Front Door, WAF, App Gateway, Event Hubs, Key Vault, ASE, AVD (hosting), **Domain Services**, **Threat Modeling Tool (free)** |
| **Workload Identities Premium** | CA for workload identities + risky workload identity reporting |
| **GitHub Advanced Security / GHAzDO** | Code scanning (CodeQL), secret scanning, Dependabot/dependency review |
| **Microsoft Agent 365 / M365 E7** | Entra Agent ID / Conditional Access for **agents**, Purview for agentic workloads |

**Rule of thumb for the exam:** *per-user bundles (E3/E5/EMS/Suites) secure people, identities, and data; per-resource Azure plans secure workloads and cloud posture; Sentinel/Firewall/Front Door/Event Hubs are consumption.*

---

## 11. Recent, exam-relevant changes (2025 → 2026)

1. **Sentinel in the Defender portal is the default** for workspaces onboarded after **July 1, 2025**; the Defender XDR connector is automatic and per-product alert connectors disconnect; disable Sentinel incident-creation rules. (Unified SOC / "ISOC" transition guidance exists.)
2. **Microsoft Entra Permissions Management deprecated** — CIEM is now native in **Defender CSPM**. Do not propose Permissions Management.
3. **Defender for Cloud plan retirements:** new enablement blocked for **Defender for AKS, ACR (→ Defender for Containers), Defender for DNS (→ Defender for Servers P2), Defender for Key Vault / ARM (→ fixed pricing model)**.
4. **Defender for Office 365 Plan 1 is included in Microsoft 365 E3 / Office 365 E3 from July 1, 2026**.
5. **Intune Suite capabilities move into Microsoft 365 tiers (July 2026):** E3 → Plan 2 + Remote Help + Advanced Analytics; E5/E7 → adds **EPM, Cloud PKI, Enterprise App Management**.
6. **Purview data governance (Unified Catalog + classic governance incl. Data Map governance)** is being retired and consolidated into **Microsoft Fabric**; existing governance stays in maintenance mode through **November 12, 2027**. **Purview data security & compliance (DLP, IP, DSPM, eDiscovery, Compliance Manager) is unaffected.** New governance accounts can't be created.
7. **Purview "DSPM for AI (classic)" → new DSPM** with AI app/agent support; Purview security for agents in Fabric/Foundry aligned to **E7 / Agent365** SKUs.
8. **Operational Technology:** Defender for IoT OT sensors remain passive-first (SPAN/TAP/RSPAN/ERSPAN); active monitoring (WMI / reverse DNS) is opt-in and can cause downtime.
9. **MCSB v2 (preview)** adds an **AI Security** domain and >420 Azure Policy definitions — expect AI security posture wording in new stems.

---

## 12. Top traps — quick-fire list (cover the right column, quiz yourself)

| Stem says… | Wrong reflex | Right answer |
|---|---|---|
| "Detect leaked credentials for hybrid users" | enable federation | **password hash synchronization** |
| "Session revocation in near-real time" | token lifetime | **CAE** |
| "Risky service principal, block tokens" | CA on group | **CA for workload identities**, direct assignment |
| "Risky managed identity" | CA target | access review / RBAC least privilege |
| "Publish internal web app via SSO" | VPN | **Application Proxy** |
| "Any TCP/UDP internal app, no VPN" | Application Proxy | **Private Access** |
| "Inspect outbound internet traffic" | Defender for Cloud Apps | **Internet Access** |
| "Sign in to third-party tenants with personal accounts" | outbound settings | **tenant restrictions v2** |
| "Cross-cloud B2B with GCC" | direct connect | **Microsoft cloud settings** on both tenants |
| "Legacy Kerberos app in Azure" | AD DS VMs | **Domain Services** |
| "DCSync / golden ticket" | Entra ID Protection | **Defender for Identity** |
| "On-prem server full Defender for Servers P2" | MDE agent | **Azure Arc** |
| "Attack path / CIEM / agentless scan" | Defender for Servers | **Defender CSPM** |
| "JIT VM access" | PIM | **JIT VM access** (Servers P2) |
| "Tag remediation on existing resources" | Append | **Modify + remediation task** |
| "Origin must reject direct internet" | WAF only | **Private Link origin or FDID + service tag** |
| "DBAs must not read column" | TDE | **Always Encrypted** |
| "Ransomware in-place encryption recovery" | Recycle Bin | **versioning / Files Restore** |
| "Departmental communication isolation" | DLP | **Information Barriers** |
| "Block sensitive chat message" | IB | **DLP** |
| "Compliance score / auditors" | Secure Score | **Compliance Manager** |
| "Where is sensitive data now" | Activity Explorer | **Content Explorer** |
| "Remove local admin, allow approved app elevation" | AppLocker | **Intune EPM** |
| "Just-in-time admin role" | JIT VM | **PIM** |
| "Global web app, managed WAF rules, private origin" | App Gateway | **Front Door Premium** |
| "Single-region L7 + WAF" | Front Door | **Application Gateway WAF v2** |
| "App Service reachable only privately" | VNet integration | **private endpoint / ILB ASE** |
| "App Service must reach SQL privately" | private endpoint | **VNet integration** |
| "Fully isolated App Service" | VNet integration | **ASE v3** |
| "SAST in pre-commit" | DAST | **SAST early, DAST test stage** |
| "Vulnerable dependency" | SAST | **Dependabot (SCA)** |
| "Design review" | pen test | **Threat Modeling Tool** |
| "Splunk must keep logs" | replace connectors | **Event Hubs export** |
| "Onboard Sentinel to Defender portal" | keep incident rules | **disable Sentinel incident creation** |
| "AI prompt leakage monitoring" | Defender for Cloud Apps | **DSPM for AI + DLP for AI** |
| "OT visibility without disruption" | active scan | **passive SPAN/TAP sensor** |

---

## 13. Reference links (Microsoft Learn — verify before exams)

- Exam study guide (skills measured Oct 21, 2026): `learn.microsoft.com/credentials/certifications/resources/study-guides/sc-100`
- Defender for Cloud plans & CSPM tiers: `learn.microsoft.com/azure/defender-for-cloud/defender-for-cloud-introduction`, `.../concept-cloud-security-posture-management`
- Defender for Servers plans: `learn.microsoft.com/azure/defender-for-cloud/plan-defender-for-servers-select-plan`
- Defender CSPM / CIEM: `learn.microsoft.com/azure/defender-for-cloud/permissions-management`
- Defender EASM billable assets & CSPM integration: `learn.microsoft.com/azure/external-attack-surface-management/understanding-billable-assets`, `.../azure/defender-for-cloud/concept-easm`
- Defender for Office 365 P1 vs P2: `learn.microsoft.com/defender-office-365/mdo-about`
- Defender for Identity entity tags / licensing: `learn.microsoft.com/defender-for-identity/entity-tags`, `.../defender-for-identity/technical-faq`
- Defender for Containers: `learn.microsoft.com/azure/defender-for-cloud/defender-for-containers-deployment-overview`
- Defender for App Service: `learn.microsoft.com/azure/defender-for-cloud/defender-for-app-service-introduction`
- Entra licensing & Entra Suite: `learn.microsoft.com/entra/fundamentals/licensing`
- ID Governance licensing: `learn.microsoft.com/entra/id-governance/licensing-fundamentals`
- CA for workload identities: `learn.microsoft.com/entra/identity/conditional-access/workload-identity`
- ID Protection licensing: `learn.microsoft.com/entra/id-protection/overview-identity-protection`
- GSA / Internet & Private Access: `learn.microsoft.com/entra/global-secure-access/overview-what-is-global-secure-access`
- External ID pricing (MAU 50k free): `learn.microsoft.com/entra/external-id/external-identities-pricing`
- Domain Services sync & hardening: `learn.microsoft.com/entra/identity/domain-services/synchronization`, `.../secure-your-domain`
- Application Proxy / VNet integration: `learn.microsoft.com/azure/app-service/overview-vnet-integration`
- Information Barriers: `learn.microsoft.com/purview/information-barriers`, `.../information-barriers-teams`
- Compliance Manager: `learn.microsoft.com/purview/compliance-manager-scoring`
- Purview Data Map billing & retirement note: `learn.microsoft.com/purview/data-map`
- DSPM for AI prerequisites: `learn.microsoft.com/purview/dspm-for-ai-considerations`
- Intune plans & add-ons: `learn.microsoft.com/intune/fundamentals/licensing`, `.../intune/fundamentals/add-ons`
- EPM rules & planning: `learn.microsoft.com/intune/epm/overview`, `.../epm/create-elevation-rules`, `.../epm/deployment-planning`
- Sentinel billing / free data: `learn.microsoft.com/azure/sentinel/billing`
- Sentinel in Defender portal: `learn.microsoft.com/azure/sentinel/microsoft-sentinel-onboard`
- Azure Firewall SKUs: `learn.microsoft.com/azure/firewall/features-by-sku`
- WAF platform comparison: `learn.microsoft.com/azure/networking/design-guide/web-application-firewall`
- Front Door origin security: `learn.microsoft.com/azure/frontdoor/origin-security`
- ASE v3 vs multitenant: `learn.microsoft.com/azure/app-service/environment/ase-multi-tenant-comparison`
- AVD licensing: `learn.microsoft.com/azure/virtual-desktop/licensing`
- Azure Policy modify effect: `learn.microsoft.com/azure/governance/policy/concepts/effect-modify`
- Key Vault tiers & recovery: `learn.microsoft.com/azure/key-vault/general/overview`, `.../key-vault/general/key-vault-recovery`
- Defender for Cloud DevOps security / GHAzDO: `learn.microsoft.com/azure/defender-for-cloud/defender-for-devops-introduction`, `.../devops-support`
- Secure DevOps (Zero Trust): `learn.microsoft.com/security/zero-trust/develop/secure-devops-environments-zero-trust`
- Threat modeling (SDL): `learn.microsoft.com/compliance/assurance/assurance-threat-modeling`

---

**Tutor's closing note:** for SC-100 you are not asked "what does this button do" — you are asked *"which two capabilities together satisfy this requirement under this constraint (licensing, no agents, on-prem, adversarial)?"*. Every trap in §12 is a *pair* of products. Drill the pairs, not the products.
