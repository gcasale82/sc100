Verified the two answers that turn on product semantics (secure score vs. MCSB, and the security-strategy approval chain). Here are 13 self-contained files plus a pattern index.

---

## 📄 `sc100-cs-01-zerotrust-mcra.md`

# Case Study 1 — Tailwind Traders: Design a Zero Trust Solution (MCRA)

| | |
|---|---|
| **Domain** | D1 Best practices & priorities (20–25%) + D2 Identity (25–30%) |
| **Reference** | MCRA + Zero Trust (Verify explicitly · Least privilege · Assume breach) |
| **Three asks** | Identity proofing (passwordless/MFA + risk) · Endpoint integrity · Network filtering & segmentation |

## 1. Requirement decomposition

| CISO requirement | Zero Trust pillar | MCRA capability layer |
|---|---|---|
| Passwordless or MFA for all users | Verify explicitly | Identity provider + Conditional Access + authentication methods |
| Measure risk with threat intelligence & behavior analytics | Verify explicitly (continuous) | Entra ID Protection + Defender for Identity/Cloud Apps signals |
| Endpoints require device integrity | Verify explicitly (device) | Intune compliance + Defender for Endpoint + device attestation |
| Basic traffic filtering + segmentation to isolate critical/vulnerable resources | Assume breach (blast radius) | NSG/ASG + Azure Firewall + Private Endpoint + VNet Manager security admin rules |

## 2. Design Task 1 — Passwordless/MFA + risk analytics

**Options (MCRA sequence: identity → device → network):**

| Option | What it does | Trade-off |
|---|---|---|
| **A. Conditional Access + authentication strengths** | All users must sign in with **phishing-resistant MFA** (FIDO2/passkeys, Windows Hello for Business, certificate-based); block legacy auth; require MFA for all cloud apps | Requires Entra ID P1 (P2 for risk); must exclude break-glass accounts |
| **B. Passwordless deployment (FIDO2 keys / WHfB / Authenticator passkeys) + Temporary Access Pass** | Removes password as the primary factor; TAP bootstraps onboarding and recovery | Needs device support; roll-out planning |
| **C. Entra ID Protection risk policies** | User risk + sign-in risk → require password change / block / MFA; **leaked credentials** detection | Requires **Entra ID P2**; leaked creds for hybrid users require **PHS** |
| **D. Defender for Identity + Defender for Cloud Apps signals** | On-prem AD attack detection (DCSync, pass-the-hash) and SaaS/impossible-travel signals feeding risk | Needs DC sensors / app connectors |

**Chosen design:** Passwordless-first (`A + B`) as the default, `C` for continuous risk-based evaluation, `D` for signal enrichment, all enforced through **Conditional Access**, plus **PIM** for privileged roles and **CAE** for near-real-time session revocation.

```mermaid
flowchart LR
    U["User"] -->|"FIDO2 / Windows Hello / passkey"| ENT["Microsoft Entra ID"]
    ENT --> CA["Conditional Access<br/>• all users: phishing-resistant MFA<br/>• block legacy auth<br/>• user risk high → force password reset<br/>• sign-in risk medium/high → MFA or block"]
    IP["Entra ID Protection<br/>user risk · sign-in risk"] --> CA
    MDI["Defender for Identity<br/>(on-prem AD signals)"] --> IP
    MDA["Defender for Cloud Apps<br/>(impossible travel, mass download)"] --> IP
    CA -->|"grant"| APP["SaaS · PaaS · IaaS · on-prem"]
    CAE["Continuous Access Evaluation<br/>token revocation on risk/password change"] -.-> APP
    PIM["PIM — privileged roles<br/>eligible + MFA + approval"] --> CA
```

**Decision rationale:** Conditional Access is the only policy engine that can require evidence of identity *and* device state for every token; authentication strengths (not plain "MFA") is what actually blocks AiTM phishing. Risk policies add continuous evaluation instead of one-time verification.

## 3. Design Task 2 — Endpoint integrity

| Layer | Control | Why |
|---|---|---|
| Device registration | **Microsoft Entra join / hybrid join**, Intune MDM enrollment | Identity-bound device record |
| Integrity attestation | **Windows Hello for Business** (TPM-bound), **device health attestation**, Trusted Boot / Secure Boot / TPM 2.0, Credential Guard, HVCI | Proves device integrity to the IdP |
| Compliance | **Intune compliance policy**: OS version, disk encryption (BitLocker), firewall/AV, Defender for Endpoint risk level, hardware requirements | One boolean consumed by CA |
| Risk | **Defender for Endpoint device risk score** → Intune compliance threshold | Continuous, not once-at-enrollment |
| Enforcement | **Conditional Access: require device to be compliant + hybrid-joined + MFA** | Only compliant/integrity-verified devices get tokens |
| BYOD | **App protection policies (MAM)** + "require app protection policy" CA grant | App-level controls without enrollment |
| Non-compliant handling | App protection conditional launch, block, remote selective wipe | Blast-radius control |

```mermaid
flowchart LR
    D["Endpoint"] -->|"Entra join + Intune enroll"| INT["Intune<br/>compliance policy<br/>BitLocker · AV/EDR · OS build · TPM"]
    D --> MDE["Defender for Endpoint<br/>device risk score"]
    MDE --> INT
    INT -->|"compliant / non-compliant"| CA["Conditional Access"]
    CA -->|"grant: compliant device<br/>OR app protection policy<br/>OR hybrid-joined"| RES["Cloud apps & data"]
    CA -->|"non-compliant"| BLK["Block + Conditional Access<br/>report-only first"]
```

**Two valid architectures to present:** (1) **Device-based**: MDM-enrolled corporate devices, compliance + hybrid join — strongest assurance. (2) **App-based**: BYOD with **Intune MAM** app protection policies; no enrollment, less device-level assurance. Choose (1) for line-of-business and admin access, (2) for contractor/mobile scenarios.

## 4. Design Task 3 — Network filtering and segmentation (≥2 options)

| Option | Mechanism | Strength | Weakness |
|---|---|---|---|
| **A. NSG + ASG micro-segmentation** | Application Security Groups group NICs by workload role; NSG rules reference ASGs, default-deny inbound; subnet per tier | Free, simple, per-subnet/NIC | Distributed; hard to govern at 100+ subscriptions; no L7 |
| **B. Hub-and-spoke with Azure Firewall** | Firewall in connectivity subscription, UDR `0.0.0.0/0` from spokes, FQDN/application rules, DNS proxy; Firewall Manager policy at MG scope | Central egress inspection, logging, TI filtering | Cost; throughput; needs Premium for IDPS/TLS inspection |
| **C. Azure Virtual Network Manager — security admin rules** | Central rules applied to dynamic network groups across subscriptions, evaluated *before* NSGs | Enforce at scale, consistent across subscriptions | Rule-model limits; still L3/L4 |
| **D. Private Endpoint + disable public network access** | Removes the public data path entirely (storage, SQL, Cosmos, App Service) | Strongest exfil control | DNS integration, per-service cost |
| **E. Defender for Cloud adaptive network hardening** | ML-based NSG recommendations for VMs after learning period | Data-driven tightening | Recommendation only, not enforcement |

**Final decision (recommended architecture):** **A + B + D + C**-layered:
- Connectivity subscription hosts **Azure Firewall** (egress) + gateway + DNS.
- Spoke subnets carry **NSG default-deny** with **ASG**-based rules.
- Business-critical/vulnerable resources (databases, payment, admin hosts) are isolated by **Private Endpoint + public network access disabled** and placed in a dedicated subnet with no internet.
- **VNet Manager security admin rules** enforce "no internet from the critical subnet" across subscriptions.
- Break-glass: **JIT VM access** + **Azure Bastion** for admin, never public RDP.

```mermaid
flowchart TB
    subgraph HUB["Connectivity subscription (hub)"]
        AFW["Azure Firewall + DNS proxy<br/>Firewall Manager policy"]
        GW["VPN / ExpressRoute Gateway"]
        PDNS["Private DNS zones"]
    end
    subgraph SPOKE["Workload subscription (spoke)"]
        WEB["Web tier subnet<br/>NSG deny-by-default + ASG"]
        APPT["App tier subnet"]
        CRT["Critical subnet<br/>no internet route"]
        PE["Private Endpoints<br/>SQL · Storage · Key Vault"]
        CRT --> PE
        WEB --> APPT --> CRT
    end
    WEB -->|"UDR 0.0.0.0/0"| AFW --> INET["Internet"]
    SPOKE -.->|"VNet Manager security admin rules<br/>(deny internet from critical)"| SPOKE
    ADM["Admin"] -->|"Bastion / JIT (no public RDP)"| CRT
```

## 5. Design Task 4 — How MCRA is incorporated

MCRA is used as the **design blueprint and requirements checklist**, not a product list:
1. **Map requirements to MCRA capability layers** (identity, device, data, network, operations) so nothing is missing.
2. **Use MCRA to sequence modernization**: identity → device → data → network → SecOps (never network-first).
3. **Reference MCRA business-critical asset protection patterns**: dedicated subscription, Private Endpoint, no internet, JIT, PIM, immutable backups, Defender CSPM attack paths.
4. **Align with CAF & WAF**: landing zone architecture, policy-driven guardrails (MCSB initiative), Azure Policy Deny for public endpoints.
5. **Resilience**: zone redundancy, paired regions, Azure Backup, tested restores (BCDR pattern in MCRA).
6. **Operations**: Defender XDR + Sentinel + automation rules + Security Copilot for continuous improvement.

## 6. Licensing map

| Capability | License |
|---|---|
| Conditional Access, authentication strengths, dynamic groups | Entra ID P1 (M365 E3) |
| ID Protection risk policies, PIM | Entra ID P2 (M365 E5) |
| Intune compliance + MAM | Intune P1 / M365 E3/E5 |
| Defender for Endpoint P2, Defender for Identity, MDA | Defender Suite / M365 E5 |
| Azure Firewall, Private Link, VNet Manager, Private DNS | Azure consumption (VNet Manager free) |
| Defender for Cloud (Defender CSPM) for adaptive hardening | Defender for Cloud plan |

## 7. Exam traps

| ❌ Distractor | ✅ Correct |
|---|---|
| "Require MFA only for administrators" | All users — phishing-resistant **authentication strength**, not generic MFA |
| "Use Azure AD Free security defaults for passwordless + risk" | Security defaults give basic MFA only; risk needs **Entra ID P2 (ID Protection)** |
| "Enable 'Require MFA' and you get risk-based access" | Risk conditions are **ID Protection (P2)**, evaluated by CA |
| "Use a VPN as the segmentation boundary" | Segmentation = NSG/ASG + firewall + Private Endpoint; VPN is connectivity |
| "NSG per subscription is enough at scale" | **VNet Manager security admin rules** / firewall policy at MG scope |
| "Service Endpoint isolates the data path" | **Private Endpoint** + public network access disabled |
| "Block legacy auth is optional" | Legacy auth bypasses CA → block it |
| "Device compliance alone gives integrity" | Compliance is a policy boolean; integrity = TPM/WHfB/attestation + Defender device risk |
| "Deploy Defender for Cloud for network segmentation" | Defender recommends; Firewall/NSG/Policy enforce |
| "CA policies apply to service principals in a group" | SPs must be assigned as **workload identities** (Block only) |

## 8. References
`learn.microsoft.com/security/zero-trust/zero-trust-overview` · `.../zero-trust/microsoft-reference-architecture` · `.../entra/identity/authentication/howto-password-ban-bad` (passwordless/auth strengths) · `.../entra/id-protection/overview-identity-protection` · `.../intune/device-security/compliance` · `.../azure/virtual-network-manager/concept-security-admins`

---

## 📄 `sc100-cs-02-architecture-best-practices.md`

# Case Study 2 — Tailwind Traders: Architecture Best Practices

| | |
|---|---|
| **Domain** | D1 Best practices (20–25%) + D3 Posture |
| **Asks** | Security strategy principles · who approves · posture/risk tool · policy tool · isolated environment for AI/Robotics incubation |

## 1. Security strategy principles (answer in this order)

| # | Principle | Meaning in this project |
|---|---|---|
| 1 | **Zero Trust** | Verify explicitly · least privilege · assume breach. Applied to remote workers (MFA + geo) and to the platform (no implicit trust in a network) |
| 2 | **Secure by design / secure by default** | Landing zone guardrails, Azure Policy deny, MCSB baseline, no public endpoints by default |
| 3 | **Risk-based prioritization** | Protect the business-critical assets first (Defender CSPM attack paths, secure score, exposure management) |
| 4 | **Defense in depth** | Identity + device + data + network + operations layers, not one strong control |
| 5 | **Least privilege & separation of duties** | PIM, Azure RBAC scoped to MG/subscription, no standing Owner |
| 6 | **Continuous improvement / assume compromise** | MTTD/MTTR focus, threat intelligence-driven hardening, incident readiness (Sentinel soaks, tabletop) |
| 7 | **Resilience (BCDR)** | Immutable backups, paired regions, tested restore, non-negotiable ransomware posture |
| 8 | **Compliance & data residency by design** | Regulatory compliance dashboard, allowed-location policies, Purview |
| 9 | **Secure the supply chain / DevSecOps** | SDL, threat modeling, scanning gates (fits the AI/Robotics team) |
| 10 | **AI security** | Protect AI workloads and Copilot/agent data (DSPM for AI, Azure AI services security, MCSB AI domain) |

## 2. Who approves the security strategy?

| Role | Responsibility | Approval authority |
|---|---|---|
| **CISO** | Owns and authors the strategy | **Owns** it |
| **CIO** | Provides technology roadmap alignment, budget | Endorses |
| **CEO / Board (audit & risk committee)** | Executive sign-off, risk appetite | **Approves** the strategy and accepts residual risk |
| **Chief Risk Officer / Internal Audit** | Regulatory and audit alignment | Reviews |
| **Business owners** | Accountable for critical asset protection | Consults |
| **Legal / Privacy / Compliance** | GDPR, industry regulators | Reviews |
| **Cloud Strategy / Cloud Security / Cloud Adoption / CCoE teams** | Define, implement, operate | Contributes and executes |

**Answer for the exam:** the **security strategy is approved by the executive leadership (CEO and the board's risk/audit committee)**, on the recommendation of the **CISO**, with inputs from CIO, legal/compliance, and business owners. In the case's team structure, the **Cloud Security team** writes it, the **Cloud Strategy team** aligns it to business strategy, the **Cloud Adoption team** migrates, and the **CCoE** governs it — but approval sits **above the CISO** (executive/board level).

## 3. Validating the solution

| Question | Answer | Why not the other |
|---|---|---|
| Understand security state and risk across Azure resources | **Microsoft Defender for Cloud** (Secure Score + recommendations + attack paths + regulatory compliance) | Secure Score is the *metric*; Defender for Cloud is the *capability*. Azure Monitor doesn't assess posture |
| Define consistent security policies and enable controls | **Azure Policy** (definitions + initiatives + assignments at MG scope) — MCSB initiative as the baseline | Defender for Cloud *assesses* against policy; Azure Policy *enforces* |
| Measure ongoing progress (executive KPI) | **Cloud Secure Score over time** (Defender for Cloud workbook/Power BI) + CNAPP executive report in the Defender portal | MCSB is the standard, not a KPI |
| Land the strategy | **Azure landing zone** (CAF Enterprise-Scale) | — |

## 4. Isolated environment for the AI/Robotics incubation team

This is a **sandbox subscription** pattern:

```mermaid
flowchart TB
    ROOT["Tenant Root MG"] --> CORP["Corp MG<br/>(production workloads)"]
    ROOT --> SANDBOX["Sandbox MG<br/>(AI/Robotics incubation)"]
    SANDBOX --> SBSUB["Sandbox subscription<br/>Azure DevTest Labs, budgets, auto-shutdown"]
    SBSUB --> G1["Guardrails via Azure Policy:<br/>• allowed locations • deny VNet peering to Corp<br/>• deny ExpressRoute/VPN to Corp<br/>• require tags • deny public IP<br/>• allowed VM SKUs"]
    CORP -.-x|"no peering / no route"| SBSUB
    SBSUB --> EXIT["Egress only via firewall<br/>+ no corporate data access"]
    CORP --> BIZ["Business-critical assets"]
```

- **Isolation primitives:** separate **management group + subscription**, dedicated VNet with no peering, **Azure Policy Deny** on peering/ExpressRoute/VPN to production, no on-prem route, separate identity (group-based RBAC), separate Key Vault/Storage, budget + auto-shutdown (**Azure DevTest Labs**).
- **Why a separate subscription, not just a VNet:** subscription is the **billing, quota, policy, and RBAC blast-radius boundary** — the standard Azure landing zone design puts sandbox in its own MG/subscription.
- **Security for the experiment itself:** managed identity/workload identity (no secrets), Key Vault, Defender for Cloud enabled on the sandbox too, Private Endpoint, and a promotion gate: validated artifacts are re-deployed into Corp through IaC.

## 5. Design pattern (synthesis)

```mermaid
flowchart LR
    A["Strategy<br/>Zero Trust + MCSB + CAF<br/>approved by CEO/board"] --> B["Design<br/>landing zone, MG hierarchy<br/>Azure Policy MCSB initiative"]
    B --> C["Assess<br/>Defender for Cloud<br/>Secure Score + attack paths"]
    C --> D["Remediate<br/>remediation tasks, DINE<br/>reports to CIO"]
    D --> C
    B --> E["Sandbox<br/>separate MG/subscription<br/>DevTest Labs"]
    E -->|"promotion gate (IaC)"| B
```

## 6. Licensing
| Need | License |
|---|---|
| Entra ID P1/P2 (CA, PIM, risk) | M365 E3 / E5 |
| Defender for Cloud Foundational CSPM | Free |
| Defender CSPM (attack paths, CIEM, agentless, compliance world) | Paid per resource |
| Defender for Servers / Storage / Containers | Per-resource plans |
| Azure Policy, MGs, DevTest Labs, VNets | Free/consumption |
| Sentinel | Consumption |

## 7. Exam traps

| ❌ | ✅ |
|---|---|
| "The CISO approves the security strategy" | CISO **owns** it; **executive/board approves** |
| "Microsoft Secure Score is the tool to assess Azure posture" | **Defender for Cloud** (Secure Score is the metric within it) |
| "Azure Policy assesses compliance for you" | Policy **enforces**; Defender for Cloud **assesses**/reports |
| "Put the sandbox VNet in the corp VNet with an NSG rule" | Separate **subscription/MG**, deny peering + deny on-prem routes |
| "DevTest Labs is the isolation boundary" | Labs are cost/dev controls; subscription + policy + no route is isolation |
| "Security strategy can be written by the cloud adoption team alone" | Security team writes, business/legal review, exec approves |
| "Zero Trust means no network controls" | It means no implicit trust; segmentation is still a pillar |
| "MCSB is a metric you track" | MCSB is the **standard**; secure score is the metric |
| "Policy compliance = security posture" | Posture = Defender for Cloud + exposure/attack paths, not policy compliance alone |

## 8. References
`learn.microsoft.com/azure/cloud-adoption-framework/secure/strategy` · `.../azure/cloud-adoption-framework/ready/landing-zone/` · `.../azure/defender-for-cloud/secure-score-security-controls` · `.../security/benchmark/azure/introduction`

---

## 📄 `sc100-cs-03-caf-landing-zone-contoso-banking.md`

# Case Study 3 — Contoso Banking: Design Solutions Aligned to CAF

| | |
|---|---|
| **Domains** | D1 (CAF/WAF, landing zones) + D3 (infrastructure) |
| **Constraints** | 6-month carve-out · FinTech MVP in **6 weeks** · 100 releases/month · PCI DSS · audit-ready · no existing cloud |

## 1. Requirement reading

| Fact | Architectural consequence |
|---|---|
| New independent company, no cloud footprint | Greenfield **Azure landing zone** — design it once, correctly, before workloads |
| 6-month transition incl. 20 core banking apps | **Migration factory** pattern; Enterprise-Scale (corp) landing zone; heavy governance & data platform prep |
| MVP 1 in 6 weeks | **Online / cloud-native landing zone** (AKS + Data Lake) with a thin, policy-as-code guardrail set; accelerate with IaC & pipelines |
| 100 releases/month, audit-ready, PCI DSS | DevSecOps (GitHub/Azure DevOps + Defender for Cloud DevOps security), policy-as-code, evidence automation, PCI DSS regulatory standard in Defender for Cloud |
| Secure cloud-based workstations, consistent UX | **Azure Virtual Desktop** host pool, Entra join, Intune-managed, CA-gated, FSLogix |
| Best practices in IAM, governance, security, network, logging | CAF Enterprise-Scale design areas: management groups, identity, network, security, governance, management, platform automation |

## 2. Components to deploy in the landing zone

| Design area | Components |
|---|---|
| **Management groups** | Tenant root → **Platform** (management, connectivity, identity), **Landing zones** (Corp, Online), **Sandbox**, **Decommissioned** |
| **Management** | Log Analytics workspace(s), Azure Monitor, Update Manager, **Azure Backup** (RSV), Defender for Cloud, automation account, alerts |
| **Connectivity** | Hub VNet, **Azure Firewall** (or NVA), VPN/ExpressRoute gateway, **Private DNS zones + DNS Private Resolver**, DDoS Protection |
| **Identity** | Entra ID (P1/P2), Entra Connect/Cloud Sync, **PIM**, **Conditional Access**, domain controllers (or Entra Domain Services if Kerberos needed), break-glass accounts |
| **Security** | Defender CSPM + Defender for Servers/Containers/Storage/Databases/Key Vault, **Azure Policy MCSB + PCI DSS initiatives**, Sentinel |
| **Governance** | **Azure Policy** assignments at MG scope, RBAC design, resource locks, tags, cost management/budgets, **Azure Blueprints/Bicep** (template specs) |
| **Platform automation** | IaC pipeline (Bicep/Terraform), **subscription vending** (subscription-as-a-product), GitOps for policy |
| **Workloads (Corp)** | VMs/SQL/App Service for 20 core apps, **Private Endpoint** for every PaaS, Key Vault, AVD host pool for secure workstations |
| **Workloads (Online)** | **AKS** (private cluster, workload identity, policy add-on), **Azure Data Lake Storage**, ACR, Container Apps optional, API Management, Front Door + WAF |
| **Logging** | Central Log Analytics with data-residency-aware workspaces; diagnostic settings via **DINE policy**; **VNet flow logs**; Sentinel |

## 3. How workload choice affects implementation time and complexity

| | Environment 1 — Core banking | Environment 2 — FinTech |
|---|---|---|
| Workload type | IaaS/PaaS, 20 legacy apps, often Kerberos/LDAP | Cloud-native AKS + Data Lake |
| Complexity | **High**: landing zone + identity integration, domain services, network, data migration, per-app dependency mapping, DR design, compliance evidence for PCI | **Low/medium**: platform services are API-driven, policy-as-code, everything automatable |
| Lead time | Months; migration factory waves; 6 months is aggressive — needs phased landing zone (minimum viable landing zone first) | **6 weeks is achievable** if the landing zone skeleton, CI/CD and policy baseline are automated |
| Impact on 6-month deadline | Critical path | Can start in parallel (thin "online" landing zone) |
| Reusability | The Corp landing zone is reusable for all future apps | The Online zone accelerates future cloud-native apps |

**Key architectural statement:** the *landing zone* (governance, identity, network, logging, security baseline) is 80% the same for both environments — the **workload-specific patterns** differ. Build **one management group hierarchy, two landing zone archetypes (Corp vs Online)**, and use **Azure Policy initiatives** to differentiate.

## 4. Secure access to core apps

```mermaid
flowchart LR
    U["Core banking user"] -->|"Entra ID + phishing-resistant MFA<br/>Conditional Access: compliant device + named location"| AVD["Azure Virtual Desktop<br/>personal/pooled host pool<br/>Entra-joined, Intune-managed, FSLogix"]
    AVD --> FW["Azure Firewall<br/>egress / FQDN"]
    AVD -->|"Private Endpoint"| APP["Core banking apps<br/>(App Service / AKS internal / VMs)"]
    APP -->|"Private Endpoint"| DB["Azure SQL<br/>TDE + Always Encrypted"]
    ADMIN["Banking admin"] -->|"PIM eligible role<br/>+ JIT / Bastion"| AVD
    AVD --> MON["Log Analytics / Sentinel<br/>session + app telemetry"]
```

**Design elements:**
- **Azure Virtual Desktop** = the "secure cloud-based workstation": consistent UX, no data on local endpoints (FSLogix + no drive/clipboard redirection), Entra join + Intune compliance → Conditional Access.
- **Conditional Access**: require compliant device, MFA, named locations, block legacy auth, session controls (sign-in frequency, no persistent browser).
- **PIM** for admin roles; **JIT VM access** or **Azure Bastion** for any direct VM admin (no public RDP).
- **Application access**: Entra ID Enterprise Applications (SAML/OIDC) with CA; legacy Kerberos apps → **Entra Domain Services** or on-prem via Private Access if unavoidable.
- **Data plane**: Private Endpoint + TDE + Always Encrypted for cardholder data; Key Vault for CMK; **PCI DSS scoping** keeps cardholder data out of the VDI and limits it to a dedicated segment.

## 5. Which landing zone for Environment 1, which for Environment 2?

| | Environment 1 — Core banking | Environment 2 — FinTech |
|---|---|---|
| **Recommended archetype** | **Enterprise-Scale "Corp" landing zone** (CAF Azure Landing Zone accelerator / "Azure Landing Zone – Enterprise Scale") | **CAF "Online" / cloud-native landing zone** (Azure Landing Zone accelerator "Online" variant, AKS-based) |
| Why | Legacy IaaS/PaaS, needs full network/identity/connectivity, hybrid connectivity, strict governance, PCI scope | Cloud-native, high release velocity, needs minimal friction, automated guardrails, developer self-service |
| Guardrails | Full MCSB + PCI DSS initiatives; deny public IPs; Private Endpoint required; hybrid connectivity | Policy-as-code: allowed locations, deny public endpoints, container policies, image scanning, Helm/GitOps approvals |
| Connectivity | Hub-and-spoke with ExpressRoute/VPN, firewall egress | Same landing zone platform, but only egress to internet via firewall; no on-prem dependency |
| Delivery | Migration factory, waves, 6 months | IaC + CI/CD, MVP 1 in 6 weeks |

## 6. Design pattern

```mermaid
flowchart TB
    ROOT["Tenant Root MG"] --> PLAT["Platform MG<br/>management · connectivity · identity"]
    ROOT --> LZ["Landing Zones MG"]
    ROOT --> SBX["Sandbox MG"]
    ROOT --> DECO["Decommissioned MG"]
    LZ --> CORP["Corp MG<br/>20 core banking apps"]
    LZ --> ONLINE["Online MG<br/>FinTech AKS + Data Lake"]
    PLAT --> HUB["Hub: Firewall · Gateways · Private DNS"]
    CORP --> POL1["Policy: MCSB + PCI DSS<br/>+ DINE diagnostics<br/>+ deny public endpoints"]
    ONLINE --> POL2["Policy: AKS policies<br/>+ allowed locations<br/>+ deny public IP"]
    CORP --> AVD["Azure Virtual Desktop<br/>(secure workstations)"]
    ONLINE --> PIPE["GitHub / Azure DevOps<br/>SAST · DAST · IaC scan · image scan"]
    CORP --> SEN["Log Analytics → Sentinel"]
    ONLINE --> SEN
    ONLINE --> DFC["Defender for Cloud<br/>CSPM + Servers/Containers/Storage/DB"]
    CORP --> DFC
```

## 7. Licensing
| Need | License |
|---|---|
| Entra ID P1/P2, PIM, CA, Intune | M365 E3/E5 (or Entra P1/P2 standalone) |
| AVD | M365 E3/E5 (Windows 11 Enterprise multi-session entitlement) or per-user access pricing for external |
| Defender for Cloud (CSPM + workload plans), Sentinel | Azure consumption |
| Azure Firewall, Private Link, Key Vault, ExpressRoute | Azure consumption |
| GHAS / GHAzDO, Azure DevOps | per-user GitHub/ADO licensing |
| Azure Policy, MGs, Bicep, Landing Zone accelerator | Free |

## 8. Exam traps

| ❌ | ✅ |
|---|---|
| "One landing zone for everything" | **Two archetypes**: Corp (governed, legacy) and Online (cloud-native, high velocity) under one MG hierarchy |
| "Deploy the full landing zone first, then start FinTech work" | A **minimum viable landing zone** + thin Online zone in parallel to hit the 6-week MVP |
| "Use VPN + jump box VM for admin" | **Azure Bastion** / **JIT** / AVD; no public management ports |
| "Put all workloads in the Corp zone to reduce effort" | 100 releases/month requires automated guardrails, not a ticket-based zone |
| "PCI DSS means build a separate tenant" | Use a scoped landing zone + policy + network isolation + Defender for Cloud PCI DSS standard |
| "Secure workstations = VMs with RDP accessible from internet" | AVD with CA + Intune + no inbound RDP |
| "Azure Policy can't enforce PCI" | Assign PCI DSS initiative (built-in standard in Defender for Cloud) at MG scope |
| "Migration timeline is driven by landing zone" | The landing zone is fast when IaC is used; **workload dependency mapping** is the critical path |
| "Skip logging because of cost" | DINE-enforced diagnostic settings + workspace per residency requirement; cost control via commitment tier |

## 9. References
`learn.microsoft.com/azure/cloud-adoption-framework/ready/landing-zone/` · `.../azure/cloud-adoption-framework/ready/enterprise-scale/design-area/` · `.../azure/defender-for-cloud/update-regulatory-compliance-packages` · `.../azure/virtual-desktop/overview`

---

## 📄 `sc100-cs-05-mcra-mcsb-contoso-health.md`

# Case Study 5 — Contoso Health: MCRA + MCSB Design

| | |
|---|---|
| **Domains** | D3 Infrastructure (25–30%) + D2 Identity/SecOps |
| **Environment** | Chicago + London; AD DS synced to Entra; per-department subscriptions; M365; VDI pilot; VPN gateway for limited users; third-party firewall for VLANs; mobile devices with PHI and local credentials |

## 1. Answer matrix

| Design task | Answer |
|---|---|
| **Defender plan** | **Microsoft Defender for Cloud** (Defender CSPM + Defender for Servers P2, Storage, Containers, Databases, Key Vault, Resource Manager, APIs) + **Defender XDR** complete suite: **Defender for Endpoint P2, Defender for Office 365 P2, Defender for Identity, Defender for Cloud Apps**, plus **Defender for IoT** (Enterprise IoT) for unmanaged devices. That is Microsoft 365 E5 / Defender Suite + Defender for Cloud plans. |
| Validate all incoming access / Zero Trust | **Conditional Access** (every token: MFA, device compliance, risk, location; block legacy auth) + **Entra ID Protection** + **PIM** + **CAE** + **Defender for Identity** for on-prem; **no implicit trust from network** |
| NHS + HIPAA policies | Defender for Cloud **regulatory compliance standards** (HIPAA, NHS/UK) mapped to Azure Policy initiatives + **Microsoft Purview Compliance Manager** assessments for M365 data + **Azure Policy** DINE for required settings |
| Visibility of threats/vulnerabilities | **Defender for Cloud** (recommendations, attack paths, Defender Vulnerability Management), **Defender XDR** incidents, **Microsoft Sentinel**, **Secure Score**, **Defender EASM** for external surface |
| Deploy/maintain endpoint security config | **Intune** endpoint security policies + **security baselines** (Windows, Defender, Edge) + configuration profiles + compliance policies + **Defender for Endpoint** onboarding; **Defender for Endpoint security settings management** for unmanaged servers |
| Visibility of used cloud apps + external sharing | **Defender for Cloud Apps** (Cloud Discovery, app connectors, file policies, information protection) + **Purview DLP** |

## 2. Requirement → control detail

| Requirement | Control | Notes |
|---|---|---|
| Centrally manage identities for contractors, patients, employees | **B2B collaboration** (guests) for contractors; **Microsoft Entra External ID** for patients (consumer/customer identity) in a separate external tenant; internal employees in workforce tenant | Don't put patients in the workforce tenant; MAU billing for external identities |
| All endpoints centrally managed and continuously evaluated | **Intune** (MDM/MAM) + **compliance policies** + **Defender for Endpoint** risk score → Conditional Access "require compliant device"; health attestation | Continuous evaluation = compliance re-evaluated on risk/state change |
| PHI on mobile devices → cloud, data residency | **Microsoft Purview** DLP + sensitivity labels; **SharePoint/OneDrive** with data residency (Multi-Geo if needed); **Intune MAM** to block local storage; **Purview DLP for endpoints** | Never local-only storage; local credentials replaced by Entra credentials + MFA |
| Field access restricted by geolocation + **biometric MFA** | **Conditional Access named locations** (allow-list countries, block others) + **authentication strength** requiring **phishing-resistant MFA** (FIDO2/passkeys, WHfB — biometric-capable). CA cannot require "biometric" directly — require the auth method that uses it | Distractor: "require biometric in Intune compliance" (biometrics can't be enforced directly; they are an unlock factor of a phishing-resistant/passwordless method) |
| Data sharing between apps on the same device controlled | **Intune app protection policies (MAM)**: block copy/paste/save-as, restrict transfer to managed apps, block screenshots, selective wipe; + **Purview DLP for endpoint** | Works without full device enrollment |
| HIPAA/NHS compliance | **Defender for Cloud** HIPAA + UK/NHS standards; **Purview Compliance Manager** assessments; **Azure Policy**; **Microsoft Purview Audit** | Evidence for auditors; ensure audit enabled |
| Least privilege / JIT admin | **Microsoft Entra Privileged Identity Management** (eligible, MFA, justification, approval, time-bound) + **PIM for Azure resources** + **access reviews**; **JIT VM access** for machine ports | PIM = roles; JIT VM access = ports; different tools |
| Disaster recovery + secure backups + failover to secondary region | **Azure Backup** (Recovery Services vault, GRS, immutable vault, soft delete, multi-user auth) + **Azure Site Recovery** for VM replication/failover + Azure SQL failover groups/geo-restore + SharePoint/OneDrive retention; Key Vault backup (Managed HSM backup) | Align with paired regions; test failover (RAFT) |
| Zero Trust for all incoming access | CA everywhere + **token protection**, **CAE**, Conditional Access for **workload identities**, RBAC least privilege, network segmentation (Private Endpoint, no public management ports) | |
| P2S VPN from Windows/macOS/Android/etc. | **Azure VPN Gateway** with **IKEv2 + OpenVPN** and **Entra ID authentication** (or certificate auth), Gateway SKU VpnGw1+; **Entra Private Access** as the modern alternative to VPN for private apps | Note: P2S is for contractor/legacy devices; long-term move to GSA Private Access |
| Threat hunting + attack surface management | **Defender XDR advanced hunting**, **Microsoft Security Exposure Management** (attack paths, critical assets), **Defender EASM** (external), **Sentinel hunting**, **Defender Vulnerability Management** | MDVM for the vulnerability component |

## 3. Design pattern

```mermaid
flowchart TB
    subgraph ONPREM["On-prem"]
        AD["AD DS DCs"]
        APP["Out-of-scope legacy apps"]
        VPNGW["VPN Gateway<br/>P2S: Entra ID auth · IKEv2/OpenVPN"]
    end

    subgraph IDENTITY["Microsoft Entra"]
        EID["Entra ID<br/>P1/P2"]
        CA["Conditional Access<br/>MFA · compliant device · geo · risk"]
        PIM["PIM<br/>eligible admin roles"]
        EXT["External ID / B2B<br/>contractors · patients"]
        EID --> CA --> PIM --> EXT
    end

    subgraph ENDPOINT["Endpoints"]
        PC["Clinician PC / laptop<br/>Entra join + Intune + MDE P2"]
        MOB["Field mobile device<br/>MAM app protection + biometric MFA"]
    end
    PC --> CA
    MOB --> CA

    subgraph CLOUD["Azure landing zone"]
        AKS["Subscriptions per department"]
        PE["Private Endpoint · Private DNS"]
        KV["Key Vault"]
        BAK["Azure Backup + ASR<br/>immutable vault · GRS"]
        POL["Azure Policy<br/>MCSB + HIPAA + NHS"]
        POL --> AKS
    end

    subgraph SEC["Security operations"]
        DFC["Defender for Cloud<br/>CSPM + Servers/Storage/Container/DB"]
        XDR["Defender XDR<br/>MDE · MDO · MDI · MDA"]
        SEN["Microsoft Sentinel"]
        EXP["Security Exposure Management<br/>attack paths · critical assets"]
        DFC --> SEN
        XDR --> SEN
        EXP --> DFC
    end

    AD --> MDI["Defender for Identity"] --> XDR
    CA --> CLOUD
    CLOUD --> DFC
    MOB -->|"PHI to SharePoint with<br/>Purview labels + DLP"| DFC
    BAK --> CLOUD
```

## 4. Defender plan selection reasoning

| Workload | Defender plan | Why |
|---|---|---|
| Servers (Azure + on-prem/Arc) | **Defender for Servers Plan 2** | Agentless scanning, FIM, JIT, premium vulnerability management, compliance assessment |
| Storage (PHI in blob/files) | **Defender for Storage** | Malware scanning + sensitive data detection |
| SQL (PaaS and on-VM) | **Defender for SQL / Databases** | Threat detection, vulnerability assessment, sensitivity discovery |
| Containers (if used) | **Defender for Containers** | Image + runtime + posture |
| Key Vault | **Defender for Key Vault** | Suspicious access/exfil attempts |
| ARM operations | **Defender for Resource Manager** | Suspicious control-plane operations |
| APIs (if any) | **Defender for APIs** | API security posture + threat detection |
| Identities | Explanation: **Defender for Identity** (on-prem) + **Entra ID Protection** (cloud) — these come from M365 E5/Defender Suite |
| Email/collaboration | **Defender for Office 365 P2** | Safe Links/Attachments, AIR, Threat Explorer, attack simulation |
| SaaS / cloud apps | **Defender for Cloud Apps** | CASB visibility, session control, DLP |
| Endpoints | **Defender for Endpoint P2** | EDR, AIR, TVM, advanced hunting, live response |
| IoT/OT/medical devices | **Defender for IoT** (OT + Enterprise IoT) | Passive OT monitoring; unroutable/unmanaged devices |
| Posture | **Defender CSPM** | Attack path analysis, CIEM, agentless container posture, data-aware posture |

## 5. Zero Trust "validate all incoming access"

The answer is **not a firewall** — it's identity-based verification at token issuance:
1. **Every request authenticates** → Entra ID (no anonymous, no legacy auth).
2. **Conditional Access policy set**: require MFA (phishing-resistant for admins/PHI access), require compliant/hybrid-joined device, require approved client app, block high-risk sign-ins, restrict by named locations, require terms of use.
3. **Continuous evaluation**: ID Protection risk (user/sign-in), **CAE**, **token protection** (Windows), sign-in frequency/ no persistent sessions for sensitive apps.
4. **Least privilege**: PIM, RBAC, access reviews, entitlement management.
5. **Assume breach**: segment the network (Private Endpoint, no public management ports, JIT/Bastion), encrypt everywhere, monitor with Defender XDR/Sentinel.

## 6. Licensing
| Need | License |
|---|---|
| CA, PIM, ID Protection, lifecycle, access reviews | Entra ID P2 / Entra ID Governance (M365 E5) |
| External identities (contractors/patients) | External ID MAU — first 50,000 MAU free |
| MDE P2, MDO P2, MDI, MDA | M365 E5 / Defender Suite |
| Defender for Cloud plans | Per-resource Azure plans |
| Intune + app protection | Intune P1 / M365 E3/E5 |
| Purview DLP, labels, Compliance Manager | Purview (E5 Compliance) |
| Sentinel, Backup, ASR, VPN Gateway | Azure consumption |

## 7. Exam traps

| ❌ | ✅ |
|---|---|
| "Defender for Identity protects cloud-only users" | That's **Entra ID Protection**; MDI is for AD DS/AD FS/AD CS |
| "Enable Defender for Servers P1 for FIM/JIT" | **P2** |
| "Enable Defender for Cloud to get full XDR" | Defender for Cloud is CNAPP; XDR requires MDE/MDO/MDI/MDA |
| "Put patients in the workforce tenant" | **External ID** external tenant |
| "Conditional Access can require biometric" | Use **authentication strength** (phishing-resistant = FIDO2/passkeys/WHfB) + named locations |
| "Geolocation restriction via NSG" | **CA named locations** (or geo-block at WAF for web apps) |
| "Control app-to-app data sharing with a DLP policy only" | **Intune app protection policies** for device-level sharing; DLP as complement |
| "PIM gives JIT to a VM port" | **JIT VM access** (Defender for Cloud) |
| "Backup protects against ransomware" | Immutability + soft delete + MUA + identity controls + detection |
| "Sentinel replaces Defender plans" | Sentinel is SIEM/SOAR; alert generation is Defender |
| "Private endpoint is required for outbound" | It's inbound; VNet integration for outbound |
| "App Service environment is required for private apps" | Private Endpoint + VNet integration |

## 8. References
`learn.microsoft.com/azure/defender-for-cloud/defender-for-cloud-introduction` · `.../azure/defender-for-cloud/plan-defender-for-servers-select-plan` · `.../defender-xdr/microsoft-365-defender` · `.../purview/compliance-manager` · `.../azure/vpn-gateway/point-to-site-about` · `.../azure/defender-for-cloud/update-regulatory-compliance-packages`

---

## 📄 `sc100-cs-06-ransomware-resiliency.md`

# Case Study 6 — Contoso Health: Ransomware Resiliency Strategy

| | |
|---|---|
| **Domain** | D1 Best practices — "Design a resiliency strategy for ransomware and other attacks" (20–25%) |
| **Constraints** | On-prem + cloud + laptops/mobile; **no ransom payment**; **12 h critical systems / 48 h full restore**; HIPAA + UK standards |
| **Trap in the stem** | Senior IT claims "good backups + perimeter security is enough" → you must prove why it isn't |

## 1. Why backups alone are insufficient (mandatory in the answer)

| Gap | Explanation |
|---|---|
| Backups don't prevent | Ransomware is not an availability event — it's a **confidentiality + integrity + identity** event. Data is exfiltrated *before* encryption (double extortion); perimeter controls fail due to phishing/MFA fatigue/VPN appliance CVEs/supply chain |
| Backups are a target | Modern ransomware enumerates and **deletes/encrypts on-prem backup catalogs, shadow copies, Recovery Services vaults, and even retains a claim on backup files**. Backup integrity must be *demonstrated*: immutable vault, soft delete, purge protection, offline/air-gapped copies, multi-user authorization |
| Backup RPO ≠ 12-hour RTO | A 48-hour-old backup loses a day of patient data. Achieving **RTO 12 h** requires tested restore, documented dependency order, and a **runbook**, not just a copy of bits |
| Identity is the real bottleneck | You can restore servers but not **identity**: if AD DS/Entra admins are compromised, restore is useless until privileged access is re-established from a **clean (offline/break-glass) identity** |
| Dwell time & lateral movement | Backups say nothing about the **dwell time** (weeks) or the attack path. Without EDR/XDR, you restore an environment that is still compromised |
| Extortion continues | Exfiltration → regulatory notification (HIPAA) even when data is restored from backup; extortion leverage persists |
| Business functions | Clinical workflows, scheduling, imaging, partners — recovery must include the whole business process, not just the server |

**Framing for the answer:** ransomware strategy = **Prevent (reduce attack surface) + Protect (identity & data) + Detect (XDR/SIEM) + Contain (segmentation) + Recover (immutable BCDR) + Practice (tabletop & restore tests)**.

## 2. Departments and personnel to involve

| Function | Involvement |
|---|---|
| CEO / Board risk committee | Risk appetite, no-negotiation policy, approval, external comms exec |
| **CISO / CISO office** | Strategy owner, incident commander |
| CIO / IT operations | Infrastructure recovery, RTO |
| SOC (SecOps) | Detection, triage, containment |
| Identity & access (IAM) team | Break-glass accounts, PIM, credential reset, MFA re-enrollment |
| Network team | Segmentation, isolation runbooks *(Action Group)* |
| Backup/data protection admin | Immutable backup, restore test |
| **Legal / Privacy / Compliance** | HIPAA breach notification clock (60 days), UK NHS/ICO reporting, regulator comms |
| **Clinical/medical leadership** | Business continuity: which systems are life-critical; manual paper process fallback |
| HR / Comms | Internal comms, staff safety, crisis comms |
| Facilities / physical security | Physical access, insider |
| Finance | Wire transfers, fraud controls, insurer cyber policy |
| Internal Audit | Control validation |
| Third parties / partners | Contingency, contract SLAs, cyber insurance broker, incident response firm |
| Microsoft / security supplier | Support, DFIR engagement |

## 3. Services and infrastructure elements in scope

| Category | Elements |
|---|---|
| Identity | Entra ID, AD DS, Entra Connect/Cloud Sync, Entra Connect Server, PIM, break-glass, service accounts, Entra ID Protection, Conditional Access, Key Vault |
| Endpoints | Laptops, mobile, field devices (PHI), Windows Defender (antivirus), Intune management, EPM |
| Servers | On-prem DCs, file servers, application servers, VMs, Arc-managed servers, SQL servers |
| Data | SharePoint Online, OneDrive, Exchange, Azure Storage/Blob, Azure SQL, Data Lake, Key Vault keys, backup catalogs |
| Network | VPN gateways, on-prem firewall, Azure Firewall, segmentation, DNS, DDoS |
| Applications | M365 (Exchange, Teams, SharePoint), SaaS apps, line-of-business apps, AVD |
| Operations | Defender XDR, Sentinel, Log Analytics, Azure Monitor, Update Manager, Defender for Cloud |
| BCDR | Azure Backup/RSV, immutable vault, Soft Delete, Purge protection, Multi-user authorization, Azure Site Recovery, region pairing, SQL failover groups, Azure Files/Blob backup |
| Third party | Managed service provider, cyber insurance, DFIR retainer |

## 4. Services that are critical (why + trade-off)

| Service | Why | Trade-off |
|---|---|---|
| **Entra Backup / Entra ID protection** (CA, PIM) | Restore identity and access first — no one administers a recovered VM without identity | Requires hardened break-glass accounts (excluded from CA, offline credentials, split custody) |
| **Azure Backup** (RSV/immutable vault, MARS/MABS) | Immutable, soft-delete, purge-protected, multi-user authorization; protects on-prem files/SQL/VMs | Cost, retention storage; restore time for large data; requires testing |
| **Azure Site Recovery** | DR: replicate on-prem/Azure VMs to secondary region for 12 h RTO; orchestration plan (ordered recovery groups) | Regular failover tests; RPO = replication frequency (15 min–) |
| **Azure SQL failover groups / geo-restore / PITR** | Database RPO/RTO; point-in-time restore for logical corruption | RPO scope; network changes on failover |
| **M365: SharePoint/OneDrive versioning, retention, eDiscovery hold, Purview Backup (new)** | Restore encrypted-on-place files (versioning/Files Restore); retention + immutable copy; Mailbox restore | Versioning isn't a backup; retention doesn't protect from deletion of the whole tenant without M365 Backup |
| **Immutable blob storage (legal hold / WORM)** | Air-gap copy of critical data and backups | App compatibility, cost, delete-after-expiry constraints |
| **Azure Key Vault (soft delete, purge protection, Managed HSM backup)** | Key material is the ultimate dependency — ransomware targeting keys | Regional constraint, cannot purge once protection enabled |
| **Defender XDR + Defender for Endpoint (P2)** | Detection/containment: ransomware behavior blocking, Controlled Folder Access, ASR rules, **Automatic attack disruption** (isolate device/user), live response | Requires tuning, licensing E5/P2 |
| **Microsoft Sentinel + SOAR** | Detection of mass file rename/encryption, exfil anomalies; **automation rules + playbooks** to isolate, disable, notify, tick machine | Ingestion cost photos; requires rule content; SOAR must be tested and limited privilege |
| **Defender for Cloud (CSPM + Servers/Storage/Databases)** | Posture for ransomware-relevant controls (MCSB) + **malware scanning on upload** for storage + attack path analysis | Agentless scanning lag; per-resource cost |
| **Defender for Identity** | Detect on-prem domain dominance (DCSync, golden ticket, DCShadow) before encryption | Requires DC sensors; learning period |
| **Defender for Cloud Apps (CASB)** | Detect mass download / mass delete in SaaS (exfil stage before encryption) + block sync | Requires license & connectors |
| **Purview DLP + Insider Risk Management + labels** | Prevent exfil (DLP), detect risky behavior (IRM), classify to prioritize protection, labels inherit into backup/Purview | Tuning, endpoint onboarding |
| **Intune + Endpoint Privilege Management + LAPS/BitLocker** | Laptop baseline, block local admin (the main ransomware enabler), disk encryption for lost-device PHI, EDR onboarding | Windows-only for EPM; add-on licensing |
| **Azure Policy + Update Manager** | Enforce baseline; patch fast (the exploited CVE class) on Azure and Arc servers | Maintenance windows |
| **Azure Bastion / JIT VM access** | Remove public RDP (most common entry) | Cost (Bastion), workflow friction |
| **Network: Private Endpoint, Azure Firewall, DNS proxy, segmentation** | Block egress and C2, contain lateral movement | Cost, complexity |
| **Security Copilot** | Faster triage/summary during an incident | SCU licensing; not a detection source |
| **Microsoft Defender for Office 365 + attack simulator** | Phishing initial access, training | P2 required for AST |

## 5. "Special requirements not addressed" — gaps to call out

- **Geographically split data residency** (US HIPAA + UK/NHS): requires **paired-region design per geography**; DR across regions where residency allows; Azure Backup GRS in-region vs geo-cross-border ← legal review.
- **12-hour RTO for clinical/hospital systems** requires **cross-region failover** and/or **on-prem fallback**; Azure Site Recovery + orchestrated runbooks; M365 restoration times may exceed 12 h → **Microsoft 365 Backup** (or third-party) needed for SharePoint/OneDrive/Exchange at scale.
- **OT/medical devices**: availability of device networks means passive monitoring (Defender for IoT); you can't "patch and restart" medical devices without clinical sign-off.
- **No-negotiation policy** requires a **documented decision protocol** and executive pre-authorization (decision tree), plus cyber insurance co-ordination.
- **Backup immutability on-prem**: agent-based backups to Azure from on-prem servers (MARS/MABS) needed because domain/admin compromise reaches on-prem backups.
- **Insider threat & physical access** to data center (already noted in text) — Purview IRM + physical controls.

## 6. Timelines (realistic)

| Phase | Time | Content |
|---|---|---|
| 0. Quick wins / interim | 0–30 days | Break-glass review; </br>MFA + CA for admins; block legacy auth; PIM for privileged; EDR coverage check; disable public RDP; enable soft delete + purge protection + immutable vault on RSV; confirm backup inventory; confirm Defender plans; incident call tree; notify legal of HIPAA/ICO obligations |
| 1. Containment & identity hardening | 30–90 days | PIM for all roles; LAPS + local admin removal (EPM); MFA phishing-resistant for admins; endpoint EDR across fleet; ASR/Controlled Folder Access; document restore runbooks for top 10 services; patch SLA by severity |
| 2. Backup & DR reconstruction | 60–180 days | Immutable storage strategy; M365 backup; Site Recovery for critical VMs; SQL failover groups; restore test of 5 critical systems; DR drills (annual failover) |
| 3. Detection & response build-out | 60–180 days | Sentinel analytics for ransomware (mass file modifications, suspicious vssadmin, mass delete, encryption), SOAR playbooks (isolate/disable), tabletop exercise with executives, DFIR retainer |
| 4. Segmentation & Zero Trust | 90–270 days | Private endpoints, JIT/Bastion, network segmentation, block inbound from internet; egress filtering (DNS proxy + firewall) |
| 5. Full program / culture | 6–12 months | Attack surface reduction (EASM + exposure mgmt); data classification (Purview); DLP; insider risk; third-party assessment; annual recertification; board reporting |

**Answer for the exam:** initial mitigation plan in **2 weeks** (the CISO's ask) → the plan is built in phases: **30/60/90 days**, and complete operational capability (with DR drills) in **6–12 months**. "Nothing less than 90 days to harden; 12 months to full resilience."

## 7. Measures of success

| Metric | Target |
|---|---|
| **RTO/RPO attainment** (tested, per tier-1 app) | ≥12h/48h verified in drill |
| **Restore test success rate** | 100% of tier-1 services tested quarterly |
| **Backup immutability coverage** | 100% of critical workloads in immutable vault, soft delete + purge protection on |
| **MTTD / MTTR** | trend down; MTTR < 4h for high severity |
| **% endpoints with EDR + ASR + up-to-date AV** | ≥99% |
| **% users with phishing-resistant MFA; % admins with PIM-eligible-only** | 100% privileged; target >50% all users balancing UX |
| **% critical servers without public management ports / with JIT** | 100% |
| **Patch compliance for critical CVEs** | within agreed SLA (e.g., 7 days) |
| **Detection coverage** | MITRE ATT&CK coverage mapped; ransomware playbooks tested |
| **Privileged access review completion** | 100% on schedule |
| **Data classification coverage** | % of sensitive repositories labeled |
| **Tabletop exercises completed** | quarterly |

## 8. Design pattern (ransomware defense-in-depth)

```mermaid
flowchart LR
    P["PREVENT<br/>segmentation · patch · EPM/local admin removal<br/>phishing protection · SSPR+phishing-resistant MFA"] --> D
    D["DETECT<br/>Defender XDR (MDE/MDI/MDO/MDA)<br/>Sentinel analytics<br/>Defender for Cloud + EASM + Exposure Mgmt"] --> C
    C["CONTAIN<br/>automatic attack disruption<br/>isolate device / disable user<br/>SOAR playbook: revoke sessions, block egress"] --> R
    R["RECOVER<br/>Azure Backup (immutable vault · soft delete · MUA)<br/>ASR failover · PITR · Files Restore<br/>M365 Backup · Key Vault backup"] --> L["LEARN<br/>tabletop · restore drills<br/>policy tuning · board report"]
    L --> P
    subgraph ID["IDENTITY IS FIRST"]
        BRK["Offline break-glass accounts<br/>split custody · no CA exclusion without monitoring"] --> R
    end
```

## 9. Exam traps

| ❌ | ✅ |
|---|---|
| "Backups are the ransomware mitigation" | Backups are the **last** link; need prevention, detection, containment, identity recovery, immutability, drills |
| "Ransomware only encrypts; restore and you're done" | Exfiltration happens first → HIPAA/ICO notification, extortion continues |
| "Store backups in the same tenant/region only" | **Immutable vault + offline copy + region**; verify with restore test; soft delete + purge protection + multi-user auth |
| "Enable purge protection later" | Must be enabled **before**; irreversible |
| "Recovery Services vault protects M365 data" | Use **Microsoft 365 Backup** (SharePoint/OneDrive/Exchange) or versioning/retention |
| "Site Recovery gives 0 RPO" | ASR replication is async (~15 min RPO) |
| "Purview retention protects against ransomware" | Retention prevents deletion/alteration (with appropriate settings), but you need restore capability; labels + DLP prevent exfil |
| "PIM alone blocks ransomware privilege escalation" | PIM reduces standing access; pairing with JIT, EPM, LAPS, MFA required |
| "Sentinel detects and stops" | Sentinel detects; **playbooks / Defender XDR automatic attack disruption** contain |
| "The board only needs to approve" | The board must **fund Q**, approve the no-negotiation protocol; exec sponsor decision rights pre-agreed |
| "1-2 week plan is the whole program" | The 2-week deliverable is the **documented plan**; operations matured 6–12 months |
| "Block internet = ransomware solved" | Perimeter-only fails; assume breach |

## 10. References
`learn.microsoft.com/security/zero-trust/adopt/rapidly-modernize-security-posture` · `.../azure/security/fundamentals/ransomware-protection` (ransomware protection in Azure) · `.../azure/backup/tutorial-backup-vault-create` / immutable vault docs · `.../azure/site-recovery/site-recovery-overview` · `.../defender-xdr/automatic-attack-disruption` · `.../azure/sentinel/automate-incident-handling-with-automation-rules` · `.../microsoft-365/backup/microsoft-365-backup-overview`

---

## 📄 `sc100-cs-07-regulatory-compliance.md`

# Case Study 7 — Contoso Pharma: Evaluate Regulatory Compliance

| | |
|---|---|
| **Domain** | D2 (Regulatory compliance, 25–30%) + D4 Data security |
| **Workloads** | Windows VMs (PCI), SQL PaaS (HIPAA), Storage (PCI), Key Vault, SQL on VMs; Site-to-Site VPN Redmond↔London; **legacy 2012 web servers using HTTP** |
| **Asks** | Track compliance over time · prevent noncompliant provisioning · new subscriptions by default · geo-location/data residency · validate & remediate PCI VMs · encryption stages · encryption enforcement service |

## 1. Answer matrix

| Design task | Answer | Distractor |
|---|---|---|
| Analyze compliance status **over time** | **Microsoft Defender for Cloud → Regulatory compliance** dashboard (continuous assessment + trend) with the **PCI DSS / HIPAA** standards enabled; export reports; `Azure Policy` compliance (per-policy) | "Compliance Manager" only (that's M365 Purview; not Azure resource compliance); "manual spreadsheet" |
| **Enforce** workload owners to create only compliant resources | **Azure Policy** — Deny effect on noncompliant resources; audit/append/modify/DINE; assign CONSTRAINTS (like "Secure transfer required", "Disk encryption must be enabled", "Transparent data encryption on SQL databases should be enabled") at MG scope | "Defender for Cloud blocks" (it's a recommendation); "Azure Blueprints" is deprecated (use Template Specs) |
| Ensure **new subscriptions** use required standards **by default** | **Azure Policy initiative assignment at management group** level (effective to child subscriptions) + **manually trigger subscription creation through a governed subscription vending process** (CI/CD); plus Defender for Cloud standards enabled at MG scope | "Assign policies to each new subscription later"; "Azure Policy at subscription level only" |
| Ensure data stays in **correct geo-location** (data sovereignty) | **Azure Policy → Allowed locations** (Deny) + paired-region design; storage: allowed **regions** + LRS vs GRS per location need; for strong sovereignty: **Azure Policy Deny** on cross-region replication; data residency in Purview for M365 data | "Azure Information Protection only"; "Defender for Compliance" |
| Validate **VMs** for PCI DSS and remediate | **Defender for Cloud regulatory compliance (PCI DSS standard)** → recommendations and **Azure Machine Configuration / guest configuration** audits (OS settings); remediation: Policy **remediation tasks** + **guest configuration remediation**; manual script; through Defender for Cloud "Fix" | "Manual review"; "penetration test" |
| Data encryption stages | **At rest, in transit, in use** (and backup/archive, plus key management); **in transit** must include TLS 1.2+ and the **legacy HTTP link -> HTTPS retrofitting** | "at rest only" |
| Enforce data encryption across workloads | **Azure Policy** (deny/audit/DINE for TDE, encryption at rest, secure transfer, min TLS) + **Azure Key Vault / Managed HSM** for key lifecycle + **TDE/Always Encrypted** for data classes | "Key Vault alone"; "Defender for Cloud" |

## 2. The legacy HTTP link (a deliberate trap in the stem)

| Problem | Fix |
|---|---|
| Web server ↔ DB over **HTTP** (plaintext) | Must be HTTPS/TLS 1.2+: **enforce "Minimum TLS version 1.2"**, "Secure transfer required", "App Service: HTTPS only". On VMs, configure TLS in IIS and enforce via **Azure Policy guest configuration**; do not just add a firewall rule |
| Windows Server 2012 (out of support) | ESU or remediation/replatform; policy "OS version should be updated"; Defender for Servers can detect; update via Update Manager; migrate to App Service/App Service + TLS termination |
| Site-to-Site VPN | Ensure IPsec; the internal link is not internet-exposed; this doesn't excuse the HTTP-internal hop — a compromised VPN endpoint sees plaintext |
| Certificate management | Certificates in **Key Vault** with rotation; TLS termination at Application Gateway/Front Door with end-to-end TLS and WAF |
| Application Gateway v2 / Front Door | TLS termination, HSTS, min TLS 1.2, WAF rule set in Prevention |

## 3. Design pattern

```mermaid
flowchart TB
    MG["Management Group: Contoso Pharma"] --> SUB1["Subscription: PCI workloads"]
    MG --> SUB2["Subscription: HIPAA workloads"]
    MG --> NEW["New subscriptions<br/>(owed via vending)"]

    MG --> POL["Azure Policy initiatives<br/>• MCSB · • PCI DSS · • HIPAA"]
    POL --> P1["Deny: public IP · stale TLS ·<br/>unencrypted disk · missing TDE"]
    POL --> P2["DINE: diagnostics · TDE ·<br/>encryption · machine config"]
    POL --> P3["Allowed locations = Redmond/EU<br/>Deny non-permitted regions"]
    POL --> P4["Audit: secure transfer · min TLS ·<br/>allowed SKUs"]

    SUB1 --> DFC["Defender for Cloud<br/>Regulatory compliance:<br/>PCI DSS ∥ HIPAA"]
    SUB2 --> DFC
    DFC --> RPT["Trend over time + exports<br/>→ auditor evidence"]
    NEW --> POL
    DEF["Defender for Servers P2<br/>Guest Config + machine config<br/>vulnerability mgmt"] --> DFC
    KV["Key Vault · Managed HSM<br/>keys, certs, secrets"] --> DFC
    KV --> ENC["TDE + Always Encrypted + TLS 1.2<br/>+ Azure Policy enforcement"]
    DFC --> REM["Remediation tasks +<br/>'Fix' buttons + manual"
```

## 4. Detailed answer reasoning

### 4.1 Tracking over time
- Defender for Cloud **regulatory compliance dashboard**: shows compliance posture against the standards, with pass/fail per control, drilling to recommendations.
- Policy compliance (per-policy) is visible as well, but compliance = *assessment*, not enforcement.
- Regulatory compliance dashboard requires a **Defender for Cloud paid plan** (any workload protection plan); Foundational CSPM free gives Secure Score but regulatory dashboard requires a paid plan.
- For M365 data/PII: **Purview Compliance Manager** provides compliance score and evidence (different product, different scope).
- Export to CSV/PDF/Power BI; **continuous export** to Log Analytics to track trend over time.

### 4.2 Preventing noncompliant provisioning
- **Deny** is the only effect that blocks creation. But you cannot `deny` everything at once → use **initiative** with multiple policies.
- For remediating existing resources: **Modify** and **DeployIfNotExists** with managed identity and **remediation task** (see: `policy-remediation`).
- **Exemptions** for documented exceptions; time-bound.
- Don't set the Deny policy before the workloads exist, or you'll break deployment: pilot in Audit → then Deny.

### 4.3 Geo-location / data residency
- **Allowed locations** policy: restricts the regions where resources can be created — apply at MG with Deny.
- **Allowed locations for resource groups** policy.
- **Azure Storage** cannot be forced to "keep primary data local only" purely by residency; but for cross-region: **GRS** replicates to paired region (in geo) — use **LRS** if residency forbids cross-region. Policy for "Storage accounts should restrict cross-tenant replication" and for "Storage accounts should use a specific geo-replication type". (This is a policy alias - the exam may not go that deep, but note the pairing.)
- Azure **SQL** geo-replication/geo-backup — implement geo-backup policy based on residency.
- For M365 data: **Purview data residency** / **Multi-Geo** for SharePoint; **Customer Lockbox** to govern Microsoft engineer access; **Entra ID data residency** in-region.

### 4.4 Validating PCI DSS VMs and remediating
- Assessment: Defender for Cloud PCI DSS standard → controls map to recommendations (e.g. "Virtual machines should be encrypted" → disk encryption; "Management ports should be closed" → JIT). For in-guest PCI settings → **Azure Machine Configuration** (guest config) with custom/built-in policies (e.g. Windows security baseline / PCI-DSS baseline) — evaluated via **Defender for Cloud** recommendations.
- Remediation: **Policy remediation task** for DINE/Modify; Defender for Cloud "Fix" for supported recommendations; guest configuration remediation; manual script; **Azure Update Manager** for patching.
- Verify: relaunch assessment (Defender for Cloud auto re-evaluates).

### 4.5 Encryption stages & enforcement
- **At rest:** Azure Storage (SSE, CMK), Azure SQL (TDE, Always Encrypted), VMs (Azure Disk Encryption / Confidential disk encryption, ADE), Cosmos (CMK), Backup (encryption). Service: **Azure Policy** (e.g., "TDE on SQL databases should be enabled", "Storage encryption with platform-managed keys", "Virtual machines and scale sets should have encryption at host enabled") + **Key Vault**.
- **In transit:** TLS 1.2 minimum on App Service/Storage/SQL/Front Door; HTTPS-only; private endpoints over backbone; IPsec for site-to-site VPN; internal HTTP must be removed.
- **In use:** Confidential computing (Confidential VMs, Confidential ACI, Always Encrypted with secure enclaves) — optional/ depending on data.
- **Enforcement service:** **Azure Policy** (with deny/DINE) is the enforcement engine; **Key Vault/Managed HSM** is the key lifecycle service; **Defender for Cloud** provides assessment and compliance reporting for these settings.
- For M365 data: **Purview Information Protection** sensitivity labels with encryption + DLP.

## 5. Licensing
| Need | License |
|---|---|
| Azure Policy, Allowed locations, remediation | Free |
| Defender for Cloud regulatory compliance dashboard | Paid Defender plan (Defender CSPM/any plan) |
| Defender for Servers P2 (vulnerability mgmt, guest config) | Per server |
| Azure Machine Configuration (Arc/guest) | Free for Azure, billed for Arc servers |
| Key Vault / Managed HSM | Azure consumption |
| Purview Compliance Manager premium assessments | Purview compliance (E5) / add-ons |

## 6. Exam traps

| ❌ | ✅ |
|---|---|
| "Use Microsoft Purview Compliance Manager to see Azure resource compliance over time" | **Defender for Cloud regulatory compliance**; Compliance Manager is for M365/Purview controls |
| "Apply Azure Policy at the subscription level" | Assign at **management group** so new subscriptions inherit |
| "Audit can prevent new resources" | Only **Deny**; use Audit → pilot → Deny |
| "Append fixes existing resources" | Needs **Modify/DINE + remediation task** |
| "Azure Defender denies provisioning" | Defender **assesses**; **Policy denies** |
| "Data residency = GDPR compliance" (no enforcement) | **Allowed locations** policy (deny) + paired-region + geo-backup policy; data residency in Purview |
| "Encryption in transit is covered by a firewall" | TLS 1.2 min, HTTPS-only, private link, IPsec |
| "TDE encrypts specific columns" | TDE is at rest; **Always Encrypted** for column |
| "Guest configuration is enabled by default on all VMs" | Requires a DINE policy + Guest Config extension |
| "Compliance standard docs depend on the portal" | Defender for Cloud standards can be added from the regulatory compliance portal (now "Cloud Security Standards") |

## 7. References
`learn.microsoft.com/azure/defender-for-cloud/update-regulatory-compliance-packages` · `.../azure/governance/policy/concepts/effects` · `.../azure/governance/policy/how-to/remediate-resources` · `.../azure/storage/common/security-baseline` · `.../azure/security/fundamentals/encryption-overview` · `.../purview/compliance-manager`

---

## 📄 `sc100-cs-08-identity-security-solution.md`

# Case Study 8 — Tailwind Traders: Identity Security Solution

| | |
|---|---|
| **Domain** | D2 — Design solutions for identity and access management (25–30%) |
| **Focus** | "All available **Privileged Users** are controlled in the cloud" |
| **Asks** | Enforce MFA for all cloud access (privileged) · Review admin access regularly · Enforce identity security for **all users** · Evaluate and justify |

## 1. Answer matrix

| Design task | Answer |
|---|---|
| Enforce MFA for **all cloud access** for privileged users | **Two layers**: (1) **PIM** — activation requires **MFA**; (2) **Conditional Access** policy: target **all users/roles** (or privileged access groups) + target resource **Azure Management / Microsoft Admin Portals / all cloud apps** → grant **require authentication strength = phishing-resistant MFA**; block legacy auth; exclude break-glass. Also **CA policies targeting directory roles** and **role-assignable groups**. |
| Review admin access **regularly** | **PIM access reviews** on privileged role assignments (monthly/quarterly) + **Entra ID access reviews** on privileged groups + **Entitlement Management** access packages for admin access; enable PIM settings: activation max duration, approval, justification, notification, incident alert, **access review recurrence** + "remove on deny" |
| Enforce identity security for **all users** | **Conditional Access baseline policy set** + **ID Protection** risk policies + **MFA all users** + **SSPR** + **passwordless (WHfB/FIDO2/Authenticator)** + **presence of device compliance** + **block legacy auth** + **CAE** + **token protection** + **Identity Secure Score** + **Defender for Identity/Cloud Apps** for signals |
| Evaluate and justify | Built-in **Conditional Access templates** (Microsoft-recommended) + report-only mode + **Identity Secure Score** measurement + **CA insights & reporting workbook** + blast-radius analysis; compliance drivers (MCSB IM-6/7, Zero Trust "Verify explicitly") |

## 2. Design for privileged access (step by step)

1. **Inventory**: Entra roles + **Azure RBAC roles** + service principals with roles + PIM-eligible users.
2. **Remove standing privilege**: convert global admin, Privileged Role Admin, Application Admin, User Access Admin → **PIM eligible**; use **PIM for Groups** for privileged access groups (Entra ID Governance).
3. **Role settings in PIM**: activation max **1–4 h**, require **approval** by a designated approver, **justification**, **ticket info**, MFA at activation, notification (role activation alert), **require conditional access at activation**.
4. **CA enforcement**: policy — *All users* + *Microsoft Entra roles & Azure management* + *require **phishing-resistant MFA** (authentication strengths)* + **sign-in frequency** + **block high risk** + **compliant device** + **exclude break-glass accounts**. Use **role-targeted policies** (Global Admin, Privileged Role Admin, Application Admin, Azure Resource Owner via CADC).
5. **Attack surface elsewhere**: block **legacy authentication**, use **Entra ID Protection** risk, **Continuous Access Evaluation**, **token protection**, **no persistent browser**, **MFA for service principals via Workload ID Premium? - CA for workload identities** (Block-only, single-tenant SPs).
6. **Review cycles**: quarterly PIM access reviews for privileged role assignments; **monthly access reviews** for the break-glass group; **PIM alerts** dashboard; **Azure Security Benchmark IM-6** access review monitoring.
7. **Break-glass**: 2 emergency accounts, cloud-only, FIDO2 keys, excluded from CA, alert on any use, monitored by Sentinel.

## 3. Design pattern

```mermaid
flowchart TB
    subgraph GOV["Governance of privileged access"]
        PIM["Entra PIM<br/>eligible role activation<br/>MFA + approval + justification<br/>time-bound"]
        AR["Access Reviews<br/>quarterly role assignment<br/>monthly privileged groups"]
        PIM --> AR
    end

    subgraph ENF["Enforcement"]
        CA["Conditional Access<br/>• Admins → phishing-resistant MFA<br/>• device compliant<br/>• block legacy auth<br/>• sign-in frequency<br/>• exclude break-glass"]
        CAE["Continuous Access Evaluation"]
        TP["Token protection"]
    end

    U["Privileged user"] -->|"eligible"| PIM -->|"activate"| CA --> RES["Azure MG · Entra admin center · M365"]
    U2["All users"] --> CA --> APP["Cloud apps"]
    IP["ID Protection<br/>user/sign-in risk"] --> CA
    CAE --> CA
    BRK["Break-glass accounts<br/>offline · excluded · alerted"] -.-> RES
    AUD["PIM audit + Sentinel<br/>+ Identity Secure Score"] --> GOV
```

## 4. Why this design (evaluation criteria)

| Criterion | Design choice | Explanation |
|---|---|---|
| Eliminate standing admin privilege | PIM eligible + approval | Permanent Global Admin is the #1 risk (token theft = full tenant control) |
| Phishing-resistant, not just MFA | Authentication strength | Plain MFA is bypassable by AiTM; FIDO2/WHfB/passkeys is not |
| Detect and respond to role abuse | ID Protection + Defender for Identity + Sentinel | Risk-based + audit + alert |
| Blast radius | Role-targeted CA, granular Azure RBAC, Custom roles | Least privilege; no Owner at root |
| Auditability | PIM history + access reviews + log exports to Sentinel/Log Analytics | Meets audit + regulator demands (SOX/MCSB) |
| Usability | Eligibility + one click activation; ticket integration | Reduces friction; shadow admin reduction |
| Licensing | Entra ID P2 or Entra Suite | PIM, access reviews, ID Protection rules are P2 |

## 5. Licensing
| Capability | License |
|---|---|
| Conditional Access, MFA, authentication strengths | Entra ID P1 |
| PIM, Access Reviews, ID Protection risk policies | Entra ID P2 |
| PIM for Groups, lifecycle workflows, advanced access reviews | **Entra ID Governance** |
| CA for workload identities | Workload Identities Premium |
| Defender for Identity, Defender for Cloud Apps | M365 E5 / Defender Suite |
| Sentinel, Log Analytics | Azure consumption |

## 6. Exam traps

| ❌ | ✅ |
|---|---|
| "Require MFA for admins only in Entra ID; that's enough" | Role-targeted CA + **phishing-resistant strength** + block legacy + PIM activation MFA |
| "PIM is included in Entra ID P1" | **P2** (or Entra Suite) |
| "Access reviews can't review role assignments" | **PIM access reviews** review **role assignments**; access reviews review groups/apps |
| "Global Administrator can't be made eligible" | PIM supports making GA eligible (use break-glass for emergencies) |
| "Conditional Access policy for admins uses directory role condition? " | Use **role-based CA policies** (directory role targeting) or **privileged access groups** |
| "Service principal is covered by user CA" | No — needs **CA for workload identities** (Block-only, single-tenant SP) |
| "Use Conditional Access to force password change" | User risk policy → password change via ID Protection (self-service password reset) |
| "Block break-glass accounts with CA too" | Exclude them — but alert on any use |
| "MFA strength is all the same" | Authentication strengths (phishing-resistant) required for privileged roles |
| "Review admin access manually in a spreadsheet" | PIM access reviews + periodic review reports + automation |

## 7. References
`learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-configure` · `.../entra/identity/conditional-access/policy-all-users-mfa-strength` · `.../entra/id-governance/pim-create-roles-and-resource-roles-review` · `.../entra/id-protection/overview-identity-protection`

---

## 📄 `sc100-cs-09-security-operations.md`

# Case Study 9 — Tailwind Traders: Design Solutions for Security Operations

| | |
|---|---|
| **Domain** | D2 — Design solutions for security operations (25–30%) |
| **Ask** | All Azure logs sourced and correlated in **Microsoft Sentinel** |
| **Tasks** | Collect events/perf/custom data via API · prevent-detect-respond with visibility and control · how to incorporate Azure security operations services |

## 1. Answer matrix

| Task | Answer |
|---|---|
| Collect **events, performance data, custom data** | **Azure Monitor Agent (AMA)** + **Data Collection Rules (DCR)** → **Log Analytics workspace** → connector to Sentinel; **Diagnostic settings** for platform logs; **Logs Ingestion API** for custom data (or AMA over HTTP for text/JSON), sent into a **custom log table (DCR-based)** using `datapoints` API; **API-based connectors** (Codeless Connector Framework) for third-party/SaaS APIs; **Logstash/CEF** for non-Azure. |
| Prevent, detect, respond with visibility | **Defender for Cloud** (posture + alerts), **Defender XDR** (MDE/MDO/MDI/MDA incidents), **Sentinel** analytics rules (Scheduled/NRT/Fusion), **automation rules + playbooks**, **Azure Policy** DINE for diagnostic settings, **Azure Monitor alerts**, **VNet flow logs**, **Sentinel Workbooks + SOC optimization**, **Security Copilot** |
| Incorporate Azure SecOps services | Define the operating model: collect → normalize (ASIM) → correlate (analytics + Fusion) → investigate (incidents, entity graph, UEBA) → respond (playbooks, automatic attack disruption, isolation/disable) → improve (SOC optimization, MITRE coverage, threat intel) |

## 2. Data collection architecture

```mermaid
flowchart TB
    subgraph SOURCES["Telemetry sources"]
        AZ["Azure resources<br/>Activity Log · Resource logs · Entra logs"]
        VM["VMs / Arc servers<br/>Windows Event · Syslog · perf · file"]
        M365["M365 · Defender XDR<br/>alerts + incidents (free)"]
        API["Custom / SaaS APIs<br/>custom apps · 3rd-party"]
        NET["VNet flow logs · Azure Firewall logs ·<br/>NSG logs · Front Door logs"]
    end

    subgraph INGEST["Ingestion"]
        DCR["Data Collection Rules (DCR)"]
        DIAG["Diagnostic settings"]
        LIA["Logs Ingestion API<br/>(DCR-based custom table)"]
        CONN["Sentinel connectors<br/>Codeless Connector Framework"]
    end

    subgraph LA["Log Analytics workspace(s)"]
        WS["Analytics tier (hot) — 90 days<br/>Basic/Auxiliary logs — cheap<br/>Data Lake tier — long term"]
        ASIM["ASIM normalization"]
        WS --> ASIM
    end

    AZ --> DIAG --> WS
    VM --> DCR --> WS
    M365 -->|"Defender XDR connector<br/>auto when Defender portal onboarded"| WS
    API --> LIA --> WS
    API --> CONN --> WS
    NET --> DIAG --> WS
    WS --> SEN["Microsoft Sentinel<br/>analytics rules · Fusion<br/>incidents · automation rules · playbooks<br/>workbooks · threat intelligence"]
    SEN --> XDR["Defender portal — unified incidents"]
```

## 3. Design decisions and their reasons

### 3.1 Collection methods (pick the right one)
| Source type | Method | Notes / traps |
|---|---|---|
| Azure platform logs (Activity, resource logs) | **Diagnostic settings** to Log Analytics or Event Hubs; enforced by **Azure Policy DeployIfNotExists** | Per-resource settings; DINE ensures all future resources |
| VM guest logs/perf | **AMA + DCR** (single agent), data collection rule = source, destination, transform | Legacy **Log Analytics agent (MMA) / OMS agent deprecated/retired Aug 2024**; **do not propose MMA or Log Analytics Agent** |
| Custom application events | **Logs Ingestion API + DCR** (newer) → custom table. (The old **HTTP Data Collector API is deprecated**) | Needs DCE endpoint; use **DCR transform KQL** to drop/rename fields |
| Syslog/CEF from appliances | AMA Syslog → Log Analytics (Sentinel **Syslog** connector) or CEF via **Logs Ingestion API** / Codeless Connector Framework | CEF over AMA now standard; legacy Log Analytics agent-based connector retired |
| Third-party SaaS / API | **Codeless Connector Framework (CCF)** — no code; or **data connectors** from Content hub; or Logstash | CCF is the modern approach; API polling connectors use **Microsoft Graph security API / partner API** |
| Network telemetry | **VNet flow logs** (reaches retirement for NSG flow logs — use VNet flow logs), Azure Firewall logs, Front Door logs | NSG flow logs retired Sept 2025 |
| M365/Defender | **Defender XDR connector** (auto-created if Sentinel is onboarded in Defender portal) | When Defender portal onboarded: per-product alert connectors are disconnected; incident creation happens in Defender portal → **disable Sentinel incident-creation rules** |
| Microsoft 365 audit | Sentinel's M365 connector (Office 365 Management API) | Free for Office 365 audit? O365 audit tables are free / benefit |

### 3.2 Normalization
- **ASIM** (Advanced SIEM Information Model) via **ASIM parsers** (built-in or workspace deployment) — unifies Syslog, CEF, DCR-based, etc., so one rule works across sources.
- Use **KQL** transformation in DCR (ingestion-time transformation) to filter and normalize fields, reduce cost.

### 3.3 Cost optimization (an SC-100 favorite)
- Separate security vs. ops workspaces (non-security data shouldn't incur Sentinel costs).
- **Commitment tiers** ≥ 100 GB/day; pay-as-you-go for small; **Data Lake tier** for long-term, low-fidelity; **Auxiliary logs / Basic logs** for verbose data (no analytics alerts on Basic in some cases, but NRT possible); **table-level retention**; **DCR** filter at ingestion; free data: Defender XDR alerts/incidents, Office 365 audit, Azure Activity, Entra ID Protection alerts, MDE/MDI/MDO/MDA alerts, Defender for Cloud alerts, Sentinel health.
- Use **Sentinel data lake** for long-term hunting, not hot data.

### 3.4 Prevention / detection / response

| Stage | Service/capability |
|---|---|
| Prevent | **Azure Policy** Deny/DINE (secure config), Entra CA, **Defender for Cloud** recommendations, **Attack Path Analysis**, **Security Exposure Management** attack surface reduction, **Defender for Cloud regulatory**: e.g. MCSB |
| Detect | Sentinel analytics rules (Scheduled, NRT, Fusion), Defender XDR incidents correlation, **Defender for Cloud** alerts, **Defender for Identity**, **Defender for Cloud Apps** threat detection, **VNet flow logs**, **threat intelligence** in Sentinel, **Security Copilot** triage |
| Respond | **SOAR**: automation rules (triggers: incident created/updated, alert created) → **playbooks** (Logic Apps); actions: block/disable user, isolate device, revoke sessions, add to watchlist, close incident, run Defender XDR response; limit **alert-trigger automation to Run playbook only**; Sentinel action on incident; **Defender XDR automatic attack disruption** |
| Investigate | Sentinel app → incident canvas, **entity** pages, **incident graph**, workbooks, **hunting queries**, **advanced hunting (MDE tables, Sentinel)** |

### 3.5 Operating model / "incorporating Azure security operations services"
- **One incident queue**: Defender portal with Sentinel onboarded for unified SOC (multi-workspace when residency demands).
- **Automation**: automation rules for triage (assign/severity/tags), playbooks for enrichment and action.
- **SOC optimization** (Sentinel) + **MITRE ATT&CK coverage** mapping + **threat analytics / threat intelligence reporting**.
- **Continuous improvement**: after-action reviews, new detections from incidents, tuning rules, tabletop exercises.
- **Role model**: Sentinel Contributor/Reader, Security Operator, Logic App Contributor; use **Microsoft Entra ID PIM** for admin roles; separate automation managed identity with least-privilege permissions.

## 4. Licensing
| Need | License |
|---|---|
| Sentinel + Log Analytics ingestion | Azure consumption (PAYG; commitment tier ≥100 GB/day) |
| Free data: Defender XDR alerts/incidents, MDC alerts, O365 audit, Azure Activity, Sentinel health | Free of charge (raw tables are billable) |
| Logic Apps (playbooks) | Azure consumption; Sentinel must be granted permissions to playbook resource group |
| Defender XDR (MDE/MDO/MDI/MDA) | M365 E5 / Defender Suite |
| Defender for Cloud | Per-resource plans |
| Security Copilot | SCU capacity add-on |

## 5. Exam traps

| ❌ | ✅ |
|---|---|
| "Use the Log Analytics agent (MMA) to collect events" | **AMA + DCR** (MMA retired Aug 2024) |
| "Use the HTTP Data Collector API for custom data" | **Logs Ingestion API** + DCR-based custom table |
| "Custom data collection requires Sentinel API connector" | DCR + Logs Ingestion API; CCF for third-party APIs |
| "NSG flow logs for network telemetry" | **VNet flow logs** (NSG flow logs retired); firewall logs |
| "Enable Defender XDR connector after onboarding Sentinel to the Defender portal" | It's automatic; per-product connectors are disconnected |
| "Keep Sentinel incident creation rules when onboarded to Defender portal" | Disable them |
| "Alert-triggered automation rule can change status, severity, tag, assign" | **Only Run playbook** for alert triggers |
| "Playbook runs without extra permission" | Sentinel needs explicit permission to the playbook resource group |
| "Sentinel is licensed per user" | Azure consumption (workspace-based) |
| "One global workspace is always best" | Residency/per cost: separate workspaces; multi-workspace onboarding to Defender portal |
| "Use an Analytics tier for all data" | Basic/Auxiliary Tier and Data Lake for verbose |
| "Defender XDR data is always billable in Sentinel" | Alerts/incidents free; raw tables billable |
| "ASIM requires custom connectors" | ASIM normalizes via parsers on existing connectors/data |

## 6. References
`learn.microsoft.com/azure/sentinel/connect-data-sources` · `.../azure/sentinel/normalization` · `.../azure/sentinel/billing` · `.../azure/azure-monitor/agents/azure-monitor-agent-data-collection-overview` · `.../azure/sentinel/automate-incident-handling-with-automation-rules` · `.../azure/sentinel/microsoft-sentinel-onboard` · `.../azure/azure-monitor/logs/custom-logs-overview` · `.../azure/network-watcher/vnet-flow-logs-overview`

---

## 📄 `sc100-cs-10-securing-applications.md`

# Case Study 10 — Tailwind Traders: Securing Applications (DevSecOps)

| | |
|---|---|
| **Domain** | D4 — Design solutions for securing applications (20–25%) |
| **Context** | Currently **Waterfall**; wants to "rapidly address security concerns without a long planning/testing cycle"; "mitigate breaches for new applications"; "enforce Application Security for all users" |

## 1. Answer matrix

| Design task | Answer |
|---|---|
| Rapidly address security concerns (not Waterfall) | **Adopt DevSecOps with the Microsoft Security Development Lifecycle (SDL)** — shift-left, continuous delivery, automated gates in CI/CD (SAST/DAST/SCA/secret/IaC scans), **threat modeling at design time**, **security champions**, **bug bar/severity gate**, **GitHub/Azure DevOps + GHAS**, **Defender for Cloud DevOps security**. Standard: **OWASP Top 10/ASVS**, **Microsoft SDL**, **NIST SSDF**, **CAF DevSecOps** |
| Security strategy components to mitigate breaches for new Azure apps | **Threat modeling (STRIDE + DFD)**, **secure design** (least privilege, workload identity, no secrets), **secure coding**, **SAST/DAST/SCA/secret/IaC scanning (GHAS)**, **container scanning (Defender for Containers)**, **WAF + Front Door**, **Private Endpoint + no public endpoints**, **managed identity + Key Vault**, **Defender for Cloud Apps (app governance)**, **Defender for Cloud (DevOps security + attack paths)**, **API security (Defender for APIs + API Management)**, **monitoring (Defender XDR + Sentinel)** |
| Enforce Application Security for all users | **Identity**: Entra ID app registrations, Conditional Access, **app governance** (OAuth consent), **workload identities**, **Managed Identity**, **secrets in Key Vault**, **PIM** for app admin roles; **Device**: compliant devices via CA; **App**: WAF, Private Endpoint, **Defender for App Service**, **App Gateway/Front Door**; **Data**: private endpoints + Always Encrypted + DLP; **Runtime**: Defender for Containers; **Detection**: Sentinel |

## 2. DevOps security pipeline (the "standard")

```mermaid
flowchart LR
    subgraph PLAN["Plan / Design"]
        TM["Threat modeling<br/>DFD + STRIDE<br/>(Microsoft Threat Modeling Tool)"]
        SDL["SDL practices & bug bar<br/>security requirements/controls"]
    end
    subgraph CODE["Code"]
        IDE["Secret-free code<br/>secured pipelines"]
        GHAS["GitHub Advanced Security<br/>CodeQL (SAST) · secret scanning + push protection · Dependabot (SCA)"]
    end
    subgraph BUILD["Build / Test"]
        IaC["IaC scan<br/>(Microsoft Security DevOps: categories: IaC)"]
        CONT["Container image scan<br/>Defender for Containers / ACR"]
        DAST["DAST (test/staging)"]
    end
    subgraph DEPLOY["Release"]
        GATE["Quality gates<br/>branch policies · PR annotations"]
        WAF["Front Door + WAF in Prevention<br/>Private Endpoint origin"]
    end
    subgraph RUN["Operate"]
        DEF["Defender for Cloud (CSPM + Defenders)<br/>Defender XDR · Sentinel"]
        APIGOV["Defender for Cloud Apps<br/>+ App governance"]
    end
    PLAN --> CODE --> BUILD --> DEPLOY --> RUN --> PLAN
```

## 3. Details by lifecycle stage

| Stage | Control | Why |
|---|---|---|
| **Design** | **Microsoft Threat Modeling Tool** (DFD + STRIDE) + SDL requirements | Cheapest place to fix design flaws; required at every major design change |
| **Code** | **CodeQL** in GHAS (SAST at push/PR), **secret scanning + push protection**, **Dependabot** | "At push time" — the exam's phrase for shift-left. Secret scanning blocks leaks |
| **Build** | **Microsoft Security DevOps** (`categories: IaC`, `containers`), SBOM | Misconfigurations in Bicep/Terraform; vulnerable images |
| **Test** | **DAST** against a deployed environment (test/staging) | Runtime/HTTP flaws like injection/session issues |
| **Release** | PR annotations, required reviewers, branch protection, **policy as code**, **Deployment gates** | Human approval + automation; no bypass |
| **Deploy** | **Front Door + WAF (Prevention)**, **Private Link origins**, **Private Endpoint** + disabled public access | Protect at edge and remove public data paths |
| **Run** | **Defender for Cloud** (DevOps security → code-to-cloud), **Defender for Containers/App Service/APIs**, **Defender XDR**, **Sentinel**, **Defender for Cloud Apps App Governance** (OAuth app posture) | Detect, respond, and map to attack paths |

## 4. "Security strategy components" checklist

| Component | Azure/Microsoft capability |
|---|---|
| Threat modeling | Threat Modeling Tool, SDL |
| Secure development | GHAS code scanning, secret scanning, Dependabot, SBOM |
| Identity for app | **Workload identity federation / managed identity**, app registrations with least-privilege API permissions, **App governance** to control OAuth consent |
| Secrets management | **Azure Key Vault** (Managed HSM), no secrets in code, rotate via managed identity |
| Network protection | **Private Endpoint**, VNet integration, **WAF**, **DDoS Protection**, **Azure Firewall** egress, **API Management** |
| Data protection | Always Encrypted, TDE, **Purview** labels/DLP, **Private Link** |
| Runtime protection | **Defender for App Service / Containers / APIs** |
| Supply chain | Container image signing (Notary v2), SBOM, dependency scanning, ACR content trust |
| Monitoring | **Defender for Cloud** DevOps + **Defender XDR** + Sentinel |
| Governance | **Azure Policy** (allowed locations, deny public IPs, require tags), **Landing zone** |
| Secure AI | **MCSB AI security domain**, prompt shields / AI Content Safety, **DSPM for AI**, Defender for AI services |

## 5. Licensing
| Need | License |
|---|---|
| GHAS / GHAzDO | GitHub Advanced Security (or Code Security + Secret Protection plans) |
| Defender CSPM DevOps (code-to-cloud, PR annotations, attack paths) | Defender CSPM (paid) |
| Defender for Containers, App Service, APIs | Defender for Cloud plans |
| Threat Modeling Tool | Free |
| Azure Policy, WAF, Private Link, APIM | Azure consumption |
| Defender XDR, Defender for Cloud Apps | M365 E5 / Defender Suite |

## 6. Exam traps

| ❌ | ✅ |
|---|---|
| "Run DAST as a pre-commit hook" | DAST in **test/staging**; SAST at commit |
| "CodeQL scans the container image" | **Defender for Containers/ACR** for images; CodeQL is source |
| "Dependabot finds SQL injection" | **CodeQL (SAST)**; Dependabot = dependencies (SCA) |
| "Secret scanning only in a nightly pipeline" | **push protection at push time** |
| "Defender for Cloud DevOps requires GHAS for IaC" | IaC works without GHAzDO; code/secret/dependency require GHAS/licensing |
| "Threat modeling is a pen test" | Design-level; pen test validates |
| "WAF is enough to protect a public API" | WAF + APIM + Defender for APIs + auth (Entra ID + OAuth scopes) |
| "Store API keys in the code and rotate yearly" | Key Vault + managed identity/workload identity federation |
| "Waterfall can be fixed with a security team review" | SDL + CI gates embed security in each iteration |
| "Add CAPTCHA to prevent all attacks" | Not application security; use OWASP controls, WAF, SAST/SCA |

## 7. References
`learn.microsoft.com/compliance/assurance/assurance-threat-modeling` · `.../security/zero-trust/develop/secure-devops-environments-zero-trust` · `.../azure/defender-for-cloud/defender-for-devops-introduction` · `.../azure/defender-for-cloud/devops-support` · `.../defender-endpoint/configure-devops` (N/A) — use `.../azure/cloud-adoption-framework/secure/strategy`

---

## 📄 `sc100-cs-11-securing-data.md`

# Case Study 11 — Tailwind Traders: Securing the Organization's Data

| | |
|---|---|
| **Domain** | D4 — Design solutions for securing an organization's data |
| **Ask** | All data **at rest and in transit** secured and controlled in the cloud |
| **Tasks** | Evaluate a standard for a data security strategy · protect data in transit · enforce data security for all users |

## 1. Answer matrix

| Task | Answer |
|---|---|
| Evaluate a **standard** to design the Data Security Strategy | **Microsoft Cloud Security Benchmark (MCSB)** — the **Data Security (DS) control family** (e.g., DS-1 data discovery/classification, DS-2 data classification, DS-3 data at rest encryption, DS-4 data in transit encryption, DS-5 data access control, DS-6 log/detect data access) plus **Zero Trust "data" pillar** and **Microsoft Purview data lifecycle** (discover → classify → protect → monitor). Alternative standard mentioned: **NIST CSF / CIS Controls / Center for Internet Security**, **ISO 27001**, plus for M365: **Purview Compliance Manager** baseline (Microsoft 365 data protection baseline) |
| How do you **protect data in transit** | **Encryption in transit**: TLS 1.2+ (1.3 preferred) mandatory, HTTPS only, disable insecure protocols (SSL/TLS 1.0/1.1, SMB v1, FTP, no clear-text HTTP), **Azure Policy: "Secure transfer required"**, "Minimum TLS version", "HTTPS only"; **Private Endpoint / Private Link** (traffic stays on the Microsoft backbone instead of the internet), **VPN IPsec/ExpressRoute + MACsec**, **Azure Front Door end-to-end TLS + WAF**, **Azure Firewall Premium TLS inspection**, **mTLS for APIs** (API Management), **Azure Key Vault certificate lifecycle**; app-level: message signing, HMAC, OAuth tokens with short lifetime; **network-level**: network isolation, service tags, firewall. |
| How to **enforce data security for all users** | **Microsoft Purview** — sensitivity labels + encryption + auto-labeling, **DLP** (Exchange, SharePoint, OneDrive, Teams, endpoint, cloud apps), **Insider Risk Management**, **DSPM** + **DSPM for AI**; **Azure**: Always Encrypted (SQL), TDE, CMK/Managed HSM in Key Vault, Azure Policy (Deny public, TDE, secure transfer, min TLS, private endpoints); **Defender for Storage/Databases** (threat detection + sensitive data discovery); **Defender for Cloud Apps** (session controls + file policies); **Conditional Access** (data-aware: CA for app + device + risk); **Azure Information Protection integration** (label-based protection reaches apps). |

## 2. Data security standard overview (MCSB Data Security controls — simplified)

| MCSB control | Meaning |
|---|---|
| **DS-1 Data discovery & classification** | Inventory data, classify it (sensitivity) |
| **DS-2 Data classification** | Label data by sensitivity (Purview labels) |
| **DS-3 Data protection at rest** | Encrypt at rest (platform-managed and CMK), key lifecycle in Key Vault |
| **DS-4 Data in transit** | Encrypt in transit (TLS 1.2+), no insecure protocols |
| **DS-5 Data access control** | Authorize by identity (Entra ID RBAC, Managed Identity), least privilege |
| **DS-6 Data access logging & detection** | Auditing, monitoring, alerting (Defender for Storage / SQL, Purview Audit, Sentinel) |
| **DS-7 Data retention & disposal** | Retention, deletion, immutability (Purview retention, legal hold) |

## 3. Design pattern

```mermaid
flowchart TB
    subgraph DISCOVER["Discover & Classify"]
        DM["Microsoft Purview Data Map<br/>scans + classification<br/>(Azure SQL · Storage · Synapse · ADLS · Cosmos)"]
        LAB["Sensitivity labels<br/>auto-labeling (service-side)<br/>+ client-side"]
        SDP["Defender for Cloud sensitive data discovery<br/>(data security posture)"]
    end
    subgraph PROTECT["Protect"]
        AT_REST["At rest: SSE · TDE · Always Encrypted<br/>CMK in Key Vault / Managed HSM<br/>Double encryption"]
        IN_TRANSIT["In transit: TLS 1.2+ · HTTPS only<br/>Private Endpoint / Private Link<br/>IPsec · mTLS · Front Door end-to-end TLS"]
        ACCESS["Access: Entra RBAC + MI<br/>least privilege · Private links<br/>Conditional Access"]
        LABELPROT["Label-based encryption<br/>Purview Information Protection"]
    end
    subgraph MONITOR["Monitor & Detect"]
        DFC["Defender for Cloud: Storage · Databases · Key Vault<br/>SQL audit · Defender for Storage malware scan"]
        DLP["Purview DLP + IRM + DSPM for AI<br/>Defender for Cloud Apps (session controls)"]
        SEN["Sentinel + Purview Audit"]
    end
    DISCOVER --> PROTECT --> MONITOR
    MONITOR -->|"recommendations → Azure Policy"| POL["Azure Policy: Deny · DINE · Audit"]
    POL --> PROTECT
```

## 4. Data-in-transit detail (deepest question in this case)

| Layer | Control | Notes |
|---|---|---|
| Application | TLS 1.2+ for all endpoints; HTTPS only; HSTS | Azure Policy: `Microsoft.Storage/storageAccounts/minimumTlsVersion`, App Service `minTlsVersion`, `httpsOnly`, `supportsHttpsTrafficOnly` |
| API | mTLS, OAuth2/Entra ID, validate tokens (`aud`, `iss`), API Management policies | API Management as gateway; rate-limiting, JWT validation |
| Data service | Enforce TLS on Azure SQL (`minimumTlsVersion`), Cosmos DB (enforce TLS 1.2/min), Azure Storage (`minimumTlsVersion`), Service Bus/Event Hubs | Policy can deny non-compliant |
| Network | **Private Endpoint** keeps traffic on the Microsoft backbone (not internet); **Private Link**; **VPN site-to-site IPsec**; **ExpressRoute + MACsec**; **no public IP on data stores** | Defenders remove public exposure |
| Edge | **Front Door / Application Gateway** terminate TLS with end-to-end TLS to origin; WAF; TLS inspection on Azure Firewall Premium (outbound) | Note: Front Door -> public origin doesn't support mTLS; Private Link origin recommended |
| Backbone/internal | Disable insecure protocols (SMB v1 — use SMB 3.x encrypted), FTP → SFTP/FTPS, LDAP → LDAPS, SSH keys not passwords, RDP through Bastion/JIT (TLS). Use Azure Policy to enforce |
| Certificates | Key Vault certificates, auto-rotation, Managed HSM for CAs | App Gateway + Front Door integration with Key Vault; certificate inventory |

## 5. Enforce for all users (the "controls" list)
- **Purview DLP** for all channels with policies in enforce mode (after tuning); **DLP for endpoint**; **DLP for Copilot/AI**.
- **Sensitivity labels** with encryption and "no forwarding"; **auto-labeling**; **label inheritance** into new content.
- **Insider Risk Management** to detect risky user behavior before exfil.
- **DSPM** for oversharing assessment (share links, external sharing).
- **Defender for Cloud Apps** app connectors, file policies, session controls (CA App Control requires Entra P1).
- **Conditional Access**: require compliant device, MFA, app protection policy for data access; **app-enforced restrictions**.
- **Azure Policy**: deny public blob access; deny public IP; require private endpoint; secure transfer; min TLS; TDE on; customer-managed keys for sensitive stores.
- **Defender for Storage / SQL / Cosmos** alerts + **Defender for Cloud regulatory compliance** to evidence.

## 6. Licensing
| Need | License |
|---|---|
| Purview labels, DLP, IRM, DSPM, Audit, Compliance Manager | Purview (E5 compliance) |
| Data Map (Purview governance) | Azure consumption; note data governance consolidation into Fabric |
| Defender for Storage, Defender for Databases, Defender for Key Vault | Defender for Cloud plans |
| Always Encrypted, TDE, Key Vault, Managed HSM | Azure + Key Vault consumption |
| Azure Policy | Free |

## 7. Exam traps

| ❌ | ✅ |
|---|---|
| "MCSB is a posture dashboard" | MCSB is a **standard**; Defender for Cloud monitors compliance |
| "Store all data with GRS for resilience" | If data residency forbids cross-region, **LRS**; choose based on residency |
| "TDE hides data from DBAs" | **Always Encrypted** |
| "Private endpoint is only for on-prem access" | It's for **inbound private access** from VNets/on-prem/peered networks |
| "Azure Storage encryption at rest needs configuring" | Storage SSE is **always on**; CMK/infrastructure encryption are the optional controls |
| "TLS 1.0 is acceptable inside the network" | Policy: minimum TLS 1.2 (deny/audit) |
| "Data in transit means VPN only" | TLS everywhere + private link + no public endpoints; VPN is not TLS |
| "Data classification is done by Defender for Cloud" | Purview does classification; Defender consumes Purview SITs for sensitivity discovery |
| "Route all traffic through a firewall to protect data in transit" | Encryption is the control; firewall is inspection |
| "Encrypting is enough; no access control needed" | Encryption + access control + monitoring (MCSB DS-5/DS-6) |
| "Purview DLP protects Azure blob data" | DLP covers M365 locations; for Azure data use **Defender for Storage/Databases** (+ DLP for cloud apps where applicable) |

## 8. References
`learn.microsoft.com/security/benchmark/azure/mcsb-data-protection` · `.../purview/data-security-posture-management-learn-about` · `.../azure/storage/common/security-baseline` · `.../azure/security/fundamentals/encryption-overview` · `.../azure/storage/common/storage-require-secure-transfer` · `.../azure/key-vault/general/overview`

---

## 📄 `sc100-cs-12-saas-paas-iaas-requirements.md`

# Case Study 12 — Tailwind Traders: Specify Requirements for SaaS, PaaS, IaaS

| | |
|---|---|
| **Domain** | D3 — Specify requirements for securing SaaS, PaaS, IaaS (25–30%) |
| **Appetite** | Native **vulnerability assessment for VMs and Containers** · **threat detection for Cosmos DB** · **data classification + labeling** in SQL and Storage · **security baseline for M365 SaaS** · **posture + threat detection for IoT** |

## 1. Answer matrix

| Ask | Answer | Distractor |
|---|---|---|
| **Data classification & labeling** in Azure (SQL, storage) | **Microsoft Purview** — **Data Map** (automated scanning & classification across Azure SQL, Storage/ADLS, Synapse, Cosmos), **Information Protection sensitivity labels** + **auto-labeling**; purge/scan with **classification rules & sensitive information types**; **Purview Data Map** results surface in **Defender for Cloud** (sensitive data discovery) | "Azure Information Protection alone"; "Defender for Cloud classification"; "SQL Data Discovery & Classification only" (feature of SQL, not enterprise) |
| **CSPM + threat detection for VMs, Containers, Cosmos DB** | **Microsoft Defender for Cloud**: **Defender CSPM** (posture, attack paths, agentless) + **Defender for Servers P2** (VM VA, EDR, FIM, JIT) + **Defender for Containers** (image + runtime + K8s) + **Defender for Databases** (**includes Cosmos DB** threat protection) | "Defender for Cloud Basic only"; "Defender for Cosmos DB" (no such standalone plan — included in Defender for Databases); "Azure Policy only" |
| **CSPM + threat detection for IoT** | **Microsoft Defender for IoT** (OT + Enterprise IoT): device discovery, vulnerability assessment, continuous monitoring, threat detection, integration to Defender for Cloud and Sentinel. In Defender for Cloud: **Defender for IoT** recommendations for IoT Hub (security posture) + **Defender for IoT** for OT/Enterprise (network sensor/EIoT sensor). For Azure Arc-enabled devices: **Defender for IoT** + **Defender CSPM** asset discovery. | "Defender for Servers on IoT"; "Azure IoT Security Module only" |
| **Security baseline for SaaS workloads in Microsoft 365** | **Microsoft Secure Score** (baseline measured in productivity apps) + **Microsoft Defender for Office 365 preset security policies (Standard/Strict)** + **Defender for Cloud Apps** (app posture) + **Purview** (labels/DLP) + **Entra ID Conditional Access baseline** | "Azure Policy for M365" |

## 2. Detailed design

### 2.1 Purview Data Map → classification and labeling

```mermaid
flowchart LR
    SRC["Azure SQL · Storage/ADLS · Synapse · Cosmos · on-prem/multicloud<br/>(SHIR)"] --> SCAN["Purview Data Map scans<br/>automated metadata scan"]
    SCAN --> SIT["Sensitive Information Types<br/>+ custom classifications"]
    SIT --> ASSET["Data Catalog assets<br/>classified metadata · lineage"]
    ASSET --> LABEL["Sensitivity labels<br/>auto-labeling in Purview"]
    ASSET --> DFC["Defender for Cloud<br/>sensitive data discovery<br/>(data security posture + attack paths)"]
    LABEL --> DLP["Purview DLP + protection"]
```

- Classification is on **metadata/content samples** — not a full content rewrite; label application depends on label policy scope (SQL DB can be auto-labeled with Purview; storage accounts map through Data Map).
- **Purview Data Security Posture Management** adds oversharing and risky permission insights.

### 2.2 Defender for Cloud plan matrix (answer every clause explicitly)

| Requirement clause | Plan | Capability |
|---|---|---|
| "native **vulnerability assessment** for **VMs**" | **Defender for Servers P2** | Integrated **Defender Vulnerability Management** (agentless + agent-based); P1 gives only agent-based VA |
| "native VA for **Containers**" | **Defender for Containers** | Image scanning (ACR, Docker Hub, JFrog) + runtime + K8s posture; agentless container posture from Defender CSPM |
| "**threat detection for Cosmos DB**" | **Defender for Databases** (covers Cosmos DB) | Alerts on suspicious access patterns, potential exfiltration, unusual data access |
| "CSPM" | **Defender CSPM** (paid; Foundational free) | Attack paths, CIEM, agentless scanning, sensitive data discovery, cloud security explorer |
| "threat detection for VMs" | Defender for Servers (P2 includes MDE for servers) | Threat detection, alerts, FIM |
| "threat detection for containers" | Defender for Containers | Runtime alert (malicious exec, crypto-mining, escape) |

### 2.3 Defender for IoT
- **OT/ICS**: OT network sensor (SPAN/TAP/ERSPAN) + local DPI → alerts into Defender for Cloud/XDR/Sentinel.
- **Enterprise IoT**: EIoT sensor for unmanaged devices (printers, cameras) or **network sensor via Defender for Endpoint**.
- **IoT Hub / Azure IoT**: Defender for IoT security posture recommendations in Defender for Cloud, and **Defender for IoT in Defender portal** for enterprise.
- **Agentless**: no device agents; passive.
- Note the difference: "IoT security module" (deprecated / for device-side agents) vs **Defender for IoT** (the current plan).

### 2.4 Microsoft 365 SaaS security baseline
1. **Preset security policies** in Defender for Office 365 — Standard (most users) + Strict (priority accounts) — enable/verify.
2. **Safe Links, Safe Attachments, anti-phishing, anti-spam, anti-malware** policies; **DKIM/DMARC/SPF**.
3. **Microsoft Secure Score** as baseline KPI + improvement actions.
4. **Defender for Cloud Apps**: app connectors, Cloud Discovery, app governance.
5. **Purview**: labels, DLP, retention.
6. **Entra Conditional Access baseline** + MFA + block legacy auth.
7. **Attack Simulation Training** (MDO P2) + **Microsoft Defender for Office 365 P2** for investigation (AIR, Threat Explorer).
8. **Microsoft 365 Secure Score** + **Zero Trust Assessment**.

## 3. Design pattern

```mermaid
flowchart TB
    subgraph CSPM["Defender for Cloud — CSPM"]
        DFCSPM["Defender CSPM<br/>attack paths · CIEM · agentless<br/>sensitive data discovery"]
    end
    subgraph CWPP["CWPP plans"]
        SERV["Defender for Servers P2<br/>VA + EDR + FIM + JIT"]
        CONT["Defender for Containers<br/>image + runtime + K8s"]
        DATA["Defender for Databases<br/>SQL · Cosmos DB · OSS"]
        STOR["Defender for Storage"]
        IOT["Defender for IoT<br/>OT + Enterprise IoT"]
        APPS["Defender for App Service / APIs"]
    end
    CSPM --> CWPP
    DFCSPM --> SEN["Microsoft Sentinel"]
    CWPP --> SEN
    SEN --> XDR["Defender XDR portal"]

    subgraph PURVIEW["Purview"]
        DM["Data Map: scan + classify<br/>Purview SITs + labels"]
        IP["Information Protection labels<br/>auto-labeling"]
        DLP["DLP"]
    end
    DM --> DFCSPM
    IP --> DLP
    DLP --> M365["M365 SaaS<br/>Exchange · SharePoint · Teams"]
    M365 --> DFCSPM
```

## 4. Licensing
| Need | License |
|---|---|
| Defender CSPM | Defender CSPM plan (paid) |
| Defender for Servers P2 / Containers / Storage / Databases | per-resource Azure plans |
| Defender for IoT | Defender for IoT plan |
| Purview Data Map | Azure consumption (CU: 25 ops/s + 10 GB metadata per CU) |
| Purview Information Protection, DLP | Purview (E5 compliance) |
| Defender for Office 365 P2, Defender for Cloud Apps | M365 E5 / Defender Suite |
| Microsoft Secure Score | included (M365) |

## 5. Exam traps

| ❌ | ✅ |
|---|---|
| "Defender for Cloud covers Defender for Office 365" | MDO is a Microsoft 365 Defender workload; Defender for Cloud is Azure CNAPP |
| "Enable Defender CSPM for VM vulnerability management" | VA = **Defender for Servers P2**; CSPM = posture |
| "Defender for Servers P1 gives agentless" | **P2 only** |
| "There is a Defender for Cosmos DB plan" | **Defender for Databases** covers Cosmos DB |
| "Defender for Containers works on EKS without Arc" | Needs **Azure Arc-enabled Kubernetes** (non-Azure clusters) |
| "Use Defender for IoT CI/CD integration to scan PLCs" | No — passive; use Defender for IoT sensor |
| "Label storage accounts with Defender for Cloud" | Purview labels/classification; Defender for Cloud consumes the results |
| "Secure Score is a regulatory report" | Secure Score is a posture KPI; regulatory compliance = Defender for Cloud standard |
| "Data classification requires Data Map for Azure only" | Data Map covers Azure, on-prem, multicloud; DLP covers M365 |
| "Defender for Storage includes VM VA" | No; Storage plan covers blob/file malware + sensitive data |

## 6. References
`learn.microsoft.com/azure/defender-for-cloud/defender-for-cloud-introduction` · `.../azure/defender-for-cloud/plan-defender-for-servers-select-plan` · `.../azure/defender-for-cloud/defender-for-databases-introduction` · `.../azure/defender-for-iot/organizations/architecture` · `.../purview/data-map` · `.../defender-office-365/mdo-about`

---

## 📄 `sc100-cs-13-security-posture-hybrid-multicloud.md`

# Case Study 13 — Tailwind Traders: Security Posture Management (Hybrid & Multicloud)

| | |
|---|---|
| **Domain** | D3 — Design solutions for security posture management in hybrid and multicloud environments |
| **Asks** | MCSB vs Secure Score · tool to track progress over time · CTI aggregation + dashboard · built-in threat intelligence report · geo-restricted remote access |

## 1. Answer matrix

| Question | Answer |
|---|---|
| **Azure Security Benchmark / MCSB vs Secure Score** | **Track progress with Secure Score** (a single normalized percentage/KPI, computed from recommendations, comparable over time, reportable to CIO monthly). **MCSB is the standard/benchmark** — it defines *what* controls to implement and provides the framework; it is not a metric. Use MCSB as the target standard, **Secure Score** as the progress KPI, and **Defender for Cloud regulatory compliance** for granular per-control progress |
| Tool to track progress over time | **Microsoft Defender for Cloud** — **Secure Score over time** (workbook / Power BI dashboard / Cloud Secure Score in the Defender portal), **Cloud posture report** (CNAPP executive summary) for the monthly CIO meeting; also **Microsoft Security Exposure Management** for enterprise exposure score + initiatives |
| CTI feed aggregation + meaningful dashboard | **Microsoft Sentinel** — **Threat Intelligence Management**: **TAXII/STIX** connectors (Threat Intelligence TAXII, TAXII 2.x, Microsoft Defender Threat Intelligence, MISP, IOCs via Logs Ingestion API) + **Threat Intelligence workbook** + analytics rule creation (TI map), plus **watchlists**. CTI data is stored in `ThreatIntelligenceIndicator` (or new TI table) and usable in hunting/analytics |
| Built-in threat intelligence report | **Microsoft Defender XDR → Threat analytics** (curated reports on active threats, affected assets, mitigations); also **Microsoft Security Exposure Management → Security initiatives/insights** and **Defender for Cloud → Attack path analysis**; **Microsoft Defender Threat Intelligence** for raw intel; **Defender for Endpoint → Threat analytics** |
| Capability for remote users with geo-location enforcement | **Microsoft Entra Conditional Access** + **named locations** (allow-list trusted countries, block or restrict elsewhere) + **authentication strength** + **MFA**; **Entra Internet Access / Global Secure Access** for compliant-network + traffic path; **Defender for Cloud Apps** / **Intune conditional launch** for device-level; **Microsoft Entra ID Protection** for risk. If "network-level" restriction → **Front Door/Azure Firewall geo-blocking** for inbound (web apps) |

## 2. Why Secure Score (justification)

| Criterion | Secure Score | MCSB |
|---|---|---|
| Nature | **Metric** (0–100% normalized, weighted by control) | **Framework** (controls/domains with recommendations) |
| Progress over time | Trend charts, workbooks, Power BI, API | Static standard (versions change) |
| Comparable across subscriptions/multicloud | Yes (score per subscription / AWS account / GCP project) | No |
| CIO KPI presentation | Suitable (single number + deltas) | Not a number |
| Coverage | Recommendations **only from MCSB** (built-in) | Defines the controls whose controls contribute to the score |

**Recommended approach:** publish the **MCSB as the standard** (target map) and use the **Secure Score** as the monthly KPI; supplement with per-control compliance in **regulatory compliance**; use **Exposure Secure Score** (devices) and **Microsoft Secure Score** (identity/M365) for the other domains — the defender portal consolidates.

## 3. Design pattern

```mermaid
flowchart TB
    subgraph ASSESS["Assess & measure"]
        DFC["Defender for Cloud<br/>Foundational CSPM (free) + Defender CSPM (paid)"]
        SS["Cloud Secure Score<br/>+ Secure Score over time workbook<br/>+ Cloud posture report"]
        EXP["Microsoft Security Exposure Management<br/>attack paths · exposure score · initiatives"]
        SS --> MEET["Monthly CIO meeting<br/>KPI: score, delta, top risks, remediation plan"]
    end

    subgraph CTI["Threat intelligence"]
        TI1["Microsoft Defender Threat Intelligence"] --> SEN
        TI2["TAXII/STIX connectors (MISP, partner)"] --> SEN
        TI3["Defender XDR Threat analytics"] --> MEET
        SEN["Microsoft Sentinel: Threat Intelligence Management<br/>+ Threat Intelligence workbook + TI analytics"]
    end

    subgraph ACCESS["Remote access with geo restriction"]
        CA["Conditional Access<br/>named locations: allow countries<br/>block others · MFA · device compliance"]
        NET["Entra Internet Access (GSA)<br/>compliant network · traffic path"]
        FD["Front Door / WAF: geo-block (inbound)"]
    end

    DFC --> SS
    DFC --> EXP
    CA --> REMOTE["Remote user"]
    NET --> CA
    FD --> APP["Public web apps"]
```

## 4. Details & decision rationale

### 4.1 Secure Score mechanics to quote
- Computed from **recommendations within MCSB security controls**; each control has a max score; only **built-in MCSB recommendations** affect the score; **preview recommendations are excluded**; risk prioritization doesn't affect the score.
- Score is assessed **per subscription** (and per AWS/GCP connector) **every 8 hours** (controls refreshed periodically).
- Two models: **classic Secure Score (Azure portal)** and **Cloud Secure Score (risk-based, Defender portal)** — asset risk factors + criticality. Don't confuse them.
- **Exemptions**: recommendations can be **exempted** (audit trail) so they stop affecting score.
- **Multicloud**: AWS/GCP recommendations contribute since expanded multicloud coverage GA (2026).

### 4.2 Threat intelligence
| Need | Tool |
|---|---|
| Aggregate CTI feeds | **Sentinel Threat Intelligence Management** with **TAXII 2.x**, **Defender Threat Intelligence connector**, **MISP**, or Logs Ingestion API for custom STIX |
| Dashboard | **Sentinel Threat Intelligence workbook**, **Threat analytics (Defender XDR)**, **Microsoft Defender Threat Intelligence** portal |
| Operational use | TI-based analytics rules (map TI to logs), hunting, watchlists, incident enrichment, automated blocking (indicators of compromise in Defender policies) |
| Built-in reports | **Defender XDR Threat analytics** — reports on active campaigns, affected assets, recommended mitigations; plus **Threat trackers** in Defender portal (readiness/hunting) |
| Not | "Azure Monitor", "Secure Score" (posture), "Defender for Cloud" (posture) |

### 4.3 Geo-location remote access (the "CIO vision")
- **Conditional Access named locations**: define trusted locations (countries/regions + IP ranges); allow only those from define "Allowed countries" and **block** or **require stronger controls** (compliant device + MFA) elsewhere. "Block access from untrusted locations".
- **Named locations can also be IP ranges/compliant network** — combined with **Entra Internet Access** or **Global Secure Access** "compliant network" for network-level enforcement.
- For **user experience**: passkeys/WHfB + seamless SSO + CAE; for traveling workers, conditional access plus session controls (sign-in frequency, no persistent session).
- For **web apps**: Front Door WAF **geo-filtering** (Block by country) is a separate, network-level end-user control.
- Don't confuse: **CA named locations** (identity control, works for any cloud app) vs **WAF geo-match** (edge control for HTTP ingress) vs **NSG** (no geo capability).

## 5. Licensing
| Need | License |
|---|---|
| Defender for Cloud Foundational CSPM + Secure Score | Free |
| Defender CSPM (attack paths, CIEM, agentless) | Paid per resource |
| Secure Score over time workbook / Power BI | Included (Power BI Pro for Power BI) |
| Sentinel Threat Intelligence Management, TAXII connectors | Sentinel consumption (some TI connectors free) |
| Defender Threat Intelligence / Defender XDR Threat analytics | Defender Suite / M365 E5 (MTI may require Defender Threat Intelligence) |
| Conditional Access named locations, MFA | Entra ID P1+ (P2 for risk-based) |
| Entra Internet Access / Global Secure Access | Entra Suite or standalone |
| Security Exposure Management | Included with Defender XDR/Defender for Cloud; some features license-gated |

## 6. Exam traps

| ❌ | ✅ |
|---|---|
| "Track progress using MCSB" | MCSB = standard; **Secure Score** = metric |
| "Secure Score covers all Azure resources" | Only built-in MCSB recommendations; **preview doesn't count**; no custom policies |
| "Secure Score is a percentage of compliant resources" | Weighted by control score |
| "Secure Score and Cloud Secure Score are the same" | Classic (Azure portal) vs risk-based (Defender portal) models |
| "Defender for Cloud exposes CTI feeds" | **Sentinel TI management** (TAXII/STIX) + Defender XDR TI |
| "Built-in threat report is Sentinel workbook" | **Threat analytics (Defender XDR)** is the built-in curated report; Sentinel TI workbook is for aggregation |
| "Block travel by IP address in NSG" | **CA named locations**; WAF geo-block for web apps |
| "Conditional Access can grant from named locations only" | Named locations is a **condition** (allow/block), combined with other conditions; country-based allow/block |
| "Defender for Cloud gives Secure Score per resource" | Per subscription / connector |
| "Exemptions are hidden" | Exemptions are auditable and time-bound; use them for accepted risks |

## 7. References
`learn.microsoft.com/azure/defender-for-cloud/secure-score-security-controls` · `.../azure/defender-for-cloud/concept-cloud-security-posture-management` · `.../azure/sentinel/threat-intelligence-integration` (TI management) · `.../defender-xdr/threat-analytics` · `.../entra/identity/conditional-access/concept-assignment-network` (named locations)

---

## 📄 `sc100-cs-14-remote-access-endpoint-strategy.md`

# Case Study 14 — Tailwind Traders: Remote Access and Endpoint Strategy

| | |
|---|---|
| **Domain** | D3 (servers/endpoints, SSE) + D2 identity |
| **Asks** | Remote workers connect **without exposing management ports** · **remote branches always connected** to HQ · deploy security baseline to endpoints · SOC endpoint investigation |

## 1. Answer matrix

| Design task | Answer |
|---|---|
| Remote workers connect to cloud resources **without exposing management ports** | **Primary: Azure Bastion** (PaaS jump host, in-VNet, no public IP on VMs, no NSG inbound rules on 3389/22, TLS in browser, Entra-authenticated) plus **JIT VM access** (Defender for Cloud) to open a port for an approved source IP/time only when someone truly needs it. **Modern/Zero Trust alternative: Microsoft Entra Private Access** (Global Secure Access ZTNA) for private apps and resources with per-app Conditional Access, no VPN and no public exposure. For admins: **AVD-based privileged access workstation** from a custom image for tier-0 work. For PaaS/web: **Application Proxy**. |
| Remote branches **always connected** to headquarters | **Azure Virtual WAN** with site-to-site **VPN (or ExpressRoute) sites** per branch — managed hub, automatic route propagation, branch-to-branch and branch-to-HQ connectivity, integrated firewall/secured hub; alternative **Azure VPN Gateway (S2S with IKEv2, BGP, active-active, ExpressRoute)**; **Global Secure Access remote networks** for internet-based branch connectivity without hardware. **Important:** always-connected branches need redundant tunnels (active-active + BGP), SD-WAN partner, and ZTN for direct branch-to-app (not full network). |
| Tool to deploy the **security baseline** to endpoints | **Microsoft Intune** — **security baselines** (Windows, Edge, Defender for Endpoint, Windows 365), **Endpoint security policies** (antivirus, ASR, firewall, EDR onboarding, disk encryption, account protection/LAPS), **configuration profiles**, **compliance policies** for continuous evaluation; use **Intune Suite advanced analytics** or **Endpoint Analytics** for drift; **Defender for Endpoint security settings management** for servers without full Intune enrollment; **Windows Update for Business / Autopatch** for patching |
| Enable the **SOC team to investigate endpoints** | **Defender for Endpoint P2** — **Advanced hunting** (KQL, 30 days), **Live response** (remote shell), **investigation package**, **AIR** (automated investigation & response), **device timeline**, **attack story**, **EDR in block mode**; **Defender XDR** incidents and hunting; **Sentinel** for SIEM correlation; **Security Copilot** for summarization; Intune for device compliance context |

## 2. Remote access architecture

```mermaid
flowchart TB
    subgraph USERS["Users"]
        RW["Remote worker<br/>(managed laptop, Entra join, Intune)"]
        ADM["Privileged administrator<br/>(PAW / AVD host pool)"]
    end

    subgraph ACCESS["Access plane"]
        BAST["Azure Bastion<br/>no public IP on VMs · no inbound NSG<br/>Entra ID sign-in"]
        JIT["JIT VM access<br/>Defender for Cloud · time-bound · IP-bound"]
        PA["Entra Private Access<br/>ZTNA · per-app CA · no VPN"]
        AP["Entra Application Proxy<br/>on-prem web apps SSO"]
    end

    subgraph BRANCH["Branch offices"]
        BR["Branch router/SD-WAN<br/>S2S VPN IKEv2 + BGP, active-active"]
    end

    subgraph HUB["Azure hub (Virtual WAN / hub VNet)"]
        VWAN["Azure Virtual WAN hub<br/>+ Azure Firewall (secured hub)<br/>+ VPN/ExpressRoute gateways"]
        SPR["Spoke subscriptions<br/>workload VMs · PaaS private endpoints"]
    end

    RW -->|"HTTPS / Entra auth"| BAST --> SPR
    ADM -->|"Entra auth + CA"| BAST
    ADM --> JIT --> SPR
    RW -->|"GSA client"| PA --> SPR
    RW --> AP --> ONPREM["On-prem web apps"]
    BR -->|"always-on tunnel (dual)"| VWAN --> SPR
    VWAN --> INET["Internet via Firewall"]
```

## 3. Details and reasoning

### 3.1 "Without exposing management ports" — the decision tree
| Need | Choose | Why |
|---|---|---|
| Browser-based RDP/SSH to a VM in a VNet | **Azure Bastion** | PaaS, no public IP on the VM, no NSG inbound 3389/22, Entra-ID authenticated; Basic/Standard/Premium (Premium adds session recording, private-only deployment, IP-based connection) |
| Open a port only when needed | **JIT VM access** | NSG deny by default; approve for source IP + time; audit; require **Defender for Servers P2** |
| Any private app/port (SQL, SMB, HTTP) per-app with CA | **Entra Private Access** | Replaces VPN; per-app CA; no exposed ports; requires GSA client/connector; part of Entra Suite/standalone |
| Admin work at Tier 0 | **AVD host pool (PAW) + CA compliant device + PIM** | Isolated admin workstation from custom image; no local admin; no clipboard/drive redirection |
| Web app for external users | **Front Door/App Gateway + WAF** and App Proxy for on-prem | No VPN, no exposed management |
| Avoid recommending | Open NSG 3389 from internet, RDP over VPN to every workstation | Exactly what the requirement forbids |

### 3.2 Branch connectivity
- **Azure Virtual WAN**: hub with **VPN site-to-site** (and ExpressRoute), **BGP**, active-active dual tunnels, **hub-and-spoke with secured hubs** (Azure Firewall) — "always connected". SD-WAN partners can automate branch device provisioning.
- **Azure VPN Gateway (S2S)**: simpler; must use **VpnGw SKU**, zone-redundant, active-active, BGP, and consider **ExpressRoute** for critical branches; VPN Gateway has **gateway throughput limits**.
- **Global Secure Access remote networks**: internet-based branch connectivity through Microsoft SSE (no dedicated VPN hardware on premises; CPE device required) — good for small branches/retail stores in this scenario; combine **Entra Internet Access** (SWG) + Private Access (ZTNA).
- **Design decision for a retailer**: small stores → GSA remote networks / SD-WAN appliance; large distribution centers → Virtual WAN + ExpressRoute. Redundant paths for "always connected".
- Don't confuse with **VNet peering** (intra-Azure) and **Point-to-site** (user device).

### 3.3 Endpoint baseline
| Layer | Intune mechanism |
|---|---|
| OS hardening | **Windows security baseline** (Intune security baselines) — BitLocker, firewall, Defender, UAC, credential guard policies |
| Endpoint security | **Endpoint security policies**: antivirus (Defender AV policies), **ASR rules**, firewall, **EDR onboarding**, **disk encryption (BitLocker)**, account protection **LAPS** |
| Continuous evaluation | **Compliance policies** (disk encryption, OS version, Defender risk score, firewall, secure boot, TPM) → Conditional Access |
| Continuous remediation | **Endpoint analytics**, **Advanced Analytics** (Intune Suite), **Windows Update for Business reports**, **Autopatch** |
| Reporting | Intune reports, Defender for Endpoint reports, Secure Score for Devices |
| Non-enrolled / servers | **Defender for Endpoint security settings management** (configures Defender via Defender portal); **Azure Policy/Machine Configuration** for servers/Arc |

### 3.4 SOC endpoint investigation
- **Defender for Endpoint P2** required for **advanced hunting** (KQL over 30-day raw data), **live response** (remote shell, `mde` commands), **investigation package**, **device timeline**, **process tree**, **EDR in block mode**, **AIR** (auto investigation & response), **file/process indicators**, **device isolation**.
- **Defender XDR** correlates endpoint with identity/email/SaaS and gives **incidents & advanced hunting** across all tables; **Sentinel** adds log correlation and third-party data.
- **Security Copilot** for natural-language summary, queries, guided response.
- Processes: runbooks in Sentinel (automation rules + playbooks), roles: **Security Operator**, **Security Reader**, **Defender for Endpoint Analyst/Reader**; use **PIM** for elevated roles.
- Evidence: **Incident**, **timeline**, **device actions**, **advance hunting results**.

## 4. Licensing
| Need | License |
|---|---|
| Azure Bastion | Azure consumption (Standard/Premium available; Basic SKU retired) |
| JIT VM access | Defender for Servers **P2** |
| Entra Private Access / Internet Access | Entra Suite or standalone (Entra ID P1/P2 prereq) |
| Application Proxy | Entra ID P1 |
| Virtual WAN, VPN/ExpressRoute gateways | Azure consumption |
| Intune security baselines/policies, Compliance | Intune P1 (or M365 E3/E5) |
| LAPS, EDR onboarding, ASR | Intune + MDE P2 (M365 E5) |
| Endpoint Privilege Management, Remote Help, Advanced Analytics | Intune Suite / add-on / 2026 M365 bundle |
| Defender for Endpoint P2 (investigations, live response) | M365 E5 / Defender Suite |
| Sentinel, Log Analytics | Azure consumption |

## 5. Exam traps

| ❌ | ✅ |
|---|---|
| "Open RDP from internet with an NSG allow-list for remote workers" | **Azure Bastion** / JIT VM access |
| "Require VPN as the remote access solution" | ZTNA (**Entra Private Access**) + Bastion/JIT; VPN is a network construct, not identity-aware |
| "Azure Bastion replaces JIT" | Bastion is a secure access path; JIT opens ports when needed; use together |
| "Bastion lets you connect to on-prem machines" | Bastion targets VMs in a VNet (via private IP); on-prem/private apps → **Entra Private Access** |
| "Point-to-site VPN is the answer for branch offices" | P2S is user devices; **S2S / Virtual WAN / ExpressRoute** for branches; GSA remote networks for small sites |
| "ExpressRoute + VPN is impossible together" | Use both (coexistence) for redundancy |
| "Deploy the baseline with Group Policy" | **Intune security baselines + endpoint security policies** |
| "Security Baseline is a server-only thing" | Intune baselines for Windows/Edge/Defender/Windows 365 clients; servers via Azure Policy/Machine Config |
| "SOC investigation = event log forwarding only" | **Defender for Endpoint P2 advanced hunting + live response + AIR** |
| "Advanced hunting needs Log Analytics" | Defender XDR advanced hunting works from Defender tables; Sentinel uses Log Analytics |
| "Live response requires local admin on device" | Live response uses Defender agent permission; is audited |
| "Compliance policy blocks access" | **Conditional Access** blocks; compliance policy marks device noncompliant |

## 6. References
`learn.microsoft.com/azure/bastion/bastion-overview` · `.../azure/defender-for-cloud/just-in-time-access-overview` · `.../entra/global-secure-access/overview-what-is-global-secure-access` · `.../azure/virtual-wan/virtual-wan-about` · `.../intune/device-security/security-baselines` · `.../defender-endpoint/live-response` · `.../azure/sentinel/microsoft-sentinel-onboard`

---

## 📄 `sc100-00-recurring-patterns-index.md`

# SC-100 Case Study Pack — Recurring Design Patterns Index

## 1. Master pattern (every case converges here)

```mermaid
flowchart LR
    ID["1 IDENTITY<br/>Entra ID · MFA/passwordless<br/>Conditional Access · PIM · Access Reviews<br/>Workload identities"] --> GOV["2 GOVERNANCE<br/>Management groups<br/>Azure Policy (MCSB · Deny/DINE)<br/>Azure Arc · Defender for Cloud posture"]
    GOV --> PROT["3 PROTECTION<br/>Defender XDR: MDE · MDO · MDI · MDA<br/>Defender for Cloud plans<br/>Defender for IoT · WAF · Firewall · Private Endpoint"]
    PROT --> OPS["4 OPERATIONS<br/>Sentinel · Log Analytics · connectors<br/>Automation rules · Playbooks · XDR portal"]
    OPS --> INTEL["5 INTELLIGENCE<br/>Security Copilot · Threat analytics<br/>Exposure Management · EASM"]
    INTEL -->|"tune"| GOV
```

## 2. Quick-reference answer map (13 files)

| File | Case | Core answer string |
|---|---|---|
| 01 | Zero Trust (MCRA) | CA + phishing-resistant MFA + ID Protection + Intune compliance/MDE risk + NSG/ASG + Azure Firewall + Private Endpoint + VNet Manager rules |
| 02 | Best practices | Zero Trust + secure-by-default principles; **board approves, CISO owns**; Defender for Cloud assesses; Azure Policy enforces; sandbox sub/MG |
| 03 | CAF landing zone | Two archetypes: **Corp** for 20 core apps, **Online/AKS** for FinTech; AVD for secure workstations; 6-week MVP via thin Online zone |
| 05 | MCRA/MCSB health | M365 E5 Defender suite + Defender for Cloud plans; CA/ID Protection/PIM; Intune baselines; MDA visibility; HIPAA+NHS standards |
| 06 | Ransomware | Prevent→Detect→Contain→Recover→Learn; immutable vault + soft delete + MUA; ASR failover; M365 backup; break-glass identity |
| 07 | Regulatory compliance | Defender for Cloud regulatory compliance (trend) + Azure Policy Deny/DINE at MG + Allowed locations + TLS/encryption enforcement |
| 08 | Identity security | PIM (eligible/approve/MFA) + CA authentication strength + access reviews + break-glass + ID Protection + CAE |
| 09 | Security operations | AMA + DCR + Logs Ingestion API + Sentinel; Defender XDR connector auto; automation rules/playbooks; disable Sentinel incident rules post-onboarding |
| 10 | Securing applications | SDL + threat modeling (DFD/STRIDE) + GHAS (CodeQL/secret/Dependabot) + IaC/container scan + WAF + workload identity |
| 11 | Securing data | MCSB DS family + Purview classification/labels/DLP + TLS 1.2+/Private Link + Always Encrypted/TDE/Key Vault + Defender for Storage/SQL |
| 12 | SaaS/PaaS/IaaS | Purview Data Map + labels; Defender CSPM + Servers P2 + Containers + Databases (Cosmos DB); Defender for IoT; M365 baseline |
| 13 | Posture hybrid/multicloud | **Secure Score = KPI, MCSB = standard**; Secure Score over time workbook; Sentinel TI management + Defender Threat analytics; CA named locations |
| 14 | Remote access & endpoints | Bastion + JIT (+ Private Access); Virtual WAN S2S for branches; Intune baselines; Defender for Endpoint P2 hunting/live response |

## 3. The 15 sentences that win these questions

1. **Conditional Access enforces; Intune reports compliance; Entra ID Protection supplies risk.**
2. **PIM = roles; JIT VM access = ports; Intune EPM = local elevation.**
3. **Defender for Cloud assesses; Azure Policy enforces; Sentinel detects/responds.**
4. **Private Endpoint = inbound private; VNet Integration = outbound only; Service Endpoint = no private IP.**
5. **PHS enables leaked-credential detection and removes PTA-induced on-prem lockout.**
6. **Secure Score is the KPI; MCSB is the standard.**
7. **Defender for Servers P2 = agentless, FIM, JIT, premium TVM; P1 = EDR-level only.**
8. **Defender for Databases includes Cosmos DB; there is no separate Defender for Cosmos DB plan.**
9. **Defender for Containers on EKS/GKE requires Azure Arc-enabled Kubernetes.**
10. **Onboarding Sentinel to the Defender portal: incident creation moves to the portal → disable Sentinel incident-creation rules; Defender XDR connector becomes automatic.**
11. **Alert-triggered automation rules support only "Run playbook".**
12. **AMA + DCR replaces the retired Log Analytics agent; Logs Ingestion API replaces the HTTP Data Collector API.**
13. **Always Encrypted protects against the DBA; TDE/DDM/RLS do not.**
14. **ACL/access reviews cannot change AD-synced group membership — use Cloud Sync group writeback.**
15. **B2B guests authenticate with home credentials; cross-cloud B2B needs Microsoft cloud settings on both tenants; B2B direct connect is not supported cross-cloud.**

## 4. Traps that repeat across cases

| Pattern | Recurring distractor |
|---|---|
| Licensing tier | "P1 has it" when it's P2 (Servers agentless/FIM/JIT, ID Protection risk, PIM, Access Reviews) |
| Product boundary | Defender for Cloud ≠ Defender XDR; Sentinel ≠ Defender; Purview ≠ Defender for Cloud |
| Enforcement vs assessment | "Defender for Cloud blocks"; "Azure Policy reports"; "Sentinel blocks" |
| Identity boundary | "CA applies to SPs in a group"; "managed identity can be CA-blocked" |
| Network primitive | "VNet integration gives inbound"; "service endpoint creates a private IP"; "NSG geo-blocks" |
| Data protection | "TDE hides the column"; "recycle bin restores encrypted files"; "GRS secondary is readable" |
| Governance | "Append remediates existing resources"; "policy assigned per subscription" |
| Posture | "MCSB is a score"; "secure score includes preview/custom policies" |
| OT | "Active scan or agents on PLCs"; "sensor inside data diode stays cloud-managed" |
| Recovery | "Backup alone solves ransomware"; "purge protection can be enabled after deletion" |

## 5. How to answer any SC-100 case-study item (4-step template)

1. **Restate the constraint in one line** ("must be identity-based, no public endpoints, no on-prem infra, residency").
2. **Name the layer and the control** ("identity layer → Conditional Access + PIM").
3. **Name the licensing gate** ("Entra ID P2, Defender CSPM per resource").
4. **Disqualify one distractor explicitly** ("not a WAF rule — WAF only sees HTTP").

---

**Study order:** 01 → 08 → 11 → 14 → 05 → 06 → 07 → 13 → 09 → 10 → 12 → 02 → 03. Files 01, 08, 11, 14 cover the highest-frequency exam patterns (identity enforcement, data protection, Zero Trust access). Files 06 and 07 cover Domain 1, which is only 20–25% of the exam but the easiest points to lose on licensing/immutability details.
