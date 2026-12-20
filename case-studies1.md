

## 📄 File 1 — `sc100-cs-01-hybrid-landing-zone.md`

# SC-100 Case Study 1 — Hybrid Landing Zone Modernization

| | |
|---|---|
| **Pattern** | Hybrid + multi-tenant landing zone, governance at scale, identity hardening |
| **Exam domains** | D1 Best practices (20–25%) · D2 Identity/Compliance (25–30%) · D3 Infrastructure (25–30%) |
| **Key twist** | PTA with **PHS disabled**, 20 subscriptions + hundreds of subsidiary subscriptions, multiple tenants, US + France data residency |
| **Answer style** | Every requirement maps to exactly one Microsoft control; the distractor is always "deploy more on-prem infrastructure" or "guest accounts / one big tenant" |

---

## 1. Scenario snapshot → architectural implications

| Fact | Implication |
|---|---|
| Entra Connect with **pass-through authentication**, **PHS disabled**, password writeback enabled | Cloud auth depends on on-prem AD → **no leaked-credential detection**, no cloud auth fallback. Fix = enable **PHS alongside PTA**. |
| Multiple AD DS forests, multiple Entra tenants, hundreds of subscriptions in subsidiaries | Per-tenant MG hierarchy (planned) + a **managing tenant** design; cross-tenant management must not rely on guest accounts → **Azure Lighthouse**. |
| All users **Microsoft 365 E5** | Entra ID P2 (CA, PIM, ID Protection, Access Reviews), MDI, MDE P2, MDO P2, MDA, Purview E5, Intune. Everything in scope without new per-user purchases. |
| "Minimize on-prem infrastructure" + "minimize admin overhead" | No Configuration Manager / no new domain controllers / no on-prem SIEM. Use **Azure Arc, Azure Update Manager, Azure Monitor, Sentinel**. |
| US- and France-based subsidiaries' logs | **Data residency**: one Sentinel/Log Analytics workspace per geography; do not centralize in a single region. |
| Landing zone DNS namespace = `litware.com` | Central **Azure Private DNS zones** in the connectivity subscription + **DNS Private Resolver** for on-prem resolution. |

---

## 2. Requirement → solution matrix

| # | Requirement | Design decision | Why this and not the distractor | License |
|---|---|---|---|---|
| H1 | Manage on-prem resources from Azure with **Azure Policy** enforcement | **Azure Arc-enabled servers** | Arc projects the server into ARM so Policy **guest configuration**, Defender for Cloud, Update Manager all apply. Distractor: "on-prem Group Policy + SCCM" → adds on-prem infrastructure (violates business requirement), or "Entra Domain Services" → wrong direction (that's cloud AD, not on-prem mgmt) | Arc free; guest config + Log Analytics billed |
| H2 | Change tracking + asset inventory | Arc + **Azure Monitor Agent** + **Change Tracking and Inventory** (DCR) | Distractor: Azure Monitor VM Insights only → works but misses on-prem; Configuration Manager inventory → on-prem infra | Log Analytics ingestion |
| H3 | Patch management | **Azure Update Manager** for Arc-enabled servers | Distractor: Update Management solution (legacy), WSUS (on-prem infra) | Included for Azure/Arc servers (no Azure Policy add-on) |
| H4 | Centralized **cross-tenant subscription management without guest accounts** | **Azure Lighthouse** (delegated resource management) | Lighthouse uses **ARM delegation**, not B2B guests. Distractor: "invite admins as B2B guests then Azure RBAC" → the exact thing to avoid; "cross-tenant sync" → identity, not subscription delegation | Free |
| H5 | Centralized SOC with **Sentinel**, respecting US/France residency | Sentinel workspaces **per geography**; cross-workspace queries + multi-workspace incident view in the Defender portal | Distractor: single central workspace for all regions → breaks residency; "Log Analytics + SIEM on-prem" → on-prem infra | Consumption |
| I1 | Detect brute force directly on **AD DS** accounts | **Microsoft Defender for Identity** sensors on DCs / AD FS / AD CS | Distractor: Entra ID Protection (cloud sign-ins only); "Entra smart lockout" (blocks cloud, doesn't *detect* on-prem attacks) | M365 E5 includes MDI |
| I2 | **Leaked credential detection** in the Entra tenant | **Enable password hash synchronization** | Leaked-credential detection matches breached pairs against tenant password hashes → requires **PHS** for hybrid users; only leaks found **after** PHS is enabled. Distractor: federation / PTA only / "buy Entra ID Protection P2" (they already have it via E5) | Included (PHS is free) |
| I3 | Prevent AD DS accounts from being locked out by brute force against **cloud** accounts | **Microsoft Entra smart lockout** tuned below the AD DS threshold, preferably with **PHS** | Microsoft guidance: with PTA, **Entra lockout threshold must be lower than AD DS threshold** (AD DS 2–3× higher) and **Entra duration longer** than AD DS duration. PHS removes on-prem involvement entirely. Distractor: "disable password writeback", "set AD DS lockout to 3" | Entra ID P1+ to customize |
| I4 | Delegate user/group management by **business unit** | **Administrative Units** + AU-scoped built-in roles | Map: group props/membership → **Groups Administrator**; group licensing → **License Administrator**; user props/passwords → **User Administrator** + **Authentication Administrator** (or Helpdesk Administrator); licensing → License Administrator | Entra ID P1/P2 |
| R1 | Data residency for logs/telemetry of US and France subsidiaries | Workspace per region + Arc/Defender connectors scoped per geography; **Azure Policy allowed locations** | Distractor: single global workspace | Azure consumption |
| R2 | Built-in **Azure Policy** definitions for regulatory evaluation | Assign **MCSB / regulatory standards** initiative at management-group scope; view in Defender for Cloud **regulatory compliance dashboard** | Distractor: author 200 custom policies; "use Compliance Manager" (Purview M365, not Azure resources) | Defender for Cloud paid plan for dashboard |
| R3 | Principle of least privilege | **PIM** for Entra roles + Azure RBAC eligible; MG-scope assignments; Lighthouse authorizations by group + least-privilege roles | Distractor: permanent Owner at root | Entra ID P2 |
| L1 | All internet egress through **Azure Firewall in a dedicated subscription** | **CAF landing zone** hub-and-spoke: **connectivity subscription** holds Firewall + Gateway + DNS; **UDR 0.0.0.0/0** on workload subnets; **Azure Firewall Manager** policy; NSGs | Distractor: NAT Gateway alone, or firewall in each LZ subscription | Azure Firewall consumption |
| L2 | **Secure score scoped to the landing zone** | Enable Defender for Cloud at the **management-group** scope; RBAC limits the LZ team's visibility; Defender CSPM scoping/reports | Distractor: one Defender for Cloud subscription per LZ team | Defender CSPM + plans |
| L3 | VMs ↔ App Service over Microsoft **backbone, not public endpoints**; minimize exfiltration; maximize bandwidth | **Private Endpoint** on App Service (inbound, private IP) + **private DNS zone** + **public network access disabled**; App Service → VNet **VNet Integration** for outbound | Distractor: "Service Endpoint" (VNet identity, resource stays publicly addressed, weaker exfil control); "App Service Environment" (valid but unnecessary cost); "IP allow-list" (still public path) | Private Link |
| L4 | Dedicated hub subscription + one subscription per LZ | Platform subscriptions: **management, connectivity, identity**; each LZ in its own subscription under a LZ management group | Distractor: all workloads in one subscription (quota/RBAC blast radius) | — |
| L5 | DNS namespace `litware.com` for every LZ | Shared **Azure Private DNS zones** in connectivity subscription + **DNS Private Resolver** (conditional forwarder from on-prem); Azure Policy **DINE** to auto-link VNets | Distractor: per-LZ DNS zones (split-horizon chaos) | Private DNS + Resolver |
| A1 | Identify internal apps that will support SSO via **Application Proxy** | Inventory on-prem HTTP/HTTPS apps + their auth (IWA/KCD/SAML/header) → publish through **Application Proxy connectors** (outbound 443 only, no inbound firewall rule, no VPN) | Distractor: "use VPN" (explicitly being retired); "Private Access for a simple intranet site" (works, but App Proxy is the SSO-first tool) | Entra ID P1 |
| A2 | Monitor and control **SharePoint Online / Exchange Online** access in real time | **Defender for Cloud Apps**: O365 app connectors + **Conditional Access App Control** (session proxy) — plus **Purview DLP** for content policy | Distractor: Sentinel alone (monitors, doesn't control); Purview DLP alone (content, not session) | MDA in E5; App Control needs Entra P1 |

---

## 3. Reference architecture

```mermaid
flowchart TB
    subgraph ONPREM["On-premises (minimized)"]
        AD["AD DS forest litware.com<br/>+ subsidiary forests"]
        SVC["Servers: file / line-of-business"]
        AD --- SVC
    end

    subgraph IDENT["Identity plane (per tenant)"]
        EC["Entra Connect<br/>PTA + <b>PHS enabled</b> + writeback"]
        AAD["Microsoft Entra ID<br/>P2 (E5)"]
        EC --> AAD
        AU["Administrative Units + scoped roles"]
        PIM["PIM eligible assignments"]
        AAD --> AU
        AAD --> PIM
    end

    subgraph MG["Management groups — one hierarchy per Entra tenant"]
        ROOT["Root"] --> PLAT["Platform MG<br/>management · connectivity · identity"]
        ROOT --> LZM["Landing zone MGs"]
        ROOT --> SAND["Sandbox MG"]
    end

    subgraph CONN["Connectivity subscription (hub)"]
        AFW["Azure Firewall + Firewall Manager policy<br/>(all 0.0.0.0/0 egress)"]
        GW["VPN / ExpressRoute Gateway"]
        PDNS["Private DNS zones<br/>+ DNS Private Resolver"]
    end

    subgraph SPOKE["Landing zone subscription (spoke)"]
        VM["Azure VMs + Arc-enabled servers"]
        PE["Private Endpoint<br/>(App Service inbound)"]
        APP["App Service<br/>VNet Integration (outbound)"]
    end

    SVC -.->|"Arc agent, outbound 443 only"| ARC["Azure Arc<br/>Policy guest config · Update Manager · Change Tracking"]
    ARC --> VM
    VM -->|"UDR 0.0.0.0/0"| AFW
    AFW --> INET["Internet"]
    VM -->|"Private Link / backbone"| PE
    APP --> PDNS
    AAD --> APP

    LIGHTHOUSE["Azure Lighthouse<br/>(managing tenant → delegated subscriptions)"] --> SPOKE
    AAD --> SEN["Microsoft Sentinel<br/>US workspace + FR workspace"]
    MDI["Defender for Identity<br/>(DC sensors)"] --> SEN
    AAD --> MDA["Defender for Cloud Apps<br/>+ CA App Control"]
```

---

## 4. Deep-dive decisions you will be tested on

### 4.1 Why enable PHS when PTA already works (two requirements, one control)
Enabling **PHS next to PTA** delivers both identity requirements at once:
1. **Leaked-credential detection** — Entra validates breached credential pairs against the tenant's current password hashes; this only exists if PHS (or cloud-only accounts) is in use. Only leaks discovered **after** PHS is enabled are matched (no retroactive check).
2. **Resilience** — cloud authentication continues if on-prem AD/PTA agents are unavailable, and cloud sign-in no longer touches AD DS at all, which removes the PTA-induced on-prem lockout risk.

Then **tune smart lockout**: Entra lockout threshold **lower** than AD DS (e.g., Entra 10 / AD DS 20) and Entra duration **longer** than AD DS duration (Entra 120 s vs AD DS 1 min). That is the documented guidance for protecting on-prem accounts from password spray. Also note the PTA caveat: **smart lockout's bad-password-hash tracking is not available with PTA** — another reason to enable PHS.

### 4.2 Where does each governance requirement land?
| Question | Control |
|---|---|
| "Policy on-prem too" | Azure Arc + Azure Policy **guest configuration** (machine configuration) |
| "Change tracking & inventory" | Change Tracking and Inventory (AMA + DCR) |
| "Patch management" | Azure Update Manager |
| "Cross-tenant subscriptions, no guests" | **Azure Lighthouse** (auth by group, least-privilege roles, include Managed Services Registration Assignment Delete Role) |
| "Cross-tenant *machines*" | Azure Arc on the subsidiary servers, then a single Sentinel/Defender view |

### 4.3 Sentinel multi-geography design
- One **workspace per data-residency boundary** (e.g., `sentinel-us-*`, `sentinel-fr-*`), each onboarded to the **Defender portal** so the SOC gets one incident queue.
- Cross-workspace hunting with `workspace()` in KQL; Defender XDR connector is automatic when Defender XDR licensing exists.
- Free data: Defender XDR alerts/incidents, MDC/MDE/MDI/MDO/MDA alerts, Office 365 audit, Azure Activity — good for cost.
- **Never** propose a single global workspace for a residency requirement.

### 4.4 Landing-zone specifics (the highest-scoring part)
- Follow **CAF Azure Landing Zone**: management groups → platform subscriptions (management, connectivity, identity) → LZ subscriptions under a LZ MG → sandbox.
- Egress: **Azure Firewall** in the connectivity subscription, forced tunneling with UDRs, **Firewall Manager** policy at MG scope, DNS proxy on so FQDN rules resolve.
- Private PaaS access: **Private Endpoint** = inbound private IP + **disable public network access**; Private Link traffic stays on the Microsoft backbone (bandwidth/latency win over public endpoints); DNS via shared private zones = the only way clients resolve the private IP.
- Anti-exfiltration stack: private endpoints + public access disabled + **Azure Policy Deny** on public access + egress via firewall + DNS proxy + NSG flows.
- DNS: **DNS Private Resolver** so on-prem and spokes resolve the same `litware.com` private zones; Azure Policy **DeployIfNotExists** to auto-link each spoke VNet.
- **Secure score per landing zone**: Defender for Cloud at MG scope; RBAC to the LZ team; report by MG (secure score is computed per scope).

### 4.5 Application Proxy vs. the alternatives
| Need | Tool |
|---|---|
| On-prem **web app** (HTTP/HTTPS) + SSO + MFA, no VPN | **Entra Application Proxy** |
| Any private port/protocol (SQL, RDP, TCP/UDP), per-app CA | **Entra Private Access (Global Secure Access)** |
| Outbound internet/SaaS inspection by identity | **Entra Internet Access** |
| Real-time session control of sanctioned SaaS | **Defender for Cloud Apps — Conditional Access App Control** |

---

## 5. Licensing summary

| Control | License |
|---|---|
| Entra ID P2 features (PIM, Access Reviews, ID Protection, CA risk) | M365 E5 (includes Entra ID P2) |
| Defender for Identity, MDA, MDE P2, MDO P2 | M365 E5 (Defender Suite components) |
| PHS, Arc, Update Manager (for Arc servers), Lighthouse, Azure Policy, Private DNS, Private Link | No extra per-user license; Azure consumption where noted |
| Defender for Cloud: Defender CSPM + Defender for Servers P2 | Azure per-resource plans (needed for attack paths, agentless, regulatory dashboard, secure score at scale) |
| Sentinel, Log Analytics, Azure Firewall, Private Resolver | Azure consumption |
| Customizing smart lockout | Entra ID P1+ (available in E5) |

---

## 6. Answer script (how to structure your exam answer)

1. **Identity first:** PHS on (leaked creds + resilience) → smart lockout tune → MDI for on-prem brute force → AUs for delegation → PIM for least privilege → CA.
2. **Governance:** Arc + Policy guest config → Update Manager → Change Tracking → Lighthouse for subsidiaries.
3. **Landing zone:** CAF hierarchy → platform subscriptions → firewall egress + UDR → private endpoint + private DNS → Defender for Cloud at MG scope.
4. **Operations:** Sentinel per geography + Defender portal + cross-workspace queries.
5. **Apps:** Application Proxy for internal web apps; MDA CA App Control for SharePoint/Exchange real-time control.

---

## 7. Exam traps (10)

| ❌ Distractor | ✅ Correct | Why |
|---|---|---|
| "Enable federation/PTA only; PHS is redundant" | **Enable PHS** | required for leaked-credential detection + resilience |
| "Invite subsidiary admins as B2B guests with Owner" | **Azure Lighthouse** | delegated resource management, no guest accounts |
| "Centralize all logs in one Sentinel workspace" | Workspace **per residency** | France/US data residency |
| "Configure Guest/Contractor roles at tenant root" | **Administrative Units** + scoped roles | delegation by business unit |
| "Set AD DS lockout to 2 attempts" | **Entra threshold below AD DS**; AD DS 2–3× | smart lockout filters before on-prem |
| "Use Service Endpoints for App Service" | **Private Endpoint** (inbound) + disable public access | backbone + exfil control |
| "Deploy App Service Environment for private access" | **Private Endpoint** | cheaper, same isolation goal |
| "Use a VPN for internal apps" | **Application Proxy** | planned VPN retirement |
| "Sentinel alone controls SharePoint access" | **MDA CA App Control** (session) + DLP (content) | monitor vs control |
| "Put Azure Firewall in each landing zone subscription" | **Connectivity subscription hub** | requirement says dedicated subscription |
| "Use Azure Policy audit to stop public endpoints" | **Deny + DINE remediation** | audit doesn't prevent |
| "Use ConfigMgr for on-prem patching" | **Update Manager via Arc** | minimize on-prem infra |

---

## 8. Flashcards (10)

**Q1.** Why enable PHS when PTA is already the sign-in method? **A.** (1) Leaked-credential detection in Entra ID Protection — validation requires password hashes; (2) authentication resiliency if PTA agents/on-prem AD fail; (3) cloud sign-ins stop touching AD DS, removing PTA-driven on-prem lockout risk. Only leaks found after enabling PHS are matched.

**Q2.** Requirement: "prevent AD DS accounts from being locked out by cloud brute force." **A.** Microsoft Entra **smart lockout** with the Entra threshold lower than AD DS (AD DS 2–3×) and Entra duration longer than AD DS duration (units: seconds vs. minutes). Note smart lockout's last-3-bad-hash tracking is unavailable with PTA.

**Q3.** "Cross-tenant subscription management without guest accounts" — what control? **A.** **Azure Lighthouse** (registration definition + registration assignment in the customer/subsidiary tenant; auth to a group in the managing tenant with least-privilege roles).

**Q4.** Which tool detects on-prem brute force, DCSync, and kerberoasting? **A.** **Microsoft Defender for Identity** (sensors on DCs/AD FS/AD CS/Entra Connect). Entra ID Protection only covers cloud identity risk.

**Q5.** Delegation by business unit, including user passwords and licensing? **A.** **Administrative Units** + AU-scoped **User Administrator / Authentication Administrator / Groups Administrator / License Administrator**. (AU supports a subset of built-in roles; custom scoping is not available for every role.)

**Q6.** Data residency for US/France subsidiary telemetry while centralizing SOC? **A.** Separate **Sentinel + Log Analytics workspaces per geography**; keep the SOC central by onboarding all workspaces to the **Defender portal** (unified incidents) and running cross-workspace KQL (`workspace()`).

**Q7.** Only built-in Azure Policy definitions for compliance evaluation — where do you see results? **A.** **Defender for Cloud → Regulatory compliance** dashboard (needs a paid Defender plan for the dashboard), driven by the assigned initiative (MCSB / regulatory standard) at management-group scope.

**Q8.** How do you give a landing zone team its own secure score? **A.** Enable Defender for Cloud at the **management-group** scope, scope RBAC to the LZ, and report secure score at the LZ subscription/MG scope (Defender CSPM for advanced posture/reporting).

**Q9.** VMs must reach App Service over the backbone with minimal exfiltration and max bandwidth. **A.** **Private Endpoint** on the App Service (inbound private IP, public network access disabled, shared private DNS zone). App Service itself uses **VNet Integration** for outbound directions — different subnet, and it cannot be used for inbound.

**Q10.** Which four controls implement the anti-exfiltration stack? **A.** Private endpoint + disable public network access, egress forced through Azure Firewall with firewall policy, central private DNS + DNS proxy, and Azure Policy Deny for public endpoints plus DINE for DNS auto-linking.

---

## 9. Sources
- Smart lockout (PTA threshold guidance): `learn.microsoft.com/entra/identity/authentication/howto-password-smart-lockout`
- PHS / leaked credential detection: `learn.microsoft.com/entra/identity/hybrid/connect/whatis-phs`
- Azure Lighthouse architecture: `learn.microsoft.com/azure/lighthouse/concepts/architecture`
- Defender for Identity entity tags & detections: `learn.microsoft.com/defender-for-identity/entity-tags`
- Sentinel in Defender portal / multi-workspace: `learn.microsoft.com/azure/sentinel/microsoft-sentinel-onboard`
- Private PaaS access: `learn.microsoft.com/azure/networking/design-guide/private-platform-as-a-service`
- SC-100 skills measured: `learn.microsoft.com/credentials/certifications/resources/study-guides/sc-100`

---

## 📄 File 2 — `sc100-cs-02-claims-security-modernization.md`

# SC-100 Case Study 2 — Claims Security Modernization

| | |
|---|---|
| **Pattern** | PaaS app security + data protection + external developer governance + compliance automation + SecOps |
| **Exam domains** | D3 Infrastructure, D4 Applications & Data, D2 Identity/Compliance |
| **Key twist** | A third-party **Contoso** developer group holds `db_owner`, must use *their own* credentials, review monthly, and must **not read one column** |

---

## 1. Fact → implication

| Fact | Implication |
|---|---|
| ClaimsDB hosts `ClaimDetails` with column `MedicalHistory`; ContosoDevelopers = `db_owner` | Highest-risk requirement → **Always Encrypted** (client-side) + remove `db_owner` |
| ClaimsDB "accessible only from Azure virtual networks" | **Private Endpoint** + **public network access disabled** + private DNS |
| "The app services permission for ClaimsApp must be assigned to ClaimsDB" | **Managed identity** for ClaimsApp → Entra auth to SQL → contained database user/db roles; if AE, also **Key Vault Crypto User** for the CMK |
| Front Door FD1 with WAF already exists | Extend it: custom domain + WAF policy (Prevention), geo-block, origin lockdown |
| Qualys is the standard VA tool; VMs show "should have a vulnerability assessment solution" | Configure **BYOL Qualys** for Defender for Cloud (or Plan 2 MDVM) — the recommendation must go green |
| 20 VMs "NOT onboarded to Defender for Cloud" | Enable **Defender for Servers** and **auto-provision** MDE via Azure Policy |
| HIPAA HITRUST assessment, manual remediation, TestRG excluded | Regulatory compliance dashboard → **Azure Policy exemptions/notScope** for TestRG → **DINE + remediation tasks** for auto-remediation |
| Contoso has `contoso.onmicrosoft.com`, uses their own credentials | **B2B collaboration (guest users via cross-tenant access)** + monthly **Access Reviews** |
| Code in **GitHub Enterprise**, pipelines **Azure Pipelines**, scan at **push** incl. clear-text secrets | **GitHub Advanced Security** (CodeQL + **secret scanning with push protection**) + Defender for Cloud DevOps security connector |
| Administrators need a secure host from a **custom OS image** | **Azure Virtual Desktop** host pool from a **custom image in Azure Compute Gallery** (PAW) — not a plain VM, not Bastion (no custom image) |
| AWS EC2 noncompliant notifications + query AWS logs from Azure | **Defender for Cloud AWS connector** + **workflow automation**; **Sentinel AWS S3 (CloudTrail) connector** → KQL |

---

## 2. Requirement → solution matrix

| # | Requirement | Design decision | Distractor & why it fails | License |
|---|---|---|---|---|
| 1 | Internet apps must prevent connections from **North Korea** | **Front Door WAF custom rule: geo-match** (Country = KP), action Block, mode **Prevention**, policy attached at endpoint/domain scope | NSG (no geo filtering for PaaS), Azure Firewall (app is PaaS/Front Door is the entry point) | Front Door + WAF |
| 2 | Only **InfraSec** may configure NSGs, Azure Firewall, WAF, Front Door in Sub1 | **Custom Azure RBAC role** scoped to Sub1 with exactly `Microsoft.Network/networkSecurityGroups/*`, `azureFirewalls/*`, `frontDoors/*`, `applicationGateways/*`; assign to InfraSec; **PIM for Azure resources** (eligible, MFA, approval); Azure Policy audit for unauthorized role assignments | "Assign Contributor to InfraSec" (too broad); "use resource locks" (not RBAC) | Entra ID P2 + Azure RBAC |
| 3 | Admin secure host from **custom OS image** | **AVD personal host pool** with session hosts built from a **custom image version in Azure Compute Gallery**; Entra ID join; Conditional Access (MFA, compliant device, named location); host pool RDP properties restrict clipboard/drive redirection; block direct RDP to the VMs with NSG + **JIT VM access** | **Azure Bastion** (PaaS, no custom image); "jump box VM with public IP" (no image/PAW discipline); RDP over VPN | AVD entitlement via M365 E5 or per-user access pricing |
| 4 | **Auto-remediate** VMs to HIPAA HITRUST compliance | Assign regulatory initiative; use **policies with DeployIfNotExists/modify + managed identity + remediation tasks** (scheduled); Defender for Cloud **auto-provisioning** (MDE/AMA); "Fix" for one-off; workflow automation for the rest | "Manual remediation each sprint" (current state); "Defender for Cloud auto-fixes everything" | Azure Policy (free) + Defender plans |
| 5 | **TestRG excluded** from compliance assessment | **Azure Policy assignment exclusion (`notScope`) / exemption** on the initiative assignment; and Defender for Cloud **recommendation exemptions** for TestRG resources | "Delete TestRG" (not asked); "move TestRG to another tenant" | Free |
| 6 | VMs have **Qualys** but recommendation is red | Configure **BYOL vulnerability assessment = Qualys** for machines in Defender for Cloud (Defender for Servers → Vulnerability assessment: Qualys); the policy deploys the Qualys extension via a DINE policy | "Enable MDVM and drop Qualys" (changes the standard); "install the Qualys agent manually" (doesn't register with Defender for Cloud) | Defender for Servers |
| 7 | All VMs compliant + onboarded | **Defender for Servers Plan 2** at subscription; auto-provision MDE + AMA; auto-deploy vulnerability solution | Plan 1 only (no agentless/FIM/JIT) | Per server |
| 8 | Contoso devs use **their own creds** | **B2B collaboration** — guest users in `fabrikam.onmicrosoft.com` added to ContosoDevelopers; cross-tenant access (inbound: allow Contoso org, require MFA for guests); **cross-tenant synchronization** optional for lifecycle | "Create cloud accounts for them" (violates requirement); "B2B direct connect" (Teams shared channels only, no Azure RBAC); "federation/domain trust" | Entra External ID MAU (first 50k free) |
| 9 | Monthly membership verification | **Entra Access Reviews** on the ContosoDevelopers group: monthly recurrence, reviewer = group owner / sponsor, "auto-apply" removal, justification required; **access package** if you want self-service request | "Manual Excel review"; "Azure Policy" | Entra ID P2 (or ID Governance) |
| 10 | Cannot view `MedicalHistory` column | **Always Encrypted** (CMK in **Key Vault**, client-driver encryption; DB engine/`db_owner` only see ciphertext) + remove `db_owner` → least-privilege contained user/db_datareader on views; optional `DENY SELECT` on the column as defense-in-depth | **TDE** (at-rest only, DBA sees plaintext); **Dynamic Data Masking** (cosmetic, `db_owner` can unmask); **RLS** (rows not columns) | Always Encrypted needs SQL + Key Vault |
| 11 | ClaimsDB private from VNets only | **Private Endpoint** for Azure SQL + **public network access = Disabled** + private DNS zone; App Service reaches it via **VNet Integration** on Vnet1/Vnet2 | Service endpoint (still public endpoint); firewall IP rules | Private Link |
| 12 | `https://claims.fabrikam.com` internet-facing | **Front Door** (FD1) with custom domain, managed TLS, WAF Prevention; **origin lockdown**: Front Door Premium **Private Link origin** or App Service **access restrictions** to the `AzureFrontDoor.Backend` service tag + validate **`X-Azure-FDID`** | "Publish directly from App Service"; "hard-code Front Door IPs" | Front Door Premium |
| 13 | App Service permission for ClaimsApp on ClaimsDB | **System-assigned managed identity** on ClaimsApp → Entra auth on SQL (`CREATE USER ... FROM EXTERNAL PROVIDER`) → smallest DB role (`db_datareader`/`db_datawriter`, or a stored-proc role); managed identity access policy on Key Vault for the CMK if AE | "Use SQL login + password in app settings" | Free (MI) |
| 14 | Code scanned at **push** incl. **clear-text secrets** | **GitHub Advanced Security**: **CodeQL** code scanning on push/PR, **secret scanning + push protection**, Dependabot; Azure Pipelines gated on these checks; **Defender for Cloud DevOps security connector** for GitHub → code-to-cloud in Defender CSPM | "SonarQube in nightly build" (not at push); "scan only in release" | GHAS + Defender CSPM |
| 15 | Notify on **AWS EC2** noncompliance | **Defender for Cloud AWS connector** (CSPM) → **workflow automation** (Logic App) on recommendation → email/Teams to security admins | "AWS Config SNS only" (not in Azure) | Defender CSPM / Foundational |
| 16 | Query AWS service logs from Azure | **Sentinel data connector for Amazon Web Services S3** (CloudTrail logs in S3, role-based with external ID) → Log Analytics → KQL; Defender for Cloud **CloudTrail ingestion (preview)** adds CIEM context | "CloudWatch dashboards in AWS console" | Sentinel consumption |
| 17 | Azure DevTest Labs testing | DevTest Labs in a separate **sandbox subscription/MG**, cost + auto-shutdown policies, image from Compute Gallery; excluded from production compliance scope | "DevTest Labs in Sub1 with Owner for developers" | DevTest Labs |
| 18 | Secure Score & HIPAA posture | Defender for Cloud **regulatory compliance dashboard** (HIPAA HITRUST), Defender CSPM for attack paths/data-aware posture; `Defender for Cloud Apps` for SaaS (not central here) | "Use Purview Compliance Manager only" | Defender CSPM |

---

## 3. Reference architecture

```mermaid
flowchart TB
    USER["Internet user"] -->|"https://claims.fabrikam.com"| FD["Azure Front Door FD1 + WAF<br/>Prevention · geo-block KP · custom domain"]
    FD -->|"Private Link origin / FDID check"| APP["ClaimsApp — Azure App Service<br/>VNet Integration → Vnet1 + Vnet2"]
    APP -->|"Managed Identity + Always Encrypted"| PE["Private Endpoint → ClaimsDB<br/>public access disabled"]
    APP -->|"Managed Identity → crypto"| KV["Azure Key Vault<br/>Column Master Key"]
    PE --> SQL["Azure SQL ClaimsDB<br/>ClaimDetails.MedicalHistory always encrypted"]

    subgraph EXT["Contoso, Ltd."]
        DEV["Contoso developers<br/>contoso.onmicrosoft.com"]
        GH["GitHub Enterprise<br/>GHAS: CodeQL · secret scanning · push protection"]
    end
    DEV -->|"B2B guest → ContosoDevelopers<br/>monthly Access Review"| SUB1["Sub1 RBAC (least privilege)"]
    GH --> PIPE["Azure Pipelines"] --> APP
    GH -->|DevOps connector| MDC

    subgraph ADMIN["Secure admin plane"]
        PAW["AVD host pool<br/>custom image (Compute Gallery)<br/>CA: MFA + compliant device"]
    end
    PAW -->|"no direct RDP; JIT for exceptions"| SUB1

    MDC["Defender for Cloud<br/>Defender CSPM + Servers P2<br/>HIPAA HITRUST · BYOL Qualys · AWS connector"] --> SEN["Microsoft Sentinel"]
    FD --> SEN
    AWS["ContosoAWS1 — EC2"] -->|"CloudTrail → S3 connector"| SEN
    AWS --> MDC
    MDC -->|"workflow automation"| TEAM["Notify InfraSec"]
    SEN --> XDR["Defender XDR"]
```

---

## 4. Deep-dive decisions

### 4.1 The `MedicalHistory` column — why Always Encrypted wins
- **What the requirement really says:** a privileged DB principal (`db_owner`) must not see plaintext → you must move the trust boundary **out of the database engine**. Only **client-side encryption** does that.
- **Architecture:** CMK in **Azure Key Vault** (or Managed HSM) → CEK → column. App Service's **managed identity** is granted Key Vault crypto permission; the SQL engine/DBAs/cloud admins never get the plaintext key (only metadata).
- **Limits to know:** plain Always Encrypted supports deterministic/randomized encryption and **equality** lookups; `LIKE`, range comparisons, sorting/joins on the encrypted column need **Always Encrypted with secure enclaves** + attestation (Azure Attestation). Key provisioning cannot be done in T-SQL.
- **Defense in depth (and the SC-100 "right answer" bundle):** drop `db_owner` from ContosoDevelopers (least privilege), grant `db_datareader`/`db_datawriter` or execute-on-stored-procedure, add `DENY SELECT (MedicalHistory)`, and audit with SQL auditing/Defender for SQL.
- **Automatic red flags:** TDE, DDM, RLS, "remove ContosoDevelopers from the database" (would break their job), "use a view" (a view alone doesn't stop `db_owner` reading the base table).

### 4.2 Network path for ClaimsApp (three-plane answer)
1. **Inbound:** Internet → **Front Door + WAF (Prevention)** → origin App Service.
2. **Origin isolation:** Front Door **Premium Private Link origin** (or access restrictions + `AzureFrontDoor.Backend` service tag + `X-Azure-FDID`), **public network access disabled** on the app.
3. **Outbound to data:** App Service **VNet Integration** (delegated subnet, *outbound only*) → **Private Endpoint** for Azure SQL in VNet + private DNS zone. Private endpoint and VNet integration must use **different subnets**.
4. **Geo-block:** WAF custom rule with **Geo-match = KP**, action Block; run in Detection briefly (log-only) then Prevention. This is the *only* L7 place to do country filtering — NSGs can't see HTTP.

### 4.3 Contoso developer governance — the full chain
`B2B invitation (or cross-tenant sync)` → guest user in ContosoDevelopers → **Conditional Access** (guest sign-in: MFA, compliant device, named location) → RBAC to Sub1 (Contributor on a resource group, not Owner) → SQL least privilege → **Access Review monthly** (reviewer = Fabrikam sponsor, "remove on decline", auto-apply) → optional **Entitlement Management access package** (self-service, time-bound, sponsor approval, access review on the package). The point of the exam: **identity stays in Contoso's tenant** (their credentials), **authorization is Fabrikam's**.

### 4.4 Compliance automation and exclusions
| Goal | Mechanism |
|---|---|
| Assess HIPAA HITRUST | Defender for Cloud regulatory compliance standard (driven by Azure Policy initiative) |
| Exclude TestRG | **Azure Policy exemption/notScope** on the initiative assignment (Defender plans are subscription-scoped; exemptions control assessment) |
| Auto-remediate | **DeployIfNotExists/Modify** + managed identity + **remediation task**; Defender for Cloud auto-provisioning for agents |
| Notify | **Workflow automation** (Logic App) triggered by recommendation/alert |
| Qualys stays the VA tool | Defender for Servers → **BYOL vulnerability assessment: Qualys**; resolves "Machines should have a vulnerability assessment solution" |

### 4.5 Secure administration plane (PAW)
- The requirement mentions **custom OS image** → the host must be **AVD session hosts from an Azure Compute Gallery image**, not Bastion.
- Harden: Entra join, Intune compliance → Conditional Access (MFA + compliant device), no local admin, NSG deny inbound RDP from Internet, **JIT VM access** for break-glass, host pool RDP properties block clipboard/drives, session recording where needed, and **deploy EPM** (Intune add-on) if admins need elevation on the host.
- Identity of the host: use a *separate* admin account group, not daily user accounts; PIM for the role that assigns access to the host pool.

---

## 5. Licensing summary

| Need | License |
|---|---|
| Conditional Access, PIM, Access Reviews, guest governance | Entra ID P1/P2 (E5) |
| B2B guests | External ID MAU (first 50k free) |
| Defender for Servers P2 (agentless, FIM, JIT, BYOL VA support) | Defender for Cloud per server |
| Defender CSPM (attack paths, code-to-cloud, data-aware posture) | Defender CSPM plan |
| GHAS / GHAzDO (code + secret + dependency) | GitHub Advanced Security |
| Always Encrypted | Azure SQL + Key Vault |
| Front Door WAF (+ Private Link origin) | Front Door Premium |
| Sentinel + Log Analytics + Event/connectors | Azure consumption |
| AVD session hosts | M365 E5 entitlement or per-user access pricing (external users) |
| Custom RBAC role, Azure Policy, Lighthouse | Free |
| Defender for Cloud Apps | M365 E5 |

---

## 6. Answer script

1. **Data trust boundary:** Key Vault + Always Encrypted → least-privilege DB roles → private endpoint.
2. **Network entry:** Front Door + WAF Prevention + geo-block + origin lockdown.
3. **Identity for outsiders:** B2B guest → Conditional Access → monthly Access Review; admin plane on AVD custom image.
4. **Posture & compliance:** Defender for Servers P2 + auto-provision + BYOL Qualys; HITRUST standard; exemptions for TestRG; DINE remediation.
5. **AWS visibility:** Defender for Cloud AWS connector for posture + notifications; Sentinel S3 connector for CloudTrail queries.
6. **Code:** GHAS on push (CodeQL + secret push protection) + Defender CSPM DevOps connector.

---

## 7. Exam traps (10)

| ❌ Distractor | ✅ Correct |
|---|---|
| TDE to hide `MedicalHistory` from `db_owner` | **Always Encrypted** (CMK in Key Vault) |
| DDM/RLS for the same requirement | column-level only, cosmetic / row filter |
| "Remove ContosoDevelopers from the DB" | keep them; least privilege + Always Encrypted |
| "Assign ContosoDevelopers Owner on Sub1" | guest + RBAC least privilege + Access Review |
| "Create accounts in fabrikam tenant for Contoso devs" | **B2B guests** using home credentials |
| "Use B2B direct connect for Azure RBAC" | direct connect is for Teams shared channels, not Azure roles |
| "Azure Bastion for the custom-image host" | **AVD + Compute Gallery custom image** |
| "NSG rule to block North Korea" | **WAF geo-match rule** on Front Door |
| "Geo-block in Azure Firewall" | app is PaaS behind Front Door; WAF is the L7 control |
| "Service endpoints for ClaimsDB" | **Private Endpoint** + public access disabled |
| "Manual Qualys agent install" to clear the recommendation | **BYOL Qualys configured in Defender for Cloud** |
| "Defender for Cloud fixes VMs automatically" | **DINE + remediation task** + auto-provisioning |
| "Delete TestRG to exclude it" | Azure Policy exclusion/exemption + Defender exemptions |
| "Scan secrets in the nightly pipeline" | **secret scanning push protection at push time** |
| "GitHub Actions only" (no GHAS) | GHAS code scanning/secret scanning is what detects secrets |
| "CloudWatch for AWS log queries" | **Sentinel AWS S3 (CloudTrail) connector** |

---

## 8. Flashcards (10)

**Q1.** Which control stops a `db_owner` from reading `MedicalHistory`? **A.** **Always Encrypted** with the column master key in Azure Key Vault; encryption/decryption is done by the **client driver**, so the engine and privileged admins only see ciphertext (add least-privilege roles + `DENY SELECT` on the column).

**Q2.** When do you need secure enclaves? **A.** When queries on encrypted data require rich computations — range comparisons, `LIKE`, sorting, joins — or in-place encryption. Enclaves need a supported driver + **attestation** (Azure Attestation for Azure SQL).

**Q3.** Which two App Service networking features satisfy "private inbound + private outbound to SQL"? **A.** **Private Endpoint** (inbound, private IP, public access disabled) + **VNet Integration** (outbound) on **different subnets**; plus private DNS zones and a **private endpoint on Azure SQL**.

**Q4.** How do you allow a country-block at the edge? **A.** Front Door **WAF custom rule with geo-match condition** (Country = KP), action **Block**, policy in **Prevention** mode, attached at the correct scope (WAF policies are **not inherited**).

**Q5.** Who can configure NSGs/Firewall/WAF/Front Door, and with what? **A.** **Custom RBAC role** scoped to Sub1 containing only those resource provider actions, assigned to **InfraSec**, with **PIM** eligible activation; Azure Policy to audit role assignments.

**Q6.** How is the secure admin host built from a custom image and protected? **A.** **AVD host pool** with session hosts from a **custom image in Azure Compute Gallery**; Entra join + Intune; Conditional Access requiring MFA and compliant device; NSG denies direct RDP; JIT for exceptions; separate admin identity.

**Q7.** Contoso developers keep their own credentials — what identity design? **A.** **B2B collaboration**: guest users in Fabrikam's tenant (home credentials), added to ContosoDevelopers; cross-tenant access settings (inbound allowlist, MFA for guests); optional cross-tenant synchronization for lifecycle.

**Q8.** Monthly membership verification with automatic removal? **A.** **Access Reviews** (recurrence monthly, reviewers = sponsors/owner, "auto-apply decisions", justification); optionally wrap access in an **access package** with time-bound assignment.

**Q9.** The "Machines should have a vulnerability assessment solution" recommendation is failing while Qualys is deployed. Fix? **A.** In Defender for Cloud set the vulnerability assessment solution to **BYOL: Qualys** (policy deploys the Qualys extension). Alternatively adopt **Defender Vulnerability Management** with Defender for Servers Plan 2 and retire Qualys.

**Q10.** How do you exclude TestRG from HIPAA assessment and still auto-remediate the rest? **A.** Exclude TestRG in the **Azure Policy initiative assignment** (`notScope`/exemption) and add Defender for Cloud recommendation exemptions; remediate with **DeployIfNotExists policies + remediation tasks** and Defender auto-provisioning.

**Q11.** AWS: notify on noncompliant EC2 and query logs in Azure? **A.** **Defender for Cloud AWS connector** (CSPM) → **workflow automation** (Logic App) notification; **Sentinel AWS S3/CloudTrail connector** → Log Analytics → KQL.

**Q12.** Which control must exist for claims secrets at push time? **A.** **GitHub Advanced Security**: **secret scanning + push protection** and **CodeQL** code scanning on push/PR, Dependabot for dependencies; pipeline gate in Azure Pipelines; Defender CSPM DevOps connector for code-to-cloud.

---

## 9. Sources
- Defender for Cloud + HIPAA/HITRUST regulatory compliance, exemptions: `learn.microsoft.com/azure/defender-for-cloud/update-regulatory-compliance-packages`
- BYOL vulnerability solutions: `learn.microsoft.com/azure/defender-for-cloud/deploy-vulnerability-assessment-byol-vm`
- Always Encrypted key management: `learn.microsoft.com/sql/relational-databases/security/encryption/overview-of-key-management-for-always-encrypted`
- App Service VNet integration + private endpoint: `learn.microsoft.com/azure/app-service/overview-vnet-integration`
- Front Door origin security: `learn.microsoft.com/azure/frontdoor/origin-security`
- Access reviews: `learn.microsoft.com/entra/id-governance/access-reviews-overview`
- GitHub DevOps support matrix: `learn.microsoft.com/azure/defender-for-cloud/devops-support`

---

## 📄 File 3 — `sc100-cs-03-woodgrove-identity-data-security.md`

# SC-100 Case Study 3 — Woodgrove Bank: Modernizing Identity and Data Security

| | |
|---|---|
| **Pattern** | Hybrid identity modernization, joiner/mover/leaver, external partner governance, on-prem file-share data protection |
| **Diagram anchors** | HR-driven lifecycle · Entra Cloud Sync · purview Information Protection **scanner** · Lifecycle Workflows · PIM · Entitlement Management · DLP · Defender for Identity · Sentinel · Defender XDR |
| **Exam domains** | D2 Identity & compliance (25–30%) · D4 Data security (20–25%) |

---

## 1. Scenario reading (what the picture tells you)

- **Two data planes coexist:** AD DS + Windows file servers/shared folders (on-prem) and SharePoint/Exchange/shared folders (cloud). So protection must be **dual-plane**: labels + DLP must reach **both** — hence the **Purview Information Protection scanner** and DLP on-premises scanner.
- **HR-driven identity lifecycle**: the source of truth for joiner/mover/leaver is HR, not AD. Lifecycle must be **automated in Entra**, not a script on the HR server.
- **Business partners/guests**: external users are a lifecycle problem → **Entitlement Management access packages + access reviews**, B2B.
- **Privileged access**: PIM sits in the employee directory for both users and groups; PIM for Groups requires Entra ID Governance.
- **Brute force / credential theft**: MFA + ID Protection + SSPR + Defender for Identity (for AD DS) + smart lockout.
- **SOC**: Sentinel + Defender XDR — the data plane (files, SharePoint, Exchange) and identity plane both feed incidents.

---

## 2. Design decisions

| Requirement / risk | Control | Why | License |
|---|---|---|---|
| Lightweight sync of hybrid identities at scale | **Microsoft Entra Cloud Sync** (provisioning agent(s), HA) | Cloud Sync is the strategic sync engine for hybrid (supports multi-forest, group writeback); avoids a heavy Connect server. | Entra ID P1+ |
| HR-driven provisioning | **Inbound provisioning API / API-driven provisioning** from HR → Entra → AD (via Cloud Sync) | Makes HR the source of truth; no on-prem provisioning scripts | Entra ID P1 (API-driven) |
| Joiner / Mover / Leaver automation | **Entra ID Lifecycle Workflows** (pre-hire, post-hire, move, leaver; trigger attributes like employeeHireDate) | Standardized, auditable; deletes access at the HR signal | **Entra ID Governance** |
| Least privilege for admins | **PIM** (eligible, MFA, approval, time-bound), **PIM for Groups** (Governance) | Eliminates standing privilege | Entra ID P2 / Governance |
| Self-service credential recovery | **SSPR with password writeback** (writeback already enabled) | Reduces helpdesk; combined with smart lockout makes lockout recoverable | Entra ID P1 |
| Adaptive access | **Conditional Access** + **ID Protection** risk (user/sign-in) | Block/MFA/password reset by risk | Entra ID P2 |
| Brute force on AD DS / lateral movement | **Defender for Identity** (DC/AD FS/AD CS sensors) + **sensitive/honeytoken tags** | Only Microsoft tool that sees on-prem authentication traffic | E5 includes |
| Cloud brute force / on-prem lockout | **Smart lockout** (Entra threshold < AD DS) + **PHS** | Prevents attacker lockouts of AD DS accounts | P1+ to customize |
| Protect/label on-prem file shares | **Purview Information Protection scanner** (on-prem, service account, SQL instance for scanner DB) — discover, auto-label (sensitivity), label encryption | The only way labels reach on-prem files | Purview Information Protection (E5) |
| Prevent exfiltration of files/shares/email | **Purview DLP** for SharePoint/OneDrive/Exchange/**on-prem scanner locations** + Endpoint DLP | Enforce policy by content + label | Purview (E5) |
| External partner access | **Entitlement Management access packages** (connected org + internal catalogue), approval + expiry + **access reviews** | Time-bound, auditable, no standing guest access | Entra ID P2/Governance |
| Guest lifecycle | **Access reviews** on guests and access packages; **guest access restrictions** in external collaboration settings | Prevents guest sprawl | P2 |
| Detect incidents | **Sentinel** (SIEM/SOAR) + **Defender XDR** (MDE/MDI/MDO/MDA) | Cross-domain incidents | Sentinel consumption + E5 |
| Prevent malware/ransomware in files | **Defender for Cloud Apps file policies** + **Versioning/Files Restore** plan (D1 resilience) | Real-time session control + recovery | MDA (E5) |

---

## 3. Reference architecture

```mermaid
flowchart LR
    subgraph ONPREM["On-premises"]
        HR["HR system (joiner/mover/leaver)"]
        AD["AD DS"]
        FS["Windows file servers / shared folders"]
        SC["Purview Information Protection<br/>scanner (on-prem)"]
        FS --- SC
    end

    HR -->|"API-driven inbound provisioning"| ENT
    subgraph ENT["Microsoft Entra tenant"]
        CS["Entra Cloud Sync"]
        EID["Entra ID + Lifecycle Workflows"]
        PIM["Privileged Identity Management"]
        GOV["Entitlement Management<br/>access packages + Access Reviews"]
        CA["Conditional Access"]
        IP["Identity Protection"]
        SSPR["SSPR + password writeback"]
    end
    AD <-->|"sync + group writeback"| CS --> EID
    EID --> PIM
    EID --> GOV
    CA --> APPS["SaaS · Enterprise apps · App registrations"]
    IP --> CA

    subgraph DATA["Data plane"]
        SPO["SharePoint / OneDrive"]
        EXO["Exchange Online"]
        IPP["Purview Information Protection<br/>labels"]
        DLP["Purview DLP"]
    end
    EID --> IPP
    IPP --> SPO
    IPP --> EXO
    DLP --> SPO
    DLP --> EXO
    DLP --> FS

    MDI["Defender for Identity<br/>(DC sensors)"] --> AD
    MDI --> SEN
    SPO --> MDA["Defender for Cloud Apps"]
    SEN["Microsoft Sentinel"] --> PT["Defender XDR<br/>portal"]
```

---

## 4. Deep dives

### 4.1 Why Entra Cloud Sync instead of Entra Connect Sync
- Multiple provisioning agents, high availability, simpler HA, and it supports **group writeback to AD DS** (needed to govern on-prem AD-based applications when access must be decided in the cloud).
- Note from the SC-100 baseline: **Group Writeback v2 on Entra Connect Sync is deprecated**; cloud→AD group provisioning is a **Cloud Sync** capability. Access reviews cannot change membership of AD-synced groups — so you must use cloud-created groups + Cloud Sync writeback.

### 4.2 The Lifecycle Workflows pattern (SC-100 favourite)
| Workflow | Trigger attribute | Actions |
|---|---|---|
| Pre-hire | `employeeHireDate ` = 7 days | Add to group, assign access package (Employee), enable account, generate Temporary Access Pass (TAP) |
| Post-hire | `employeeHireDate` = today | Assign licenses, send welcome |
| Mover | `employeeOrgData` / department change | Add to new department group, remove from old, review access package assignment |
| Leaver | `employeeLeaveDateTime` | Disable/delete account, remove all app access, **pre-delete workflow** for OneDrive/Exchange, revoke sessions, remove access package assignments |

### 4.3 PIM details the exam probes
- Eligible vs. active, activation requires **MFA + justification + approval**; notifications; audit history.
- **PIM for Groups** (Entra ID Governance) → eligible membership in a privileged group instead of eligible role.
- Access reviews of role assignments: **reviewed monthly** to find standing access.
- PIM does **not** cover: Windows app elevation (**Intune EPM**), network ports (**JIT VM access**), or on-prem AD roles.

### 4.4 Partner collaboration with Entitlement Management
Access package components: **catalogue resource roles** (apps, SharePoint sites, groups, access packages), **policies** (for users in connected organizations — i.e., B2B), **approval**, **time-bound assignments**. A **B2B user cannot be assigned a directory role**, so external admin tasks must be handled via app roles or by an internal admin; use **external access reviews** for attestation.

### 4.5 What each Purview control does (and doesn't)
| Control | Enforces | Does not |
|---|---|---|
| Sensitivity labels | classification, encryption, usage rights | block exfiltration by itself |
| Auto-labeling (service-side) | at-rest automatic classification in SharePoint/OneDrive/Exchange, and on-prem via the **IP scanner** | real-time chat |
| **DLP** | block/warn/encrypt in transit channels, endpoint, on-prem scanner | "who can talk to whom" |
| **Information Barriers** | two-way communication segmentation (Teams/SPO/OD) | content matching; **not email** |
| **Insider Risk Management** | analytics on user behavior | blocking (it triggers IRM signals) |
| **Content Explorer / Activity Explorer** | current state of sensitive content / activities | enforcement |

---

## 5. Licensing map

| Capability | Needs |
|---|---|
| Cloud Sync, PHS, SSPR, dynamic groups, group writeback | Entra ID P1 |
| Lifecycle Workflows, access packages advanced, PIM for Groups, ML access reviews | **Entra ID Governance** (P2 prerequisite) |
| Access Reviews, Entitlement Management (core), PIM, ID Protection, CA risk | Entra ID P2 |
| Purview Information Protection scanner, auto-labeling, DLP on-prem scanner, DLP | Purview Information Protection (E5) |
| Defender for Identity, Defender for Cloud Apps, MDE/MDO P2 | Defender Suite / M365 E5 |
| Sentinel, Log Analytics | Azure consumption |
| Guest access (B2B) | External ID MAU — first 50,000 MAU free, then per-MAU |

---

## 6. Answer script
1. Sync: Cloud Sync → HR inbound provisioning → AD.
2. Lifecycle: Lifecycle Workflows (joiner/mover/leaver) + access packages for partners.
3. Privilege: PIM (users + groups) + access reviews.
4. Authentication: CA + ID Protection risk + MFA + SSPR/writeback + smart lockout.
5. Data: label everywhere (IP scanner on-prem) → DLP on all channels → IB only for segmentation.
6. Detection: MDI for AD, MDA for SaaS, Sentinel + XDR for SOC.

---

## 7. Exam traps (10)

| ❌ | ✅ |
|---|---|
| "PIM is enough for on-prem AD admin rights" | on-prem AD roles are AD DS, not PIM (use password vaulting/tiered admin; PIM covers Entra roles + Azure RBAC) |
| "Access Reviews can remove members from an AD-synced group" | they can't — source of authority on-prem; use **cloud group + Cloud Sync writeback** |
| "Entra Connect Sync Group Writeback v2 for cloud groups" | deprecated → **Cloud Sync** group writeback |
| "Use Information Barriers to block emails" | IB is not Exchange email; use **mail flow rules** |
| "IB is content-based" | IB is two-way *who-to-who*, not content → DLP |
| "Label on-prem files by syncing them to SharePoint first" | **Purview IP scanner** labels in place |
| "Entitlement Management replaces access reviews" | packages need **reviews** for attestation |
| "Conditional Access blocks based on risk even without ID Protection license" | risk conditions require **ID Protection (P2)** |
| "Send HR attributes with a custom script into AD" | **API-driven inbound provisioning** / Lifecycle Workflows |
| "Guest users can be assigned Azure RBAC at Owner" | they can be assigned RBAC, but least privilege + access reviews + CA |
| "DLP needs the file to be opened first" | DLP evaluates at-rest/transit depending on location; on-prem requires the scanner |

---

## 8. Flashcards (10)

**Q1.** What does the on-prem **Purview Information Protection scanner** do? **A.** It connects to on-prem file shares (and SQL) via the scanner infrastructure, discovers files, matches sensitive information types and applies **sensitivity labels** (incl. encryption), and reports back; it is the bridge that lets labels and DLP cover on-prem data. Requires a DB (SQL) for the scanner's internal state.

**Q2.** Which control auto-provisions and deprovisions based on HR dates? **A.** **Lifecycle Workflows** (triggers: `employeeHireDate`, `employeeLeaveDateTime`, attribute changes) + API-driven inbound provisioning from the HR system.

**Q3.** Why Cloud Sync + group writeback for governing on-prem apps? **A.** Access reviews cannot change membership of AD-synced groups. Creating the group in Entra and provisioning it to AD via **Cloud Sync group writeback** makes the cloud the source of authority and lets access reviews/entitlement management control on-prem app access (Kerberos apps). Also required for access packages to write group membership to AD.

**Q4.** Configure PIM — what makes an assignment "least privilege"? Eligible + activation requires MFA + justification + approval + limited duration + notification + periodic access review of privileged assignments.

**Q5.** Where do business partners fit in the identity governance model? **A.** B2B guest users → **Entitlement Management access packages** (connected organization, sponsor approval, expiry) → periodic **access reviews**; guest restrictions in external collaboration settings.

**Q6.** Pre-hire steps for a new employee? **A.** Pre-hire workflow: add to groups, assign an access package, enable account, generate a **Temporary Access Pass** at start.

**Q7.** How does the architecture detect an attacker who dumps credentials on a DC? **A.** **Defender for Identity** on the DC sees the replication/auth anomaly (DCSync, etc.) → alert in Defender XDR → Sentinel incident; correlate with identity risk.

**Q8.** A user is locked out after a cloud password spray. What two controls prevent the AD DS lockout? **A.** **PHS** (cloud auth doesn't touch AD DS) + **smart lockout tuned lower/longer than AD DS**. With PTA, tune: Entra threshold < AD DS (AD DS 2–3×), Entra duration > AD DS duration.

**Q9.** Where do you enforce "no copy of the card numbers to USB"? **A.** **Endpoint DLP** (devices onboarded to Purview) with device restrictions; plus labels for encryption.

**Q10.** Which two capabilities let you triage "who has access to what, and did they use it"? **A.** **Entitlement Management + access reviews** (rights) and **Activity Explorer / IRM** (behavior) — not the same thing.

---

## 9. Sources
- Cloud Sync group writeback: `learn.microsoft.com/entra/identity/hybrid/group-writeback-cloud-sync`
- Access reviews (on-prem limitation): `learn.microsoft.com/entra/id-governance/deploy-access-reviews`
- Lifecycle Workflows: `learn.microsoft.com/entra/id-governance/what-are-lifecycle-workflows`
- Purview information protection scanner: `learn.microsoft.com/purview/deploy-scanner`
- Information Barriers limits: `learn.microsoft.com/purview/information-barriers`
- ID Governance licensing: `learn.microsoft.com/entra/id-governance/licensing-fundamentals`

---

## 📄 File 4 — `sc100-cs-04-contoso-user-access-threat-resilience.md`

# SC-100 Case Study 4 — Contoso: Enhancing User Access Control and Threat Resilience

| | |
|---|---|
| **Pattern** | SSE/ZTNA modernization of remote access, external clinical-trial identities, hybrid server governance, SecOps with Copilot |
| **Diagram anchors** | App Proxy **connector** · Global Secure Access **connector** + **GSA client** on participant devices · Entra Private Access · Entra Internet Access · Azure Arc · Azure Policy · Azure Backup · Lifecycle Workflows · Entitlement Management · Defender for Cloud · Sentinel · Defender XDR · Security Copilot |
| **Exam domains** | D2 Identity & access (25–30%) · D1 Zero Trust (20–25%) · D3 infrastructure |

---

## 1. What this case is really testing

The organization has: on-prem SQL + file servers + AD DS, legacy web servers, a **VPN-based remote access** problem, **external clinical-trial participants** who need access to trial apps, and a security team that wants to retire on-prem management. Microsoft's answer is a **Zero Trust access stack**: Application Proxy for browser apps, **Global Secure Access** (Private Access + Internet Access) to replace VPN and to control egress, **Conditional Access** as the policy engine, **Entra External ID** for participants, **Azure Arc + Policy** to govern the servers, and **Defender for Cloud/Sentinel/XDR/Copilot** as the SOC.

---

## 2. Component → risk → role

| Component | Why it is in the diagram | Design rule |
|---|---|---|
| **Entra Cloud Sync** | Sync on-prem identities to Entra (and groups back to AD) | Lightweight HA agents; supports multi-forest |
| **App Proxy connector** | Publishes the legacy web servers (HTTP/HTTPS) with SSO, no inbound ports | Outbound 443 only; supports SAML/header/KCD (IWA); retire VPN for browser apps |
| **Global Secure Access connector** | Connects the corporate network side of **Private Access** (and Internet Access) to the SSE | Outbound connectors; segment per network |
| **GSA client** on participant devices | Acquires traffic and applies **per-app** Conditional Access on the device | Client on managed devices; **compliant-network** CA policy prevents bypass |
| **Entra Private Access** | ZTNA — private IP/FQDN, TCP/UDP, Quick Access + per-app, **replaces the VPN** | Target **individual GSA enterprise apps** for CA (universal CA cannot target Private Access tunnel) |
| **Entra Internet Access** | Secure web gateway for outbound internet/SaaS, **tenant restrictions v2**, source IP restoration, Universal CA on the internet/Microsoft tunnels | Not for private resources; pick one path per flow vs Defender for Cloud Apps |
| **Microsoft Entra External ID / B2B** | Clinical-trial participants (external) get guest/consumer identities | Participants → external tenant or B2B guests; MAU billing; smart lockout + MFA |
| **Entra ID Lifecycle Workflows** | Automates onboarding/offboarding of staff and **participants** | Pre-hire/post-hire/leaver; disable accounts at trial closure |
| **Entitlement Management + access packages** | Time-bound, approval-based access to trial apps for participants | Packages + access reviews = audit trail for IRB/regulatory |
| **Conditional Access** | The single enforcement point | Require MFA + compliant device + compliant network; exclude break-glass |
| **Entra MFA / Authentication strengths** | Phishing-resistant auth for staff/admins | Authentication strengths (FIDO2/TAP) for privileged roles |
| **Azure Arc (servers)** | Projects on-prem SQL/file/web servers as Azure resources | Enables Policy guest config, Defender for Servers P2, Update Manager, Change Tracking |
| **Azure Policy** | Enforces MCSB baseline on Arc/Azure machines, TLS/OS config, tag requirements | DINE + remediation tasks |
| **Azure Backup** | Protects on-prem SQL/file servers and Arc VMs (MARS/MABS or Azure Backup for SQL) | Restore immutability, soft delete, multi-user auth for ransomware resilience (D1) |
| **Azure Virtual Desktop** *(if present for admins)* | Secure admin host | Custom image; CA-gated |
| **Defender for Cloud** | Posture + workload protection for hybrid/Arc servers; regulatory compliance | Defender CSPM + Defender for Servers P2 |
| **Defender XDR** | Correlates identity/endpoint/email/SaaS incidents | Automatic attack disruption |
| **Microsoft Sentinel** | SIEM/SOAR over third-party and on-prem (Syslog/CEF) logs | Onboarded to the Defender portal (unified SOC) |
| **Microsoft Security Copilot** | AI assistance above the platform (triage, summarization, guided response) | Requires Security Copilot SCUs; it does not replace controls |
| **Azure Monitor / Log Analytics** | Telemetry for Arc servers + application logs | DCRs; data collection rules |

---

## 3. Reference architecture

```mermaid
flowchart TB
    subgraph DC["Contoso data center"]
        AD["AD DS"]
        SQL["SQL Server"]
        FS["Windows File server"]
        WEB["Web servers (legacy apps)"]
        APC["App Proxy connector"]
        GSAC["Global Secure Access connector"]
        WEB --- APC
        GSAC --- SQL
        GSAC --- FS
    end

    subgraph USERS["External + mobile users"]
        EMP["Employees (managed laptop<br/>GSA client)"]
        PART["Clinical trial participants<br/>GSA client"]
    end

    EMP -->|Private Access| PA
    PART -->|Private Access + Internet Access| PA
    EMP -->|Internet Access| IA
    PA["Entra Private Access<br/>(ZTNA: FQDN/IP, TCP/UDP)"] --> GSAC
    IA["Entra Internet Access<br/>(SWG, tenant restrictions)"] --> GSAC
    PA --> CA
    IA --> CA

    subgraph ENTRA["Entra tenant"]
        CA["Conditional Access<br/>MFA · compliant device · compliant network"]
        EID["Entra ID + Lifecycle Workflows"]
        EM["Entitlement Management<br/>access packages"]
        EXT["External ID / B2B"]
        CA --> EID --> EM --> EXT
    end

    EID --> AP["Entra Application Proxy"] --> WEB
    ARC["Azure Arc + Azure Policy"] --> SQL
    ARC --> FS
    BAK["Azure Backup"] --> SQL
    BAK --> FS
    DFC["Defender for Cloud<br/>(Defender CSPM + Servers P2)"] --> ARC
    SEN["Microsoft Sentinel"] --> PT["Defender XDR portal"]
    DFC --> SEN
    ADC["AD DS + Security events"] --> SEN
    PT --> COP["Microsoft Security Copilot"]
```

---

## 4. Deep dives

### 4.1 VPN → ZTNA with three tools, not one
| Traffic type | Correct control |
|---|---|
| Legacy **web app** with SSO (HTTP/HTTPS, browser) | **Application Proxy** (+CA) |
| Any **private** resource (SQL, SMB, RDP, custom TCP/UDP) | **Entra Private Access** (Quick Access/per-app + CA) |
| **Outbound internet / SaaS** | **Entra Internet Access** + tenant restrictions |
| Session control inside a **sanctioned SaaS app** | **Defender for Cloud Apps — CA App Control** |

**Anti-bypass design (exam-favourite):** create a CA policy that requires **compliant network** for Microsoft 365 apps so users cannot reach M365 without passing through GSA; for Private Access, attach CA to each **private access enterprise app** (the tunnel itself can't be targeted by universal CA).

### 4.2 Clinical-trial participants = external identity problem
1. **Tenant choice:** keep participants in the **workforce tenant** as **B2B guests** (simplest, same app inventory, governed by Entitlement Management) or put them in an **external tenant** (CIAM, separate branding/policies). For a sponsor-managed clinical trial app, B2B guests + access packages is the lighter design; External ID external tenant is the "consumer-scale" answer.
2. **Lifecycle:** Lifecycle Workflows + access package expiry (trial end date) + access reviews. Leaver workflow must fire when the trial closes.
3. **Protection:** MFA (authentication strength), **smart lockout** (they are internet-facing password users), ID Protection risk policies, CA device/network conditions.
4. **Cost:** external users are **MAU-billed** (first 50k free) — don't buy them Entra P2 seats.

### 4.3 Hybrid server governance without a VPN + ConfigMgr
- **Azure Arc** is the projection layer. It turns on: Azure Policy **guest configuration** (OS baselines, CIS/MCSB), **Defender for Servers Plan 2** (agentless scanning, FIM, JIT, vulnerability management), **Azure Update Manager**, **Change Tracking and Inventory**, **Azure Monitor**.
- **Connectivity:** Arc and Defender agents need **outbound 443 only**, no inbound. Combine with **Azure Private Link** scope (Arc private link scope) for environments that forbid public egress.
- **Backup:** Azure Backup (MARS agent for files + SQL; or MABS/Azure Backup Server for scale); enable **immutable vault / soft delete / multi-user authorization** for ransomware resistance.

### 4.4 SecOps with Copilot
- **Defender XDR + Sentinel in the Defender portal**: one incident queue; Sentinel workspaces onboarded; when onboarded, **Sentinel incident-creation rules must be disabled** and the Defender XDR connector is automatic.
- **Security Copilot** sits above, consuming Defender/Sentinel/Intune/Entra data; licensed by **Security Compute Units (SCUs)**, provisioned per tenant. It is **not a detector**, not a replacement for Sentinel or Defender.
- On-prem SIEM/log sources: forward via **AMA/Syslog (CEF)** into **Log Analytics**; use **Sentinel data connectors**; normalize with **ASIM**.

### 4.5 Zero Trust mapping (write this in the answer)
| ZT principle | Contoso implementation |
|---|---|
| Verify explicitly | CA + MFA + compliant device + compliant network (GSA) |
| Least privilege access | Entitlement Management packages + PIM + per-app Private Access |
| Assume breach | Defender for Cloud/XDR + Sentinel + micro-segmentation via per-app access, no flat VPN |

---

## 5. Licensing summary

| Need | License |
|---|---|
| Private Access + Internet Access (SSE) | **Microsoft Entra Suite** (or standalone Private/Internet Access) + **Entra ID P1/P2** prerequisite |
| Conditional Access, MFA claims, CAE | Entra ID P1+ (E5 includes P2) |
| Lifecycle Workflows, access packages advanced, PIM for Groups | **Entra ID Governance** |
| Access Reviews / PIM / ID Protection | Entra ID P2 |
| External participants | External ID **MAU** (50k free) |
| Azure Arc | Free; guest config/Log Analytics billed |
| Defender for Servers P2, Defender CSPM | Defender for Cloud plans (per resource) |
| Azure Backup | Azure consumption (vault + protected instances) |
| Sentinel, Log Analytics | Azure consumption |
| Security Copilot | **SCU** capacity add-on |
| Defender XDR components | M365 E5 / Defender Suite |

---

## 6. Answer script
1. **Access:** Application Proxy (web apps) + Private Access (everything else) + Internet Access (egress) → CA everywhere, compliant network policy.
2. **Identity:** Entra ID + External ID/B2B for participants + Lifecycle Workflows + Entitlement Management + MFA/smart lockout + ID Protection.
3. **Servers:** Azure Arc → Azure Policy → Defender for Servers P2 → Update Manager → Change Tracking → Azure Backup.
4. **Detect/respond:** Defender for Cloud + Defender XDR + Sentinel (unified in Defender portal) + Copilot for triage.
5. **Govern:** access reviews, no standing privilege, exit workflows for trial end.

---

## 7. Exam traps (10)

| ❌ | ✅ |
|---|---|
| "Extend the VPN to participants" | **Private Access (ZTNA) per app** |
| "Use Private Access for the intranet web app with SSO" | App Proxy is the SSO-first answer for HTTP apps (Private Access works but is not the cheapest/SSO-native choice) |
| "Universal CA policy covers Private Access" | universal CA can't target the Private Access tunnel → target the **GSA enterprise apps** |
| "Internet Access gives private app access" | it's the **SWG/egress** product |
| "GSA works without a client on unmanaged devices" | no — managed devices with client (or Defender for Cloud Apps for browser scenarios) |
| "Participants need Entra P2 licenses" | external users are **MAU-billed** |
| "Lifecycle Workflows are in Entra ID P2" | **Entra ID Governance** |
| "Deploy a new domain controller VM in Azure for SQL" | **stay with Arc + Azure Backup**; no new on-prem infra |
| "Copilot replaces Sentinel/Defender" | it's an assistant on top; no detection/licensing of its own |
| "Arc requires inbound VPN to servers" | outbound 443 only |
| "Conditional Access alone blocks token replay" | CAE + token protection for that |
| "Move databases to Azure to protect them" | not required; protect in place with Arc/Backup/Defender |

---

## 8. Flashcards (10)

**Q1.** Which GSA components replace the VPN for a TCP application? **A.** **Entra Private Access**: Global Secure Access **client** on the device + **connector** in the datacenter, Enterprise App (or Quick Access) per FQDN/IP:port, per-app CA. Requires Entra Suite or Private Access license + Entra P1/P2.

**Q2.** Which connector does each product need? **A.** Application Proxy → **App Proxy connector** (Windows Server, outbound 443). Private Access → **Global Secure Access connector** (private network connectors). Internet Access → **GSA client** (and, for branch, remote network). All are outbound-only.

**Q3.** How do you stop a user from bypassing GSA and going straight to Microsoft 365? **A.** **Conditional Access "compliant network"** requirement for the Microsoft 365 apps (and the Microsoft traffic profile). For Private Access, apply CA to each GSA enterprise app.

**Q4.** Two controls needed so on-prem servers are governed from Azure and protected? **A.** **Azure Arc** + **Azure Policy (guest configuration)**; **Defender for Servers Plan 2** for workload protection; Update Manager for patching; Change Tracking for inventory; Azure Backup for recovery.

**Q5.** Where do clinical-trial participants live and how do you govern access? **A.** External users: B2B guests (or external tenant with External ID); access packages via Entitlement Management, expiry at trial end, access reviews; MFA + smart lockout + CA; MAU billing.

**Q6.** Which policy enforces MFA for a privileged admin but not daily? **A.** Separate CA policies scoped to roles / privileged access groups; **authentication strength** phishing-resistant for admins; PIM eligible activation + CA.

**Q7.** Which Azure service provides the "single pane" for incidents across identity, endpoints, email, SaaS, cloud? **A.** **Microsoft Defender portal** (Defender XDR + Sentinel onboarded). When Sentinel is onboarded, incidents are created there — disable Sentinel incident-creation rules.

**Q8.** What does Security Copilot require and what does it do? **A.** **Security Copilot SCU** capacity; it consumes Defender/Sentinel/Intune/Entra signals for natural-language investigation, summarization, guided response and hunting; it does not replace detection or incident management.

**Q9.** How do you bring on-prem SIEM/Syslog data into the SOC? **A.** Agent-based (AMA) or **Syslog/CEF** connector to a Log Analytics workspace via a DCR/gateway; normalize with **ASIM**; then Sentinel analytics rules.

**Q10.** What's the resilience story for the on-prem SQL and file servers? **A.** **Azure Backup** (MARS/MABS/Azure Backup for SQL) with soft delete, immutable vault, multi-user authorization; combine with Defender for Servers and JIT/exclusion.

---

## 9. Sources
- Global Secure Access (Private/Internet Access): `learn.microsoft.com/entra/global-secure-access/overview-what-is-global-secure-access`
- Connectors: `learn.microsoft.com/entra/global-secure-access/how-to-configure-connectors`
- Universal CA & compliant network: `learn.microsoft.com/entra/global-secure-access/concept-universal-conditional-access`
- Lifecycle Workflows: `learn.microsoft.com/entra/id-governance/what-are-lifecycle-workflows`
- Arc-enabled servers: `learn.microsoft.com/azure/azure-arc/servers/overview`
- Defender for Servers plans: `learn.microsoft.com/azure/defender-for-cloud/plan-defender-for-servers-select-plan`

---

## 📄 File 5 — `sc100-cs-05-fabrikam-apps-and-data.md`

# SC-100 Case Study 5 — Fabrikam: Securing Apps and Data

| | |
|---|---|
| **Pattern** | Code-to-cloud DevSecOps, container platform security (AKS + EKS via Arc), data-tier private access, workload identity |
| **Diagram anchors** | GitHub / GitHub Actions / GitHub repos · ACR · AKS · **AWS EKS + Azure Arc** · VNet peering · **VPN gateway** · **Private Link → Azure SQL & Cosmos DB** · Azure Policy · Azure Monitor · Defender for Cloud / Sentinel / Defender XDR / Defender for Cloud Apps |
| **Exam domains** | D4 Applications & data (20–25%) · D3 Infrastructure (25–30%) |

---

## 1. The architectural story (one sentence)

> Everything in this diagram exists to make one claim true: **code and images that reach production came from a verified pipeline, run on a hardened, identity-based managed platform, and reached data that has no public endpoint.**

That chain has five links: **source → pipeline → registry → runtime → data**.

---

## 2. Design decisions (by layer)

| Layer | Requirement | Control | Why / distractor |
|---|---|---|---|
| **Source** | Scan on push, secrets, dependencies | **GitHub Advanced Security**: CodeQL (SAST), **secret scanning + push protection**, Dependabot (SCA), dependency review; branch protection + required reviewers | Distractor: DAST in pre-commit (impossible); "scan nightly" (not at push) |
| **Pipeline** | Deploy without stored secrets | **Workload identity federation** (OIDC) for GitHub Actions → Azure; no client secrets; or self-hosted runner + managed identity | Distractor: store SP secret in GitHub secrets (defeats the point); "service principal with 2-year secret" |
| **Pipeline gates** | IaC/containers checked | **Microsoft Security DevOps action** (`categories: IaC`, `containers`) + Defender for Cloud **DevOps connector** (GHAS required for code/secret/dependency findings in the Defender portal) | Distractor: "GitHub Actions alone is the security control" |
| **Registry (ACR)** | Only trusted images | ACR **image scanning** (Defender for Containers, agentless registry scanning), **content trust** (signed images, Notary v2), retention, exclusive ACR + **AKS pull via AcrPull managed identity / workload identity**; disable anonymous pull & admin user | Distractor: "scan images after deployment" |
| **AKS** | Runtime protection + admission | **Defender for Containers** (Defender sensor + Azure Policy add-on for K8s: admission control, baseline/AKS security policies), **workload identity**, network policy (Calico/Azure NPM), **private cluster + authorized IP ranges**, Azure Key Vault Provider for Secrets Store CSI + K8s secrets encryption with Key Vault key, Entra ID RBAC, **Azure Policy** | Distractor: "NSG only"; "use basic networking"; "store secrets in ConfigMap" |
| **AWS EKS** | Same protection on AWS | **Azure Arc-enabled Kubernetes** + **Defender for Containers** (requires Arc for non-Azure K8s); `Defender CSPM` for inventory/attack paths; optionally **Azure Arc** for EC2 with Defender for Servers | Distractor: "Defender for Containers works natively on EKS without Arc" |
| **Network** | Private connectivity | **Private Endpoint** for SQL and Cosmos + private DNS; **disable public network access**; **VNet peering** between Vnets; **VPN Gateway (site-to-site/ExpressRoute)** for on-prem; `Private Link` keeps traffic on backbone | Distractor: "service endpoint" (still public endpoint); "public IP + firewall rules" |
| **Data (Azure SQL)** | Data can't be read by non-app principals | Entra auth only (disable SQL auth admin, Entra-only), **managed identity** as contained user with least privilege, **Always Encrypted** for sensitive columns (CMK in Key Vault), TDE with CMK, auditing & Defender for SQL, `Data classification` | Distractor: SQL login + password in Key Vault (still a secret to rotate) |
| **Data (Cosmos DB)** | No keys in code | **Entra RBAC data-plane roles** + managed identity; disable local (master) key auth; **customer-managed keys** in Key Vault; private endpoint | Distractor: connection string in app settings |
| **Identity / workload** | No stored credentials anywhere | **Managed identities** (Azure resources), **workload identity federation** (GitHub/K8s), **Azure Key Vault** for remaining secrets, **RBAC least privilege** on data plane | Distractor: "store secrets in a Key Vault access policy per developer" |
| **Admin access** | Only compliant, managed devices | Conditional Access for Azure portal/CLI/Kubectl: require MFA + compliant device + named location; PIM for Owner/Contributor; AKS **local accounts disabled** + Entra RBAC | Distractor: "static kubectl config with cluster admin" |
| **Policy** | Prevent drift | **Azure Policy** (Defender for Cloud MCSB initiative) — deny public IPs, require private endpoints, enforce TLS, allowed locations, tags; **DINE** for diagnostics to Log Analytics | Distractor: manual reviews |
| **Monitoring** | Detect + respond | **Azure Monitor** (Container Insights, Prometheus for AKS), **Log Analytics**, **Defender for Cloud** (containers/registry/K8s), **Sentinel** (SIEM/SOAR — analytics rules on container & audit logs), **Defender XDR** (endpoint/identity/cloud apps), **Defender for Cloud Apps** (SaaS/OAuth, shadow AI) | Distractor: "Sentinel replaces Defender for Containers" |
| **DevSecOps posture** | Code-to-cloud context | **Defender CSPM** (DevOps security: PR annotations, code-to-cloud mapping, attack paths, Security Explorer/Security Exposure Management) | Distractor: "Foundational CSPM shows code vulnerabilities" |

---

## 3. Reference architecture

```mermaid
flowchart TB
    subgraph SRC["Source & pipeline"]
        GH["GitHub Enterprise<br/>Repos"] --> GHAS["GHAS<br/>CodeQL · secret scanning + push protection · Dependabot"]
        GHAS --> GA["GitHub Actions<br/>OIDC federated identity — no stored secrets"]
    end

    GA -->|"Microsoft Security DevOps (IaC + containers)"| ACR
    GA --> AKS
    ACR["Azure Container Registry<br/>image scan · signed images<br/>admin user disabled"] --> AKS

    subgraph AZ["Azure"]
        AKS["AKS — private cluster<br/>workload identity · Entra RBAC · network policy"]
        SQL["Azure SQL<br/>Entra-only · Always Encrypted · auditing"]
        COSMOS["Azure Cosmos DB<br/>Entra RBAC · CMK"]
        KV["Key Vault<br/>(CMK, secrets)"]
        AKS -->|"Private Endpoint"| SQL
        AKS -->|"Private Endpoint"| COSMOS
        AKS -->|"managed identity"| KV
        PE["Private DNS zones"] --- SQL
    end

    subgraph AWS["AWS (ContosoAWS1)"]
        EKS["EKS"] <-->|"Azure Arc-enabled Kubernetes"| ARC
        EC2["EC2"] <-->|"Azure Arc (optional)"| ARC
    end
    ARC["Azure Arc"] --> DFC["Defender for Containers / Servers"]
    DFC --> DFCSPM["Defender CSPM<br/>attack paths · Security Explorer"]
    DFCSPM --> SEN["Microsoft Sentinel"] --> XDR["Defender XDR portal"]
    MON["Azure Monitor<br/>Container Insights · Log Analytics DCR"] --> SEN
    MDA["Defender for Cloud Apps<br/>SaaS + OAuth governance"] --> SEN
    POL["Azure Policy (MCSB)<br/>deny public endpoints · DINE diagnostics"] --> AZ
```

---

## 4. Deep dives

### 4.1 DevSecOps stage mapping (exam table)
| Stage | Control | What it finds |
|---|---|---|
| Commit / PR | **CodeQL code scanning**, secret scanning **push protection**, Dependabot | code flaws, credentials, vulnerable dependencies |
| Build | **Microsoft Security DevOps** IaC + container categories | Terraform/Bicep misconfig, image CVEs |
| Registry | **ACR scanning** (Defender for Containers) | image vulnerabilities, malware |
| Deploy | **Azure Policy + Defender for Containers admission control** | noncompliant manifests (privileged pods, hostPath, missing limits) |
| Runtime | Defender for Containers sensors + EDR for nodes | crypto-mining, suspicious execs, lateral movement |
| Posture | **Defender CSPM** + DevOps security | code-to-cloud, attack path |
| Data | Always Encrypted, private endpoints, Entra RBAC | exfiltration path |

**"At push time" is the key phrase** → secret scanning **push protection** (blocks the push containing the secret) + code search/scanning. A nightly pipeline job does **not** satisfy it.

### 4.2 Kubernetes hardening checklist you can quote
- Private cluster + API server authorized IP ranges; no public endpoint.
- **Entra ID for AKS** with Kubernetes RBAC; disable local accounts.
- **Workload identity** (federated) instead of pod secrets; Azure Key Vault CSI driver.
- Network policy (Calico/Azure) default-deny; egress through firewall/NVA.
- Pod security: **Azure Policy for Kubernetes** / admission controller (privileged containers, hostPath, escalation).
- Node image updates via **Azure Update Manager/node image upgrade**; OS patch channel.
- **Container Insights** + **Managed Prometheus**; log to Log Analytics with DCR-based cost controls.
- **AKS cluster extension: Defender for Containers** DaemonSet; **Defender for Containers plan** enabled.
- AWS EKS: **Arc-enabled Kubernetes** is the prerequisite for Defender for Containers components.

### 4.3 Data-tier isolation (repeatable pattern)
1. PaaS private endpoint in a **dedicated data subnet** (not the app subnet).
2. `publicNetworkAccess: Disabled`; firewall rules removed.
3. Private DNS zone linked to the app VNet (and connected networks).
4. Workload identity + smallest Entra role (e.g., `db_datareader`/`db_datawriter` contained user; Cosmos **Built-in Data Contributor** scoped).
5. **Always Encrypted** with CMK in Key Vault (app's managed identity = Key Vault Crypto User).
6. Auditing + Defender for SQL/Cosmos; disable local auth on Cosmos (`disableLocalAuth: true`).

### 4.4 Multi-cloud identity
| Need | Wrong answer | Right answer |
|---|---|---|
| Azure credential for a CI job | stored secret | **workload identity federation** (GitHub OIDC) |
| Azure credential for app on Azure | SP + secret | **managed identity** |
| Azure credential for app on AWS | SP + secret | **workload identity federation** (AWS → Entra) or cross-cloud OIDC (Entra External ID federation) |
| Key material | in code | **Key Vault / Managed HSM** |

---

## 5. Licensing summary

| Capability | Needs |
|---|---|
| GHAS (code/secret/dependency scanning) | GitHub Advanced Security (or Code Security + Secret Protection plans) |
| Defender for Containers | Azure plan per vCore / image (includes registry scanning) |
| Defender for Cloud DevOps connector | Free (Foundational CSPM); code-to-cloud + PR annotations need **Defender CSPM** |
| Defender CSPM | paid per billable resource |
| AKS, ACR, SQL, Cosmos, Key Vault, Monitor, Policy, Arc | Azure consumption |
| Sentinel | Consumption |
| Defender XDR components | M365 E5 / Defender Suite |
| Defender for Cloud Apps | M365 E5 / standalone |
| Entra ID P1/P2 for CA + PIM | M365 E5 (includes P2) |

---

## 6. Answer script
1. **Left to right:** code (GHAS at push) → pipeline (OIDC, no secrets) → registry (scan + sign) → runtime (Defender for Containers + policy admission) → data (private endpoints, Entra auth, Always Encrypted).
2. **Then the "outside":** Arc-enabled EKS, Defender CSPM for code-to-cloud and attack paths, Azure Policy as guardrail, Azure Monitor/Sentinel for detection, Defender for Cloud Apps for SaaS/OAuth.
3. **Identity everywhere:** managed identities + workload identity federation, Key Vault, least-privilege RBAC.

---

## 7. Exam traps (10)

| ❌ | ✅ |
|---|---|
| "Scan after deployment is enough" | **shift left at push/PR** (CodeQL, secret push protection) |
| "Store the SP secret in GitHub secrets" | **OIDC workload identity federation** |
| "Use the ACR admin user for AKS pulls" | **managed identity/AcrPull via workload identity** |
| "kubectl with cluster-admin kubeconfig" | **Entra ID + Kubernetes RBAC**, local accounts disabled, PIM |
| "Service endpoint for Cosmos DB" | **Private Endpoint** + disable public network access |
| "Cosmos master key in Key Vault is fine" | **disable local auth** + Entra RBAC data plane |
| "Defender for Containers just needs an agent on pods" | requires plan + **Arc for EKS/GKE** |
| "Foundational CSPM finds code vulnerabilities" | GHAS/GHAzDO for code & secrets; **Defender CSPM** for code-to-cloud |
| "Azure Policy can inspect the container runtime" | runtime is Defender for Containers; Policy covers control plane/images admission |
| "Sentinel replaces Defender for Cloud alerts" | alerts are free in Sentinel but detection lives in Defender |
| "Put the database and AKS in the same subnet" | separate subnets; private endpoint + DNS |
| "Give the app db_owner" | smallest data-plane role, contained user, Always Encrypted |

---

## 8. Flashcards (10)

**Q1.** Two controls that satisfy "scan at push including clear-text secrets"? **A.** **CodeQL code scanning** on push + **secret scanning push protection** (blocks the push containing a detected secret); Dependabot for sca. Add IaC scanning via Microsoft Security DevOps action.

**Q2.** Why does the pipeline need workload identity federation? **A.** So GitHub Actions can authenticate to Azure via **OIDC federation** without storing a client secret — removes the credential that secret scanning was designed to catch.

**Q3.** What does Defender for Containers add to AKS? **A.** **Image vulnerability assessment** (agentless registry scanning + ACR), **posture/Kubernetes baseline** via Azure Policy for Kubernetes, **runtime threat detection** (Defender sensor DaemonSet), and admission control. For EKS/GKE it requires **Azure Arc-enabled Kubernetes**.

**Q4.** Which plan gives attack paths across Code → Pipeline → AKS → SQL? **A.** **Defender CSPM** (+ DevOps security connector for GitHub/Azure DevOps/GitLab) → code-to-cloud context, Security Explorer, attack paths, Security Exposure Management initiatives.

**Q5.** How does AKS reach Azure SQL privately? **A.** `Private Endpoint` for Azure SQL, `public network access = Disabled`, private DNS zone linked to the AKS VNet, and a Private Endpoint in a separate subnet; app authenticates via **managed/workload identity**, not SQL logins.

**Q6.** Cosmos DB without keys? **A.** Enable **Entra ID RBAC data-plane roles**, assign managed identity the correct role, **disable local (master key) auth**, use CMK for encryption at rest, private endpoint.

**Q7.** Where does the Kubernetes admission control come from? **A.** **Azure Policy for Kubernetes** (add-on / Gateway-enabled) with the K8s initiative (baseline/pod security), evaluated via Defender for Cloud recommendations; Defender for Containers deploys the add-on.

**Q8.** How do you monitor multi-cloud container workloads? **A.** **Azure Arc-enabled Kubernetes** (EKS/GKE) + Defender for Containers + **Azure Monitor/Container Insights** where possible + **Log Analytics DCRs** + Sentinel analytics; Defender for Cloud AWS connector for posture.

**Q9.** Which control stops a developer from pushing an unsigned image? **A.** Pipeline/registry control: sign images (Notary v2/content trust) + admission policy (Azure Policy for K8s) that only allows trusted registries/digests; Defender for Containers scanning as the detection layer.

**Q10.** "No public endpoints anywhere": list the six. **A.** (1) AKS private cluster + API server authorized IPs, (2) ACR private endpoint + firewall, (3) SQL & Cosmos private endpoints + public access off, (4) Key Vault private endpoint, (5) log/defender ingestion via private link, (6) git runner self-hosted inside the network / OIDC federation.

---

## 9. Sources
- Defender for Containers (Arc prerequisite): `learn.microsoft.com/azure/defender-for-cloud/defender-for-containers-deployment-overview`
- DevOps security support matrix: `learn.microsoft.com/azure/defender-for-cloud/devops-support`
- Always Encrypted: `learn.microsoft.com/sql/relational-databases/security/encryption/always-encrypted-database-engine`
- Workload identity federation: `learn.microsoft.com/entra/workload-id/workload-identity-federation`
- AKS security baseline: `learn.microsoft.com/azure/aks/concepts-security`

---

## 📄 File 6 — `sc100-cs-06-litware-endpoints-infrastructure.md`

# SC-100 Case Study 6 — Litware: Securing Endpoints and Infrastructure (Plant + IoT/OT)

| | |
|---|---|
| **Pattern** | OT/IoT security, edge computing, hybrid network connectivity, unified endpoint management, multi-subscription governance, AI-assisted SOC |
| **Diagram anchors** | Plant with PLC/IoT devices · **IoT Edge** + edge computing nodes · switches/network · on-prem SIEM · SQL/Linux servers · **Azure IoT Hub** · **Private Link** · **Azure Arc-enabled VMs** · **Defender for IoT** · **Intune** · **Defender for Endpoint** · Azure Policy · Azure Monitor/Log Analytics · Sentinel/XDR/Copilot · VPN gateways · management groups/subscriptions |
| **Exam domains** | D3 Infrastructure (25–30%) · D2 Security operations (25–30%) · D1 ransomware/resilience |

---

## 1. Fact → implication

| Fact | Architectural consequence |
|---|---|
| Manufacturing plant with **IoT devices, PLCs, sensors, switches** | OT is **availability-first**: passive monitoring only (SPAN/TAP). No agents on PLCs, no active scanning without a maintenance window. |
| **IoT Edge** + edge computing nodes | Devices at the edge must have identity (X.509/SAS/TPS), module integrity, and a security agent. Defender for IoT **micro agent** can run on IoT Edge devices. |
| **Azure IoT Hub** | Device identity and management plane; **Private Link** so devices don't traverse the public internet; Defender for Cloud security for IoT. |
| On-prem **SIEM** in plant + facility | It has to be replaced or connected: **forward to Log Analytics** (AMA/Syslog/CEF) or retire in favor of Sentinel. Do not duplicate detection rules. |
| SQL / Linux servers on-prem | **Azure Arc-enabled servers** → Defender for Servers P2, Azure Policy, Update Manager, Azure Monitor, Azure Backup. |
| **Hybrid network connectivity (VPN gateways)** | Site-to-site VPN/ExpressRoute to Azure hub; segment plant vs. facility vs. corporate; NSG/firewall between zones. |
| Two sets of **Azure subscriptions** (plant, facility) + **management groups** | **CAF landing zone**: management group per business unit, platform subscriptions for connectivity/identity/management, Azure Policy at MG scope. |
| **Intune** + **Defender for Endpoint** | Managed user PCs (office/admin) get MDM + MAM + compliance → Conditional Access; **Endpoint Privilege Management** for plant operators if needed. |
| **Sentinel + XDR + Copilot + Log Analytics** | Unified SOC across OT + IoT + servers + identity; Copilot for triage/summaries. |

---

## 2. Requirement → control matrix

| Domain | Problem | Control | Why / limits |
|---|---|---|---|
| **OT visibility** | Unknown OT assets, no agents possible | **Microsoft Defender for IoT — OT network sensor** connected to a **SPAN port / TAP / RSPAN / ERSPAN**, passive Layer-6 DPI, local analytics, only telemetry to Azure | Active monitoring (WMI, reverse DNS) is opt-in and can cause downtime; never propose it without maintenance windows. Place sensors **outside** a data diode to stay cloud-managed. |
| **IoT device protection** | IoT devices (cameras, sensors, printers) can't run agents | **Defender for IoT — Enterprise IoT** (device discovery and protection integrated with Defender for Endpoint) + **Azure IoT Hub → Defender for Cloud** device posture | Distractor: "install MDE on the IoT devices" (not supported) |
| **Edge identity & integrity** | IoT Edge nodes are in the plant | IoT Edge runtime with device identity (**X.509/TPM/TPM/TPS**), module-level auth via **workload identity/device identity**, **Defender for IoT micro agent** on the edge device, **IoT Edge** certificates rotated by DPS | Never deploy symmetric keys in scripts |
| **Device onboarding at scale** | Thousands of devices | **Device Provisioning Service (DPS)** with attestation (TPM/X.509), auto-provisioning to the correct IoT Hub | Distractor: manual connection strings |
| **Private device connectivity** | Plant traffic must not cross public internet | IoT Hub **Private Endpoint** (Private Link) + private DNS; site-to-site **VPN/ExpressRoute**; segment OT from IT | Private Link keeps telemetry on the backbone |
| **On-prem servers** | Manage/manage/monitor Linux & SQL from Azure | **Azure Arc-enabled servers** + **Azure Policy guest configuration** + **Defender for Servers P2** (agentless scanning, FIM, JIT) + **Update Manager** + **Change Tracking** + **Azure Monitor** | Requires outbound 443; can front with **Arc Private Link Scope** |
| **On-prem servers backup** | Ransomware resilience | **Azure Backup** (MARS/MABS) with immutable vault, soft delete, multi-user authorization | Aligns with D1 BCDR requirement |
| **Endpoint PCs** | Compliance gating | **Intune** (MDM/MAM) + compliance policy + **MDE** (onboarded via Intune) → Conditional Access requires compliant device | MDE detects; Intune gates |
| **Privileged local access** | Operators need local admin on plant workstations | **Intune EPM** (Windows only, add-on) with hash/certificate elevation rules, user-confirmed/support-approved; **LAPS**; **AppLocker/WDAC** | EPM ≠ AppLocker ≠ LAPS |
| **Identity** | Workforce and plant operators | Entra ID + **MFA** + **Conditional Access** + **Lifecycle Workflows** (joiner/leaver for contractors) + **PIM** for admin | CA for admin portals and AVD |
| **Remote admin host** | Admins need a secure jump host | **AVD** host pool from a custom image (PAW) gated by CA; or **Azure Bastion** for lightweight, and **JIT** for exceptions | No public RDP on VMs |
| **Governance** | Many subs | **Management groups** + **Azure Policy** MCSB initiative (deny public IP on VMs, require Arc on-prem, allowed locations, DINE for diagnostic settings) + **Defender for Cloud** at MG scope | Policy is prevention; Defender is assessment |
| **SOC** | Multiple telemetry sources | **Sentinel** (SIEM/SOAR) + **Defender XDR** + **Log Analytics** + **Copilot**; onboard Sentinel to the Defender portal; retire/forward the plant SIEM (AMA/Syslog CEF) | Avoid duplicate incident queues |
| **OT threat response** | Who do we call at 02:00 in the plant? | Sentinel **automation rule → playbook** (isolate via firewall rule change, notify plant operator, create ticket), **Defender for IoT** alerts → Sentinel incidents | Playbooks are Logic Apps; incident-trigger only supports "Run playbook" when alert-triggered |
| **Insider/physical** | Badge + CCTV + IT | **Purview Insider Risk Management** + Defender for IoT device inventory alerts; integrate with Entra ID for operators | Not central but shows breadth |

---

## 3. Reference architecture

```mermaid
flowchart TB
    subgraph PLANT["Litware plant (OT zone, Purdue L1-L3)"]
        PLC["PLC / sensors / cameras"]
        SW["OT switches + SPAN port"]
        IOTEDGE["Azure IoT Edge<br/>edge computing nodes"]
        SIEMOLD["Legacy on-prem SIEM"]
        PLANTDC["AD DS / DNS"]
        PLC --- SW
        SW -->|"SPAN/TAP mirror"| SENSOR["Defender for IoT OT sensor<br/>(passive DPI)"]
        IOTEDGE --- PLC
    end

    subgraph FACILITY["Litware facility (IT zone)"]
        WKS["Operator / admin PCs — Intune + MDE"]
        SQLF["SQL / Linux servers"]
        ARC["Azure Arc agent<br/>+ Azure Monitor Agent + MARS"]
        SQLF --- ARC
    end

    subgraph NET["Hybrid connectivity"]
        VPN["Site-to-site VPN gateways<br/>+ NSG / firewall segmentation"]
    end

    subgraph AZ["Azure"]
        IOTHUB["Azure IoT Hub<br/>Private Endpoint (Private Link)<br/>DPS for device attestation"]
        ARCVMS["Azure Arc-enabled VMs / Azure VMs"]
        POL["Azure Policy (MCSB) + Defender for Cloud"]
        DEFIOT["Microsoft Defender for IoT<br/>(OT sensor mgmt + Enterprise IoT)"]
        SEN["Microsoft Sentinel + Log Analytics"]
        XDR["Microsoft Defender XDR portal"]
        COP["Microsoft Security Copilot"]
        SUB["Management groups → subscriptions<br/>(plant, facility, platform)"]
    end

    PLC -->|"passive mirror"| SENSOR --> DEFIOT
    IOTEDGE <-->|"TLS 8883 / AMQP · device identity"| IOTHUB
    IOTHUB -->|"Private Link"| AZ
    SIEMOLD -->|"AMA / Syslog CEF connector"| SEN
    ARC -->|"outbound 443"| AZ
    WKS -->|"MDE telemetry"| SEN
    ARC --> VPN --> AZ
    DEFIOT --> SEN --> XDR --> COP
    POL --> AZ
```

---

## 4. Deep dives

### 4.1 OT security: the rules that decide the answer
| Rule | Consequence for the exam |
|---|---|
| **Passive-first** | Defender for IoT OT sensors connect to **SPAN/TAP/RSPAN/ERSPAN**; DPI is done locally on the sensor. |
| **No agents on legacy devices** | You cannot install MDE/agents on PLCs — reject any option that says so. |
| **Active monitoring is opt-in** | WMI/Windows Endpoint Monitoring and reverse DNS can cause **downtime** → only with maintenance windows and an owner. |
| **Data diodes** | Put the sensor **outside** the perimeter (receives SPAN through the diode) to keep it cloud-managed; sensors inside are air-gapped and locally managed. |
| **Cloud-connected vs locally managed** | Cloud-connected gets automatic threat intelligence updates and Azure portal management. |
| **Enterprise IoT** | For **unmanaged IoT** (printers, cameras, smart devices) discovered/protected via **Defender for Endpoint network sensors / Defender for IoT Enterprise IoT sensor**. |
| **Segmentation** | Purdue model zones: OT perimeter firewall (IPs listed for industrial protocols only), no internet egress from OT except via the DMZ; **site-to-site VPN only to Azure hub if needed**. |

### 4.2 Azure IoT Hub / IoT Edge design
- **Device identity:** X.509 (preferred) or TPM attestation → **DPS** (Device Provisioning Service) auto-provisioning; **no symmetric keys in code**.
- **Edge modules:** modules run with least privilege; sign/deploy through the IoT Edge deployment manifest; monitor from IoT Hub **IoT Edge health**; **Defender for IoT micro agent** on the edge device adds local security module.
- **Private connectivity:** **Private Endpoint** on IoT Hub + disable public network access; devices reach it through the site-to-site VPN.
- **Defender for Cloud:** turn on **Defender for IoT** (device posture, recommendations: "IoT devices should be patched"?), enable Defender for Cloud security for IoT Hub.
- **TLS 1.2 only, no plaintext MQTT**; rotate certificates via DPS.

### 4.3 Hybrid server pattern (recurring)
`Arc agent → Azure Policy guest config → Defender for Servers P2 → Update Manager → Change Tracking → Azure Monitor → Azure Backup`
For **Linux** servers: Azure Arc supports Linux; Defender for Endpoint Linux supported; guest config for CIS/MCSB Linux baseline.

### 4.4 SOC consolidation and the "SIEM in the plant"
- Decide **one** of: (a) forward plant SIEM Syslog/CEF to **Log Analytics** via AMA/Syslog connector and decommission; (b) keep the plant SIEM for OT-only and feed Sentinel with the relevant events.
- **Sentinel in the Defender portal** = one incident queue across IT + OT + IoT. If Sentinel is onboarded, **Sentinel incident-creation rules must be disabled** and the **Defender XDR connector becomes automatic** (individual alert connectors disconnect).
- Sentinel data connectors: **Defender for IoT alerts** are free (`SecurityAlert`); Arc servers via AMA/DCR are billable.
- **Automation:** automation rule "incident created where product = Defender for IoT and severity = High → run playbook" → Logic App → notify plant ops, block device at firewall, open ticket.
- **Copilot:** triage summaries, natural-language hunting; requires **SCUs**; not a detector.

### 4.5 Zero Trust mapping
| ZT principle | Component |
|---|---|
| Verify explicitly | Entra ID + CA (MFA, compliant device) for admin and operator access; device identity for IoT (X.509) |
| Least privilege | PIM, Intune EPM, Azure RBAC least privilege, Arc just-enough |
| Assume breach | Defender for IoT passive monitoring, micro-segmentation (OT zones), immutable backups, Sentinel + XDR + Copilot |

---

## 5. Licensing summary

| Need | License |
|---|---|
| Defender for IoT (OT + Enterprise IoT) | **Defender for IoT** plan in Defender for Cloud (per site/sensor/device tiers) |
| Defender for Servers P2 (Arc/on-prem) | Defender for Cloud per server |
| Defender CSPM | Defender for Cloud plan |
| Azure Arc, Azure Policy, Update Manager, Change Tracking | Free / consumption (Log Analytics) |
| Azure Backup | Azure consumption (vault + protected instance) |
| IoT Hub, DPS, IoT Edge, IoT Hub Private Link | Azure consumption |
| Intune (MDM/MAM), MDE P2 | M365 E5 (includes), Plan 1 base |
| Endpoint Privilege Management | Intune add-on / Suite / E5 per 2026 bundle change |
| PIM, Lifecycle Workflows | Entra ID P2 / Entra ID Governance |
| Sentinel, Log Analytics | Azure consumption |
| Security Copilot | SCU add-on |
| Defender XDR | Inherited from MDE/MDI/MDO/MDA/Defender for Cloud |

---

## 6. Answer script

1. **OT first:** Defender for IoT passive sensor on SPAN in each plant; Enterprise IoT for unmanaged IoT; IoT Hub private endpoint + DPS auth; segment OT/IT with firewall/VPN.
2. **Edge & devices:** IoT Edge with device identity (X.509/TPM), micro agent, signed module deployments, TLS 1.2.
3. **Servers & endpoints:** Arc for on-prem servers → Policy/Update/Change Tracking/Defender for Servers P2 → Backup; Intune + MDE + compliance → CA; EPM for operator elevation.
4. **Identity & governance:** Entra ID (MFA, CA, PIM, Lifecycle Workflows), management groups, Azure Policy MCSB, Defender for Cloud at MG scope.
5. **SOC:** Sentinel + Defender XDR + Copilot; onboard Sentinel to Defender portal; automation rules/playbooks; retire/forward legacy SIEM.

---

## 7. Exam traps (10)

| ❌ | ✅ |
|---|---|
| "Install Defender for Endpoint on the PLCs/PLCs" | **Defender for IoT passive sensor** (OT) / Enterprise IoT sensor |
| "Run an active vulnerability scan against the OT network nightly" | passive only; active monitoring with WMI/reverse DNS is opt-in and can cause downtime |
| "Place the OT sensor inside the OT perimeter behind a data diode, manage from cloud" | inside = **air-gapped/locally managed**; cloud-managed requires outside the perimeter |
| "Use symmetric keys for IoT Edge" | **X.509/TPM + DPS** attestation |
| "Expose IoT Hub publicly with a firewall rule" | **Private Endpoint + private DNS** |
| "Use Azure Bastion to get a custom-image admin host" | **AVD from Azure Compute Gallery image** (Bastion has no custom image) |
| "Enable Update Manager with Legacy Update Management solution" | **Azure Update Manager** |
| "Enable Defender for Servers P1 for agentless scan/FIM" | **P2** |
| "Keep the plant SIEM and add Sentinel" → two SOCs | choose: forward or retire; one incident queue (Defender portal) |
| "Sentinel incident-creation rules stay on after Defender portal onboarding" | must be **disabled** |
| "Use Azure Policy to monitor runtime OT traffic" | Policy = configuration; **Defender for IoT** = detection |
| "Copilot detects OT attacks" | it assists analysts; detection is Defender for IoT/XDR/Sentinel |
| "Put the plant subscriptions at the same MG as sandbox" | dedicated MGs per function; **Azure Policy at MG scope** |
| "Use Azure Firewall for IoT device protocols" | OT-aware detection only via Defender for IoT; firewall is L3-L7 IT |

---

## 8. Flashcards (10)

**Q1.** How does Defender for IoT discover OT assets without agents? **A.** OT network sensors receive **mirrored traffic** from a **SPAN port, TAP, RSPAN, ERSPAN, or vSwitch promiscuous mode** and run **Layer-6 deep packet inspection** with OT-aware protocol parsers and behavioral analytics locally; only telemetry/insights go to Azure.

**Q2.** When is active monitoring acceptable? **A.** Only for specific use cases (Windows Endpoint Monitoring via WMI, reverse DNS enrichment), in a planned maintenance window, with an owner, and after confirming passive monitoring is insufficient — it can disrupt OT devices.

**Q3.** How do you protect thousands of IoT devices' identity? **A.** **Device Provisioning Service** with **X.509/TPM attestation**; the device gets its IoT Hub identity automatically, no shared symmetric keys in code; rotate certificates; modules use per-module identity.

**Q4.** Which service protects "unmanaged" IoT devices (printers, cameras)? **A.** **Enterprise IoT** (Defender for IoT) — discovers unmanaged IoT via Defender for Endpoint network sensors and Defender for IoT, with alerts surfaced in Defender XDR.

**Q5.** How do you get an on-prem plant server into the SOC? **A.** **Azure Arc-enabled server** → **Azure Monitor Agent** + DCR → Log Analytics → Sentinel; Defender for Servers P2 adds agentless vuln scanning, FIM, JIT.

**Q6.** How do you govern 5 subscriptions across two plants? **A.** **Management groups** (platform vs. plant vs. facility) + **Azure Policy** MCSB initiative at MG scope + Defender for Cloud at MG scope → secure score/exemptions per scope; RBAC by MG.

**Q7.** Which control lets operators run an approved diagnostic tool as admin without local admin? **A.** **Intune EPM** with a hash/certificate-based elevation rule (user-confirmed or support-approved); plus LAPS for the local admin password and AppLocker/WDAC for execution control.

**Q8.** How do you automate "OT alert → who to notify"? **A.** Sentinel **automation rule** (trigger: incident created, condition: product = Defender for IoT, severity ≥ High) → **run playbook** (Logic App) → notify plant ops, create ticket, optionally block on the firewall.

**Q9.** What must you do to Sentinel after connecting it to the Defender portal? **A.** Disable Sentinel's incident-creation rules (incidents are created in the Defender portal), accept the automatic Defender XDR connector (per-product alert connectors disconnect), and keep existing data connectors.

**Q10.** Where do you design for ransomware resilience in this case? **A.** **Azure Backup** for on-prem SQL/file servers and Azure VMs with **immutable vault + soft delete + multi-user authorization**; MFA/CA for admin; **EPM** least privilege; **Arc + Policy** baselines; **Defender for Servers** alerts; test restore plan (BCDR).

---

## 9. Sources
- Defender for IoT architecture & traffic mirroring: `learn.microsoft.com/azure/defender-for-iot/organizations/architecture`, `.../best-practices/traffic-mirroring-methods`
- Active monitoring risks: `learn.microsoft.com/azure/defender-for-iot/organizations/configure-active-monitoring`
- Azure IoT Hub security: `learn.microsoft.com/azure/iot-hub/iot-hub-security`
- Azure Arc-enabled servers: `learn.microsoft.com/azure/azure-arc/servers/overview`
- EPM rule strength: `learn.microsoft.com/intune/epm/create-elevation-rules`
- Sentinel automation rules: `learn.microsoft.com/azure/sentinel/automate-incident-handling-with-automation-rules`

---

# Cross-case pattern sheet (memorize this, not the products)

```mermaid
flowchart LR
    A["1 · IDENTITY<br/>Entra ID · MFA · CA<br/>PIM · Access Reviews<br/>Lifecycle Workflows"] --> B["2 · GOVERNANCE<br/>Azure Policy · Azure Arc<br/>Management groups<br/>Defender for Cloud posture"]
    B --> C["3 · PROTECTION<br/>Defender XDR: MDE·MDO·MDI·MDA<br/>Defender for Cloud plans<br/>Defender for IoT"]
    C --> D["4 · OPERATIONS<br/>Sentinel · Log Analytics<br/>Data connectors · SOAR"]
    D --> E["5 · INTELLIGENCE<br/>Security Copilot · XDR + Sentinel hunting"]
    E -->|"feedback → policy tuning"| B
```

| Case study | Dominant layer | The one control the graders want |
|---|---|---|
| 1. Litware hybrid landing zone | Governance + Network | **Azure Arc + Azure Lighthouse + Azure Firewall hub + Private Endpoint** |
| 2. Fabrikam claims | Data + Identity governance | **Always Encrypted (Key Vault CMK) + B2B guest + monthly access review + B2B** |
| 3. Woodgrove identity & data | Identity + Data protection | **Lifecycle Workflows + Entitlement Management + Purview scanner/DLP** |
| 4. Contoso access & resilience | Identity + SSE | **Private Access + Internet Access + Application Proxy + Arc/Defender for Cloud** |
| 5. Fabrikam apps & data | Apps + DevSecOps | **GHAS at push + workload identity + Defender for Containers + Private Link** |
| 6. Litware endpoints & OT | Infrastructure/OT | **Passive Defender for IoT sensor + IoT Hub Private Link + Arc + Intune/MDE** |

**Universal SC-100 rubric for any case study answer:**
1. **Who** (identity) → Entra, CA, PIM, lifecycle.
2. **What** (data/apps) → labels/DLP, Always Encrypted, private endpoints, GHAS.
3. **Where** (infrastructure) → landing zone, Azure Policy, Arc, firewall/WAF, segmentation.
4. **How we know** (operations) → Defender XDR + Sentinel + automation + Copilot.
5. **How we prove it** (compliance) → MCSB/regulatory compliance dashboard, Compliance Manager, access reviews, audit.
Every distractor in these six cases is an option that solves *one* of those five questions while violating another (cost, on-prem footprint, residency, least privilege, availability).
