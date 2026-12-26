# sec-design-pattern3.md
# SC-100 — Security Design Patterns 3
### Built from exam simulations: sc100-6, sc100-7
### Verified against Microsoft Learn — December 2026
### Companion to: sec-design-pattern (files 1–3) and sec-design-pattern2 (files 4–5)

---

## 0. SCOPE, AND WHAT IS DELIBERATELY NOT REPEATED

**Already covered in the earlier files — go there instead of re-reading here:**
| Topic | Where |
|---|---|
| Azure Policy basics, initiative = standard, Modify + `roleDefinitionIds`, exclusions on assignment | Pattern 1 §1 |
| Defender for Cloud CSPM vs Foundational, secure score models, workflow automation, JIT, CIEM 90-day, adaptive application controls vs MDE app control | Pattern 1 §2, Pattern 2 §2 |
| Entra ID P1/P2 licensing, admin units, PHS, smart lockout, B2B/B2B direct connect, External ID, Verified ID, LAPS | Pattern 1 §3–4 |
| Global Secure Access traffic profiles, tenant restrictions v2, connector HA (2 connectors), ExpressRoute Premium/Microsoft peering | Pattern 1 §5, Pattern 2 §5 |
| MCRA/Zero Trust/RaMP/MCSB mappings, CAF frames | Pattern 1 §0, Pattern 2 §4 |
| Application Proxy vs Private Access, Bastion, private endpoint vs VNet integration, Front Door origin lockdown | Pattern 2 §5 |
| Always Encrypted vs DDM, encryption scopes, storage firewall, read-only lock, immutability, recycle bin vs versioning | Pattern 1 §7, Pattern 2 §6 |
| Purview Data Map vs IP scanner, Content Explorer, DLP, adaptive scopes, Priva, Compliance Manager | Pattern 1 §8, Pattern 2 §6 |
| MDCA session vs access policy, unsanctioned apps → MDE indicators | Pattern 2 §7 |
| Sentinel automation rules/playbooks/workbooks/Event Hubs, MITRE matrices, multi-tenant MTO | Pattern 1 §11, Pattern 2 §8 |
| Resource Guard, MUA, soft delete, PIN, backup vault immutability | Pattern 1 §12 |
| SAST/DAST/stage mapping, GHAS, Dependabot, WIF, STRIDE, containers VA, APIM workspaces | Pattern 2 §10 |
| Qualys/BYOL deprecation, MDCA file-policy retirement, grouped recommendations removal | Pattern 2 §12–13 |

**New in this file (everything below):** Azure Lighthouse & multi-workspace Sentinel, landing zones & CAF archetypes, Azure Policy effect semantics, Azure Arc + Machine Configuration + Update Manager/hotpatch/ESU, Defender for Cloud plan coverage & CIEM ownership, Defender for Servers P2 premium features & the 500 MB benefit, Defender for Storage malware scanning, compliant network check, Private Access to private-endpoint resources, VNet Manager cross-tenant & minimal components, AKS ingress/API authorization, Front Door WAF rate-limit + Bot Manager, Azure Firewall threat-intel filtering, Managed HSM, Always Encrypted with enclaves, Key Vault + managed identity + IMDS, Purview EDM / insider risk / label-policy scopes / DSPM-for-AI onboarding, email impersonation & DNS cutover, entitlement-management delegation roles, vault-immutability sequence, DART sequence.

### 0.1 2026 answer-shaping changes specific to this set
| Change | Consequence |
|---|---|
| **Microsoft Entra Permissions Management retired 1 Oct 2025** | any CIEM question now resolves to **Defender for Cloud CIEM in the Defender CSPM plan** (or partner PCCE). Old answer is dead. |
| **Managed HSM is now FIPS 140-3 Level 3** (was 140-2 L3) | wording in old items ("FIPS 140-2 Level 3") is dated; the service is still the right answer. |
| **Intel SGX enclaves end of support 31 Oct 2027** | VBS enclaves are the successor (Azure SQL VBS = no attestation; SGX = Microsoft Azure Attestation mandatory). |
| **Log Analytics agent (MMA) retired 31 Aug 2024; Update Management solution retired** | "Automation account + Log Analytics agent" for patching is a dead answer → **Azure Update Manager + Azure Monitor Agent / Azure Connected Machine agent**. |
| **Guest Configuration renamed Azure Machine Configuration** | same capability, new name; still the way Azure Policy evaluates *inside* machines. |
| **Hotpatch is now also available for Azure Arc-enabled Windows Server 2025** | "hotpatch only for Azure Edition VMs" is no longer the whole story. |
| **Defender for Storage on-demand malware scanning GA (Oct 2026)** | malware scanning has two modes: on-upload (real-time) and on-demand (baseline/IR). |
| **Defender for Servers no longer auto-onboards Windows workstations (Nov 2026)** | AVD/workstation onboarding via Defender for Endpoint + workstation licence. |
| **Azure Virtual Network Manager cross-tenant support** | one network manager can govern VNets in another tenant (two-way connection + guest account with Network Contributor). |

---

## 1. AZURE LIGHTHOUSE, MULTI-TENANT AND MULTI-WORKSPACE SENTINEL

### 1.1 Logic
**Azure Lighthouse** = delegated resource management: a *managing tenant* gets scoped RBAC on subscriptions/resource groups in a *managed tenant* **without** switching directory and **without maintaining B2B guest users** in the customer tenant for Azure resource operations. It is an **Azure resource** mechanism, not an identity mechanism — it does not federate users, it projects the managing tenant's principals into the managed subscription's RBAC.

**Sentinel workspaces are region-bound and tenant-bound**: a workspace ingests Microsoft Entra ID / Microsoft 365 data **only for its own tenant**. Therefore the number of workspaces for N tenants = **N** (one per tenant), and cross-tenant viewing is a *query/incident* problem solved by Lighthouse + the multi-workspace view, not by merging workspaces.

### 1.2 Patterns
| Requirement | Answer | Mechanism |
|---|---|---|
| Tenant1 users manage resources in Sub2/Sub3 without switching subscription or signing in to another tenant | **Azure Lighthouse** (delegation) | one sign-in, projected RBAC |
| Centralised cross-tenant subscription management **without maintaining guest accounts** | **Azure Lighthouse** | no B2B guests needed for ARM operations |
| Multiple-workspace view of Sentinel2 and Sentinel3 (central incident management) | **Sentinel multi-workspace view → Incidents** | workspaces stay separate (data residency), incidents aggregate |
| Monitor Entra ID + M365 events for 3 tenants (Sub2/3/4) | **3 Sentinel workspaces**, **Azure Lighthouse** for access | one workspace per tenant; data cannot cross tenants |
| Data residency for US and France subsidiaries + central SOC | **workspace per region + per tenant**, **Lighthouse** for subscription onboarding | region-bound workspaces satisfy residency; tenant boundary cannot be merged |
| Cross-tenant SOC for Defender XDR + Sentinel | **Defender multitenant management** — B2B for Sentinel data, **GDAP** for Defender data only | Sentinel does **not** support GDAP; use Lighthouse + B2B for cross-workspace queries |

### 1.3 Traps
- **Lighthouse ≠ B2B**: Lighthouse projects *RBAC*; B2B creates *guest users*. Stems that say "without guest accounts" → Lighthouse (or GDAP for Defender-only), not B2B.
- **GDAP does not cover Microsoft Sentinel data** (Defender-only). If Sentinel is in scope, the answer is Lighthouse + B2B.
- Cross-workspace queries (`workspace()` operator, cross-workspace analytics rules) need **Lighthouse**; the multi-workspace *view* alone is a UI aggregation of incidents.
- A "minimum number of Sentinel workspaces" question is really "how many tenants × regions are in scope". 3 tenants → 3 workspaces; 2 regions × 1 tenant → 2.

### 1.4 Verification
✅ Lighthouse = cross-tenant ARM delegation, no directory switch; ✅ Sentinel workspace is tenant+region bound; ✅ multi-workspace view = Incidents; ✅ Sentinel does not support GDAP, requires Lighthouse + B2B for cross-tenant SIEM; ✅ Defender MTO supports B2B or GDAP (Defender data only).

---

## 2. LANDING ZONES, CAF ARCHETYPES AND IaC

### 2.1 Logic
The **Azure landing zone accelerator** is the deployable, opinionated implementation of the CAF landing-zone reference architecture (management groups, policies, hub network, identity, logging). "Which resource belongs to which landing zone" is a *shared vs workload* decision:

- **Platform landing zone** = shared, central-team operated: hub network, **Azure Firewall**, **VPN/ExpressRoute gateways**, **DNS**, identity, management/monitoring, security tooling.
- **Application landing zone** = per-app subscription(s): the app's own **Key Vault**, web apps, databases, workload VNets, its policy assignments and RBAC.
- **Management-group archetypes** (CAF): under *Platform* → Identity, Management, Connectivity, Security; under *Landing zones* → **Corp** (connected to on-prem/hybrid) and **Online** (internet-only); plus Sandbox and Decommissioned.
  - On-prem datacenters + migration to Azure + hybrid connectivity = **Corp**.
  - Fully internet-facing, no corporate network dependency = **Online**.

### 2.2 Patterns
| Requirement | Answer | Why |
|---|---|---|
| Deploy NSGs, Firewall, Key Vault, Bastion with least effort and CAF best practice | **Azure landing zone accelerator** | it *is* the reference implementation; hand-building 4 services is not |
| Which resource to deploy to the *application* landing zone | **Azure Key Vault** | app-specific secret store; Firewall/gateways/shared DNS are platform |
| Each app needs isolated Key Vault, VNet, subscription, policy, NSGs, RBAC, deployed by IaC | environment type = **landing zone**; module = **Bicep or Terraform** | isolation unit = subscription per app |
| Three on-prem datacenters migrating to one Azure region; which archetype-aligned MG under *Landing zones* | **Corp** (hybrid-connected) | corporate connectivity requirement, not "hybrid connectivity requirements" (see §16 ❌) |
| Govern all resources in all environments with Azure Policy + on-prem enforcement | **Azure Arc** + **Azure Machine Configuration (guest configuration)** | Arc brings servers under ARM; Machine Configuration evaluates inside the OS |

### 2.3 Traps
- **Platform vs application**: the single most common inversion. Rule of thumb — *"would two different apps share it?"* → platform.
- Archetypes are **Corp / Online**, not "hybrid connectivity". "Hybrid connectivity" is a *platform* design area.
- The accelerator is not a "Blueprint" (Azure Blueprints is retired/being retired) — do not pick Blueprints.
- A landing zone is not a resource; it is a **subscription (or set) + governance + network** pattern.

### 2.4 Verification
✅ landing zone accelerator = CAF reference implementation; ✅ Key Vault = application LZ, Firewall/gateway/DNS = platform; ✅ Corp/Online archetypes; ✅ Arc + Machine Configuration for on-prem policy; ⚠️ "hybrid connectivity requirements" as an archetype is wrong (see §16).

---

## 3. AZURE POLICY — EFFECT SEMANTICS AND SCOPE (WHAT THE EARLIER FILES DID NOT COVER)

### 3.1 Logic
Each policy definition has exactly one `effect`. The effect decides three different things: (a) what happens at **create/update**, (b) what happens during **compliance evaluation of existing resources**, (c) whether anything is **changed**.

| Effect | New/updated resource | Existing resource | Modifies anything? |
|---|---|---|---|
| `audit` | allowed, logged as non-compliant | marked non-compliant | **no** |
| `auditIfNotExists` | allowed, logged | non-compliant if child/extension missing | no |
| `deny` | **blocked (403)** | marked non-compliant | **no** |
| `append` | adds fields to the request | non-compliant | yes (request only) |
| `modify` | rewrites properties at request time | non-compliant → remediation task | yes (with remediation) |
| `deployIfNotExists` | deploys related resource | non-compliant → remediation task | yes (with remediation) |
| `manual` | attestation-driven | non-compliant unless attested | no |

### 3.2 Patterns
| Requirement | Effect / scope |
|---|---|
| "Evaluate compliance **without modifying** any resources" | **`audit`** if the intent is detect-only; **`deny`** only if the intent is "prevent creation of new non-compliant resources but leave existing untouched". Read the stem: *evaluate* → audit; *prevent* → deny. (See §16 ❌ — the source keyed `deny`.) |
| Enforce ISO 27001 / ISO 27002:2022 / NIST 800-53 for new resources, auto-detect non-compliance | **assign the built-in initiative** at the subscription (or MG) scope |
| Automatically remediate non-compliant resources | `modify`/`deployIfNotExists` + managed identity + `roleDefinitionIds` + remediation task |
| Add missing tags automatically | `modify`, property `roleDefinitionIds` (identity needs Tag Contributor) |
| 50 subscriptions, minimise effort to change which policy definitions are monitored | assign the **initiative once at the management group**; edit the **policy set definition** once (not 50 assignments) |
| Enforce standards for on-prem servers too | Azure Arc + Machine Configuration policies (they run through the same assignment) |

### 3.3 Traps
- `deny` **does** mark existing resources non-compliant (it just cannot block them retroactively) — so both `audit` and `deny` "do not modify". The discriminator is the verb in the stem: *evaluate/identify* → audit; *prevent/enforce* → deny.
- Layered assignments are **cumulative most-restrictive**; a deny at subscription cannot be overridden by an audit at resource group.
- Exclusions/exemptions live on the **assignment**, never on the definition.
- `modify`/`deployIfNotExists` do nothing to existing resources until you run a **remediation task**.
- Management group scope is the *only* way to get "one place to change the monitored definitions" for many subscriptions.

### 3.4 Verification
✅ effect table (compliance-states docs); ✅ deny returns 403 for new/updated and marks existing non-compliant; ✅ modify requires `roleDefinitionIds`; ✅ MG-scope assignment = one place; ⚠️/❌ the "Deny for evaluate without modifying" item (see §16).

---

## 4. AZURE ARC, MACHINE CONFIGURATION, UPDATE MANAGER, HOTPATCH, ESU

### 4.1 Logic
Azure Arc projects non-Azure machines into ARM as `Microsoft.HybridCompute/machines`. Once projected, everything that works on Azure VMs by ARM resource works on them: Azure Policy (including Machine Configuration), Update Manager, Change Tracking, Defender for Cloud, Azure Monitor Agent.

**Agent chain to memorise:**
- **Azure Connected Machine agent** = Arc onboarding (one agent per server).
- **Azure Monitor Agent (AMA)** = telemetry/logs; configured by **Data Collection Rules (DCR)**.
- **Machine Configuration extension** = in-guest policy evaluation (`GuestConfiguration`).
- **Update Manager extension / periodic assessment** = patching.

### 4.2 Patterns
| Requirement | Answer | Mechanism |
|---|---|---|
| Manage OS updates for on-prem Windows/RHEL + Azure VMs | **Azure Update Manager**; on-prem = **Azure Connected Machine agent** | one pane, maintenance configurations, periodic assessment |
| Reduce reboot downtime on Azure Windows Server Datacenter: Azure Edition VMs | **Hotpatch** | patches in-memory; reboot typically every 3rd month; enabled via Update Manager |
| On-prem servers must keep receiving security fixes after end of support | **ESU delivered through Azure Arc** | ESU is licensed/attached via Arc |
| On-demand inventory + deployment of updates | Update Manager **on-demand assessment / one-time update** | vs periodic assessment |
| Enforce Azure Policy + change tracking + patch management on-prem from Azure | **Azure Arc + Machine Configuration** (+ Update Manager + Change Tracking) | hybrid requirements triad in case studies |
| Perimeter servers with **no internet** must send logs to Sentinel | **Azure Monitor Agent + Log Analytics gateway** (or proxy/private link) + **RBAC** to separate security vs operations logs | multi-homing DCR to two workspaces; resource-context RBAC as alternative |
| Minimise Entra identities for 1,000 Arc servers + 1,000 VMs | **user-assigned managed identity** shared (one per fleet/region) — not one system-assigned identity per machine | see §16 ❌ (source answer is inverted) |
| Reduce ingestion volume | **DCR** (XPath / event filtering at the agent) | filter at source, not in the query |
| Collect Security events from Hyper-V VMs with Sentinel, only specific events | **Windows Security Events via AMA connector + DCR** + **Arc agent on the hosts** | on-prem needs Arc before AMA-based connectors work |

### 4.3 Traps
- **Azure Automation + Log Analytics agent** for patching = **retired** (Update Management). The modern answer is always Update Manager.
- **Hotpatch** is not a general Windows Server feature: supported SKUs are Windows Server 2022/2025 **Datacenter: Azure Edition** on Azure, and **Windows Server 2025** via Arc; it does not cover .NET/non-security/driver updates.
- AMA needs a **DCR**; creating a DCR is not the same as enabling the Defender ingestion benefit (see §6).
- On-prem machines are **not** in scope for Azure Policy until Arc-enabled; Machine Configuration is the "inside the OS" part.
- "Minimise identities" → **user-assigned** managed identity (shared), never one system-assigned per machine.

### 4.4 Verification
✅ Update Manager + Connected Machine agent; ✅ hotpatch scope (Azure Edition, Arc WS2025); ✅ ESU via Arc; ✅ AMA + Log Analytics gateway + DCR + RBAC separation; ✅ Machine Configuration = guest configuration; ✅ user-assigned MI minimises identities.

---

## 5. DEFENDER FOR CLOUD — PLAN COVERAGE, CIEM, STANDARDS, STORAGE

### 5.1 Logic
Defender for Cloud plans are enabled **per environment type**: an **Azure subscription**, an **AWS account connector**, a **GCP project connector**. There is no "on-premises subscription" — on-prem machines are covered *through* an Azure subscription once they are Arc-enabled. Regulatory standards are Azure Policy initiatives assigned at those same scopes.

**CIEM ownership (2026):** the native capability lives in **Defender CSPM** (`CIEM recommendations`), evaluating Azure, AWS and GCP identities. Microsoft Entra Permissions Management is retired.

### 5.2 Patterns
| Requirement | Answer | Notes |
|---|---|---|
| Assess security posture of **every workload** in the landing zone | enable the **Defender plans for all resource types** in the subscription(s) | posture per resource type requires its plan; Foundational CSPM alone is not enough |
| Which environments can Defender for Cloud plans/standards apply to | **Azure subscriptions, AWS accounts, GCP projects** | on-prem is covered through the subscription (Arc) |
| Identify privileged role assignments + related risks in every subscription, min effort | **CIEM recommendations in Defender CSPM** | replaces Permissions Management |
| Review NIST 800-53 / ISO 27001 compliance | **assign the built-in initiative** (Azure Policy) at subscription scope **or** turn on the standard in Defender for Cloud | same object; adding non-default standards needs ≥1 paid plan |
| Confirm Defender for Servers is installed on every Windows VM (ASB v3 report) | control = **Endpoint Security** (now under MCSB naming) | benchmark renamed to MCSB |
| Increase "Restrict unauthorized network access" score | **NSGs** (plus private link/firewall per recommendations) | control → recommendation mapping |
| Increase "Enable endpoint protection" score | **Defender for Servers** (deploys MDE) | |
| Find which VMs are **internet-facing** | **Defender for Cloud** (inventory/exposure) | |
| Find which VMs **support JIT** | **Defender for Cloud** | JIT prerequisites are evaluated as a recommendation |
| Suspicious alerts → workflow automation → evaluate/remediate | **Azure Logic Apps** (workflow automation) | triggers: alert / recommendation / regulatory assessment |
| Detect threats in files **after upload** to blob | **Defender for Storage — malware scanning (on-upload)** | on-demand scanning for baseline/IR |
| AWS without Azure Arc: which services still work | **Defender for Containers, Entra Conditional Access, PIM** | Defender for Servers on AWS EC2 needs Arc; Azure Policy for AWS needs Arc |
| Enforce MCSB on deployed apps | **Azure Policy** | |

### 5.3 Traps
- "Defender for Cloud standard" is not a thing you apply to *on-premises* directly — always through a subscription/connector.
- CIEM = **Defender CSPM plan** (paid). Foundational CSPM has no CIEM.
- "Defender for Servers on AWS" without Arc → not supported for agent-based; agentless scanning is available via the AWS connector in Defender CSPM.
- Defender for Storage malware scanning is a **new-plan** feature (hash reputation exists in classic; full content scanning does not).
- The 500 MB ingestion benefit is **per subscription pool**, calculated daily, applied at the **workspace** level (see §6).

### 5.4 Verification
✅ plans per subscription/AWS account/GCP project; ✅ CIEM in Defender CSPM (Permissions Management retired 1 Oct 2025); ✅ standards = initiatives; ✅ control→recommendation mapping; ✅ Logic Apps workflow automation; ✅ Defender for Storage on-upload malware scanning; ✅ AWS-without-Arc service list.

---

## 6. DEFENDER FOR SERVERS — PREMIUM FEATURES AND THE 500 MB BENEFIT

### 6.1 Logic
P1 = Defender for Endpoint P2 for servers + agent-based vulnerability assessment. P2 adds **agentless scanning, premium Defender Vulnerability Management, file integrity monitoring, JIT, OS baseline/update assessment, regulatory compliance, 500 MB/day ingestion**. Questions about *hardware/firmware*, *certificates*, *baseline assessment*, *vulnerable app blocking* are all **premium MDVM → P2**.

The **500 MB/day** benefit: enabled on the **Log Analytics workspace**; allowance = machines × 500 MB; applies only to **eligible security tables** (SecurityEvent, SecurityAlert, SecurityBaseline, WindowsFirewall, ProtectionStatus, Update, UpdateSummary, MDCFileIntegrityMonitoringEvents, WindowsEvent…); only data collected via **AMA / MDE sensor / agentless FIM**; for SecurityEvent specifically, only the **`Microsoft-SecurityEvent` stream → `SecurityEvent` table** qualifies.

### 6.2 Patterns
| Requirement | Answer | Why |
|---|---|---|
| Identify servers with outdated **hardware drivers or firmware** (Arc + Defender for Servers P1) | **upgrade to Defender for Servers Plan 2** | hardware/firmware assessment is a premium MDVM capability |
| 10 domain controllers generating ~350 MB/day each into Sentinel; minimise ingestion cost; all Security events | **Defender for Servers Plan 2** (500 MB/node/day) | 10 × 500 MB = 5 GB/day allowance > 3.5 GB/day generated |
| Consistent protection across Azure + AWS VMs, minimum agents | **Microsoft Defender for Endpoint agent** | one agent; MDE is the shared sensor |
| Agentless scanning / FIM / JIT | **P2** | P1 lacks them |
| OS baseline (MCSB) assessment | **P2** + Machine Configuration extension | |

### 6.3 Traps
- 500 MB is **pooled per subscription**, not enforced per machine; a single noisy machine can consume the pool.
- The benefit requires P2 enabled **on the workspace**, and the data must flow through the supported collection path. A custom DCR created by the Sentinel "Windows Security Events via AMA" connector is commonly **billed normally** unless the workspace-level Defender data-collection setting is enabled — a real-world caveat worth remembering.
- Plan 1 cannot do hardware/firmware, certificates, baselines or JIT.
- Windows workstations/AVD hosts are **no longer auto-onboarded** by Defender for Servers (Nov 2026 change).

### 6.4 Verification
✅ P1/P2 split; ✅ premium MDVM = hardware/firmware, certificates, baselines, block vulnerable apps; ✅ 500 MB mechanics and eligible tables; ✅ MDE agent as single cross-cloud agent; ⚠️ custom Sentinel DCR vs Defender collection for the benefit.

---

## 7. GLOBAL SECURE ACCESS — COMPLIANT NETWORK, PRIVATE ACCESS TO PRIVATE ENDPOINTS, LIMITS

### 7.1 Logic
**Compliant network check** is a Conditional Access *network* condition that is satisfied only when the sign-in/traffic traverses Global Secure Access for **your tenant** — via the GSA client **or** an assigned **remote network**. It is tenant-specific (a fabrikam user can never satisfy contoso's compliant network) and it replaces IP allow-lists.

Consequences that the exam tests:
- Office with a **remote network** → always satisfies the network check, regardless of device state.
- Office with **only the GSA client** → satisfies it only while the client is running on that device; a non-compliant device is blocked by the device condition, not the network condition.
- It protects **Microsoft apps, third-party SaaS apps that use Entra SSO, and private resources published through Private Access**.
- Licensing: compliant network check sits with the **Microsoft traffic profile** (Entra P1/P2 column) in the GSA licensing table — check the stem's licensing.

**Private Access to a private-endpoint resource** (e.g., storage account behind Private Link in a partner subscription): publish a **Global Secure Access application** (application segment = FQDN:port, e.g. `storage1.blob.core.windows.net:443`) served by a **connector group whose connectors have network reachability to the private endpoint**. No VPN, per-app Conditional Access, no exposure of other resources.

### 7.2 Patterns
| Requirement | Answer |
|---|---|
| Office1 remote network + Office2 GSA client + CA compliant network + device compliance | Office1 satisfies the network check always; Office2 only with the client running; non-compliant devices blocked by the device condition |
| Which scenarios does compliant network check support | **third-party SaaS app via Entra SSO** and **on-prem app published with Private Access** (plus Microsoft apps) |
| Users must access a partner's storage account behind Private Link, compliant device required, no other resources exposed | **Microsoft Entra Private Access** + a **Global Secure Access application** (segment = storage FQDN:443) + connector with line of sight to the private endpoint |
| Publish a set of internal web apps through Private Access, minimal objects | **one Global Secure Access application with a connector group and a single endpoint/FQDN** |
| Ensure all devices reach a SaaS app through the GSA client | **traffic forwarding profile** (Internet Access) + CA |
| Inspect all outbound HTTP/HTTPS from 500 Intune-managed devices | **install/onboard the GSA client** + Internet Access profile |
| App1 reached over VPN today, App2 is third-party SaaS | **Private Access for App1**, **Internet Access for App2** |
| Non-standard port (e.g., TCP 8433) traffic | **not acquired** — Internet Access acquires TCP 80/443; WCF and CA do not apply to other ports |

### 7.3 Traps
- Compliant network check ≠ named location. It cannot be satisfied by an IP range you own.
- Without a remote network, a device that disables the GSA client fails the check.
- Private Access needs a connector **inside a network that can reach the target**; a private endpoint in another tenant's VNet needs a connector deployed in (or peered to) that VNet.
- Internet Access is a **SWG for HTTP/HTTPS ports** — do not expect it to filter arbitrary TCP ports.
- The GSA **Microsoft traffic profile** and **Internet access profile** are separate; "third-party SaaS" belongs to Internet Access.

### 7.4 Verification
✅ compliant network semantics, tenant-specificity, remote network vs client; ✅ supports third-party SaaS (Entra SSO) and Private Access apps; ✅ Private Access + GSA application + connector for private endpoints; ✅ port 80/443 acquisition limitation; ✅ traffic forwarding profile = enforcement path.

---

## 8. NETWORK — VNET MANAGER, AKS INGRESS/API, FRONT DOOR WAF, FIREWALL TI

### 8.1 Logic
**Azure Virtual Network Manager security admin rules** are evaluated **before** NSGs and can be *Deny*, *Allow* (passes to NSG) or *Always Allow* (stops evaluation, bypasses NSG). Priority 1–4096, lower wins; **one security admin configuration per region**; rules are applied to **network groups**. Cross-tenant support exists: two-way connection + guest account with **Network Contributor** in the target tenant; cross-tenant VNets can only be added to network groups **manually**.

**AKS ingress**: Application Gateway (AGIC / Application Gateway for Containers) gives L7 + WAF inside the VNet; Front Door gives global L7 + WAF at the edge.
**AKS API server**: public endpoint can be restricted with **authorized IP ranges**.

### 8.2 Patterns
| Requirement | Answer | Why |
|---|---|---|
| Block SSH everywhere except VNet20, block FTP everywhere, 2 tenants, min components | **1 network manager (cross-tenant) + 2 network groups (All, VNet20) + 1 security admin configuration + 2 rule collections** (deny SSH+FTP for All; *Always Allow* SSH for VNet20 at higher priority) | Deny beats NSG; Always Allow stops NSG evaluation |
| Same, but NSG-level enforcement also demanded | add **2 NSGs** (one per subscription's VNet20) | NSG is per-subnet/NIC; two subscriptions → two NSGs |
| Protect AKS-hosted web services with L7 + WAF | **Azure Application Gateway** (ingress controller) | in-VNet L7 + WAF; Front Door is the global alternative |
| Restrict AKS API server to on-prem public IPs | **AKS API server authorized IP ranges** | allow-list on the public control-plane endpoint |
| Global entry for App Service in 4 regions, OWASP CRS, survive regional outage, min resources | **Azure Front Door + WAF** | one global profile, multi-origin |
| Block malicious bots + rate-limit at Front Door, min effort | **managed rule set (Bot Manager)** for bots + **custom rule** for rate limiting | Bot Manager is Microsoft-maintained; rate limit is a custom rule |
| Centralised WAF for 5 App Service instances across 3 regions, no code change, min cost | **Azure Front Door (WAF)** | |
| Block outbound traffic to known-malicious destinations from a VMSS | **Azure Firewall** with **threat-intelligence filtering in alert-and-deny** | inbound = WAF, outbound = Firewall |
| WAF logs to Sentinel | **data connector** | |
| VMs reviewed by Defender for Cloud | **Defender for Servers** (MDE agent) | |

### 8.3 Traps
- Security admin rules **cannot** "allow" in the sense of permitting traffic an NSG denies — `Allow` passes to the NSG; only **`Always Allow`** bypasses it. That is exactly why the VNet20 exception needs *Always Allow*.
- Security admin rules do **not** apply to some subnets (Bastion, GatewaySubnet, AzureFirewallSubnet, Route Server, VPN/ER gateways) and to private endpoints in managed VNets.
- Cross-tenant VNet Manager requires **both** sides to create the connection; a guest account with Network Contributor is still needed (contradicts "no guest accounts" requirements — that requirement points to Lighthouse, not VNet Manager).
- `Application Gateway` vs `Front Door`: regional+VNet vs global+edge. `Application Gateway for Containers` is the newer AKS option; AGIC is legacy.
- Front Door WAF: **rate limiting = custom rule**; **bot protection = managed rule set (Bot Manager)**.

### 8.4 Verification
✅ security admin rules precedence and action semantics; ✅ cross-tenant VNet Manager support + guest/Network Contributor prerequisite + manual group membership; ✅ AKS API authorized IP ranges; ✅ Application Gateway as AKS ingress with WAF; ✅ Front Door WAF rate limit (custom) + Bot Manager (managed); ✅ Azure Firewall TI alert-and-deny; ✅ WAF logs via data connector.

---

## 9. KEYS, SECRETS, MANAGED IDENTITY, ENCLAVES

### 9.1 Logic
Three decisions repeat:
1. **Where does the secret live?** → Key Vault (or Managed HSM for single-tenant/HSM-backed keys).
2. **How does the workload authenticate to the vault?** → **managed identity** (system- or user-assigned), never a secret in code.
3. **Which identity type?** → **user-assigned** when the resource is redeployed/recreated (identity must survive) or when you want to minimise identity count; **system-assigned** for single-resource, single-purpose scenarios.

**IMDS** (`169.254.169.254`) is the endpoint the VM uses to obtain a token for its managed identity — it is the *endpoint*, not the identity type.

**Managed HSM**: single-tenant, FIPS 140-3 Level 3, **its own local RBAC for the data plane** (Azure RBAC covers only the control plane), purge protection, security domain for DR.

### 9.2 Patterns
| Requirement | Answer |
|---|---|
| App Service needs a username/password for an external service; password stored securely; app authenticates to the store | **Azure Key Vault** + **managed identity** |
| VMs redeployed regularly, must read secrets from Vault1, minimise principals and on-disk secrets, min effort | endpoint = **IMDS**, identity = **user-assigned managed identity** (one identity shared by the VMs, survives redeployment) |
| 20 App Service web apps each with unique cert+key; single tenancy; FIPS 140-3 L3; least privilege; min cost/effort | **Azure Key Vault Managed HSM**; **one vault, local RBAC roles** |
| PII in ADLS Gen2 must be encrypted with rotating keys in a central repository | **Azure Key Vault** (CMK + rotation policy) + **service-side encryption** |
| App connects to Cosmos DB; Zero Trust | **managed identity** is the Zero Trust answer; **Key Vault** only if a credential must exist |
| SQL DB: DBAs must not read data, pattern matching must work server-side, attestation, hardware-based encryption | **Azure SQL Database + Always Encrypted with secure enclaves (Intel SGX, DC-series) + Microsoft Azure Attestation** |

### 9.3 Traps
- Managed HSM does **not** use Azure RBAC for key operations — it has **local RBAC** (`Managed HSM Crypto User`, `Crypto Service Encryption User`, etc.). Saying "Azure RBAC" for a Managed HSM data plane is wrong (control plane only).
- FIPS wording: Managed HSM and Key Vault Premium are now **FIPS 140-3 Level 3**; Key Vault Standard is FIPS 140-2 Level 1.
- **Intel SGX enclaves end of support 31 Oct 2027**; VBS enclaves are the successor and in Azure SQL they do **not** support attestation. If a stem requires *attestation*, SGX + Azure Attestation is still the only answer today, but flag the date.
- Always Encrypted with enclaves is what enables **pattern matching / range queries / LIKE** on encrypted columns; plain Always Encrypted (deterministic/randomized) does not.
- A secret in Key Vault referenced by App Service still needs an identity with `get` on the secret — Key Vault access via managed identity, not access policy keys.

### 9.4 Verification
✅ Key Vault + managed identity; ✅ IMDS is the endpoint; ✅ user-assigned MI for redeployed VMs; ✅ Managed HSM single-tenant FIPS 140-3 L3 + **local RBAC**; ✅ service-side encryption with Key Vault CMK; ✅ Always Encrypted enclaves + Azure Attestation (SGX, EOS 2027); ⚠️ "Azure RBAC" wording for Managed HSM.

---

## 10. PURVIEW — EDM, INSIDER RISK, LABEL SCOPES, DSPM FOR AI

### 10.1 Logic
Pick the Purview solution by the *question being answered*:
- "Does this document contain data **from our database**?" → **EDM-based custom SIT** (exact data match, low false positives).
- "Is this user behaving abnormally?" → **Insider Risk Management**.
- "Stop it leaving" → **DLP**.
- "Where is it?" → **Content Explorer / Data Map**.
- "Can we prove/attest?" → **Compliance Manager**.
- "Fulfil a data-subject request?" → **Priva Subject Rights Requests**.
- "Monitor AI prompts/responses?" → **DSPM for AI** (requires device onboarding for endpoint DLP inspection).

**Label policy scopes** are fixed: *Files & emails* (SharePoint, OneDrive, Exchange) vs *Groups & sites* (Teams, M365 groups, SharePoint sites).

### 10.2 Patterns
| Requirement | Answer |
|---|---|
| Identify Office documents containing customer addresses/phones **originating from DB1**, minimise false positives | **custom SIT based on exact data match (EDM)** |
| Alert when a user downloads an above-average number of files with DB1 data | **Microsoft Purview Insider Risk Management** |
| Prevent PHI shared outside the company (Teams/Exchange/SP/OneDrive) | **DLP policies** |
| Automatically label sensitive data in SharePoint/Exchange vs Teams | SPO/EXO → **Files and emails**; Teams → **Groups and sites** |
| Stop users uploading documents from OneDrive to external websites | **Purview DLP** (endpoint DLP; devices onboarded) |
| Add a watermark to email attachments with sensitive data | **Microsoft Purview Information Protection** (sensitivity label with watermark) |
| Monitor third-party generative AI apps with DSPM for AI — first step | **onboard endpoint devices to Microsoft Purview** |
| Streamline creation/processing of subject rights requests, min dev effort | **Microsoft Graph API** (creation) + **Power Automate** (processing) |
| Apply compliance policies to M365 groups by Exchange custom attribute, min policies | **adaptive scopes** |
| Identify documents with sensitive info in Teams/SPO/EXO | **Data classification → Content Explorer** |

### 10.3 Traps
- **EDM** needs a hashed data table + schema; it is the answer for "match exact values from our database", not a regex SIT or trainable classifier.
- Insider Risk Management **detects**; it does not block. Blocking = DLP.
- DSPM for AI needs **endpoint onboarding** before endpoint DLP can inspect browser prompts; Edge/network DLP are separate levers.
- Label policy scope "Groups and sites" is what covers **Teams**; "Files and emails" does not.
- Priva SRR is not Compliance Manager and not Insider Risk.

### 10.4 Verification
✅ EDM for DB-derived exact matching; ✅ insider risk for behavioural thresholds; ✅ label policy scopes; ✅ DLP for exfiltration; ✅ watermark = Information Protection label; ✅ DSPM for AI endpoint onboarding; ✅ Graph + Power Automate for SRR; ✅ adaptive scopes; ✅ Content Explorer.

---

## 11. EMAIL SECURITY AND CUT-OVER

### 11.1 Logic
Inbound mail path is controlled by **DNS**: MX (where mail is delivered) + SPF/DKIM/DMARC (who may send as you). Replacing a third-party hygiene service with Defender for Office 365 is a **DNS change** (MX → Exchange Online protection), plus connector configuration if you keep a gateway.

**Impersonation of internal senders** is blocked by **anti-phishing policies** in Defender for Office 365 (anti-impersonation: user/domain/trusted senders + mailbox intelligence).

### 11.2 Patterns
| Requirement | Answer |
|---|---|
| Replace third-party inbound mail scanning with Defender for Office 365 | **change DNS records** (MX) |
| Prevent malicious actors impersonating internal senders' addresses | **Defender for Office 365 → anti-phishing policy** |
| Determine which users are vulnerable to phishing | **Attack simulation training** |

### 11.3 Traps
- Defender for Office 365 does not "take over" inbound mail without MX; connectors alone do not redirect mail.
- Anti-phishing ≠ anti-spam ≠ Safe Links/Attachments: impersonation protection lives in the **anti-phishing** policy.
- Attack simulation training is *training/benchmarking*, not a block.

### 11.4 Verification
✅ MX change for cut-over; ✅ anti-phishing impersonation protection; ✅ attack simulation training.

---

## 12. IDENTITY GOVERNANCE — DELEGATION ROLES AND RECURRING VALIDATION

### 12.1 Logic
Entitlement management has a **catalogue-scoped role ladder**: *catalogue owner* (manage resources + packages) → *access package manager* (create/edit packages + policies) → **access package assignment manager** (add/remove assignments only, cannot create or edit packages). To let team leaders only assign/remove, you give the narrowest role: **Access Package Assignment Manager**.

To make an access package **not appear** in a user's My Access portal, the package is set to **hidden**.

### 12.2 Patterns
| Requirement | Answer |
|---|---|
| Team leaders add/remove access package assignments for their department, packages hidden from users, least privilege | **Access Package Assignment Manager** (+ hide the package) |
| Privileged role assignments periodically validated; PIM used; least privilege role for the operator | **Access reviews** + role **Privileged Role Administrator** |
| Users request access with justification, quarterly manager re-certification | access package + access review (see Pattern 2 §3) |
| Non-admins create access packages | **catalog** + catalog owner/creator delegation |

### 12.3 Traps
- **Access package manager** can create/edit packages — too much for the "assignments only" requirement.
- **Catalog owner** can add resources — even more.
- "Packages must not appear in My Access" is the **hidden** setting, not a role.
- Access reviews **validate**; PIM **enforces** just-in-time. Stems that say "PIM is used to automate and enforce this validation" combine both: PIM for activation, access reviews for periodic attestation.

### 12.4 Verification
✅ entitlement-management role matrix (assignment manager = assign/remove only); ✅ hidden access package; ✅ Privileged Role Administrator + access reviews.

---

## 13. DEVSECOPS / CI-CD EXTRAS

### 13.1 Logic
CAF Secure methodology stage mapping (the vocabulary the exam uses): **Secure code → Secure build → Secure deployment → Secure operations**. Tool-to-stage mapping follows what the tool can *see*.

| Requirement | Answer | Stage / note |
|---|---|---|
| All PRs enforced before deploy | **branch policies / protected branches** in Azure Repos | Secure code |
| Production deployments must be approved | **environments** (approvals/checks) in Azure Pipelines | Secure deployment |
| Scan code for vulnerabilities + clear-text secrets **at push** | **GitHub Advanced Security** (code scanning + secret scanning + push protection) | Secure code |
| Reduce supply-chain risk (third-party/open-source components) | **Dependabot alerts** | Secure code |
| Secure code stage | **supply chain / dependency management** | CAF vocabulary |
| Secure operations stage | **app access controls** | CAF vocabulary |
| Threat modeling in SDL / ALM | **Microsoft Threat Modeling Tool**, **STRIDE**, **data flow diagram** | Plan/develop |
| Actionable intelligence | **Operate** | monitoring/feedback |
| DAST | **Build and test** | |
| Secure deployment credentials, CAF-aligned | **workload identity federation + managed identity** (Key Vault only if a secret truly must exist) | ⚠️ see §16 |
| Ensure deployed apps stay compliant with MCSB | **Azure Policy** | |

### 13.2 Traps
- "Protected branches" (GitHub/Git) and "branch policies" (Azure Repos) are the same control in different products.
- Approvals for production are **Environments**, not branch policies.
- Secret scanning at push = **push protection**; it is part of GHAS.
- Key Vault is not a deployment-credential mechanism; **federated credentials** are.

### 13.3 Verification
✅ branch policies/protected branches; ✅ environments for approvals; ✅ GHAS push protection; ✅ Dependabot; ✅ CAF stage vocabulary; ✅ STRIDE/DFD; ⚠️ Key Vault for deployment credentials is the weaker answer.

---

## 14. BACKUP, RANSOMWARE AND INCIDENT RESPONSE EXTRAS

### 14.1 Logic
Two orthogonal protections on a Recovery Services vault:
- **Vault immutability** = the *vault's* data cannot be altered/deleted (WORM on the backup data).
- **Locking** the immutability = the immutability setting itself cannot be turned off. Sequence matters: create vault → enable immutability → **lock** it.
- **MUA/Resource Guard** = a second human/tenant must authorise critical operations (disable soft delete, remove MUA, disable immutability, modify policy, get security PIN).

### 14.2 Patterns
| Requirement | Answer |
|---|---|
| Prevent deletion of backups and vault; prevent privilege escalation; prevent retention changes | **create RSV → enable vault immutability → lock immutability** (plus MUA for the control-plane operations) |
| Compromised admin must not delete MABS/MARS backups | **MUA with Resource Guard** (same region; different subscription/tenant allowed; Backup admin = Reader) |
| MABS protecting vSphere/Hyper-V VMs; mitigate ransomware | **require PIN for critical operations** (MARS/MABS hybrid control) |
| Ransomware mitigation strategy (two controls) | **immutable, offline backups with restricted access + tested restores**; **PIM with JIT + approvals** |
| DART ransomware investigation sequence | assess situation/scope → identify unavailable line-of-business apps → compromise recovery process |
| Azure Backup must restore after ransomware | **security PIN** for critical operations (plus soft delete/MUA) |

### 14.3 Traps
- **Immutability ≠ lock**: enabling immutability still allows an admin to disable it; **locking** prevents that. Exam stems that say "prevent changes to the retention period" require the lock.
- Resource Guard must be in the **same region** as the vault, but may be in **another subscription/tenant** — both halves of the answer are tested.
- PIN is the hybrid (MARS/MABS/DPM) control; MUA is the vault control. They are complementary, not alternatives.
- "Offline" copies (immutable, air-gapped) are the ransomware-specific answer; versioning/recycle bin are not backup.

### 14.4 Verification
✅ vault immutability + lock sequence; ✅ Resource Guard region vs tenant rules; ✅ PIN for MARS/MABS; ✅ immutable offline backups + PIM JIT for ransomware; ✅ DART sequence.

---

## 15. QUICK TRAP TABLE (THIS SET ONLY)

| Stem phrasing | Answer |
|---|---|
| "without switching subscriptions or signing in to another tenant" | Azure Lighthouse |
| "without the overhead of maintaining guest accounts" | Azure Lighthouse (not B2B) |
| "multiple-workspace view" | Sentinel Incidents |
| "minimum number of Sentinel workspaces" | one per tenant (× region) |
| "deploy Firewall + gateways + DNS + Key Vault with least effort, CAF" | landing zone accelerator |
| "which resource in the application landing zone" | Key Vault |
| "which archetype-aligned MG under Landing zones" | Corp / Online |
| "evaluate compliance without modifying resources" | audit (detect) vs deny (prevent) — read the verb |
| "50 subscriptions, change the monitored policy list once" | initiative at management group |
| "manage on-prem patching from Azure" | Update Manager + Connected Machine agent |
| "rebootless Windows Server patches" | Hotpatch (Azure Edition / WS2025 via Arc) |
| "end-of-support server still needs fixes" | ESU via Azure Arc |
| "no internet, send logs to Sentinel" | AMA + Log Analytics gateway + DCR + RBAC |
| "minimise Entra identities for 1,000 machines" | user-assigned managed identity |
| "hardware/firmware assessment" | Defender for Servers **P2** |
| "500 MB/day ingestion" | Defender for Servers P2, workspace-level, eligible tables |
| "AWS EC2 without Arc" | Defender for Containers, Entra CA, PIM |
| "CIEM across Azure/AWS/GCP" | Defender CSPM CIEM (Permissions Management retired) |
| "compliant network check" | GSA client **or** remote network; tenant-specific; SaaS + private apps |
| "partner storage behind Private Link" | Private Access + GSA application + connector |
| "block SSH everywhere but one VNet, two tenants" | VNet Manager + network groups + 2 rule collections (Always Allow exception) |
| "AKS web services L7 protection" | Application Gateway (ingress) + WAF |
| "AKS API server only from on-prem IPs" | authorized IP ranges |
| "bot + rate limit at the edge" | Front Door WAF: Bot Manager managed rule set + custom rate-limit rule |
| "outbound to malicious destinations" | Azure Firewall threat-intelligence filtering (alert and deny) |
| "single tenancy + FIPS L3 + least privilege" | Managed HSM + local RBAC, one vault |
| "VMs redeployed, read secrets" | IMDS + user-assigned managed identity |
| "DBAs must not read; pattern matching; attestation" | Azure SQL + Always Encrypted with enclaves (SGX + Azure Attestation) |
| "match exact values from our database" | EDM custom SIT |
| "above-average downloads of DB-derived files" | Insider Risk Management |
| "watermark attachments" | Information Protection label |
| "first step to monitor AI prompts on devices" | onboard devices to Purview |
| "replace third-party mail scanning" | DNS (MX) change |
| "impersonation of internal senders" | Defender for Office 365 anti-phishing |
| "team leaders assign packages, packages hidden" | Access Package Assignment Manager + hidden |
| "prevent retention changes" | lock vault immutability |
| "DART sequence" | assess/scope → unavailable LOB apps → compromise recovery |

---

## 16. VERIFICATION LOG

### ✅ Confirmed exactly as in the source files
- **Azure Lighthouse** for cross-tenant subscription management without directory switch / guest accounts; **Sentinel multi-workspace view → Incidents**; Sentinel workspace per tenant; **3 workspaces for 3 tenants**.
- **Landing zone accelerator** = CAF reference implementation; **Key Vault** = application landing zone; Firewall/gateways/DNS = platform.
- **Azure Arc + Machine Configuration (guest configuration)** for on-prem policy; **Arc + Update Manager + Change Tracking** for hybrid management.
- **Azure Update Manager** + **Azure Connected Machine agent** for on-prem updates; **hotpatch** for Azure Edition VMs; **ESU via Arc**.
- **AMA + DCR** for event filtering; **Log Analytics gateway** for perimeter servers without internet; **RBAC** to separate SecOps vs IT ops logs.
- **Defender for Servers P2** for hardware/firmware; **500 MB/day** benefit; **MDE agent** as the single cross-cloud agent; **P2** for agentless/FIM/JIT.
- **Defender for Cloud plans** apply to Azure subscriptions, AWS accounts, GCP projects; **standards = Azure Policy initiatives**; **Endpoint Security** control for "Defender for Servers installed on every Windows VM"; **NSGs** for "restrict unauthorized network access"; **Defender for Servers** for "enable endpoint protection".
- **CIEM recommendations in Defender CSPM** for privileged role assignments/risk.
- **Defender for Storage on-upload malware scanning**; **Logic Apps** for workflow automation; **Defender for Cloud** for internet-facing VM discovery and JIT support.
- **Compliant network check**: GSA client or remote network; tenant-specific; supports Microsoft apps, third-party SaaS via Entra SSO, Private Access apps.
- **Private Access + Global Secure Access application + connector** for a private-endpoint storage account; **single GSA application + connector group + one FQDN**; **traffic forwarding profile** for client-based enforcement.
- **Internet Access acquires TCP 80/443 only** — non-standard ports bypass WCF/CA.
- **VNet Manager**: security admin rules precede NSGs; **Always Allow** stops NSG evaluation; **cross-tenant** support requires a guest account with Network Contributor; one security admin configuration per region.
- **Application Gateway** as AKS ingress with WAF; **AKS API server authorized IP ranges**.
- **Front Door + WAF**: managed Bot Manager rule set for bots, **custom rule** for rate limiting; managed certificates; nearest-origin routing; multi-region resilience.
- **Azure Firewall** threat-intelligence filtering (alert and deny) for outbound; **WAF** for inbound; **data connector** for WAF logs; **Defender for Servers** for VM alert review.
- **Managed HSM** for single-tenant FIPS L3; one vault; least privilege.
- **Key Vault + managed identity**; **IMDS** as endpoint; **user-assigned MI** for regularly redeployed VMs.
- **Always Encrypted with secure enclaves** (pattern matching, Azure Attestation, hardware encryption) for the DBA-cannot-read + server-side-pattern requirement.
- **EDM custom SIT**; **Insider Risk Management**; **DLP** for PHI; label-policy scopes (Files and emails vs Groups and sites); **Information Protection** watermark; **DSPM for AI → onboard devices**; **Graph API + Power Automate** for SRR; **adaptive scopes**; **Content Explorer**.
- **DNS record change** for mail cut-over; **anti-phishing** for impersonation; **attack simulation training**.
- **Access Package Assignment Manager**; **access reviews + Privileged Role Administrator**; **hidden access package**.
- **Branch policies/protected branches**; **environments** for production approvals; **GHAS** for push-time scanning; **Dependabot**; **STRIDE/DFD**; CAF stages (Plan and develop / Build and test / Operate); **Azure Policy** for MCSB compliance of deployed apps.
- **Vault immutability → lock** sequence; **MUA/Resource Guard** for compromised backup admin; **PIN** for MABS; **immutable offline backups + PIM JIT** for ransomware; **DART** sequence.
- **Defender for Servers P1 → P2** for hardware/firmware; **Defender for Servers Plan 2** for the domain-controller log ingestion cost scenario.
- **User Rights Assignment** for restricting the built-in Administrator to interactive DC logon.
- **AWS without Arc → Defender for Containers, Entra CA, PIM**.
- **Defender for Cloud → `Endpoint Security`** control.
- **Private Access for App1 (VPN) + Internet Access for App2 (SaaS)**.
- **EPM** for Group1 members installing App1; **PIM + access reviews**; **Defender for Identity** for AD DS configuration/credential exposure.
- **AAD/Entra B2C for customers + B2B with access packages for partners**.
- **Azure Virtual Desktop + CA + MDCA** for temporary employees.
- **GitHub Advanced Security** for code+secret scanning at push; **Dependabot alerts** for supply chain.
- **Azure Front Door** for multi-region App Service + WAF + managed certificates.
- **Azure Policy with Azure Repos** for CI/CD governance (protected branches; Key Vault as credential store — see nuance).

### ⚠️ Nuances worth memorising
1. **Azure Policy "Deny" vs "Audit" for *evaluate without modifying*** — the source keyed **Deny**; the documented semantics are that *neither* modifies existing resources, but `deny` blocks new/updated non-compliant requests (403) while `audit` only records. For a stem that says *"evaluate compliance"* the expected answer is **audit**; for *"prevent non-compliant resources"* it is **deny**. Decide on the verb.
2. **Managed HSM uses local RBAC, not Azure RBAC**, for key operations. Azure RBAC applies to the control plane (creating/managing the HSM resource). "A single vault with RBAC authorization" is right in spirit but say *local RBAC* if the option exists.
3. **FIPS**: Managed HSM and Key Vault Premium are **FIPS 140-3 Level 3** now; items written as "FIPS 140-2 Level 3" are dated but the service choice is unchanged.
4. **Intel SGX enclaves end of support 31 Oct 2027** — VBS enclaves are the successor; in Azure SQL Database, VBS enclaves do **not** support attestation, so a stem that mandates *attestation* still points to SGX today.
5. **500 MB ingestion benefit**: requires Defender for Servers P2 enabled on the **Log Analytics workspace**, eligible tables only, and data collected through AMA/MDE/agentless FIM. A custom DCR created by the Sentinel connector is commonly billed unless the Defender data-collection setting is enabled on the workspace. 500 MB is pooled per subscription, not per machine.
6. **Cross-tenant VNet Manager still needs a guest account** (Network Contributor) in the target tenant. If a stem says "without guest accounts", the answer is Lighthouse, not VNet Manager.
7. **`Always Allow` is the only security-admin action that bypasses NSGs**; `Allow` still falls through to NSG evaluation. A "block everywhere except one VNet" design needs an Always Allow exception at a *higher* priority (lower number) than the deny.
8. **Hotpatch** is limited to Windows Server Datacenter: Azure Edition (Azure) and Windows Server 2025 (Arc); reboot roughly every third month; excludes .NET/non-security/driver updates.
9. **Log Analytics agent (MMA) and the Update Management solution are retired** (Aug 2024). Any "Automation account + Log Analytics agent" answer is a historical artifact.
10. **Azure Machine Configuration** is the current name of "guest configuration"; the Arc Connected Machine agent plus the Machine Configuration extension are both needed.
11. **Compliant network check licensing** sits with the Microsoft traffic profile (Entra P1/P2 column) in the GSA licensing table — check the stem's licence before assuming Internet/Private Access is required.
12. **Defender for Servers on AWS** requires Azure Arc for agent-based protection; agentless scanning is available through the AWS connector in Defender CSPM. "Without Arc" therefore excludes Defender for Servers, not Defender for Containers.
13. **Defender for Storage malware scanning** is a *new plan* feature (on-upload + on-demand); classic only does hash reputation. On-upload scanning is triggered by `BlobCreated`/`BlobRenamed`; incremental operations are scanned only when committed.
14. **Sentinel multi-workspace view** aggregates incidents; cross-workspace *queries* still need Lighthouse. Do not confuse the two.
15. **MUA/Resource Guard**: same region; different subscription/tenant allowed; Backup admin needs **Reader**; disable-soft-delete and remove-MUA are mandatory protected operations.
16. **Vault immutability must be locked** to stop an admin turning it off — enabling alone is not enough.
17. **Defender for Cloud standards**: adding a non-default standard requires at least one paid plan on the subscription where the multicloud connector lives.
18. **Defender for Cloud "standard can be applied to Azure, AWS, GCP only"** is correct at the connector level; on-prem machines are covered indirectly once Arc-enabled into a subscription.

### ❌ Items I would re-check in the original stem (likely wrong, inverted or dated)
1. **"Evaluate compliance without modifying resources → Deny"** — likely **Audit**. See nuance 1. `Deny` is the answer to *prevent*, not *evaluate*.
2. **"Microsoft Entra Permissions Management"** (sc100-7, retired item) — **RETIRED 1 Oct 2025**. The current answer is **Defender for Cloud CIEM (Defender CSPM)**; the Microsoft-recommended partner alternative is Delinea Privilege Control for Cloud Entitlements.
3. **"Update Management: Azure Automation account + Log Analytics agent"** (sc100-6, retired item) — both the agent and the solution are retired. Correct: **Azure Update Manager + Azure Monitor Agent (or Azure Connected Machine agent)**.
4. **"System-assigned managed identities for on-premises servers and user-assigned for Azure VMs"** to *minimise Entra identities* (sc100-7) — inverted. One **user-assigned** managed identity shared across many machines is what minimises identities; system-assigned creates one identity per machine.
5. **"Minimum components: 1 VNet manager, 2 rule collections, 2 NSGs"** (sc100-6) — the 1 network manager + 2 rule collections part is sound; the **2 NSGs** only apply if the stem also demands NSG-level enforcement. Security admin rules (Deny + Always Allow) alone satisfy "block SSH except VNet20, block FTP everywhere". Also remember you need **2 network groups** (All, VNet20) and **1 security admin configuration**; the answer as written omits those.
6. **"Archetype-aligned management group → hybrid connectivity requirements"** (sc100-6) — not an archetype. CAF archetypes under *Landing zones* are **Corp** and **Online**; "hybrid connectivity" is a platform design area.
7. **"2 connectors to the default connector group"** (sc100-7, LA/NYC item) — conflicts with the earlier file's item that answered **dedicated connector group + Microsoft peering + Premium**. Both are defensible depending on the stem: *minimise complexity* → default group; *minimise latency / isolate* → dedicated group; *connector → on-prem app* → private peering; *connector → Microsoft service across geos* → Microsoft peering + Premium. Read which objective the stem lists.
8. **"Use Azure Key Vault to store the credentials"** for App→Cosmos DB (sc100-7) — the Zero Trust answer is **managed identity** (no credential at all). Key Vault is correct only if a credential must exist; if both options appear, prefer managed identity.
9. **"Secure deployment credentials → Azure Key Vault"** (sc100-7) — CAF/Zero Trust prefers **workload identity federation** (and managed identity). Key Vault is for secrets you cannot eliminate.
10. **"Assign initiative to a management group" AND "assign initiative to each subscription"** for 50 subscriptions (sc100-6) — only the management-group assignment is needed; the per-subscription line is a distractor (or a mis-extraction of a two-part "scope + effort" question).
11. **"Azure Virtual Desktop" as the secure host provisioned from a custom OS image** (sc100-7) — plausible (AVD host pool from a custom image) but check the stem: the classic "secure host for administration" answer is a **PAW / jump host**; AVD is the pooled-desktop pattern. Low confidence.
12. **"Defender for Cloud standard applied to Azure, AWS, GCP only"** — correct for connectors; if the option list includes "on-premises via Arc", note that Arc-enabled machines are covered *through* an Azure subscription, not as a separate environment type.
13. **"MITRE coverage matrix"** (sc100-7) — Sentinel exposes MITRE ATT&CK coverage via the MITRE ATT&CK page/workbook; the exact product label varies by portal version. The concept (map detections to techniques and find gaps) is right.
14. **"Conditional Access Policy1 exclude Site1 to align with RaMP"** (sc100-6) — low confidence on the intended logic; the defensible reading is that RaMP prioritises user access & productivity, so a trusted, compliant location should be excluded from a blanket MFA/hybrid-join requirement rather than blocked.
15. **"Key Vault Managed HSM with Azure RBAC"** — see nuance 2: data-plane authorisation is **local RBAC**; "Azure RBAC" only describes the control plane.
16. **"FIPS 140-2 Level 3"** — Managed HSM and Key Vault Premium are now **FIPS 140-3 Level 3**; the service answer stands, the version string is dated.
17. **"Intel SGX enclaves"** — still the only option that supports **attestation** in Azure SQL, but SGX reaches end of support **31 Oct 2027**; VBS enclaves are the successor (no attestation in Azure SQL Database). Expect a 2027 refresh of this item.
18. **"Policy Analyzer"** (sc100-6) — correct tool from the Microsoft Security Compliance Toolkit for comparing GPOs/baselines against current local policy; note the SCT also contains LGPO and the baseline GPOs themselves, and that Policy Analyzer compares *GPO snapshots*, not live devices (it can import local policy). Low risk.
19. **"Azure Policy + Azure Repos to implement CI/CD"** — Azure Policy is not a CI/CD engine; the item is really about **branch policies + pipeline controls**, with Azure Policy for the deployed-resource guardrails.
20. **"Defender for Servers Plan 2 for the 10-DC 350 MB/day scenario"** — right answer, but verify the mechanism in the stem: the benefit requires the workspace-level Defender data-collection setting; a plain Sentinel "Windows Security Events via AMA" DCR is usually billed in full. The arithmetic (10 × 500 MB = 5 GB/day ≥ 3.5 GB/day) is the intended reasoning.
