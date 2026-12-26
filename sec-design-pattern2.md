# sec-design-pattern2.md
# SC-100 — Security Design Patterns 2
### Built from exam simulations: sc100-3, sc100-4, sc100-5
### Verified against Microsoft Learn — December 2026


---

## 0. HOW TO USE THIS FILE

Each topic has the same structure:

1. **Logic** — why the answer is the answer (the mechanism the examiner is testing).
2. **Patterns** — the reusable "if you see X → answer Y" rules.
3. **Options / facets** — the alternatives that usually appear as distractors.
4. **Traps** — the sentences that flip the answer.
5. **Verification** — ✅ confirmed / ⚠️ nuance / ❌ re-check (details in §13).

### 0.1 The five decision axes used by every SC-100 item
| Axis | The examiner's hidden question | Typical answer shape |
|---|---|---|
| **Effort** | "Minimize administrative effort" | managed/integrated feature, built-in initiative, single pane, platform feature over custom build |
| **Cost** | "Minimize costs" | PaaS/SaaS > IaaS; free/Foundational tier; one shared service + peering; consumption; avoid Premium unless a named feature requires it |
| **Blast radius** | "Prevent bypass", "limit damage scope", "only from X" | raise the authority layer (policy Deny, security admin rules, private endpoint, root MG scope, separate admin unit), not add another peer control |
| **Verification point** | "Only when needed", "time-limited", "step-up", "approval" | JIT / PIM / access package / SAS expiry / auth context / support-approved elevation |
| **Actor capability** | "Must not be able to view", "must not obtain keys" | encryption the actor cannot decrypt, identity-based auth, RBAC instead of keys, deny at the control plane |

### 0.2 The five reference frames
| Frame | Use it for | Notes (2026) |
|---|---|---|
| **Zero Trust** (Verify explicitly / Least privilege / Assume breach) | mapping controls to principles, "which principle does X serve" | MCRA answers are almost always JIT, segmentation, CA, DLP |
| **MCRA** | security **levels** (Enterprise / Specialized / Privileged), attack chains, service integration map | the MCRA "attack chain" items ask which product stops which step |
| **MCSB (Microsoft cloud security benchmark)** | control families: NS, IM, PA, DP, AM, LT, IR, PV, ES, AI | **Azure Security Benchmark was renamed MCSB** — older items say "ASB v3", answer stays the same but the name is dated |
| **CAF** (Strategy → Plan → Ready → Adopt → Govern) | landing zones, management-group policy, DevSecOps, threat modeling | "Plan" = assess existing infra/apps; landing zone = Ready |
| **RaMP** | ordering of security work | **three areas**: user access & productivity → modern security operations → data, compliance & governance. 2026 adds an AI-enabled 10-step RaMP (collaborate → recover → respond → prevent) |

---

## 1. GOVERNANCE, POLICY, RBAC SCOPE

### 1.1 Logic
Azure Policy is the **control plane guardrail** layer: it evaluates resource *properties* at create/update (**Deny**, Audit) or remediates them afterwards (**DeployIfNotExists**, **Modify**). Defender for Cloud's regulatory standards **are** Azure Policy initiatives — that is why "assign an initiative" and "add a standard in Defender for Cloud" are often both correct; they are the same object viewed from two portals.

RBAC is the **permission** layer. Scope matters more than the role name for the "minimum assignments" questions: a role assignment inherits down the hierarchy (management group → subscription → resource group → resource).

### 1.2 Patterns
| Requirement | Answer | Mechanism |
|---|---|---|
| Enforce ISO 27001 / NIST 800-53 / CIS for a subscription and auto-detect non-compliance | **Assign the built-in regulatory initiative** (Azure Policy) at the subscription scope | the initiative *is* the standard; Defender for Cloud reads its assessments |
| Same, plus **automatic remediation** | Same initiative + **Modify / DeployIfNotExists** effect + managed identity + **remediation task** | policy needs `roleDefinitionIds` to grant the remediation identity rights |
| Tag every resource, auto-remediate | Policy definition effect **Modify**, property **`roleDefinitionIds`** (the identity needs the roles to add tags) | "existing" vs "new" resources → remediation task for existing |
| Only allow resources in West/North Europe | **Allowed locations** policy (Deny) | location is a resource property |
| Limit **NSG / Firewall / WAF / Front Door configuration** to group InfraSec | **RBAC role** (custom role on those resource types, scoped to Sub1) | policy controls *properties*, RBAC controls *who may write* |
| All storage accounts across 2 management groups × 15 subscriptions, custom RBAC roles for control + data plane, minimum effort | **Assign at the tenant root management group scope** (`/providers/Microsoft.Management/managementGroups/<tenantId>`) | one assignment covers every child scope → **1 assignment per role** |
| Secure score scoped to a landing zone | Defender for Cloud enabled on the landing-zone subscriptions / management group | secure score is computed per subscription/MG scope |
| Route all internet-bound traffic through a firewall in a dedicated subscription | **Forced tunneling** (UDR 0.0.0.0/0 → Azure Firewall in the hub) | the *word* in the answer is "forced tunneling"; the *mechanism* is a route table |

### 1.3 Options / facets
- **Policy vs Initiative**: definition = one rule; initiative (set) = a standard; assignment = the binding + scope + exclusions + managed identity.
- **Deny vs Audit vs DINE vs Modify**: prevent / detect / deploy a resource / change a property.
- **Scope of a policy assignment** is where you exclude a test resource group — *not* the definition.
- **RBAC at management-group scope with data actions** (e.g. Storage Blob Data Reader): supported but **propagation can take up to ~12 hours** and Microsoft does **not recommend** MG-scope data-plane assignments when timely activation/revocation (PIM) matters. This is a real exam nuance for the "root management group" item.

### 1.4 Traps
- "Enforce for **newly deployed** resources, detect non-compliant automatically" → still Azure Policy; the "newly deployed" phrase points to the **Deny/Audit at assignment time**, not to Defender for Cloud.
- A **resource lock** is not governance (see §8.4) — it protects one resource from ARM operations, it is not a policy.
- Management group scope: if the item asks "minimum number of role assignments" and the scope is the **root MG**, the answer is **1 per role**. "30" (number of subscriptions) only fits a per-subscription scope. ❌ see §13.

### 1.5 Verification
✅ Policy = standard/initiative; ✅ `roleDefinitionIds` + Modify; ✅ forced tunneling = UDR to next hop; ✅ MG-scope role assignment inheritance; ⚠️ MG-scope data-action roles have propagation delays; ❌ "30 assignments at root MG scope" is internally inconsistent.

---

## 2. MICROSOFT DEFENDER FOR CLOUD

### 2.1 Logic
Defender for Cloud = CSPM (posture: recommendations, secure score, regulatory standards) + CWPP (workload plans: servers, storage, SQL, containers, App Service, Key Vault, Resource Manager, DNS, AI). Every plan is enabled per **subscription** (or via policy at MG scope). The recommendation set is generated from Azure Policy assessments; the secure score is an aggregate of **security controls** (weighted), now also available as a **risk-based Cloud secure score** in the Defender portal.

### 2.2 Patterns
| Requirement | Answer | Why / trap |
|---|---|---|
| Assess security posture of **every workload** in a landing zone | **Enable the relevant Defender plans for all resource types** in the subscription(s) | posture assessment per resource type requires its plan; foundational CSPM alone won't produce workload signals |
| VMs must show a vulnerability assessment solution | Enable **Defender for Servers** (agent-based MDVM) or agentless (P2 / Defender CSPM) | VMs already appear in Defender for Cloud → they are connected; **Azure Arc is only needed for non-Azure/on-prem machines not yet visible** |
| "Use the **Qualys** engine" | ⚠️ **DATED** — Qualys/Rapid7 BYOL is deprecated (Feb–May 2026); integrated scanner is **Defender Vulnerability Management** | see §13 |
| Raise the "Secure management ports" control from 0/8 | **Enable JIT VM access for all VMs** (requires **Defender for Servers P2**) | adaptive network hardening = NO; MDE enrolment = NO; VMAccess extension = NO |
| Only authorised apps run on VMs, blocked until an admin authorises | **Adaptive application controls** (Defender for Cloud) — allow-list generated by learning, audit → enforce | see conflict note §13 (MDE app control alternative) |
| Identify unused role assignments in the last 90 days | **Defender for Cloud (CIEM)** in Defender CSPM | 2026 CIEM change: inactivity is evaluated on **unused role assignments**, lookback **90 days** — matches the question exactly |
| Review NIST 800-53 compliance | **Assign the built-in NIST SP 800-53 initiative** at subscription scope **or** add the standard in Defender for Cloud → Regulatory compliance | same underlying object; "from Defender for Cloud add regulatory compliance standard" is the min-effort phrasing |
| Extra context while triaging alerts (remediation steps) | the **workload protection plan's alert** carries details + remediation steps; threat intelligence enriches it | ⚠️ see §13 for the exact wording of this item |
| Get more detail on a security event | workload protection dashboard / security alerts page | Defender portal integration since May 2026 |

### 2.3 Traps
- **JIT VM access is a Defender for Servers P2 feature.** If the stem says "Plan 1", JIT is not available.
- **Azure Arc is not needed for Azure VMs** — only for non-Azure machines.
- "Secure management ports" is a secure-score control driven by **management-port recommendations** (JIT, closing ports) — not by adaptive network hardening.
- Defender for Cloud's regulatory standard requires **at least one paid plan** on the subscription where the multicloud connector lives (for adding non-default standards).
- **Legacy grouped recommendations were removed 31 Jul 2026**; individual recommendations now drive scoring, and "Not evaluated" now receives a severity-based risk that affects the score (Mar 2026). Older answer text about "grouped recommendation controls" is dated.
- 2026: Defender for Cloud is integrated into the **Defender portal** (GA May 2026) — two secure-score models exist (Classic vs risk-based Cloud secure score).

### 2.4 Verification
✅ plan-per-resource-type logic; ✅ JIT for management ports; ✅ CIEM 90-day unused role assignments; ✅ NIST initiative = Azure Policy initiative; ✅ Arc only for non-Azure; ❌/⚠️ Qualys items dated; ⚠️ "threat intelligence report / workload protection" wording.

---

## 3. IDENTITY — ENTRA ID, LICENSING, HYBRID, WORKLOAD IDENTITIES

### 3.1 Logic
Licensing gates features; hybrid design gates detection; **identity type** determines which protection engine sees the attack.

| Need | Licence / feature |
|---|---|
| Conditional Access, dynamic groups, SSPR writeback, Application Proxy, PIM for **Azure resources** (free) | **P1** |
| **PIM for Entra roles / PIM for groups**, **ID Protection** (risky users / risky sign-ins), access reviews, entitlement management, **Entra ID Governance** | **P2** (or Entra ID Governance / Entra Suite) |
| PIM specifically | **P2 or Microsoft Entra ID Governance** — not included in Free/P1, and **not** RBAC / MFA |

### 3.2 Patterns
| Requirement | Answer | Mechanism |
|---|---|---|
| Legacy app needs **LDAP** queries against Entra users | **Microsoft Entra Domain Services** | managed domain exposes LDAP/LDAPS + Kerberos for legacy apps; no domain controllers to run |
| On-prem AD DS users: leaked credential detection | **Enable password hash synchronization** (Entra Connect) | ID Protection can only detect leaked creds for hashes present in the cloud; PTA/AD FS don't provide it |
| Brute force **directly against AD DS** accounts | **Microsoft Defender for Identity** | on-prem sensor on DCs |
| Brute force against **Entra** accounts without locking out AD DS | **Entra smart lockout** tuned *tighter* than AD DS (lower threshold, longer duration) | see pattern: Entra threshold < AD DS threshold; Entra duration > AD DS duration |
| Delegate user/group management by business unit | **Microsoft Entra administrative units** | scope of a role assignment |
| Helpdesk in tenant B resets passwords for specific users in tenant A | **Password Administrator** role + **administrative unit** for scope | least privilege: Password Administrator can reset passwords; Directory Readers cannot ❌ |
| Users request access to a SaaS app, supply justification, managers re-certify quarterly | **Entra ID Governance** (entitlement management access package + access review) | access package = request + approval + expiry; access review = quarterly manager attestation |
| Monthly verification of group membership; developers keep their existing credentials | **Access review** + **synced (hybrid) account** | directory sync gives one credential; access review recurs |
| 3rd-party SaaS app supports Entra auth | **Enterprise application** (gallery/SSO) | not a new app registration; users get it via My Apps |
| App1 admin portal: only Group1 from **Entra-joined** devices | **Conditional Access** targeting the enterprise app (device state = Entra joined) | needs P1 |
| Restrict access by country | **Conditional Access + named locations** | not "security profile" |
| Near-real-time revocation when account disabled / password reset / tokens revoked / MFA enabled | **Continuous access evaluation (CAE)** + Conditional Access | CAE covers Exchange Online, SharePoint Online, Teams, Graph |
| Social logins (Google/Facebook), customer identity store, custom branding | **Microsoft Entra External ID for customers** (formerly Azure AD B2C) | customer-facing identity; B2C custom policies + CA for advanced cases |
| Prevent sign-in to **other** Microsoft 365 tenants, min effort | **Microsoft Entra Internet Access** (Global Secure Access universal tenant restrictions) | alternative: Windows GPO tenant restrictions (more effort) |
| Teams shared channels with a partner, no guest accounts | **B2B direct connect** | guests not created; B2B collaboration = guest objects |
| Partner users need guest representation | **B2B collaboration** | |

### 3.3 Traps
- **PIM ≠ RBAC, ≠ MFA, ≠ Conditional Access.** The "what requires an upgrade from Free" item is about PIM → P2/ID Governance.
- **Administrative unit** scopes *role assignments*; it does not replace the role. Answer both parts.
- **Directory Readers** can read directory data; it cannot reset passwords. The reset role is **Password Administrator** (or Helpdesk Administrator for broader rights).
- **Entra Domain Services** is a *managed domain* (own SKU/licence), not a feature you switch on in the tenant; it syncs users one-way from Entra ID.
- **Entra External ID** replaces "Azure AD B2C" naming in new content — expect both names.
- Leaked credentials → **PHS required**; "prevent AD DS lockout" → **Entra smart lockout threshold lower than AD DS**.
- **Access review** is the answer to "managers must confirm membership every N months"; **access package** is the answer to "users request access with justification and approvals".

### 3.4 Verification
✅ P1/P2/PIM licensing split; ✅ admin units; ✅ Password Administrator vs Directory Readers; ✅ Entra DS for LDAP; ✅ PHS for leaked creds; ✅ B2B direct connect for shared channels; ✅ External ID for social logins; ✅ CAE + CA; ✅ GSA universal tenant restrictions; ✅ access review / access package / entitlement management.

---

## 4. ZERO TRUST, MCRA, RaMP, FRAMEWORK MAPPING

### 4.1 Logic
These items do not test products — they test **mapping**. Learn the three lists:

**Zero Trust principles → controls**
| Principle | Control that answers it |
|---|---|
| Verify explicitly | Conditional Access, MFA, **data classification** (verify before granting), device compliance |
| Use least privilege | **JIT access**, PIM, risk-based access policies, RBAC scope, EPM |
| Assume breach | **Segmentation** (network micro-segmentation), encryption, monitoring, CAE |

**MCRA attack-chain → product**
| Attack step | Product |
|---|---|
| Exfiltrate data to external websites | **Microsoft Defender for Cloud Apps** |
| Lateral movement across domain-joined computers | **Microsoft Defender for Identity** |
| Identity/credential attacks in Entra | **Microsoft Entra ID Protection** |
| Endpoint attack / ransomware behaviour | **Defender for Endpoint** |
| Cloud resource misconfiguration / attack path | **Defender for Cloud** |

**RaMP**
- Three areas (priority order): **user access & productivity → modern security operations → data, compliance & governance**.
- "Which three areas" items map to: *explicitly validate trust for all access requests* (user access), *apply provisions for ransomware recovery readiness* (modern SecOps / recovery), *classify and protect data* (data, compliance & governance).
- 2026 AI-enabled RaMP = 10 steps in 4 phases: **Collaborate** (cross-team process, agentic operating model) → **Recover** (minimum viable company + BCP, define critical systems, harden, take & validate backups) → **Respond** (IR retainer + surge, exercises) → **Prevent** (phishing-resistant MFA, fund continuous remediation). Recovery/response deliberately precede prevention.

**Other mappings**
| Requirement | Frame |
|---|---|
| Assess existing infrastructure and applications | CAF **Plan** |
| Subscription model to isolate/scale platform vs app resources | **Landing zones** (platform + application) |
| Privileged identity strategy built on Zero Trust | **RaMP** |
| Three MCSB identity best practices | **use a centralized identity system**, **protect identities & application systems**, **manage application identities securely and automatically** |
| Start threat modeling; classify threats | **STRIDE** |
| SIEM tooling to track and respond | WAF Security principle **"Monitor system security and plan incident response"** |

### 4.2 Traps
- "Least privilege" answers are **JIT + risk-based access policies**; do not pick "data classification" (that's verify explicitly) or "segmentation" (assume breach).
- RaMP questions ask for the **priority**, not a product: "user access and productivity" is first.
- MCRA service-integration questions: DLP policies managed **from the Defender portal** → **Microsoft Purview**; UEBA with unified alerting → **Entra ID Protection** (Defender for Cloud Apps also has UEBA, but for identity risk the key is Entra ID Protection).

### 4.3 Verification
✅ all mappings above; ✅ RaMP 3 areas + 10-step 2026 plan; ✅ STRIDE/DFD for threat modeling.

---

## 5. NETWORK, INGRESS, PRIVATE ACCESS

### 5.1 Logic
Three ingress archetypes and two egress archetypes decide almost every network answer.

| Need | Service | Why not the alternative |
|---|---|---|
| Global edge WAF in front of multi-region App Service | **Azure Front Door + WAF** | Application Gateway is regional, in a VNet |
| Regional, VNet-integrated WAF (SQLi/XSS, bot scanning) | **Application Gateway WAF** | Front Door is global edge, not VNet-injected |
| Private inbound to App Service | **Private endpoint** | VNet integration is *outbound only* |
| App Service → VNet resource (VM/DB) | **Virtual network integration** | private endpoint is inbound |
| SQL PaaS reachable only from Subnet1 and not from the internet | **Private endpoint** (no public path) + **VNet rules** (allow Subnet1) | NSGs do not secure PaaS endpoints; Azure Firewall = extra cost |
| Admin RDP/SSH via portal, no public ports, only when needed | **Azure Bastion** (portal access, no file transfer) + **JIT VM access** | JIT alone doesn't give portal-based access; Bastion alone doesn't do "only when needed" |
| On-prem Kerberos web apps for remote users on personal devices, no access to other resources, CA support, simple UX | **Microsoft Entra application proxy** (KCD for Kerberos) | VPN gives network access (too broad); Private Access is the modern ZTNA alternative for non-HTTP |
| LDAP/Kerberos apps from internet | Entra Private Access (TCP) | App Proxy is HTTP/HTTPS only |
| App Proxy / Private Access connector host firewall | **Remove inbound 443**; keep outbound 443 + 80 to service URLs and 389/636 to DCs | connectors are **outbound-only** |
| Web apps allow only a specific Front Door instance | **Access restrictions**: service tag `AzureFrontDoor.Backend` + **`X-Azure-FDID` header** | the service tag alone is shared by all Front Door customers |
| Block a country at the edge | WAF **custom rule with GeoMatch** | |
| Centralised egress through a firewall in a dedicated subscription | **Forced tunneling** via UDR | |
| Subscriptions/hub: VM ↔ App Service over the Microsoft backbone | Private endpoint + VNet integration + private DNS | public endpoints break "minimise exfiltration" |

### 5.2 Patterns (Front Door question set — the "yes/no/yes" trio)
1. *"FD1 can protect all ClaimsApp instances"* → **Yes** (Front Door origin groups across regions).
2. *"FD1 must have a certificate for `claims.fabrikam.com`"* → **Yes** (custom domain TLS; CN/SAN must match).
3. *"Block North Korea"* → **Yes** (GeoMatch custom rule).
4. Bonus (very likely distractor): *"ClaimsDB accessible only from VNets"* → **private endpoint**; *"permission for the app to ClaimsDB"* → **managed identity** (not a connection string/secret).

### 5.3 Traps
- **Private endpoint vs VNet integration** is the most repeated inversion in these files: *inbound = private endpoint*, *outbound = VNet integration*.
- **Bastion** sessions via the portal do **not** support file transfer; file transfer requires native client/tunnelling (Standard SKU) — and if the requirement says "prevent file transfer", you must not enable native client.
- **App Proxy connector** firewall: outbound 443 (service), 80 (CRL), 389/636 (DC for KCD). Inbound is never required.
- **ExpressRoute**: standard SKU = same geopolitical region; Premium = global + Microsoft 365 connectivity (relevant when tenant/service is in another geography).
- Front Door **origin lockdown** needs both layers: service tag (network) **and** `X-Azure-FDID` (application).
- "Prevent malicious bots scanning web apps" → WAF (bot protection / managed rules); Defender for Cloud detects scanners but does not block them.

### 5.4 Verification
✅ Front Door WAF global edge + GeoMatch; ✅ App Gateway WAF regional; ✅ private endpoint inbound / VNet integration outbound; ✅ Bastion no file transfer in portal; ✅ App Proxy outbound-only (remove inbound 443); ✅ `AzureFrontDoor.Backend` + `X-Azure-FDID`; ✅ forced tunneling; ✅ private endpoint + VNet rules for Azure SQL.

---

## 6. DATA PROTECTION — PURVIEW, LABELS, DLP, PRIVA, ENCRYPTION

### 6.1 Logic
Two distinct questions are being asked in almost every data item:
1. **Discovery/classification** ("find it") → Purview Data Map, Content Explorer, Activity Explorer, DSPM.
2. **Enforcement** ("stop it") → Purview DLP / sensitivity labels / Defender for Cloud Apps session policy / endpoint DLP.

Then encryption: **who holds the key** decides whether the control protects against *privileged* users.

### 6.2 Patterns
| Requirement | Answer | Mechanism / trap |
|---|---|---|
| Identify & classify data in Teams/SharePoint/Exchange | **Purview Content Explorer** (snapshot) / Activity Explorer (events) | not DLP, not Compliance Manager |
| Identify documents containing sensitive info with custom SITs | **Content Explorer** / Data Map classification | |
| Scan **Azure Blob** with custom SITs | **Microsoft Purview Data Map** | |
| Scan **on-prem file shares** with custom SITs | **Microsoft Purview Information Protection scanner** | on-prem = scanner, cloud = Data Map |
| Classify + encrypt Office data **wherever it is stored** | **Microsoft Purview Information Protection** (sensitivity labels) | |
| Block sharing of labelled content across workloads | **Purview DLP policy** with label + block action | Audit/eDiscovery/Compliance Manager do **not** block |
| Identify users downloading atypical amounts from SharePoint | **Defender for Cloud Apps** — **anomaly detection policy** ("unusual multiple file download activities") | not Entra ID Protection (that's sign-in risk) |
| Alert on DLP matches in the SOC queue | DLP alerts surface in the **Defender portal** (unified incidents) | ⚠️ Oct 2026 built-in tuning rule turns DLP signals into *behaviours* (no alerts) unless disabled |
| Apply compliance policies to M365 groups by Exchange custom attribute, minimise policies | **Adaptive scopes** | one policy + scope instead of many policies |
| Privacy: identify unused personal data, coach users, reduce risk | **Microsoft Priva Privacy Risk Management** | subject rights requests = DSAR fulfilment (different feature) |
| PII compliance with local privacy regulations, min effort | **Microsoft Purview Compliance Manager** | ⚠️ premium regulatory templates are an extra cost |
| Compliance across countries/offices, improvement actions | Compliance Manager (+ **premium template licences** = the additional cost) | |
| Prevent DBAs reading a column | **Always Encrypted** | client-side keys; db_owner can't decrypt |
| Show operators only last 4 digits | **Dynamic data masking** | DDM is not a boundary; db_owner/sysadmin see plaintext |
| Prevent new apps obtaining storage account keys | **ReadOnly resource lock** on the storage account (blocks **List Keys**) | existing key holders keep working; the lock also blocks RBAC assignments at account/container scope and container creation |
| Protect storage data from modification/deletion | **Immutable storage (WORM)** | a lock does **not** protect blobs |
| Ransomware on SharePoint/OneDrive: attacker copies, encrypts copies, deletes originals | **Recycle Bin** (restores deleted originals) | |
| Attacker encrypts files in place | **Versioning** (restores prior versions) | |
| Modern addition | **Microsoft 365 Backup** (SharePoint/OneDrive/Exchange) for bulk ransomware recovery | 2025+ service; not in old keys |
| Strongest anti-ransomware for Azure Backup / Storage | Azure Backup → **security PIN** (hybrid/MARS) + **MUA/Resource Guard** + soft delete; Azure Storage → **immutable storage** | see §9 |
| Second encryption layer for Synapse | dedicated SQL pool → **TDE** (CMK); serverless → **infrastructure encryption** (storage-level) | serverless has no SQL storage of its own |
| Cosmos DB: audit every data access, stop key-based auth | **diagnostic logs → Log Analytics** + **disable local authentication** | |

### 6.3 Traps
- **Data Map vs Information Protection scanner**: Azure/cloud sources = Data Map; on-prem file shares = IP scanner.
- **Compliance Manager** gives assessments/improvement actions; it does **not** discover content (Data Map/Content Explorer) and does **not** block.
- **DDM ≠ encryption**; Always Encrypted and DDM cannot be applied to the same column.
- **ReadOnly lock on a storage account** does **not** protect data, and it also blocks: List Keys, RBAC assignments scoped to account/containers, container creation, and (per docs) it can break Azure Files/Table clients that rely on keys. It is still the exam answer for "prevent new apps from obtaining keys while legacy key-based apps keep working".
- **MDCA file policies (DLP) are being retired**: SharePoint/OneDrive **6 Jan 2027**, non-Microsoft workloads **30 Apr 2027** → migrate file-based DLP to **Microsoft Purview**. Any answer that relies on an MDCA *file policy* is about to be dated.
- **Content Explorer** is a current snapshot; **Activity Explorer** is the event stream.

### 6.4 Verification
✅ Data Map vs IP scanner; ✅ Content Explorer; ✅ Priva; ✅ Compliance Manager + premium templates cost; ✅ Always Encrypted vs DDM; ✅ storage lock blocks List Keys (with the documented side effects); ✅ immutability; ✅ recycle bin vs versioning; ✅ MDCA anomaly detection for unusual downloads; ✅ adaptive scopes; ✅ DLP alerts in Defender portal; ⚠️ MDCA file-policy retirement; ⚠️ DLP signal tuning rule (Oct 2026).

---

## 7. ENDPOINTS, APPS, SAAS GOVERNANCE

### 7.1 Logic
Endpoint controls split into: **configuration** (Intune policies/baselines), **compliance** (Intune compliance → Conditional Access), **elevation** (EPM), **protection** (MDE), **app control** (WDAC/AppLocker/adaptive app control), **SaaS governance** (MDCA).

### 7.2 Patterns
| Requirement | Answer | Notes |
|---|---|---|
| Users without admin rights must run an app that needs admin, in the **signed-in standard user's context** | **Intune Endpoint Privilege Management (EPM)** | elevation rules: automatic / user-confirmed / **elevate as current user** / support-approved / deny; "elevate as current user" keeps the user's identity and profile |
| Only authorised apps on Windows 10 kiosks, keep hardening | **Intune + Microsoft Defender for Endpoint**, plus **TVM**; app allow-listing via **App Control for Business (WDAC)** / kiosk mode | "harden regularly" = vulnerability management |
| Only authorised apps on 50 Windows Server 2019 VMs | **Adaptive application controls** (Defender for Cloud) — see §13 conflict with "MDE application control policies" | both exist; pick per stem |
| Which platform supports security baselines vs remote lock | **Security baselines → Windows**; **Remote Lock → macOS** | Intune *security baselines* are Windows-only; macOS has endpoint security policies (FileVault, firewall, antivirus, EDR) |
| Discover file-sharing sites used in last 90 days | **Defender for Cloud Apps — Cloud Discovery** | uses MDE as a data source for Windows devices |
| Block those sites with minimum effort | mark apps **Unsanctioned** → auto-synced to **Defender for Endpoint custom URL indicators → Network Protection** blocks | prerequisites: **Cloud Protection** + **Network Protection** + browser protection extension; sync/block latency up to ~3 h; unsanctioned alone does not block |
| Allow low-risk SaaS, block high-risk SaaS | MDCA **cloud discovery policy** + app risk score → sanction/unsanction | risk score drives it |
| Detect anomalous downloads from SharePoint | MDCA **anomaly detection policy** | |
| DLP inside a SaaS session (block download/upload) | MDCA **session policy** (Conditional Access App Control) | 30 MB / 1 M char inspection limit |
| Block access to an app entirely for unmanaged devices | MDCA **access policy** | |

### 7.3 Traps
- **Unsanctioned ≠ blocked** unless the MDE integration is on and cloud/network protection are enabled.
- EPM requires an **Intune add-on/advanced capability licence**; "elevate as current user" is a compatibility mode, not the default recommendation (virtual account is more isolated).
- Intune **security baselines are not available for macOS** — the macOS equivalent is endpoint security policy.
- Kiosk hardening: "only authorised applications" is **app control** (WDAC/AppLocker or EPM allow-list), not "compliance policy".

### 7.4 Verification
✅ EPM behaviours; ✅ Intune baselines Windows-only; ✅ remote lock macOS; ✅ MDCA cloud discovery + unsanctioned → MDE indicators; ✅ anomaly detection; ⚠️ adaptive app control vs MDE app control conflict.

---

## 8. SECOPS — DEFENDER XDR, SENTINEL, SOAR

### 8.1 Logic
Defender XDR = correlation + automated investigation/response (AIR) with **self-healing** + **automatic attack disruption**. Sentinel = SIEM/SOAR across everything (including non-Microsoft), with automation rules, playbooks and workbooks.

### 8.2 Patterns
| Requirement | Answer |
|---|---|
| Reduce operational burden on Tier-1 SOC analysts | **Enable self-healing (AIR) in Microsoft Defender XDR** (plus automatic attack disruption) |
| Custom dashboards visualising workloads | **Microsoft Sentinel workbooks** |
| Automated response for analytics-rule alerts | **Playbooks** (Logic Apps) |
| Invoke playbooks for 50 analytics rules with minimal per-rule effort + expiration | **Automation rules**; playbook **trigger = incident** |
| Send Sentinel security events to Splunk | **Azure Event Hubs** (data export / continuous export stream) |
| Integrate Azure WAF logs into Sentinel | **Data connectors** (WAF / Application Gateway connector) |
| Review Defender for Cloud alerts from the VMs | **Defender for Servers** plan |
| Detect external brute force against accounts | **Microsoft Entra ID Protection** |
| Detect internal account exfiltrating SharePoint data | **Microsoft Defender for Cloud Apps** |
| Multi-tenant SOC across customer tenants | Defender **multitenant management** (B2B for Defender+Sentinel; GDAP Defender-only) |
| SOC efficiency in Zero Trust | objectives order: **establish visibility → enable automation → add protection/detection controls** |

### 8.3 Traps
- **Automation rule ≠ playbook ≠ analytics rule**: rule inspects/assigns/calls; playbook acts; analytics rule detects and can create incidents. The "expiration date" and "min effort across 50 rules" phrasing = **automation rule**.
- **Workbooks** = dashboards; **playbooks** = actions; **notebooks** = programmatic hunting (Jupyter).
- Event Hubs is the transport for third-party SIEM; Sentinel's "data export" feature is the mechanism.
- Self-healing is part of AIR in Defender XDR — not Sentinel, not "Sentinel automation rules".

### 8.4 Verification
✅ self-healing = Defender XDR AIR; ✅ workbooks/playbooks/automation rules + incident trigger + expiration; ✅ Event Hubs export; ✅ data connectors for WAF logs; ✅ visibility → automation → additional controls.

---

## 9. BACKUP, RANSOMWARE, RESILIENCE

### 9.1 Logic
Ransomware resilience = **recoverability** (immutable, isolated, restorable copies) + **anti-lockout** (break-glass) + **prevention** (protect privileged access, patch, MFA). The exam tests which control stops which attacker action.

### 9.2 Patterns
| Attacker action / requirement | Control |
|---|---|
| Compromised admin **deletes** backups | **Soft delete** (enhanced soft delete can be always-on) |
| Compromised admin **disables** the MARS schedule | **Security PIN** (5-minute, generated in the vault) + MUA |
| Compromised admin disables soft delete / removes MUA / disables immutability | **MUA with Resource Guard** (same region, different subscription/tenant; Backup admin = **Reader**) |
| Protect storage data from modification | **Immutable storage (WORM)** |
| Limit damage scope without causing administrative lockout | **Emergency access (break-glass) accounts** (cloud-only, excluded from CA, monitored, FIDO keys) |
| On-prem Windows Server, no internet, back up to Azure | **MABS** → **Recovery Services vault** (MARS agent on the host) |
| Ransomware encrypted Exchange/OneDrive data | Disable OneDrive sync and Exchange ActiveSync during recovery; restore from backup/versioning |
| Strongest anti-ransomware protection | Azure Backup: **security PIN** (+ MUA, soft delete); Azure Storage: **immutable storage** |
| Lessons learned / process integration | **Feedback loop** step of the security risk lifecycle |
| "Protect critical operations, prevent further damage" | **During an incident** step |

### 9.3 Traps
- Security PIN is a **hybrid (MARS/MABS/DPM)** control; for cloud vaults the equivalent is **MUA/Resource Guard**.
- One Resource Guard can protect many vaults **in the same region**; different regions need different Resource Guards.
- Break-glass accounts are for **availability of access**, not for "limiting blast radius" of data — the phrasing "without causing administrative lockout" is the give-away.

### 9.4 Verification
✅ all of the above (see previous file's detailed Resource Guard rules); ✅ MABS + RSV; ✅ soft delete/PIN/MUA/immutability split; ✅ break-glass purpose.

---

## 10. DEVSECOPS, CLOUD-NATIVE, APPS

### 10.1 Logic
Map each control to the **stage where it can see the problem**: source → commit; built artefact → build; running app → test/pre-prod; runtime → production.

| Requirement | Control | Stage |
|---|---|---|
| Test source code **before deployment** | **SAST** | Commit |
| Test the **deployed** app in test environment | **DAST** | Build and test / test env |
| Infrastructure scanning | IaC scanning | **Build and test** |
| Security smoke testing | Smoke tests | **Go to production** |
| Hard-coded secrets in code | **GitHub Advanced Security** (secret scanning + push protection) | Commit |
| Automatically generate PRs that remediate vulnerabilities | **Dependabot security updates** | Repo |
| Connect Azure DevOps pipelines to Azure with least privilege | **Workload identity federation** (+ user-assigned managed identity) | Pipeline auth |
| Start threat modeling | **STRIDE**; Microsoft Threat Modeling Tool uses a **data flow diagram** | Design |
| Linux AKS nodes must have the latest kernel updates | node image auto-upgrade (**NodeImage/SecurityPatch**) or **node restart** after patching (kured) | — |
| Where can Defender for Containers scan for vulnerabilities | **Linux and Windows containers in Azure Container Registry** (OS packages: Linux + Windows; language packages: Linux only) | — |
| Federated API management: RBAC to manage APIs | **APIM workspaces** | — |
| Keys to control API consumption | **APIM subscriptions** (subscription keys) | — |

### 10.2 Traps
- **SAST = not running**; **DAST = running**. The phrase "when the app is not in a running state" is the give-away.
- **Security smoke testing** is not SAST/DAST — it runs late (go to production).
- Container registry VA supports Windows **OS package** scanning only; language packages are Linux-only.
- APIM: **workspaces** = delegation/RBAC; **subscriptions** = keys; **products** = grouping + policies; **rate-limit policy scope = product**.

### 10.3 Verification
✅ SAST/DAST/stage mapping; ✅ WIF + UAMI for pipeline auth; ✅ STRIDE + DFD; ✅ containers VA Linux+Windows OS packages; ✅ APIM workspaces/subscriptions; ✅ AKS kernel update requires reboot/node image.

---

## 11. CROSS-CUTTING QUESTION-TYPE CHEAT SHEET

| If the stem says… | Answer family |
|---|---|
| "minimize administrative effort" | built-in initiative, platform integration, single pane, managed identity, automation rule, adaptive scope |
| "minimize cost" | PaaS, free tier, one shared service, private endpoint instead of Firewall, Standard v2 |
| "must not be able to view" | encryption (Always Encrypted, CMK, CPK) — never masking |
| "only when needed / time-limited / on request" | JIT, PIM, access package, SAS expiry, auth context, support-approved elevation |
| "prevent bypass" | security admin rules > NSG; policy Deny; private endpoint; X-Azure-FDID + service tag |
| "minimize public endpoints" | private endpoint, Hybrid Connections, App Proxy/Private Access, Bastion |
| "non-Azure / on-prem / third-party cloud" | Azure Arc, Defender for Cloud connectors, AMA + DCR, Information Protection scanner |
| "data residency" | Sentinel workspace per region; region-scoped resources |
| "cross-tenant" | B2B collaboration (guest) / B2B direct connect (shared channels) / cross-tenant access policy / Lighthouse (subscriptions) / GDAP (CSP, Defender only) |
| "attacker uses a valid account" | ID Protection (risk), MDCA (app data), CAE (revocation), Defender for Identity (on-prem) |
| "attacker uses a vulnerability" | Defender for Cloud / VM / Containers / SQL / App Service plans, Defender Vulnerability Management |
| "audit and retain" | Purview Audit, Activity Explorer, Log Analytics, diagnostic logs |

---

## 12. 2026 STATE OF THE WORLD — WHAT CHANGED (answer-shaping)

| Change | Impact on old answers |
|---|---|
| **Qualys / Rapid7 BYOL deprecated** (no new solutions from Feb 2026, complete by May 2026) | "enable the Qualys scanner", "use the Qualys engine" → answer becomes **Defender Vulnerability Management** (integrated) |
| **Defender for Cloud integrated into the Defender portal** (GA May 2026) | unified incidents, risk-based **Cloud secure score**; two scoring models coexist |
| **Legacy grouped recommendations removed** (31 Jul 2026) | secure score now from individual recommendations; "Not evaluated" gets severity risk (Mar 2026) |
| **CIEM update** (Feb 2026) | inactivity = unused role assignments, **90-day** lookback → matches "unused role assignments in last 90 days" |
| **MDCA file policies (DLP) retiring** (6 Jan 2027 SPO/OneDrive; 30 Apr 2027 non-Microsoft) | migrate file DLP to **Purview**; avoid answers built on MDCA file policies |
| **Purview DLP signals as behaviours** (built-in tuning rule, Oct 2026) | DLP alerts no longer auto-appear as incidents unless the rule is disabled |
| **Defender for Servers no longer auto-onboards Windows workstation OSes** (Nov 2026, incl. AVD) | workstation onboarding = Defender for Endpoint + workstation licence |
| **Microsoft 365 Backup** | modern answer for bulk SharePoint/OneDrive/Exchange ransomware recovery |
| **Azure AD B2C → Microsoft Entra External ID** naming | both names appear; "for customers" = external tenant |
| **Azure Security Benchmark → Microsoft cloud security benchmark (MCSB)** | "ASB v3 report" items are MCSB items |
| **RaMP 2026 (AI-enabled attacks) 10 steps** | new ordering: collaborate → recover → respond → prevent |
| **ISO 27001:2013** in items | newer ISO 27001:2019/2022 standards exist in Defender for Cloud |
| **Purview data governance (Data Map catalog/Unified Catalog) in maintenance** to 12 Nov 2027 | Data Map **scanning/classification** still valid; governance UI moving to Fabric |

---

## 13. VERIFICATION LOG

### ✅ Confirmed exactly as in the source files
- PIM requires **P2 or Entra ID Governance**; RBAC/MFA do not.
- Entra Domain Services for **LDAP** legacy apps (two items).
- **Password Administrator** + **administrative unit** for cross-tenant helpdesk password resets; **Directory Readers** is for reading (see ❌ below for its placement).
- **PHS** required for leaked-credential detection.
- **Access reviews** (monthly group membership) + **synced accounts** for "existing credentials".
- **Access package / entitlement management** for request + justification + quarterly manager review.
- **B2B direct connect** for Teams shared channels; **Entra External ID for customers** for social logins.
- **Entra Internet Access** universal tenant restrictions for "authenticate only to contoso.com, min effort".
- **CA + named locations** for country blocking.
- **CAE + Conditional Access** for near-real-time revocation (disabled/deleted/password reset/tokens revoked/MFA enabled).
- **Application Proxy** for on-prem Kerberos web apps to personal devices, per-app scoping, CA support; **remove inbound 443** on the connector host.
- **Private endpoint (inbound) + VNet integration (outbound)** for App Service ↔ VMs.
- **Private endpoint + VNet rules** for Azure SQL restricted to Subnet1 / no internet.
- **Front Door** yes/yes/yes (protect all instances, custom-domain cert, GeoMatch country block); **managed identity** for app→ClaimsDB permission; **private endpoint** for DB1.
- **`AzureFrontDoor.Backend` service tag + `X-Azure-FDID`** for "allow only through Front Door".
- **Application Gateway WAF** for XSS and for bot scanning; **Front Door WAF** for global edge.
- **Bastion + JIT** for portal-only, no-public-port, on-demand admin access.
- **Forced tunneling** for landing-zone internet egress through Azure Firewall.
- **Azure Policy**: built-in NIST 800-53 initiative at subscription scope; ISO 27001 enforcement; tagging via **Modify** + **roleDefinitionIds**; policy is the answer for "auto-detect non-compliant".
- **Defender for Cloud**: enable plans for all resource types; JIT for "Secure management ports"; CIEM for unused role assignments; Arc only for non-Azure; workload protection plans for alerts; Azure Policy for standards.
- **Defender for Cloud Apps**: cloud discovery + unsanctioned → MDE network protection; anomaly detection for atypical downloads; session vs access policy.
- **Purview**: Content Explorer; Data Map (cloud) vs Information Protection scanner (on-prem); DLP blocks; Priva Privacy Risk Management; Priva Subject Rights Requests; Compliance Manager for privacy regs + premium templates cost.
- **Always Encrypted** (DBAs can't read) vs **Dynamic data masking** (last 4 digits).
- **ReadOnly lock** blocks List Keys; **immutable storage** for WORM; **recycle bin** vs **versioning** for SharePoint ransomware.
- **MABS → Recovery Services vault**; **security PIN** (hybrid) and **immutable storage** for storage.
- **Intune EPM** for standard-user elevation; **security baselines Windows / remote lock macOS**.
- **Defender XDR self-healing** for Tier-1 burden reduction.
- **Sentinel**: workbooks (dashboards), playbooks (responses), **automation rules** (invoke + expiration) with **incident** trigger, **Event Hubs** for Splunk export, **data connectors** for WAF logs.
- **SAST/DAST/stage mapping**; **WIF + UAMI**; **STRIDE + DFD**; **Defender for Containers** Linux + Windows ACR VA; **APIM workspaces + subscriptions**; **Synapse TDE vs infrastructure encryption**; **Cosmos DB logs + disable local auth**.
- **Emergency access account** for anti-lockout.
- **MCRA/Zero Trust/RaMP/MCSB mappings** (verify explicitly → classification, least privilege → JIT, assume breach → segmentation).

### ⚠️ Nuances to memorise (answer stands, but know the limit)
1. **Root management group scope + "30 assignments"**: if roles are assigned at the **tenant root management group**, one assignment per role covers all 30 subscriptions → **1 per role**. "30" only makes sense with a per-subscription scope. Also remember data-action roles at MG scope propagate slowly (~up to 12 h) and are discouraged for PIM-style just-in-time.
2. **Adaptive application controls vs MDE application control policies**: the same scenario ("unauthorised app blocked until an administrator authorises it") is answered two different ways in your files (sc100-4/sc100-2: *adaptive application controls*; sc100-5: *Application control policies in Microsoft Defender for Endpoint*). Both capabilities exist: Defender for Cloud adaptive application controls (recommendation-driven allow-list, audit→enforce) and Defender for Endpoint/Intune App Control for Business (WDAC). Decision rule: stem mentions **Defender for Cloud / Defender for Servers / VMs + "recommendation"** → adaptive application controls; stem mentions **Defender for Endpoint / Intune / WDAC / kernel drivers** → App Control for Business.
3. **"Secure management ports" control** is a **Classic secure score** control name (from Azure Security Benchmark era); the benchmark is now **MCSB** and controls were renamed (e.g. NS controls). Answer content unchanged: JIT / close management ports.
4. **Defender for Cloud "threat intelligence report / workload protection"** item: the documented mechanism is that a workload-protection plan's alert contains details + remediation steps, enriched by Microsoft threat intelligence. If the option list contains "threat intelligence" and "workload protection", pick the one matching "extra information about security events" (intelligence) vs "remediation recommendations" (workload protection alert details). Low-confidence item — re-read the original stem.
5. **DLP alerts in Defender portal**: available for 6 months (vs 30 days in Purview), but the **Oct 2026 built-in alert tuning rule** demotes DLP signals to behaviours unless disabled.
6. **MDCA unsanctioned blocking**: requires Cloud Protection + Network Protection + browser protection extension; up to ~3 h end-to-end latency; unsanctioned tag alone does not block.
7. **Storage ReadOnly lock**: blocks List Keys and also blocks RBAC assignments scoped to the account/container and container creation; it does **not** protect blob data and does not invalidate keys already held.
8. **Defender for Servers + JIT**: JIT requires **P2**; the same question in a P1 context is unanswerable with JIT.
9. **Purview Information Protection scanner** requires a database (SQL) and a service account — it is a separate deployment, not a toggle.
10. **Entra ID Governance** is now a distinct SKU (not just P2): PIM/entitlement management/access reviews can require **Entra ID Governance** licensing for some capabilities.

### ❌ Items I would re-check in the original stem (likely wrong, inverted or dated)
1. **"Use the Qualys engine" → Microsoft Defender for Servers** (sc100-4) and **"Enable Qualys scanner in Defender for Cloud"** (sc100-3 case study): **DATED**. Qualys/Rapid7 BYOL vulnerability assessment was deprecated (no new BYOL solutions from **3 Feb 2026**, fully retired **1 May 2026**). The integrated scanner is **Microsoft Defender Vulnerability Management** (agent-based in P1/P2, agentless in P2/Defender CSPM). If your practice test still keys Qualys, it was written pre-2026.
2. **"Directory Readers" for Fabrikam helpdesk** (sc100-4): Directory Readers **cannot reset passwords**. The role for resetting passwords is **Password Administrator** (scoped by administrative unit); Helpdesk Administrator if broader. Directory Readers is likely the answer to a *different* sub-question (read user attributes). Treat that line as mis-transcribed.
3. **Minimum role assignments = 30 at `/providers/Microsoft.Management/managementGroups/<tenant GUID>`** (sc100-4): internally inconsistent — see ⚠️ #1. Re-derive: root MG scope → 1 per role; per-subscription scope → 30 per role.
4. **"Only VMs connected to Subnet1 can connect to DB1 → private endpoint" / "DB1 not accessible from internet → virtual network rules"** (sc100-4): the mapping is likely inverted. **Private endpoint** = private IP, removes the public path (answers "not accessible from the internet"). **VNet rules** (service-endpoint firewall rules) = restrict to specific subnets (answers "only Subnet1"). Both may be required; make sure you map each requirement to the right mechanism.
5. **"Adaptive application controls" vs "Application control policies in MDE"** — see ⚠️ #2: pick per stem; do not memorise one as universally correct.
6. **ISO 27001:2013** items: the standard is dated (ISO 27001:2019/2022 are the current standards in Defender for Cloud). The *mechanism* (assign the built-in initiative / add the standard) is unchanged.
7. **Azure Security Benchmark v3 report** item: the benchmark was renamed **Microsoft cloud security benchmark (MCSB)**; the "Secure management ports" control naming belongs to the older model.
8. **Defender for Cloud "assign built-in initiative" vs "from Defender for Cloud add regulatory compliance standard"** (two variants in sc100-4/sc100-5): both are correct and describe the same object; if both appear as options, prefer the one matching the stem's portal ("From Azure Policy assign…" vs "From Defender for Cloud add…").
9. **MDCA file policies / file DLP** (any item that depends on MDCA *file policy*): retiring in **Jan/Apr 2027** → migrate to Purview. Prefer Purview DLP in new answers.
10. **"Recycle Bin / Versioning"** answers are correct but incomplete for modern ransomware: add **Microsoft 365 Backup** and (for OneDrive) **Files Restore**; and note that versioning + recycle bin have retention windows that an attacker with site-admin rights may be able to shorten — backup is the resilient control.
11. **"Compliance Manager for PII privacy regulations, min effort"** is fine, but note that Compliance Manager **assesses** — the enforcement of privacy requirements is DLP / Priva / labels. If the option list includes Priva Privacy Risk Management and the stem says "identify unused personal data / coach users", choose Priva.
12. **"Enterprise application" for App1 with Group1-only admin portal access** (sc100-3): creating the enterprise application is necessary but **not sufficient** — the restriction itself is a **Conditional Access policy** (device state = Entra joined, users = Group1). If the question asks "what should you create", the enterprise app (plus CA) is right; if it asks "what enforces it", the answer is CA.
