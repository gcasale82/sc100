# SC-100 Topic Set Markdown Pack (5 files)

**How to use:** each block below is a complete, standalone `.md` file. Save it under the given filename. All technical claims were checked against current Microsoft Learn documentation; where a product name or licensing boundary is a classic distractor (Workload Identities Premium, EPM add-on, GSA licensing, Sentinel-in-Defender-portal behaviors), it is flagged explicitly.

**Exam alignment (all 5 files):** SC-100 skills measured as of Oct 21, 2026 — Domain 1 *Security best practices & priorities (20–25%)*, Domain 2 *Security operations, identity & compliance (25–30%)*, Domain 3 *Infrastructure (25–30%)*, Domain 4 *Applications & data (20–25%)*.

---

## 📄 File 1 — `sc100-01-entra-identity-access-governance.md`

> **Topic Set 1: Microsoft Entra, Identity Architecture & Access Governance**
> **Primary domains:** 2 (Identity & access management, privileged access); secondary: 1 (Zero Trust alignment), 3 (SSE/network), 4 (external identities).

# SC-100 Summary — Microsoft Entra, Identity Architecture & Access Governance

## 1. Domain map

```mermaid
flowchart LR
    AD["On-prem AD DS"] -->|"Entra Connect / Cloud Sync"| E["Microsoft Entra ID"]
    E --> CA["Conditional Access + CAE"]
    E --> IP["ID Protection<br/>user / sign-in / workload risk"]
    E --> GOV["Governance: PIM, Access Reviews,<br/>Entitlement Mgmt, Admin Units"]
    E --> EXT["External ID: B2B, tenant restrictions,<br/>Microsoft cloud settings"]
    E --> DS["Entra Domain Services<br/>(LDAP / Kerberos / NTLM)"]
    CA --> APP["SaaS • PaaS • IaaS • on-prem"]
    E --> GSA["Global Secure Access"]
    GSA --> IA["Internet Access (SWG)"]
    GSA --> PA["Private Access (ZTNA)"]
```

## 2. Core capability summary

| Area | Design intent | Key implementation facts & limits |
|---|---|---|
| **Hybrid identity / PHS** | Synchronize identity + password hash so cloud auth works and leaked-credential detection is possible | PHS is the recommended method; hash = SHA256 of the MD4 hash, never stored in SQL, unusable for pass-the-hash. PHS gives **auth resilience** if on-prem AD is down (true even with PTA/federation). Leaked-credential detection requires PHS for hybrid users and only matches leaks discovered **after** PHS is enabled. |
| **Administrative Units (AUs)** | Delegate administration scoped to a business unit without a second tenant | AU = container for users, groups, devices; assign scoped Entra roles to AU admins; an AU-scoped admin has no rights over objects outside the AU. AUs are not security boundaries for data — pair with RBAC/CA. |
| **Access Reviews + group writeback** | Recertify membership and let the review result actually remove access | Access reviews **cannot** modify a group synced from on-prem AD (on-prem is source of authority). Fix the design: use a **cloud-created security group** and write it back with **Microsoft Entra Cloud Sync group writeback** (P1). Entra Connect Sync Group Writeback **v2 is deprecated**. |
| **Conditional Access (CA)** | Context-aware, zero-trust enforcement point at token issuance | CA evaluates at sign-in/token issuance only — it does not retroactively kill live sessions (that is CAE). Always exclude break-glass accounts; design with report-only first. |
| **Continuous Access Evaluation (CAE)** | Near-real-time revocation of active sessions/tokens | Revocation on events such as user disable/password change, location/IP change, high user risk, token changes. Requires both client and resource provider to be CAE-capable. **Workload-identity CAE**: Microsoft Graph resource only, single-tenant LOB SPs only — no managed identities, no multitenant/third-party SaaS. |
| **Entra ID Protection** | Risk detection for users, sign-ins and workload identities | User risk, sign-in risk, service-principal (workload) risk. Leaked credentials detection is always rated **High**. Workload risk covers single-tenant and multitenant non-Microsoft SaaS apps; **managed identities are not in scope**. |
| **CA for workload identities** | Block risky or off-network service principals | Applies only to **single-tenant service principals registered in your tenant**; grant control is **Block only**; requires Workload Identities Premium licensing; a CA policy assigned to a *group containing* a SP is **not** enforced — assign directly as a workload identity. |
| **App publishing / SSE** | Modern remote access without VPN | **Application Proxy** = publish on-prem HTTP/HTTPS web apps with pre-authentication/SSO (SAML, header-based, KCD), browser-based, no client agent. **Private Access** = ZTNA for any private IP/FQDN and TCP/UDP, Quick Access + per-app, requires Global Secure Access client, per-app CA. **Internet Access** = outbound internet/SaaS secure web gateway. |
| **Tenant restrictions vs cross-tenant access** | Control *which* accounts can be used where | Inbound = external→internal; Outbound = internal→external; **Tenant restrictions = external account → external apps**. They are evaluated independently. Tenant restrictions v2 needs P1/P2; delivered via corporate proxy header or GSA client. |
| **Microsoft cloud settings** | B2B across sovereign clouds | Commercial↔Azure Government (GCC-High/DoD) and Commercial↔21Vianet. **Both** tenants must enable the cloud setting, then add the partner org in inbound/outbound settings. **B2B direct connect is not supported cross-cloud.** Cross-cloud synchronization can automate lifecycle. |
| **External ID / Azure AD B2C** | Customer-facing apps | User flows (sign-up/sign-in, profile edit) + custom policies; smart lockout protects against password spray on directory/tenant-validated accounts; use a dedicated tenant for external workloads. |
| **Entra Domain Services** | Legacy LDAP / Kerberos / NTLM apps in Azure | Microsoft-managed domain controllers; **one-way** sync from Entra ID; managed domain is a standalone domain, not an extension of on-prem AD; cloud-only users must change password before NTLM/Kerberos hashes exist; LDAP write only to objects created in the managed domain; LDAPS, GPO, domain join supported; replica sets for DR. |

## 3. "Requirement → component" decision rules

- "We must know when our hybrid users' passwords appear in breach dumps" → **PHS** (+ ID Protection risky user policy).
- "Delegate password resets to a regional IT team" → **Administrative Unit** + scoped Authentication Administrator role.
- "Recertify contractor access quarterly and auto-remove" → **Access Reviews**; resource group of record must be cloud-sourced (use **Cloud Sync group writeback** for on-prem AD-based apps).
- "Kill a compromised user's live session within a minute" → **CAE**, not token lifetime tuning.
- "Stop a risky service principal from getting tokens" → **CA for workload identities** (+ ID Protection workload risk); managed identities → **access reviews**; multitenant OAuth apps → **app governance / Defender for Cloud Apps**.
- "Legacy web app with SSO from mobile without VPN" → **Application Proxy**; "Any TCP/UDP internal app with per-app CA, replace VPN" → **Private Access**; "Inspect all outbound internet/SaaS traffic" → **Internet Access**.
- "Block users from signing into third-party tenants with personal accounts" → **Tenant restrictions v2**.
- "Commercial tenant must collaborate with a GCC tenant" → **Microsoft cloud settings** on both sides.
- "Lift-and-shift app needing LDAP bind and Kerberos" → **Entra Domain Services**.

## 4. Key references (Microsoft Learn)

- Study guide SC-100 — skills measured (Oct 21, 2026): `learn.microsoft.com/credentials/certifications/resources/study-guides/sc-100`
- Password hash synchronization & leaked credential detection: `learn.microsoft.com/entra/identity/hybrid/connect/whatis-phs`
- Risk detections / workload identity risk: `learn.microsoft.com/entra/id-protection/concept-workload-identity-risk`
- CA for workload identities: `learn.microsoft.com/entra/identity/conditional-access/workload-identity`
- Global Secure Access (Internet/Private Access): `learn.microsoft.com/entra/global-secure-access/overview-what-is-global-secure-access`
- Tenant restrictions v2 & Microsoft cloud settings: `learn.microsoft.com/entra/external-id/tenant-restrictions-v2`, `.../cross-cloud-settings`
- Entra Domain Services synchronization: `learn.microsoft.com/entra/identity/domain-services/synchronization`

---

## 5. Flashcards (10)

**Q1.** We are federated with AD FS and have to keep it for compliance. Is there any security benefit to also enabling password hash synchronization?
**A.** Yes. PHS enables **leaked-credential detection** for hybrid users (ID Protection raises the user to High risk, which a risk-based CA policy can remediate with a secure password change) and provides **authentication resilience/fallback** if on-prem AD or AD FS is unavailable. Caveat: only leaks discovered *after* enabling PHS are matched — there is no retroactive check.

**Q2.** What problem do Administrative Units solve, and what do they *not* do?
**A.** They scope delegated administration to a business unit (container of users/groups/devices) so helpdesk staff can administer only that slice. They are an administration scoping unit, not a data security boundary and not a licensing or billing boundary; role assignments can be scoped to an AU, not directory-wide.

**Q3.** A quarterly access review must actually remove contractors from a group that on-premises apps read via AD group membership. What do you design?
**A.** Make the group cloud-sourced: create the group in Entra ID, write it back to on-prem AD using **Microsoft Entra Cloud Sync group writeback** (P1), grant access through that group, then run the **Access Review**. Entra Connect Sync Group Writeback v2 is deprecated, and cloud access reviews cannot directly change membership of AD-sourced synced groups.

**Q4.** What does Continuous Access Evaluation add to Conditional Access, and when does it not help?
**A.** CAE makes token enforcement continuous — revocation events (password change, account disabled, location/IP change, high user risk, token changes) are enforced in near real time rather than at next token refresh. It requires CAE-capable clients *and* resource providers, so it does not help for non-CAE-capable apps; and CA for workload identities CAE only covers **Microsoft Graph** requests from **single-tenant** service principals (no managed identities).

**Q5.** Name the three risk categories in Entra ID Protection and the licensing/scope gotchas.
**A.** User risk, sign-in risk (both require Entra ID P2 for full risk-based policy use), and workload/service-principal risk. Leaked credentials is always rated **High**. Workload risk covers single-tenant, multitenant, and non-Microsoft SaaS apps, but **managed identities are not in scope**. Risk-based CA for workload identities requires Workload Identities Premium and only offers the **Block** grant control.

**Q6.** An architect proposes assigning a Conditional Access policy to the group that contains all service principals to block risky ones. What is wrong?
**A.** CA policies assigned to a group that contains a service principal are **not enforced** for that service principal. Each service principal must be assigned directly as a *workload identity* target. Also, only single-tenant SPs registered in the tenant are covered, and the only grant control is Block.

**Q7.** Distinguish Entra Application Proxy, Entra Private Access, and Entra Internet Access.
**A.** Application Proxy: publish on-prem **HTTP/HTTPS web apps** with pre-authentication and SSO (SAML/header/KCD) — browser-based, no agent on the device. Private Access: **ZTNA** for private IPs/FQDNs over TCP/UDP (Quick Access + per-app), requiring the Global Secure Access client — the VPN replacement, with per-app Conditional Access. Internet Access: **outbound internet/SaaS** secure web gateway. They are all delivered through Global Secure Access; Incorrect pairing (e.g., Internet Access for publishing an internal app) is a classic distractor.

**Q8.** Which setting controls "our users may not sign in to Contoso's tenant or to third-party tenants with personal accounts"?
**A.** **Tenant restrictions v2** (part of cross-tenant access settings) with a server-side cloud policy, enforced via corporate proxy header or Global Secure Access client. It controls *external account → external apps*. Inbound/outbound settings govern internal identities and are evaluated separately. Requires Entra ID P1/P2.

**Q9.** We need B2B collaboration between our commercial tenant and a partner's Azure Government tenant. What is required?
**A.** Both tenants must enable the partner cloud in **Microsoft cloud settings** (Commerical↔Government is supported), then each adds the partner organization and configures inbound/outbound cross-tenant access. **B2B direct connect is not supported across Microsoft clouds.** Cross-cloud synchronization can handle B2B user lifecycle.

**Q10.** When is Entra Domain Services the right answer vs. deploying AD DS on Azure IaaS VMs?
**A.** Use Domain Services when you need managed **LDAP, Kerberos/NTLM, domain join and GPO** for lifted-and-shifted legacy apps and want Microsoft to manage/patch DCs; it is a standalone managed domain with one-way sync from Entra ID, limited LDAP writes (only objects created in the managed domain), and requires a password change for cloud-only users before legacy hashes exist. Choose AD DS on IaaS VMs only when you need full schema extension, two-way sync, DCAdmin rights, or trust/extension of the on-prem forest.

---

## 6. Exam Traps (5)

### Trap 1 — "Federation already authenticates users, so PHS is redundant"
- ❌ **Distractor:** "Configure AD FS federation (or pass-through authentication) so that leaked credentials can be detected / so the tenant survives an on-prem outage."
- ✅ **Correct:** Enable **password hash synchronization** in addition to PTA/federation.
- **Why:** Leaked-credential detection validates leaked pairs against the tenant's current password hashes — it requires PHS for hybrid users (cloud-only users are covered without PHS). PHS is also the documented fallback when on-prem authentication infrastructure fails. Side note the exam likes: only leaks found *after* PHS is enabled are processed.

### Trap 2 — Confusing the three remote-access services
- ❌ **Distractor:** "Publish the legacy intranet site to remote users with Entra Private Access SSO" / "Use Entra Internet Access to publish internal apps" / "Deploy Application Proxy to inspect outbound internet traffic."
- ✅ **Correct:** **Application Proxy** for HTTP/HTTPS legacy web apps with SSO and pre-authentication; **Private Access** for any private IP/FQDN and TCP/UDP with per-app CA (VPN replacement, GSA client required); **Internet Access** for outbound internet/SaaS secure web gateway.
- **Why:** All three sit in Global Secure Access, so the discriminator is *direction and resource type*: inbound web app publishing vs inbound any-protocol private access vs outbound web egress. Also remember licensing: ID P1/P2 prerequisite, plus the specific GSA product license or Entra Suite.

### Trap 3 — "Tighten token lifetime" instead of CAE, and CAE scope overreach
- ❌ **Distractor:** "Reduce token lifetime to 15 minutes to revoke sessions quickly" / "Enable CAE so on-premises Kerberos sessions are revoked instantly" / "CAE blocks risky managed identities from calling Graph."
- ✅ **Correct:** **Continuous Access Evaluation** for near-real-time revocation with CAE-capable clients and resource providers; CAE for workload identities = Microsoft Graph + single-tenant LOB service principals only.
- **Why:** Token lifetime is a coarse, performance-costly proxy for revocation. CAE covers token/session events on participating services — not on-prem Kerberos/AD sessions, and not managed identities.

### Trap 4 — Scoping CA to service principals the "easy" way
- ❌ **Distractor:** "Create a security group containing all app service principals and assign the CA policy to that group" / "Apply a risk-based block policy from ID Protection to a managed identity."
- ✅ **Correct:** Assign the policy to **workload identities → select service principals** directly; accept the limits (single-tenant SPs registered in your tenant, Block-only grant, Workload Identities Premium license). Managed identities → govern by **access review**; multitenant/OAuth apps → **app governance / Defender for Cloud Apps**.
- **Why:** Groups don't propagate CA enforcement to SPs, and managed identities are explicitly out of scope for workload-identity CA policies. This is one of the most frequently tested "scope gap" questions.

### Trap 5 — Assuming Access Reviews can write back to on-premises AD
- ❌ **Distractor:** "Configure a quarterly access review on the synced group; when a reviewer removes a member, AD group membership is updated automatically."
- ✅ **Correct:** Access reviews can't change membership of AD-synced groups (source of authority is on-prem). Design cloud-created groups + **Cloud Sync group writeback**, then review. Quarterly workaround: run the review, export/Graph the decisions and apply them on-prem via a script.
- **Why:** Two facts stack: (a) source-of-authority restriction; (b) Group Writeback v2 on Entra Connect Sync is deprecated — the supported path for cloud→AD group provisioning is **Microsoft Entra Cloud Sync**.

---

## 📄 File 2 — `sc100-02-threat-protection-xdr-sentinel.md`

> **Topic Set 2: Threat Protection, Unified XDR & Sentinel SIEM/SOAR**
> **Primary domains:** 2 (Security operations); secondary: 3 (workload protection), 1 (ransomware resilience).

# SC-100 Summary — Threat Protection, Unified XDR & Sentinel SIEM/SOAR

## 1. Architecture view

```mermaid
flowchart TB
    D["Defender XDR signals<br/>Endpoint • Office 365 • Identity • Cloud Apps • Entra ID Protection"] --> P["Microsoft Defender portal<br/>(unified incidents, advanced hunting, cases)"]
    S["Microsoft Sentinel workspace<br/>(Log Analytics)"] -->|onboard workspace| P
    P -->|"incident created / updated"| AR["Automation rule<br/>(conditions + actions)"]
    AR -->|Run playbook| PB["Playbook (Logic Apps)<br/>isolate device, block user, create ticket"]
    S -->|"Data export rule"| EH["Azure Event Hubs"]
    EH --> SIEM["Third-party SIEM (e.g., Splunk)"]
```

## 2. Core capability summary

| Area | Design intent | Key implementation facts & limits |
|---|---|---|
| **Unified SOC / Sentinel in Defender portal** | One incident queue and hunting surface for XDR + SIEM | Connecting a workspace makes Sentinel available in the Defender portal (no E5/Defender XDR license required just for that). With Defender XDR, the **Defender XDR connector is created automatically** and per-product alert connectors (MDE, MDO, MDI, MDA, Entra ID Protection) are disconnected. **When onboarded, Sentinel incident-creation rules must be disabled** — incident creation happens in the Defender portal. Alerts/incidents (SecurityAlert/SecurityIncident) ingest free of charge; advanced-hunting raw tables are billable. |
| **Defender for Identity (MDI)** | Detect AD DS attacks (recon → credential access → lateral movement → domain dominance) | Sensors on domain controllers (plus AD FS/AD CS sensors); behavioral analytics (3-week learning for some behavioral detections; known attacks alert immediately). Entity tags: **Sensitive**, **Honeytoken**, **Exchange server**. Exchange servers are auto-tagged sensitive; some detections (e.g., sensitive group modification) **only fire when the group/account is tagged sensitive** — tag your custom privileged groups. Honeytokens alert on *any* authentication/recon. |
| **Defender XDR deception** | Early, high-confidence detection of attacker hands-on-keyboard behavior | Enable/configurable **decoy accounts, decoy hosts, and lures** deployed automatically to selected clients; interaction with a decoy/lure raises a high-confidence alert and gives the SOC an early signal plus attacker TTP visibility. Distinct from MDI honeytokens (AD-only) and from Defender for Endpoint custom indicators. |
| **Device risk → compliance → CA** | Let endpoint risk block access | MDE computes device risk (Clear/Low/Medium/High). Intune compliance policy setting: **"Require the device to be at or under the machine risk score"** → device becomes noncompliant → CA require-compliant-device blocks. Connector prerequisites: MDE–Intune service-to-service connection, onboarding, compliance policy, then CA policy. Supported for Windows, Android, iOS/iPadOS. App protection policies extend risk-based control to unenrolled devices. |
| **Defender CSPM + CIEM** | Multicloud posture, attack paths, entitlement management | **Defender CSPM** (paid plan) provides attack path analysis, Cloud Security Explorer, agentless scanning, agentless container posture, sensitive data discovery, and **CIEM (Permissions Management)** across Azure, AWS, GCP. CIEM is a component *of* Defender CSPM — Microsoft Entra Permissions Management is being deprecated and its CIEM function now lives in Defender for Cloud. Permissions Creep Index metric deprecated. |
| **Sentinel SOAR** | Automate triage/response | **Automation rules** have triggers (incident created / incident updated / alert created), conditions, and actions (assign, change status/severity, add tags, **Run playbook**). Playbooks are Azure Logic Apps. When the trigger is *alert created*, **only the Run playbook action is available**. Incident-trigger playbooks only appear for incident-triggered rules (and vice versa). Automation rules need explicit permission to the playbook's resource group. |
| **Telemetry export to third-party SIEM** | Coexistence with Splunk/Sentinel legacy investment | Stream via **Azure Event Hubs**: Sentinel data export rules, or Azure Monitor diagnostic settings / Defender XDR streaming API / continuous export. Splunk consumes with the Splunk Add-on for Microsoft Cloud Services (Event Hub input; sourcetype `mscs:azure:eventhub` for IoT/Sentinel examples). Do not confuse with Logstash/Log Analytics agent approaches — Event Hubs is the hub-and-spoke pattern the exam expects. |
| **Defender for Servers** | Hybrid/multicloud server protection | **Plan 1**: MDE P2 capabilities on servers (EDR, antivirus, ASR, TVM core). **Plan 2** adds agentless machine scanning (vuln/malware/secrets), file integrity monitoring, **JIT VM access**, regulatory compliance dashboard, **premium Defender Vulnerability Management** features, OS config assessment vs MCSB, OS update assessment, network map, 500 MB/day data ingestion benefit. |
| **Vulnerability assessment** | Find and prioritize CVEs | Integrated **Defender Vulnerability Management** is agent-based in P1 and P2; **agentless scanning is P2 only**. BYOL third parties supported: **Qualys and Rapid7** — no paid Defender for Cloud plan required to use a non-Microsoft scanner. Onboarding on-prem by installing the MDE agent *directly* (without Azure Arc) yields only Plan 1 functionality. |
| **Defender for IoT (OT/IoT)** | Visibility into unmanaged OT without disruption | OT **network sensors** connect to a **SPAN port, TAP, RSPAN, ERSPAN, or vSwitch promiscuous mode** and perform passive Layer-6 DPI locally; only telemetry goes to Azure. **Active monitoring** (WMI/Windows Endpoint Monitoring, reverse DNS) is opt-in, can cause downtime, and needs maintenance windows. Cloud-connected vs locally managed sensors (behind a data diode → place sensors outside the perimeter to stay cloud-managed). |

## 3. "Requirement → component" decision rules

- "One incident queue for Defender + third-party logs" → onboard Sentinel to Defender portal; keep workspace connectors; disable Sentinel incident creation rules.
- "We need to know when an attacker touches a privileged on-prem group like Exchange Organization Management" → **tag it Sensitive** in Defender for Identity (don't expect the detection to fire otherwise).
- "Detect credential theft where attackers dump cached credentials from memory" → **Defender XDR deception** decoys/lures + MDE credential-access detections.
- "Compromised laptop should lose access to M365 automatically" → compliance policy risk threshold → CA require compliant device (or app protection policy for BYOD).
- "Find internet-exposed VM → managed identity → sensitive database chains across AWS/GCP" → **Defender CSPM attack path analysis** + **CIEM**.
- "Enrich incident, then ask a human before isolating" → automation rule → playbook (incident trigger), with approval step in Logic Apps.
- "Keep Splunk as the enterprise SIEM" → Event Hubs export + Splunk add-on; don't propose replacing Sentinel connectors.
- "Protect 15-year-old PLCs we cannot scan" → Defender for IoT passive SPAN/TAP sensor.

## 4. Key references (Microsoft Learn)

- Sentinel in the Defender portal / unified SOC: `learn.microsoft.com/azure/sentinel/microsoft-sentinel-onboard`, `.../microsoft-sentinel-defender-portal`
- Defender XDR ↔ Sentinel integration & free alert ingestion: `learn.microsoft.com/azure/sentinel/microsoft-365-defender-sentinel-integration`
- Defender for Identity entity tags: `learn.microsoft.com/defender-for-identity/entity-tags`
- MDE device risk in Intune compliance → CA: `learn.microsoft.com/intune/device-security/microsoft-defender/configure-integration`
- Defender CSPM / CIEM: `learn.microsoft.com/azure/defender-for-cloud/permissions-management`
- Defender for Servers plans: `learn.microsoft.com/azure/defender-for-cloud/plan-defender-for-servers-select-plan`
- Defender for IoT traffic mirroring & active monitoring: `learn.microsoft.com/azure/defender-for-iot/organizations/best-practices/traffic-mirroring-methods`
- Sentinel automation rules: `learn.microsoft.com/azure/sentinel/automate-incident-handling-with-automation-rules`

---

## 5. Flashcards (10)

**Q1.** What breaks, and what must you change, when you connect an existing Sentinel workspace to the Defender portal?
**A.** Inbound connector topology changes: with Defender XDR licensing, the Defender XDR connector is created automatically and the individual per-product alert connectors are disconnected. You must **disable emergency/Sentinel incident-creation rules** (incidents are created in the Defender portal), and you keep your existing ingestion connectors and data collections — they are not lost. Alerts/incidents ingest free; advanced-hunting tables are billed.

**Q2.** A detection for "sensitive group membership modification" never fires for your Exchange Organization Management group. Why?
**A.** Certain Defender for Identity detections depend on the **Sensitive** entity tag. Exchange servers are tagged sensitive by default, but groups/accounts such as custom privileged groups must be explicitly tagged (Settings → Identities → Sensitive) or be members of a default sensitive group. Also verify AD DS sensors are healthy and that the group was in sync at the time.

**Q3.** What are MDI honeytokens, and what makes them effective?
**A.** Decoy accounts tagged as **Honeytoken** that should never be used; any authentication, LDAP query, attribute modification, or group change involving them raises an alert (credential access, recon, persistence detections). Effective because legitimate activity is zero, so any hit is high confidence. MDI also exposes leaked-credentials posture for on-premises passwords (preview assessment).

**Q4.** How does "Defender XDR deception" differ from MDI honeytokens?
**A.** MDI honeytokens are AD account objects. Defender XDR **deception** creates and deploys authentic-looking **decoy accounts, decoy hosts, and lures** (e.g., fake cached credentials, fake file shares) to selected client devices via a deception rule, and raises high-confidence alerts when an attacker interacts with them — broader than AD accounts and aimed at detecting post-compromise credential access/hunting behavior.

**Q5.** Describe the full chain from an endpoint risk score to a blocked sign-in.
**A.** 1) Defender for Endpoint–Intune service-to-service connection; 2) devices onboarded to MDE (via Intune); 3) Intune compliance policy sets "Require the device to be at or under the machine risk score" to Clear/Low/Medium; 4) device exceeding the threshold is marked **non-compliant**; 5) Entra Conditional Access "Require device to be marked compliant" denies/blocks access. Note the threshold is a maximum allowed risk and "Clear" is the most secure setting.

**Q6.** Which Defender for Cloud plan gives attack path analysis, and where does CIEM live?
**A.** **Defender CSPM**. Attack path analysis, Cloud Security Explorer *and* **CIEM (Permissions Management)** are components of Defender CSPM, covering Azure, AWS, and GCP human and non-human identities. Cloud workload protection plans (Defender for Servers, Storage, Containers, etc.) do not provide attack path analysis or CIEM. Microsoft Entra Permissions Management is being deprecated; no separate purchase is required for CIEM.

**Q7.** What is the difference between an automation rule and a playbook, and what are the trigger limits?
**A.** An automation rule is Sentinel's trigger/condition/action orchestrator; a playbook is the Logic Apps workflow it invokes. Rule triggers: incident created, incident updated, alert created. In an alert-triggered automation rule, the **only available action is Run playbook**. Only incident-trigger playbooks can be called from incident-triggered rules, and Sentinel must be granted permission to the playbook's resource group.

**Q8.** A customer insists on keeping Splunk as their enterprise SIEM while adopting Defender XDR. What telemetry path does Microsoft recommend?
**A.** Stream to **Azure Event Hubs** — Defender XDR streaming API / Sentinel data export rules / Azure Monitor diagnostic settings — and ingest in Splunk with the Splunk Add-on for Microsoft Cloud Services (Event Hub input). Also note Sentinel free ingestion for Defender alerts/incidents (these are free in Sentinel, but exporting out is a normal Event Hubs cost path).

**Q9.** Which Defender for Servers plan do we need for agentless vulnerability scanning, file integrity monitoring, and JIT VM access?
**A.** **Plan 2** (Plan 1 = EDR/MDE-level protection plus core TVM). Plan 2 adds agentless machine scanning, FIM, regulatory compliance, OS posture/update assessments, JIT VM access, premium TVM features, network map, and the 500 MB/day ingestion benefit. Also: on-prem machines onboarded by installing the MDE agent directly instead of Azure Arc get only Plan 1-level functionality.

**Q10.** How do you monitor an isolated OT network without risking production?
**A.** Use **Defender for IoT OT network sensors** fed by SPAN/TAP/RSPAN/ERSPAN traffic mirroring; analysis is passive and local (Layer-6 DPI), with only telemetry to Azure. Avoid **active monitoring** (WMI, reverse DNS) unless planned with maintenance windows and an owner — it actively queries devices and may cause downtime. If a data diode is used, place the sensor outside the perimeter to keep it cloud-managed.

---

## 6. Exam Traps (5)

### Trap 1 — "Onboarding Sentinel to the Defender portal is just a UI change"
- ❌ **Distractor:** "Keep Sentinel analytics-rule incident creation enabled after onboarding so incidents still appear in Sentinel" / "Re-enable the individual Defender for Endpoint, Identity, and Office 365 alert connectors."
- ✅ **Correct:** After onboarding, all incident creation occurs in the Defender portal; **disable Sentinel incident-creation rules**. The Defender XDR connector is automatic and per-product alert connectors are disconnected by design. Existing ingestion connectors/log sources are preserved.
- **Why:** Duplicate incidents, desynced queues and broken automation (incident triggers never fire for Defender-portal-created incidents) are the observable symptoms. Remember: when onboarded, alert triggers only apply to Sentinel alerts.

### Trap 2 — Assuming Defender for Identity "just detects" everything on AD DS
- ❌ **Distractor:** "Deploy MDI sensors and rely on default detections for privileged-group changes" / "Write a custom Sentinel detection to tag Exchange Organization Management."
- ✅ **Correct:** Explicitly **tag** custom sensitive groups, accounts, and devices as **Sensitive** (Exchange servers are tagged by default); use **Honeytoken** tags for decoy accounts.
- **Why:** Sensitivity drives detection logic (e.g., sensitive group modification) and posture assessments like dormant sensitive entities. The exam phrases this as "campaign targeting Exchange Organization Management must generate an alert."

### Trap 3 — Choosing Defender for Servers Plan 1 for Plan 2 features
- ❌ **Distractor:** "Enable Defender for Servers Plan 1 to get agentless scanning, file integrity monitoring, and JIT VM access" / "Install the Defender for Endpoint agent directly on 200 on-premises servers and enable Plan 2."
- ✅ **Correct:** **Plan 2** for agentless scanning, FIM, JIT VM access, regulatory compliance, premium TVM, OS assessments; onboard on-premises/hybrid machines as **Azure Arc-enabled servers** for full Plan 2 value. BYOL Qualys/Rapid7 requires **no paid plan at all**.
- **Why:** The "agentless vs agent-based" and "Arc vs direct MDE onboarding" distinctions are the two most common server-protection distractors in SC-100.

### Trap 4 — Buying Entra Permissions Management for multicloud CIEM
- ❌ **Distractor:** "License Microsoft Entra Permissions Management to get least-privilege analysis for AWS, GCP, and Azure" / "Enable Defender for Servers to get CIEM and attack path analysis."
- ✅ **Correct:** Enable the **Defender CSPM** plan and turn on **CIEM (Permissions Management)**, agentless scanning, and (for containers) the agentless container posture extension in Defender for Cloud.
- **Why:** Permissions Management is on a deprecation path and its CIEM capabilities are delivered natively in Defender for Cloud. Attack path analysis and CIEM are posture (CSPM) features, not workload-protection-plan features.

### Trap 5 — "Scan the OT network" instead of "listen to it"
- ❌ **Distractor:** "Deploy active vulnerability scanning from Defender for Servers against the PLCs" / "Install MDE agents on the PLCs and engineering workstations for continuous monitoring" / "Place the sensor inside the perimeter behind the data diode and manage it from the cloud."
- ✅ **Correct:** Passive **OT network sensor** on SPAN/TAP with DPI; active monitoring (WMI/reverse DNS) is an optional, downtime-risking feature that needs a maintenance window. Sensors behind a data diode on the inside are air-gapped and locally managed.
- **Why:** OT availability dominates. Any option that introduces active probes, agents on legacy devices, or inline blocking should be eliminated immediately.

---

## 📄 File 3 — `sc100-03-purview-data-protection-encryption.md`

> **Topic Set 3: Microsoft Purview, Data Protection, Governance & Encryption**
> **Primary domains:** 4 (Data security & Microsoft 365); secondary: 2 (regulatory compliance), 3 (storage/database protection).

# SC-100 Summary — Microsoft Purview, Data Protection, Governance & Encryption

## 3.1 Capability map

| Area | Design intent | Key implementation facts & limits |
|---|---|---|
| **Purview Data Map** | Know what data you have and what it contains | Automated metadata scanning (Data Map scans) across Azure data sources (Storage, SQL, Synapse, ADLS, Cosmos DB), on-prem, and multicloud via self-hosted integration runtime; Classifications use **sensitive information types** + customer classifications; scanning classifies and labels metadata, not the content itself. Consumed by Purview Data Catalog, DLP, and **Defender for Cloud's sensitive data discovery / data security posture** to triage PII alerts across cloud stores. |
| **Purview DLP** | Stop exfiltration of sensitive content | Policy locations include Exchange Online, SharePoint Online, OneDrive, Teams chats/channel messages, Defender for Cloud Apps (cloud apps), on-premises scanner, and Copilot locations. Actions: block with/without override, restrict access (encrypt), audit, policy tips. Policies default to **simulation / test-with-policy-tips** before full blocking; enforce explicit **Block** only after tuning. Teams DLP for chats/channels requires the Microsoft Communications DLP service in licensing. |
| **Information Barriers (IB)** | Isolate internal segments (conflict of interest / wall-crossing) | Segments + block/allow IB policies; enforced in **Teams (chat, channels, meetings, user lookup/people picker), SharePoint, OneDrive**. Limits: **two-way only**, **not for Exchange Online email** (use mail flow rules), **not cross-tenant**, requires **scoped directory search** enabled in Teams before policy works. IB is independent from eDiscovery compliance boundaries. SharePoint sites: IB-aware via segment association; shared channels have documented behavior (external orgs' IB doesn't apply across tenants). |
| **Compliance Manager** | Continuous, auditable regulatory posture | Pre-built assessments (GDPR, NIST, ISO, local regs) + custom assessments, **improvement actions**, and a **compliance score** (percentage of achieved points). Scoring combines Microsoft-managed actions and customer actions; automated testing signals come from **Microsoft Secure Score**, **Defender for Cloud** (Azure/AWS/GCP, scored per subscription), built-in Purview signals, and connectors (Salesforce, Zoom). It assesses and evidences — it does not enforce, and it does not certify the organization. Premium templates/assessments require licensing. |
| **SharePoint/OneDrive versioning** | Recover from in-place ransomware encryption | Version history lets you restore a prior version of an item; **Files Restore / Restore your OneDrive** rolls back a whole library to a point in time (default 30 days from the library recycle bin retention). **Recycle Bin** is for *deletion*: first stage (site/library) then second stage (site collection) — it does not restore encrypted content. |
| **Always Encrypted (Azure SQL)** | Keep DBAs and privileged cloud admins away from plaintext | Client-side encryption: **column encryption keys (CEKs) are encrypted by column master keys (CMKs)** stored in **Azure Key Vault, Windows certificate store, or HSM**; the database stores only key metadata. Data is encrypted/decrypted by the **client driver**, so the database engine, DBAs, Microsoft admins, and queries return ciphertext. Limitations: default is **deterministic/randomized** with **equality** and limited point lookups; `LIKE`/range/joins need **secure enclaves** (and enclave attestation). Key provisioning cannot be done in T-SQL — must be outside the database. |
| **TDE vs Always Encrypted** (distractor axis) | — | **TDE** encrypts the database at rest; privileged database users (and often admins via RBAC control) still query plaintext. **Dynamic Data Masking** only masks output for non-privileged users and is not encryption. **Row-Level Security** filters rows, not columns, and is still bypassable by configured admins. |
| **Storage redundancy & keys** | Regional durability with defined RPO | **LRS / ZRS / GRS / GZRS**, plus read-access variants **RA-GRS / RA-GZRS**. GRS/GZRS secondary is **not readable** until failover; **RA-GRS/RA-GZRS expose a secondary read endpoint**, data is **asynchronously** replicated (Last Sync Time; RPO ~15 min, not guaranteed), and apps must be **explicitly configured** to use the secondary endpoint. **Azure Files doesn't support RA-GRS/RA-GZRS.** Microsoft-managed keys require no key infrastructure and fully support geo-replication; customer-managed keys add Key Vault dependency and rotation/lifecycle obligations. |

## 3.2 "Requirement → control" decision rules

- "Discover PII across Azure SQL, ADLS, Cosmos, and AWS RDS, and prioritize exposed stores" → **Purview Data Map scans + Defender for Cloud data security posture**.
- "DBA must not be able to read the salary column" → **Always Encrypted** (with secure enclave if range queries are needed).
- "Encrypt all databases at rest with zero app changes" → **TDE**.
- "Stop users pasting card numbers into Teams" → **Purview DLP for Teams** with Block.
- "Finance and trading must not see each other in Teams/SharePoint" → **Information Barriers** (email handled by mail flow rules).
- "For a specific long-running Excel task, users need extra time and cannot be blocked mid-work" → DLP override with business justification + audit.
- "Prove GDPR control coverage to auditors" → **Compliance Manager** assessment + improvement actions + export.
- "Ransomware encrypts files in place; goal is minutes-to-restore" → **Files Restore / versioning**, with Recycle Bin/backups as secondary.

## 3.3 Sensitivity-label / DLP design notes

- DLP policies can be deployed as **simulation (test with policy tips)** → then enforce; separate policies per location and per data class to keep policy evaluation predictable.
- DLP **block** actions are available for Exchange (block message), SharePoint/OneDrive (block access, encrypted), Teams (block message), and cloud apps via Defender for Cloud Apps policies.
- Labels and DLP compose: label-encrypted items with user-defined permissions restrict other services (e.g., Copilot can't access double-key-encrypted or restricted content).

## 4. Key references (Microsoft Learn)

- Information Barriers overview & Teams behavior: `learn.microsoft.com/purview/information-barriers`, `.../information-barriers-teams`
- Compliance Manager scoring & automated testing: `learn.microsoft.com/purview/compliance-manager-scoring`, `.../compliance-manager-improvement-actions`
- Always Encrypted key management: `learn.microsoft.com/sql/relational-databases/security/encryption/overview-of-key-management-for-always-encrypted`
- Azure Storage redundancy / read access to secondary: `learn.microsoft.com/azure/storage/common/storage-redundancy`
- Defender for Cloud sensitive data discovery: `learn.microsoft.com/azure/defender-for-cloud/concept-data-security-posture-prepare`

---

## 5. Flashcards (10)

**Q1.** What does Purview Data Map actually do, and how does it connect to Defender for Cloud?
**A.** Data Map runs **automated scans** that collect metadata from sources (Azure Storage, Azure SQL, Synapse, ADLS, Cosmos, on-prem/multicloud via self-hosted IR), applies **classifications** (sensitive information types / custom), and builds a searchable catalog. Defender for Cloud's **sensitive data discovery** integrates Purview sensitive information types and labels to identify and prioritize cloud data stores containing sensitive data (data security posture), letting you triage PII alerts and attack paths.

**Q2.** DLP must "explicitly block" card numbers across Exchange, SharePoint, OneDrive, and Teams. What is the design sequence?
**A.** Create one DLP policy per logical scope (or a single policy with all locations), select the sensitive information type/threshold, set actions to **Block** (Exchange: block message; SharePoint/OneDrive: block access; Teams: block chat/channel message), include policy tips and user overrides + justification if operationally required, and **first run in simulation / test-with-policy-tips mode** to tune false positives, then switch to enforce. Licensing: Teams DLP requires Microsoft Communications DLP (E5/A5/G5, Purview suite).

**Q3.** Finance and Research must not communicate. Which control, and what are its hard limits?
**A.** **Purview Information Barriers** (segments + IB policy, e.g., block Finance↔Research). Limits: two-way restrictions only; **no Exchange Online email control** (use mail flow rules); no cross-tenant barriers; requires **scoped directory search** enabled in Teams; enforced across Teams, SharePoint and OneDrive; independent from eDiscovery compliance boundaries.

**Q4.** How is the Compliance Manager compliance score calculated, and where do the data points come from?
**A.** Points are awarded for completing **improvement actions**, weighted by risk/impact and whether mandatory vs discretionary, preventative/detective/corrective; points are per action per assessment (technical actions once per tenant). Score = achieved/possible points across tracked assessments, starting from the Microsoft 365 data protection baseline. Automated testing signals include Microsoft Secure Score actions, **Microsoft Defender for Cloud** (per-subscription scoring for Azure/AWS/GCP), built-in Purview solution signals, and non-Microsoft connectors.

**Q5.** Ransomware encrypts thousands of files in place. Which recovery features apply, and which ones don't?
**A.** **Versioning/version history** and **Files Restore / Restore your OneDrive** restore content to a previous point in time (bulk restore window governed by library recycle bin retention, default 30 days). The **Recycle Bin** (first- and second-stage) recovers *deleted* items only — encrypted files were not deleted. Backups/immutable copies remain the last line of defense. Key nuance for the exam: versioning helps only while versions exist; if the attacker encrypts repeatedly, use bulk restore rather than per-file restore.

**Q6.** Explain Always Encrypted key architecture in one breath, and what the DBA can see.
**A.** CMK (in Azure Key Vault / cert store / HSM) encrypts CEKs; CEKs encrypt column data; the database stores only metadata about keys. The **client driver** encrypts parameters and decrypts results, so the database engine, DBAs, and privileged cloud admins only ever see ciphertext; queries against encrypted columns return encrypted values.

**Q7.** When do you need Always Encrypted **with secure enclaves**?
**A.** When queries must perform **rich computations** on encrypted data — range comparisons, `LIKE`/pattern matching, sorting, joins on encrypted columns, in-place re-encryption of existing data — that plain Always Encrypted (deterministic/randomized, equality/point lookups) can't support. Enclaves require a supported driver plus **enclave attestation** (e.g., Microsoft Azure Attestation for Azure SQL).

**Q8.** Compare TDE, Always Encrypted, Dynamic Data Masking, and RLS for the requirement "contractors and DBAs must not see national ID numbers stored in a column."
**A.** **Always Encrypted** is the only one that cryptographically withholds plaintext from the database engine/DBA. TDE protects data at rest but authorized DB users see plaintext. DDM is presentation masking (privileged users with UNMASK / direct queries see real data). RLS filters rows, not columns, and admins can circumvent.

**Q9.** Why RA-GRS instead of GRS, and what must the application do?
**A.** GRS keeps the secondary unreadable until failover; **RA-GRS** adds a readable secondary endpoint so read-only workloads can continue during a primary-region outage, with **asynchronous** replication (expect ~15-minute RPO, check Last Sync Time) and potentially stale reads. The app must be **explicitly configured** to use the secondary endpoint — failover is not automatic for reads. Azure Files does not support RA-GRS/RA-GZRS.

**Q10.** What is the trade-off between Microsoft-managed keys and customer-managed keys for a geo-replicated storage account?
**A.** Microsoft-managed keys: zero key infrastructure, automatic rotation, and transparent compatibility with geo-replication — best when "automated regional replication" is the requirement. Customer-managed keys (Key Vault) give control over rotation/revocation and separation of duties, but introduce Key Vault availability/permission dependencies and lifecycle work — the classic exam mistake is adding CMK complexity when no external key-control requirement exists.

---

## 6. Exam Traps (5)

### Trap 1 — Picking TDE, DDM, or RLS for "DBAs must not read the column"
- ❌ **Distractor:** "Enable Transparent Data Encryption" / "Create a dynamic data masking rule" / "Use Row-Level Security" / "Remove db_datareader from the DBA".
- ✅ **Correct:** **Always Encrypted** (CMK in Azure Key Vault), so the engine and privileged admins only ever handle ciphertext.
- **Why:** Only client-side encryption removes plaintext from the database trust boundary. TDE is at-rest only, DDM is display masking, RLS is row filtering, and DBA permission changes are governance (not technical) controls that can be re-granted.

### Trap 2 — Using Information Barriers for content-based blocking or for email
- ❌ **Distractor:** "Create an Information Barrier policy to block Teams messages that contain credit card numbers" / "IB will also block emails between Finance and Research" / "IB prevents communication with the partner's tenant."
- ✅ **Correct:** Content-based blocking = **Purview DLP** (Teams location, Block action). Email segment isolation = **Exchange mail flow rules**. Cross-tenant = not supported by IB.
- **Why:** IB is a *who talks to whom* control (segments), two-way only, and explicitly does not govern Exchange Online email. Mixing IB with DLP is a very frequent SC-100 scenario twist.

### Trap 3 — Ransomware recovery: Recycle Bin vs versioning/Files Restore
- ❌ **Distractor:** "Increase the SharePoint Recycle Bin retention to 93+93 days so ransomware-encrypted files can be restored" / "Enable second-stage recycle bin."
- ✅ **Correct:** **Versioning + Files Restore / Restore your OneDrive** for in-place encryption; Recycle Bin is for deletions.
- **Why:** Encrypted files still exist — they simply have bad content. Recovery = restore an older version or roll back the library. Also remember that version history is not a backup; pair with immutable backups for ransomware resilience (Domain 1).

### Trap 4 — Treating Compliance Manager as an enforcement/certification engine
- ❌ **Distractor:** "Compliance Manager will remediate non-compliant settings and certify the tenant against GDPR" / "The compliance score is the same as the Microsoft Secure Score" / "Compliance Manager only works for Microsoft 365 data."
- ✅ **Correct:** It **assesses and evidences** via improvement actions and a compliance score; automated signals come from Secure Score, Defender for Cloud (Azure/AWS/GCP), Purview solutions and connectors; premium assessments are licensed; the score reflects completed actions, not an audit certification.
- **Why:** SC-100 tests whether you know which components *enforce* (Azure Policy, DLP, Defender for Cloud) vs *measure* (Compliance Manager, Secure Score, MCSB dashboard).

### Trap 5 — Assuming GRS secondary is readable, or that Azure Files supports RA-GRS
- ❌ **Distractor:** "Use GRS so the app can read from the secondary region during an outage" / "Configure RA-GRS for the Azure Files share" / "Replication to the secondary is synchronous, so RPO is zero."
- ✅ **Correct:** **RA-GRS / RA-GZRS** for read access to the secondary; replication is **asynchronous** with a non-guaranteed ~15-minute RPO; the app must point to the secondary endpoint; **Azure Files does not support RA-GRS/RA-GZRS**.
- **Why:** Three independent facts the exam probes: read-access variants vs plain GRS, async RPO, and the Azure Files exception.

---

## 📄 File 4 — `sc100-04-azure-network-infrastructure-governance.md`

> **Topic Set 4: Azure Network Security, Infrastructure & Cloud Governance**
> **Primary domains:** 3 (Infrastructure — posture, network, SSE, servers); secondary: 1 (CAF/WAF, landing zones, MCRA/Zero Trust).

# SC-100 Summary — Azure Network Security, Infrastructure & Cloud Governance

## 4.1 PaaS connectivity decision tree

```mermaid
flowchart TD
    Q1{"Which direction is private?"}
    Q1 -->|"Inbound: clients/VNet/apps must reach the PaaS resource privately"| PE["Azure Private Endpoint (Private Link)<br/>private IP NIC in your VNet + private DNS zone"]
    Q1 -->|"Outbound: App Service / Functions must reach a VNet-private resource"| VI["Virtual Network Integration<br/>(delegated subnet, outbound only)"]
    Q1 -->|"Simple VNet boundary, low exfiltration risk, free"| SE["Service Endpoint<br/>(no private IP; resource still public unless ACLs applied)"]
    Q1 -->|"Expose your own service privately to other tenants/VNets"| PLS["Private Link Service (+ consumer Private Endpoint)"]
    PE --> PUB["Also set: public network access = Disabled,<br/>private DNS zone linked to VNets"]
```

## 4.2 Core capability summary

| Area | Design intent | Key implementation facts & limits |
|---|---|---|
| **Private Endpoint vs Service Endpoint vs VNet Integration** | Correct private connectivity per direction | **Private Endpoint** = inbound private IP for the *PaaS resource* (DNS integration via private DNS zone is required; traffic never leaves the Microsoft backbone; supports on-prem via VPN/ExpressRoute). **Service Endpoint** = extends VNet identity to the PaaS service, no private IP, resource still has a public endpoint (better for simple allow-listing, weaker exfiltration control). **VNet Integration** = App Service/Functions outbound calls only — it does **not** grant inbound private access; requires a delegated subnet (`Microsoft.Web/serverFarms`). Private endpoints and VNet integration must use **different subnets**. |
| **Azure Front Door + WAF** | Global HTTP(S) entry point with L7 inspection | Front Door is a global anycast reverse proxy/CDN; **WAF policy** attaches at profile/domain/route scope and **policies are not inherited** — include baseline rules at each scope. Modes: **Detection** vs **Prevention**. Managed rule sets (OWASP/DRS), bot manager, custom rules. Front Door WAF supports a **service tag match condition** to act on the original client address (NSGs at the origin only see Front Door addresses). |
| **Protecting the origin** | Ensure traffic only arrives via Front Door | Two layers: **Private Link origin** (Front Door **Premium**) or, for public origins, **NSG allow `AzureFrontDoor.Backend` service tag** (never hard-coded IPs) **plus** validate the **`X-Azure-FDID`** header in the app. IP filtering alone is insufficient because the address space is shared with other Azure tenants. Front Door does **not** support mTLS to origins; mTLS is supported client→Front Door (Premium). App Service access restrictions can also enforce Front Door-only. |
| **Azure landing zones** | Build in secure configuration by default | Cloud Adoption Framework landing zones provide pre-configured governance: management groups, subscription strategy, hub/spoke or Virtual WAN networking, identity, RBAC, and **Azure Policy** assignments aligned to the **Microsoft Cloud Security Benchmark (MCSB)** — specifically **PV-1 "Define and establish secure configurations"** (baselines → landing zone → IaC → WAF pillar). Landing zones accelerate compliance; they are not a runtime control. |
| **Azure Policy: modify, append, deny, DINE** | Enforce and remediate configuration at scale | **Deny** blocks new/updated noncompliant resources. **Append** adds fields at create/update but does **not** fix existing resources and can't remediate. **Modify** adds/replaces/removes tags and supported aliases, requires a **managed identity** and a **remediation task** for existing resources, needs `roleDefinitionIds` (full role resource IDs, not names — must at least include Contributor/Tag Contributor operations), and `mode: indexed` for tags. **DeployIfNotExists** deploys a related resource/template with remediation. |
| **Azure Arc** | One control plane for hybrid and multicloud servers | **Arc-enabled servers** project on-prem/AWS/GCP machines into Azure Resource Manager, enabling **Azure Policy guest configuration, Defender for Cloud (Defender for Servers full feature set), Azure Monitor, Update Manager, Machine Configuration**. Requires outbound 443 only; no inbound ports. Arc doesn't replace AD DS; it does not make an on-prem server an Azure VM. |
| **Just-in-time (JIT) VM access** | Remove always-open management ports | **Defender for Servers Plan 2** feature (Defender for Cloud). Creates NSG/Azure Firewall **deny** rules for selected ports (22/3389/5985/5986 defaults), then on approved request opens the port for the requested source IP and time window (default max **3 hours**) and reverts. Requires **Azure RBAC** permission to the VM; user-supplied IP range must be right (proxy). Works with ARM VMs and Azure Firewall in the same VNet; does **not** support classic VMs or firewalls governed by **Azure Firewall Manager** policies. JIT is a network control; **PIM** is the identity/role JIT control; **Azure Bastion** is the alternative access plane — they compose. |

## 4.3 "Requirement → control" decision rules

- "App Service must be reachable only privately from a VNet, and must call Azure SQL privately" → **Private Endpoint on App Service (inbound)** + **VNet Integration (outbound)** + **Private Endpoint on Azure SQL** + private DNS zones + public network access disabled.
- "Global web app with OWASP protection; origin must reject direct internet traffic" → **Front Door + WAF (Prevention)** + **Private Link origin** (Premium) or `AzureFrontDoor.Backend` service tag + `X-Azure-FDID` check.
- "Tag remediation and enforcement across existing subscriptions" → **Azure Policy modify + remediation task + managed identity** (deny for new resources).
- "On-prem and AWS servers must appear in Defender for Cloud with full defense features" → **Azure Arc-enabled servers**.
- "RDP must not be open 24×7; approver-driven, time-bound" → **JIT VM access** (+ PIM for the role, Bastion for the access path).
- "Baseline secure configuration for every new workload" → **landing zone + MCSB PV-1 + IaC (Bicep/Template Specs)**.
- "Zero Trust / MCRA alignment" → verify explicitly (identity + device + network signals), least privilege (PIM, JIT, scoped roles), assume breach (segment, monitor, egress filtering).

## 4.4 Key references (Microsoft Learn)

- Private PaaS access decision guide: `learn.microsoft.com/azure/networking/design-guide/private-platform-as-a-service`
- App Service VNet integration vs private endpoint: `learn.microsoft.com/azure/app-service/overview-vnet-integration`
- Front Door origin security / `X-Azure-FDID` / service tag: `learn.microsoft.com/azure/frontdoor/origin-security`
- Front Door WAF service tag match: `learn.microsoft.com/azure/web-application-firewall/afds/service-tag-match-condition`
- MCSB PV-1: `learn.microsoft.com/security/benchmark/azure/mcsb-v2-posture-vulnerability-management`
- Azure Policy modify effect: `learn.microsoft.com/azure/governance/policy/concepts/effect-modify`
- JIT VM access: `learn.microsoft.com/azure/defender-for-cloud/just-in-time-access-overview`

---

## 5. Flashcards (10)

**Q1.** Distinguish Private Endpoint, Service Endpoint, VNet Integration, and Private Link Service in one sentence each.
**A.** Private Endpoint = private IP NIC in your VNet that front-ends a specific PaaS resource (**inbound**, needs private DNS). Service Endpoint = extends the VNet identity to the PaaS service while the resource keeps its public endpoint (no private IP). VNet Integration = **outbound** connectivity from App Service/Functions into a VNet via a delegated subnet. Private Link Service = you publish *your own* service privately so consumers create Private Endpoints in their VNets (no peering required).

**Q2.** Why does an Azure SQL private endpoint "work" at the network layer but app connections still fail?
**A.** DNS. Clients must resolve the SQL FQDN to the private endpoint's private IP through a **private DNS zone** (`privatelink.database.windows.net`) linked to the client VNets (and resolvable from on-prem). Also confirm **public network access is disabled** and that the App Service uses VNet Integration on a subnet different from the one used by its own private endpoint.

**Q3.** What must you do at the origin so that internet clients cannot bypass Front Door?
**A.** Either use **Private Link origins** (Front Door Premium) so the origin has no public endpoint, or for public origins: restrict inbound 80/443 in the NSG/App Service access restriction to the **`AzureFrontDoor.Backend` service tag** and reject requests missing/with a wrong **`X-Azure-FDID`** header matching your profile ID. Never hard-code Front Door IPs (they change), and remember Front Door's address space is shared with other tenants, so IP filtering alone is not sufficient.

**Q4.** Where is WAF enforced, and what are the scoping rules for Front Door WAF policies?
**A.** Azure Front Door WAF inspects at the Front Door edge (global PoPs) using a WAF policy in **Prevention** or **Detection** mode, with managed rule sets, bot management, and custom rules. Policies attach at profile, domain, or route level and are **not inherited**, so a route/domain-level policy must include the baseline protections you need. Front Door's WAF also supports a **service tag match condition** for evaluating the original client against Azure service tag ranges.

**Q5.** Which landing-zone artifact satisfies MCSB **PV-1**, and what does PV-1 require?
**A.** PV-1 ("Define and establish secure configurations") is satisfied by defining **security configuration baselines** per resource type using the MCSB and service baselines, accelerating deployment with **Azure landing zones** (which ship RBAC, policy and networking guardrails), codifying them with **IaC** (Bicep/Template Specs), and following the WAF security pillar. In Defender for Cloud, compliance against MCSB is monitored in the regulatory compliance dashboard.

**Q6.** A tag policy must fix existing resources and block new ones. Which effects, and what configuration is mandatory?
**A.** Use **Deny** for new/updated noncompliant resources and **Modify** for existing ones. Modify requires a **managed identity** on the assignment, `roleDefinitionIds` referencing **full role definition resource IDs** (permissions must cover Contributor/Tag Contributor operations), `mode: indexed` for tag operations, and running a **remediation task** to fix existing resources. **Append** cannot remediate existing resources.

**Q7.** What does Azure Arc enable for a server in a datacenter, and what connectivity does it require?
**A.** Projecting the machine as an **Azure Arc-enabled server** resource so Azure Policy (guest configuration), Defender for Cloud / Defender for Servers, Azure Monitor, and Update Manager can manage it uniformly with Azure VMs. It requires outbound HTTPS (443) to Arc/required endpoints — no inbound ports, no VPN needed. It does not domain-join the server or make AD DS unnecessary.

**Q8.** Describe how JIT VM access works end-to-end and its prerequisites.
**A.** Defender for Servers **Plan 2** creates deny rules on selected ports in the NSG/Azure Firewall; the user requests access with source IP and time window; Defender for Cloud checks **Azure RBAC** permission for that VM, then temporarily allows the port from the requested IP for the window (default max 3 hours) and restores the deny rule after expiry (existing connections aren't dropped). Supported: ARM VMs, Azure Firewall in the same VNet, AWS EC2 (preview); not classic VMs or Firewall Manager-managed firewalls. Unsupported VMs include those without an NSG/firewall.

**Q9.** How do JIT VM access, PIM, and Azure Bastion complement each other in a Zero Trust design?
**A.** PIM makes the *role* just-in-time and approval-gated (identity plane), JIT VM access opens the *port* only for the approved source IP and duration (network plane), and Bastion provides the RDP/SSH path without exposing a public IP to the VM at all (access plane). Conditional Access gates the Azure portal/CLI session (authentication plane). This layered model is the MCRA/Zero Trust pattern the exam expects.

**Q10.** When would you choose Service Endpoints over Private Endpoints?
**A.** When you need simple VNet-restricted access at no cost with low exfiltration risk, when the PaaS service has no Private Link support, or in dev/test. Private Endpoints are preferred for production, sensitive data, compliance and strongest exfiltration protection — and they also work from on-premises and peered/other networks via DNS, which service endpoints do not.

---

## 6. Exam Traps (5)

### Trap 1 — Using the wrong PaaS primitive (direction confusion)
- ❌ **Distractor:** "Enable VNet Integration on the App Service so the App Service is reachable only from the VNet" / "Create a private endpoint on the App Service so the App Service can reach the SQL database" / "Service endpoints provide a private IP for Azure SQL."
- ✅ **Correct:** **Private Endpoint = inbound private access** to the resource; **VNet Integration = outbound from App Service**; **Service Endpoints = VNet identity extension, no private IP**.
- **Why:** Most PaaS scenarios are two-directional (app must be reached privately *and* must call a database privately). Name both controls and remember the two subnets/DNS requirements.

### Trap 2 — Believing the WAF protects the origin
- ❌ **Distractor:** "Deploy Front Door with WAF and the origin is protected, including from direct-to-origin attacks" / "Allow the Front Door IP addresses in the NSG" / "Front Door validates the origin certificate via mTLS."
- ✅ **Correct:** WAF only inspects traffic that *passes through* Front Door. Origin protection requires **Private Link origin** or **`AzureFrontDoor.Backend` service tag + `X-Azure-FDID` header validation** at the application. Front Door does not do mTLS **to** the origin.
- **Why:** This tests whether you know where the enforcement point is, and that Front Door's IP ranges are shared and dynamic.

### Trap 3 — "Policy will fix existing resources automatically"
- ❌ **Distractor:** "Assign an Azure Policy with the append effect to add missing tags to existing resources" / "Use deny to remediate existing noncompliant assets" / "Put the role display name in roleDefinitionIds."
- ✅ **Correct:** **Modify** (+ managed identity + **remediation task**) for existing; **Deny** only blocks new/updated; `roleDefinitionIds` must be **full role resource IDs** (e.g., `/providers/microsoft.authorization/roleDefinitions/b24988ac-...` for Contributor), and the role must include Contributor/Tag Contributor permissions.
- **Why:** Azure Policy effects are frequently mixed up. Remember: append = create/update only; modify/deployIfNotExists = remediation-capable; deny = preventive; audit = reporting.

### Trap 4 — JIT VM access plan and scope assumptions
- ❌ **Distractor:** "Enable JIT VM access in Defender for Servers Plan 1" / "JIT works for classic VMs and Azure Firewall Manager policies" / "JIT is the same control as PIM."
- ✅ **Correct:** JIT VM access is a **Defender for Servers Plan 2** feature; ARM VMs (+ AWS EC2 preview) only; Azure Firewall must be in the same VNet and **not** managed by Azure Firewall Manager; PIM is the identity JIT control, Azure Bastion is the access path.
- **Why:** The exam tests the plan boundary and the "unsupported" list, which is short and easy to memorize: no classic VMs, no Firewall Manager, needs NSG or firewall.

### Trap 5 — Direct agent onboarding instead of Azure Arc
- ❌ **Distractor:** "Install the Defender for Endpoint agent directly on the datacenter servers to get the full Defender for Servers Plan 2 feature set" / "Azure Arc is required only for Azure VMs" / "Arc requires inbound VPN connectivity to each server."
- ✅ **Correct:** Onboard on-premises/multicloud servers as **Azure Arc-enabled servers** for full Plan 2 functionality (agentless scanning, FIM, OS assessments, policy guest configuration, Defender for Cloud integration). Direct MDE onboarding without Arc gives Plan 1-level capability (plus premium TVM features in P2). Arc is outbound HTTPS only.
- **Why:** This is the canonical hybrid-server design question: Arc is the projection layer that makes non-Azure machines first-class Azure resources.

---

## 📄 File 5 — `sc100-05-devsecops-app-security-endpoint-privilege.md`

> **Topic Set 5: DevSecOps, App Security & Modern Endpoint Management**
> **Primary domains:** 4 (Applications security, threat modeling, developer standards); secondary: 3 (endpoints/privileged access), 1 (resilience).

# SC-100 Summary — DevSecOps, Application Security & Endpoint Privilege Management

## 5.1 Secure development lifecycle (SDL) flow

```mermaid
flowchart LR
    D["Design<br/>Threat model: DFD + STRIDE<br/>trust boundaries, mitigations"] --> C["Commit / Build<br/>SAST • secret scanning • SCA<br/>IaC scanning"]
    C --> T["Test / Stage<br/>DAST • IAST • API fuzzing<br/>pen test"]
    T --> R["Release<br/>artifact signing • container scan<br/>approvals / gates"]
    R --> O["Operate<br/>Defender for Cloud Apps/<br/>Defender CSPM code-to-cloud"]
    O -->|feedback into backlog| D
```

## 5.2 Core capability summary

| Area | Design intent | Key implementation facts & limits |
|---|---|---|
| **Threat modeling** | Find design-level threats before code | **Microsoft Threat Modeling Tool**: build a **Data Flow Diagram (DFD)** (processes, data stores, external entities, data flows, **trust boundaries**), generate threats with **STRIDE**, then triage to mitigations/out-of-scope; produces a report as an SDL artifact. **STRIDE** = Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege. Threat modeling is a **design-time, architecture** activity — it is not a scan, not a pen test, and not done only at release. Do it per major change and for third-party/business-critical apps. |
| **SAST** | Find insecure code before it runs | Static analysis of **source code** in the **repo/commit/PR/build** stage — no running application, no environment. Detects injection flaws, hard-coded secrets, insecure crypto, dangerous APIs. Trade-off: false positives, needs triage + developer ownership; break-the-build thresholds. |
| **DAST** | Find runtime/web-facing vulnerabilities | Tests a **running application** (test/QA/staging environment) from the outside, black-box: auth/session issues, injection, misconfigurations, headers/TLS, OWASP Top 10. Cannot see source; needs a deployed environment; typically post-build, pre-release. |
| **SCA / secret scanning / IaC** | Supply chain and configuration safety | SCA reviews open-source dependencies and CVEs; secret scanning catches committed credentials; IaC scanning validates Bicep/ARM/Terraform before deployment. All are distinct from SAST/DAST and each other — SC-100 likes asking which control belongs at which stage. |
| **DevOps security in Defender for Cloud** | Code-to-cloud visibility and prioritization | Connect **GitHub, Azure DevOps, GitLab**; DevOps security shows findings from code, secrets, dependency, and IaC scans plus posture recommendations (branch protection, secret scope, multi-reviewer approvals). **IaC scanning** works without GitHub Advanced Security; **code/secret/dependency findings in Azure DevOps repos require GitHub Advanced Security for Azure DevOps (GHAzDO)**. Defender CSPM adds code-to-cloud context, attack path linkage and cloud security explorer queries. |
| **Endpoint Privilege Management (EPM)** | Least privilege on Windows endpoints | Intune **add-on** (standalone or Intune Suite) — requires extra licensing; **Windows only**. Users stay **standard users**; **elevation rules** = a *detection* (file hash, publisher certificate, file name/path, version, product attributes) + an *elevation action* (automatic, user-confirmed, support-approved) plus child-process behavior. Requires an **elevation settings policy** to enable EPM on devices; supports audit-only mode and reporting of managed/unmanaged elevations. |
| **EPM rule strength** | Prevent "rule hijacking" | **File hash = strongest** (highly recommended); **certificate = strong but broad** (any app signed by that cert matches — caution with vendors who reuse certs); **file name/path = weakest** (user-writable dirs make it trivially bypassable). One of hash/certificate is **mandatory**. **"Allow child processes to run elevated"** skips rule evaluation, including deny rules — avoid broad rules for shells/script engines. Automatic elevation should be used sparingly. |

## 5.3 "Requirement → control" decision rules

- "Find architectural flaws in a new payment service before coding" → **Threat modeling (DFD + STRIDE)** with the Microsoft Threat Modeling Tool.
- "Stop SQL injection from reaching main" → **SAST gate** in the pull request/build.
- "Find authentication bypass in the deployed staging web app" → **DAST** in the test/staging stage.
- "Know if our Azure Repos contain leaked secrets" → **GHAzDO + Defender for Cloud DevOps security** (secret scanning findings); without GHAzDO only IaC/posture findings appear.
- "Standard users must install an approved driver/run a diagnostics tool with elevation" → **Intune EPM elevation rule** (hash + cert, user-confirmed or support-approved), remove local admin (use **Windows LAPS** to manage the local administrator account).
- "Users need local admin occasionally" → don't grant admin; **EPM support-approved elevation** + LAPS rotation.

## 5.4 Key references (Microsoft Learn)

- EPM overview, licensing, elevation rules: `learn.microsoft.com/intune/epm/overview`, `.../epm/create-elevation-rules`
- EPM deployment planning / security recommendations: `learn.microsoft.com/intune/epm/deployment-planning`
- Defender for Cloud DevOps security & support matrix: `learn.microsoft.com/azure/defender-for-cloud/defender-for-devops-introduction`, `.../devops-support`
- Threat modeling in SDL / STRIDE (Microsoft Learn SDL practices): `learn.microsoft.com/compliance/assurance/assurance-threat-modeling`
- Secure DevOps environments (Zero Trust for developers): `learn.microsoft.com/security/zero-trust/develop/secure-devops-environments-zero-trust`

---

## 5.5 Flashcards (10)

**Q1.** What are the essential elements of a threat model, and which tool produces it?
**A.** A **Data Flow Diagram** showing external entities, processes, data stores, data flows, and **trust boundaries**; **STRIDE** threat enumeration per element/boundary; assumptions; threat → mitigation/decision table; and validation with the team. Produced with the **Microsoft Threat Modeling Tool** as part of SDL, revisited on major design changes and for business-critical third-party apps.

**Q2.** Map STRIDE categories to typical mitigations.
**A.** **S**poofing → authentication (MFA, certificate auth, OAuth/OIDC); **T**ampering → integrity (signing, MACs, TLS, input validation); **R**epudiation → non-repudiation (audit logging, timestamping); **I**nformation disclosure → confidentiality (encryption at rest/in transit, least privilege); **D**enial of service → availability (rate limiting, WAF/DDoS protection, quotas); **E**levation of privilege → authorization (RBAC, least privilege, containment).

**Q3.** At which pipeline stage does SAST run, and at which stage does DAST?
**A.** **SAST** runs early — commit/PR/build — against source code with no running app. **DAST** runs later — test/validation/staging — against a deployed, running application. Putting DAST in pre-commit or SAST in production are both wrong answers.

**Q4.** Which additional checks sit beside SAST/DAST, and what does each catch?
**A.** **SCA/dependency scanning** – vulnerable open-source packages and licenses; **secret scanning** – credentials/tokens committed to repos (and git history); **IaC scanning** – misconfigured Bicep/ARM/Terraform before deployment; **container image scanning** – base image CVEs; **API testing/fuzzing** – API-specific issues. Each maps to a different lifecycle stage and a different risk class.

**Q5.** We use Azure Repos. We want code vulnerability and secret findings in Defender for Cloud. What licensing is required?
**A.** **GitHub Advanced Security for Azure DevOps (GHAzDO)** — without it, Defender for Cloud DevOps security provides IaC findings and DevOps posture recommendations only. For GitHub, **GitHub Advanced Security** is the prerequisite. Connecting repos to Defender for Cloud is done at the DevOps connector level (org/project), and Defender CSPM adds code-to-cloud context and attack path linkage.

**Q6.** What exactly does Intune Endpoint Privilege Management do?
**A.** It keeps Windows users as **standard users** while allowing temporary, policy-controlled elevation of **approved applications** via **elevation rules** (detection attributes: file hash, certificate, file name/path, version, product; elevation action: automatic, user-confirmed, or support-approved). It requires an **Intune add-on license** (or Intune Suite), an **elevation settings policy**, and works on **Windows only**. It provides reporting on managed and unmanaged elevations, enabling the "remove local admin" transition.

**Q7.** Rank EPM detection attributes by strength and explain the risk with each.
**A.** **File hash (strongest, recommended)** — uniquely identifies the binary; breaks on updates, so pair with version management. **Publisher certificate (strong)** — but matches *any* file signed by that certificate, so combine with product name/version attributes and avoid vendors that sign everything with one cert. **File name/path (weakest)** — trivially renamed or replaced by a standard user in a writable directory; only acceptable combined with hash/cert (and one of hash or certificate is mandatory).

**Q8.** What is the risk of "Allow child processes to run elevated" in an EPM rule?
**A.** Child processes inherit the elevated context and **rule evaluation is skipped, including deny rules**, so a broadly allowed application that launches other processes (cmd, PowerShell, script hosts) becomes a privilege-escalation path. Prefer "require rule to elevate" for child processes and avoid broad rules for shells/script engines; test compatibility since Windows normally delegates context.

**Q9.** How do you align app security responsibilities with the Cloud Adoption Framework?
**A.** Adopt a DevSecOps process aligned to CAF: security enters at design (threat modeling), gates the pipeline (SAST/SCA/secret/IaC scanning, DAST before release), uses a landing zone/IaC for environments, monitors code-to-cloud posture in Defender for Cloud, defines owner accountability (security champions, developer ownership of findings), and feeds production learnings back into backlog and threat models. WAF/DDoS/private endpoints are the runtime layer, not a substitute for the pipeline.

**Q10.** A customer says "we'll just give developers local admin on their laptops." What design replaces that without hurting productivity?
**A.** Remove local admin (requiring admin for occasional tasks), implement **EPM** with hash/certificate-based elevation rules for approved apps (user-confirmed or support-approved), use **Windows LAPS** to manage and rotate the local administrator password, and enforce **least-privilege / application control** (AppLocker or WDAC allowlisting) for execution control. AppLocker/WDAC decide *what may run*; EPM decides *what may run elevated* — they are complementary and often confused.

---

## 5.6 Exam Traps (5)

### Trap 1 — Swapping SAST and DAST stages
- ❌ **Distractor:** "Configure DAST in the pre-commit hook so developers get feedback before pushing" / "Run SAST against the staging deployment nightly" / "Use DAST to find hard-coded secrets in source."
- ✅ **Correct:** **SAST** at commit/PR/build (source, no running app); **DAST** in test/staging against a running app; **secret scanning** is its own control (repo history).
- **Why:** The exam anchors on *what is analyzed* (code vs running behavior) and *when*. A scan needing a deployed environment can never be the pre-commit answer; a source-only analyzer can never find runtime behavior.

### Trap 2 — Expecting Defender CSPM alone to provide code vulnerability scanning
- ❌ **Distractor:** "Enable Defender CSPM and connect Azure DevOps; code scanning findings will appear automatically." / "Enable GitHub Advanced Security for Azure DevOps to get IaC scanning."
- ✅ **Correct:** In Azure DevOps, **GHAzDO is required for code, secret and dependency findings**; IaC scanning and posture recommendations work without it (via Microsoft Security DevOps extension/GitHub Action). For GitHub, GHAS is the prerequisite for code/secret/dependency findings.
- **Why:** This is a licensing/feature matrix question disguised as an architecture question. Also note DevOps findings correlate into Defender CSPM's code-to-cloud/attack path views — but CSPM is not the scanner.

### Trap 3 — Threat modeling framed as testing
- ❌ **Distractor:** "Schedule the Microsoft Threat Modeling Tool to run in the release pipeline against the production environment" / "Threat modeling is a penetration test performed once after go-live" / "DFDs should mirror the production network diagram including IPs."
- ✅ **Correct:** Threat modeling is a **design-time** activity using a **DFD with trust boundaries** and **STRIDE**; it is repeated when the design changes and informs test cases (which DAST/pen tests later validate). It is not a runtime scan.
- **Why:** SC-100 frequently phrases it as "the team must review the design of a new app for security flaws before development begins" — the DFD + STRIDE artifact is the discriminator.

### Trap 4 — AppLocker/WDAC, local admin groups, or Windows LAPS substituted for EPM
- ❌ **Distractor:** "Add users to the local Administrators group via Group Policy" / "Use AppLocker allowlisting so standard users can run the app" / "Use Windows LAPS so standard users can install the application."
- ✅ **Correct:** **Intune EPM** (elevation rules) for approved temporary elevation, plus **LAPS** for the local admin credential and **AppLocker/WDAC** for application control. All three are complementary, and EPM requires the **Intune add-on license** and **Windows**.
- **Why:** Each distractor solves a *different* problem: administrator membership (least-privilege violation), execution allowlisting (no elevation), password management (no elevation), EPM (elevation of specific apps).

### Trap 5 — Weak EPM rules that look convenient
- ❌ **Distractor:** "Create a rule by file name for `setup.exe` in Downloads" / "Allow all child processes to run elevated for the installer" / "Use automatic elevation for every rule to reduce prompts" / "EPM policies apply to macOS and Android too."
- ✅ **Correct:** Use **file hash (strongest) and/or certificate + product attributes**; one of hash/certificate is required; prefer **user-confirmed** or **support-approved** elevation; control **child process behavior** (allowing elevated child processes skips deny rules); automatic elevation sparingly; **EPM is Windows only**.
- **Why:** EPM rule composition is a favorite "subtle distractor" area — the options sound operationally friendly but create escalation paths. If a stem mentions a shell/script engine, an installer that spawns processes, or a user-writable directory, the correct answer is a hash-based, narrowly scoped, user-confirmed rule.

---

## Pack-level cross-reference: quick recall sheet

| Theme | One-line discriminator |
|---|---|
| Identity | PHS → leaked creds + resilience; CAE → live revocation; CA → token issuance; workload CA → single-tenant SPs, block-only, Premium license |
| External | Tenant restrictions = external→external; inbound/outbound = internal↔external; cross-cloud B2B needs Microsoft cloud settings on both sides |
| Remote access | App Proxy = web SSO; Private Access = ZTNA/VPN replacement; Internet Access = SWG/egress |
| SecOps | Onboard to Defender portal → Sentinel incident rules OFF; XDR connector auto; Event Hubs → third-party SIEM |
| Data | TDE = at rest; Always Encrypted = hides data from DBAs; DDM/RLS = not encryption; IB = people, not content, not email |
| Network | Private Endpoint inbound; VNet Integration outbound; Service Endpoint = VNet identity, no private IP; Front Door origin = Private Link or FDID header |
| Governance | Modify = remediate existing (managed identity + remediation task); Deny = prevent; Append = no remediation |
| AppSec | SAST = source/early; DAST = running app/late; STRIDE = design-level; GHAzDO for ADO code findings |
| Endpoint | EPM = Intune add-on, Windows-only, hash strongest, elevation not execution; LAPS = passwords; AppLocker/WDAC = execution |

**Suggested study order:** File 1 → File 3 → File 4 → File 2 → File 5 (identity and data appear in the most scenario stems; SecOps and AppSec carry the most licensing/boundary traps).
