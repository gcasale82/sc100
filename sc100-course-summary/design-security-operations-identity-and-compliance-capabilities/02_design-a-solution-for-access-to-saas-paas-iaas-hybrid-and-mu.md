# Access to SaaS, PaaS, IaaS, Hybrid, and Multicloud Resources

## Key concepts
- Three control planes for access design: **identity, networking, application controls**.
- **Microsoft Entra ID** = primary identity provider across all environments (users + workloads).
- User identity controls: SSO (SAML/OAuth 2.0/OIDC), Azure RBAC (narrowest scope), PIM (just-in-time), Conditional Access (risk, device, location, app sensitivity).
- Workload identities: **managed identities** (Azure-to-Azure, no credentials), **workload identity federation** (external workloads like GitHub Actions/K8s pods, no secrets), service principals with certificates (avoid long-lived client secrets).
- **Global Secure Access** = Microsoft Entra SSE solution:
  - **Internet Access**: identity-based Secure Web Gateway (SWG) — web content filtering (category/FQDN), Conditional Access for internet traffic, universal tenant restrictions (prevent data exfiltration to unauthorized tenants).
  - **Private Access**: ZTNA replacing VPN — per-app access to private apps via Conditional Access, no broad network access.
- Additional network controls: Private Link/private endpoints (PaaS traffic on Microsoft backbone), NSGs + Azure Firewall (IaaS), ExpressRoute/site-to-site VPN (on-prem connectivity).
- Application controls: **Defender for Cloud Apps (CASB)** — shadow IT discovery, session controls (block download/upload/copy-paste), real-time activity policies; **Application Proxy** — remote access to on-prem web apps with CA/MFA without code changes; app consent policies (admin consent for high-privilege permissions).
- Multicloud: federate AWS via **AWS IAM Identity Center** (SSO, SCIM provisioning, group-to-role mapping); federate GCP via workforce identity federation; Conditional Access enforced for every sign-in; Defender for Cloud monitors cross-cloud permissions (Azure, AWS, GCP).

## When to use what
| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Protect SaaS/internet access, filter web content | Entra Internet Access (SWG) | Identity-based filtering + CA for non-federated destinations |
| Replace VPN for private apps | Entra Private Access (ZTNA) | Per-app access, no broad network access |
| Prevent data exfiltration to unauthorized tenants | Universal tenant restrictions | Blocks access to personal/unauthorized tenants |
| Keep PaaS traffic off the public internet | Private Link / private endpoints | Traffic stays on Microsoft backbone |
| Secure legacy on-prem web apps remotely | Application Proxy | CA/MFA without app code changes |
| Discover/control shadow IT SaaS | Defender for Cloud Apps (CASB) | Discovery + session controls |
| External workload (GitHub Actions) accesses Azure | Workload identity federation | No stored secrets |
| Azure resource accesses Azure service | Managed identity | Eliminates credential management |

## Design patterns and best practices
- Zero Trust mapping: **Verify explicitly** (phishing-resistant MFA, CA, block legacy auth); **Least privilege** (RBAC minimal, PIM JIT); **Assume breach** (Global Secure Access inspection, Sentinel integration, session controls/sign-in frequency).
- Centralize all authentication events into centralized logging for monitoring/incident response.

## Exam traps
- **Internet Access vs Private Access** → Internet Access = SWG for SaaS/internet; Private Access = ZTNA for private/on-prem apps (VPN replacement).
- **Managed identity vs workload identity federation** → managed identity = Azure-hosted workloads; federation = workloads outside Azure.
- **Application Proxy vs Private Access** → Application Proxy = legacy on-prem web apps; Private Access = modern ZTNA per-app replacement.

# Microsoft Entra ID for Hybrid and Multicloud

## Key concepts
- **Entra Cloud Sync**: lightweight, cloud-managed provisioning agent. Supports multi-forest (incl. disconnected M&A forests), HA via multiple active agents, on-demand provisioning, PHS, group writeback; up to **150,000 objects per AD domain**. Strategic direction — evaluate first for new deployments.
- **Entra Connect Sync**: choose for PTA, device sync (hybrid join/Windows Hello), Domain Services integration (requires PHS via Connect Sync), >150k objects/domain, advanced attribute flow/filtering. Must run version **2.5.79.0+** (sync stops Sept 30, 2026 below this).
- Authentication methods:
  - **PHS**: validated in Entra ID; simplest; leaked credential detection (ID Protection); cloud resiliency. **Recommended default.**
  - **PTA**: validated on-prem; passwords never leave; needs on-prem agents.
  - **Federation (AD FS)**: on-prem policy evaluation, smart card/cert auth; most complex.
  - Combine PHS + PTA/federation for on-prem validation with cloud fallback.
- **Seamless SSO**: Kerberos-based silent sign-in on domain-joined corporate devices; works with PHS and PTA.
- Multicloud: AWS via IAM Identity Center (SSO, SCIM provisioning, CA, group-to-role mapping); GCP workforce identity federation; workload identity federation for external workloads exchanging native tokens for Entra tokens.
- **Entra Domain Services**: managed LDAP/NTLM/Kerberos domain services in Azure without DCs — lift-and-shift legacy apps, domain join, group policy. **Not supported with Cloud Sync** — must use Connect Sync with PHS for on-prem users.
- Governance: access reviews (stale permissions), entitlement management (access packages, approvals, expiration), PIM (JIT for Entra/Azure roles), Sentinel + Defender for Cloud for cross-cloud monitoring.

## When to use what
| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Multi-forest / M&A disconnected forests | Cloud Sync | Multi-forest support, cloud-managed, HA agents |
| Device sync / hybrid join / Windows Hello | Connect Sync | Cloud Sync lacks device sync |
| Entra Domain Services with on-prem users | Connect Sync + PHS | Cloud Sync unsupported with DS |
| >150k objects per domain | Connect Sync | Cloud Sync limit |
| Real-time on-prem password policy enforcement | PTA | Validates against on-prem AD |
| Leaked credential detection + resiliency | PHS | Default recommendation |
| Legacy LDAP/NTLM/Kerberos app lift-and-shift | Entra Domain Services | Managed domain services, no DC VMs |
| JIT admin access | PIM | Removes standing privileges |

## Exam traps
- **Cloud Sync vs Connect Sync** → Cloud Sync = strategic direction, multi-forest, ≤150k objects, no device sync/PTA/DS support; Connect Sync = device sync, PTA, DS, large scale, advanced rules.
- **PHS vs PTA** → where password validation happens: cloud (PHS) vs on-prem (PTA).
- **Domain Services sync requirement** → requires Connect Sync with PHS, not Cloud Sync.

# External Identities

## Key concepts
- **Entra External ID** — two tenant configurations:
  - **B2B collaboration (workforce tenant)**: partners/vendors/contractors; guests use own credentials; access Microsoft 365, SharePoint, Teams, LOB apps; subject to your CA/MFA/terms of use; guest object with **#EXT#** UPN; no password management by you.
  - **CIAM (external tenant)**: consumers/business customers; isolated directory; neutral/custom branding; scales to millions; access **only apps registered in that tenant** (not Microsoft 365).
- B2B auth methods: Entra ID from home org, Microsoft accounts, **email one-time passcode (default fallback)**, social IdPs (Google, Facebook), SAML/WS-Fed direct federation.
- **Cross-tenant access settings**: inbound/outbound access (scope by user/group/app); **trust settings** (accept home-tenant MFA, compliant device, hybrid join claims — avoids redundant prompts); **automatic redemption** (suppresses consent/invitation prompts).
- **B2B direct connect**: two-way trust for **Teams shared channels**; users NOT added as guests to directory; both orgs must mutually enable.
- External tenant CIAM features: self-service registration (email+password, email OTP, social Google/Facebook/Apple), custom branding, user attributes (built-in/custom), analytics; MFA via CA with email OTP or SMS second factor.
- **Entra Verified ID** (decentralized identity): W3C verifiable credentials; verify claims without storing personal data; use for age verification, data-minimization compliance, multi-org trust, user-controlled identity.
- **Entra ID Governance for external access**: entitlement management — access packages, self-service portal, approval workflows, automatic expiration, access reviews; auto-creates/removes guest accounts via B2B; integrates Verified ID for identity proofing during access requests.

## When to use what
| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Partners accessing Microsoft 365/Teams/LOB apps | B2B collaboration (workforce tenant) | Guests in your tenant, your CA applies |
| Consumer app with custom branding at scale | External tenant (CIAM) | Isolated directory, millions of users, neutral branding |
| Teams shared channels with external org | B2B direct connect | No guest objects, mutual trust, token-based |
| Avoid redundant MFA for partners | Cross-tenant trust settings | Trust home-tenant MFA/device claims |
| Verify credentials without storing personal data | Entra Verified ID | Decentralized, W3C verifiable credentials |
| Unknown external users request access | Entitlement management | Self-service, approvals, auto-expiration, auto guest lifecycle |

## Exam traps
- **B2B collaboration vs B2B direct connect** → collaboration adds guest objects to your directory; direct connect does not (Teams shared channels only, mutual enablement required).
- **Workforce tenant vs external tenant** → workforce = B2B guests + employees, Microsoft branding, M365 access; external = CIAM, neutral branding, app-registered-only access.
- **External ID vs ID Governance** → External ID = authentication/identity for external users; ID Governance = lifecycle/access packages/access reviews.

# Modern Authentication and Authorization

## Key concepts
- Authentication = proving identity; authorization = granting permissions. Modern auth = OIDC/OAuth 2.0/SAML + MFA, CBA, CA.
- **Phishing-resistant passwordless methods** (satisfy MFA, resist phishing): Windows Hello for Business, FIDO2 security keys (ideal for shared devices), passkeys in Authenticator, certificate-based authentication (multifactor config).
- Non-phishing-resistant: Authenticator push (number matching), OATH TOTP, SMS/voice (least secure).
- **Authentication strengths** (CA grant control): Multifactor authentication / Passwordless MFA / Phishing-resistant MFA (WHfB, FIDO2, multifactor CBA only); custom strengths possible.
- **Conditional Access** = Zero Trust policy engine; if-then statements. Signals: user/group/agent, network (named locations, Global Secure Access compliant network), device (platform, compliance, filters), application, risk (ID Protection), Defender for Cloud Apps.
- Grant controls: block, MFA, authentication strength, compliant/hybrid-joined device, approved client app/app protection policy, password change. Session controls: sign-in frequency, persistent browser session, **CA App Control** (via Defender for Cloud Apps), app enforced restrictions, CAE customization.
- **Continuous Access Evaluation (CAE)**: near real-time Entra ↔ resource provider (Exchange, SharePoint, Teams, Graph):
  - Critical events: account disabled/deleted, password change/reset, MFA enabled, admin token revocation, high user risk → claim challenge, reauth within minutes.
  - Policy sync → IP/location changes enforced immediately.
  - Enables long-lived tokens (**up to 28 hours**).
- **ID Protection risk types**: sign-in risk (atypical travel, anonymous IP, password spray, token replay); user risk (leaked credentials, threat intel). Levels: high/medium/low; real-time or offline (within 48 hours). Risk-based CA → automatic risk remediation when user completes required control.
- **Protected actions**: CA policies enforced at the point of a sensitive action (via authentication context), not at sign-in — e.g., modifying CA policies, tenant settings, role assignments. Adds step-up verification; doesn't replace RBAC.
- Layered strategy: sign-in (strengths + risk → CA) → session (CAE) → point of action (protected actions).
- Tiered design: **Baseline** (MFA all users, block legacy auth, CAE tenant-wide) → **Risk-adaptive** (risk-based CA, self-remediation, sign-in frequency) → **High-security** (phishing-resistant MFA, compliant devices, protected actions, strict CAE).
- Resilience: **≥2 break-glass accounts excluded from all CA policies**; deploy in report-only mode first; review insights workbook.

## When to use what
| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Shared devices, hardware-based MFA | FIDO2 security keys | Phishing-resistant, no device binding to user |
| Immediate revocation on account disable/password change | CAE | Critical event evaluation, minutes not hours |
| Step-up verification for sensitive admin actions | Protected actions + authentication context | Enforced at action, not sign-in |
| Respond to leaked credentials | User risk-based CA + password change | Automatic remediation |
| Restrict which MFA methods are acceptable | Authentication strengths | Phishing-resistant MFA strength for admins |
| Session monitoring/control for risky apps | Conditional Access App Control | Routes via Defender for Cloud Apps |

## Exam traps
- **Authentication vs authorization** → authentication = who you are; authorization = what you can do.
- **Authenticator push vs passkeys/FIDO2** → push satisfies MFA but is NOT phishing-resistant; WHfB/FIDO2/passkeys/multifactor CBA are.
- **Protected actions vs RBAC** → protected actions add verification at action time; they don't replace role-based authorization.
- **CAE token lifetime** → CAE-aware sessions get long-lived tokens (up to 28h) because revocation is event-driven.

# Agent Identities (Microsoft Entra Agent ID)

## Key concepts
- AI agents = new identity class: programmatic auth like workloads, collaborative access like users, plus autonomous decisions and AI-specific attacks (**prompt injection**).
- Treating agents as workload identities → governance gaps; as humans → auth friction. Agent ID = distinct first-class identity type.
- **Agent types**: assistive (user-initiated, delegated permissions), autonomous (own identity, highest risk), agent users (mailbox/Teams membership — compromise acts as trusted team member).
- **Identity constructs (hierarchy)**:
  - **Agent identity blueprint**: logical definition (app registration + service principal); can't access resources; defines inheritable OAuth 2.0 delegated permissions; policies cascade to children.
  - **Blueprint principal**: SP of blueprint in tenant; multitenant agents → provisioned in resource tenants.
  - **Agent identity**: instantiated, performs token acquisition; parented by blueprint.
  - **Agent user**: nonhuman user identity (mailbox, Teams).
  - **Agent resource**: blueprint/identity as target of A2A flows; validates incoming tokens.
- Standards: OAuth 2.0 + OIDC.
- Risks: expanded attack surface (external accessibility, permission escalation, autonomous actions, prompt injection, A2A propagation); **agent sprawl** (shadow AI, no lifecycle, lost ownership) → require registration, sponsor, governed lifecycle.
- Governance: agents start with only blueprint-inherited delegated permissions; **entitlement management access packages** assign group memberships, app OAuth API permissions (incl. Graph application permissions), Entra roles; expiration policies with sponsor extension/approval; **sponsor accountability** (sponsor leaves → transfers to manager; Lifecycle Workflows notify).
- **ID Protection for agents**: behavioral baseline + deviation detection — unfamiliar resource access, sign-in spike, failed access attempt, sign-in by risky user, confirmed compromised, Microsoft threat intelligence → feeds Conditional Access (block high-risk agents).
- **Global Secure Access for agents** (e.g., Copilot Studio): log agent network activity, web categorization for API/MCP server access, file transfer restrictions, threat intel blocking, prompt injection detection. Identity controls govern token acquisition; network controls govern traffic/content — defense in depth.
- **Agent registry** (Entra admin center): centralized visibility, metadata, owners/sponsors; discovery via **MCP** and **A2A** protocols; primary anti-sprawl mechanism.
- Platform integration: Microsoft Foundry (auto-provisions blueprints/identities), Copilot Studio, Azure App Service/Functions, Teams Developer Portal.

## When to use what
| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Manage a family of related agents | Blueprint-level policies | Cascade to all child identities |
| Assign extra access to agents with approval/expiration | Entitlement management access packages | Governed, time-bound access |
| Detect anomalous agent behavior | ID Protection for agents | Behavioral baseline + risk detections |
| Control agent API/MCP traffic and detect prompt injection | Global Secure Access | Network-layer defense in depth |
| Inventory and discover agents | Agent registry | Visibility, MCP/A2A discovery, anti-sprawl |
| Multitenant agents | Blueprint principal in resource tenant | Cross-tenant identity creation |

## Exam traps
- **Blueprint vs agent identity** → blueprint can't access resources (template only); agent identity performs token acquisition and is what CA evaluates.
- **Agent user vs agent identity** → agent user = user-account scenarios (mailbox/Teams); evaluated by CA separately.
- **Agent risk condition** → currently the ONLY condition available in agent CA policies.

# Conditional Access for AI Agents

## Key concepts
- CA evaluates **agent identities and agent users** at token acquisition. NOT governed by CA: blueprint → Graph operations (create identities), token exchange endpoint flows.
- **Critical coverage gap**: policies scoped to "All users" or workload identities do NOT cover agents — must scope to **"Agents (Preview)"**. Security defaults and CA are mutually exclusive (disable security defaults).
- Policy structure: assignments (all agents, individual, custom security attributes, by blueprint; agent users separately); target resources (all, all agent resources, by attribute/appId, specific blueprints); conditions (**agent risk only** — high/medium/low); controls (block; On/Off/Report-only).
- Scenario 1 — allow only approved agents: **custom security attributes (recommended, self-maintaining)** vs enhanced object picker (manual, doesn't scale).
- Scenario 2 — block high-risk agents: target all agent identities, all resources, agent risk = High, block. Deploy report-only first.
- Combined: baseline block-unapproved + risk-based block for approved agents (assume breach).
- Observability: sign-in logs split by identity type — **service principal sign-in logs** (agent identities), **noninteractive user sign-in logs** (agent users), **user sign-in logs** (users accessing agents). Use What If tool + report-only mode.

## When to use what
| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Auto-block new unapproved agents | Custom security attributes + block-all exclusion policy | Self-maintaining at scale |
| Block compromised agents | Agent risk = High condition → block | ID Protection signals |
| Cover agent families | Blueprint-scoped assignments | Cascades to child identities |
| Simulate agent policy impact | What If tool / report-only mode | Validate before enforcement |

## Exam traps
- **"All users" CA policy covers agents?** → No — agents need dedicated agent-scoped policies.
- **Blueprint evaluated by CA?** → No; but blueprint can be used as assignment scope.
- **A2A flows** → both actor agent identity and target agent resource are evaluated.

# Validate Conditional Access Alignment with Zero Trust

## Key concepts
- Zero Trust principles → CA mapping: **Verify explicitly** (all signals evaluated); **Least privilege** (session controls, time-limited permissions, risk-based policies, scoped targeting); **Assume breach** (segmentation, CAE, real-time analytics).
- Verify explicitly checklist: MFA for all users/apps; phishing-resistant for privileged roles; **block legacy authentication** (97% of credential-stuffing, 99% of password-spray attacks exploit legacy auth); enable Microsoft-managed CA policies; device compliance + filters; token protection for privileged access; named locations; block non-operating countries; CA App Control; ID Protection risk integration; agent identity coverage.
- Least privilege tiers: **Starting point** (MFA all, block legacy auth, app protection) → **Enterprise** (compliant/hybrid-joined devices, guest MFA) → **Specialized security** (MFA every sign-in, session restrictions). Plus PIM for JIT admin roles.
- Assume breach: CAE, risk-based CA with self-remediation, segmentation by sensitivity, PAWs, protected actions, restrict device code flow, block authentication transfer.
- Six pillars — CA role vs complementary controls:
  - Identity: primary engine → + ID Protection, PIM.
  - Devices: compliance/hybrid join/filters/token protection → + Intune, Defender for Endpoint.
  - Applications: access + session controls → + Defender for Cloud Apps, app governance.
  - Data: **indirect only** (blocks downloads on unmanaged devices; no classification/encryption) → + Purview, DLP, sensitivity labels.
  - Network: named locations/IP signals → + Azure Firewall, NSGs, Front Door, microsegmentation.
  - Infrastructure: MFA for Azure portal only (control plane) → + Defender for Cloud, Azure Policy, JIT VM access.
- Phased deployment: Phase 1 Foundation (block legacy auth, secure MFA registration, phishing-resistant for admins) → Phase 2 Core (universal MFA, guest MFA, app protection) → Phase 3 Advanced (risk-based CA, token protection, restrict device code flow, block auth transfer).
- Policy templates: **Secure foundation** (8 policies) and **Zero Trust** (13 policies); customize to exclude break-glass/service accounts.
- Validation tools: **What If tool** (simulate sign-in), **report-only mode**, **gap analyzer workbook** (legacy auth, apps without CA, high-risk sign-ins bypassing policies, uncovered locations), **insights and reporting workbook** (needs Log Analytics), **Conditional Access optimization agent** (Security Copilot — recommendations, consolidation, review reports).
- Common misalignments: unmonitored break-glass accounts; MFA only for admins; no device compliance; single blanket policy; no risk-based policies; legacy auth permitted; unprotected agent/workload identities.
- Tenant limit: **max 240 CA policies**. Naming standard: sequence number, target apps, response, target users, conditions.

## When to use what
| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Test policy before deployment | What If tool / report-only mode | Simulate without enforcement |
| Find coverage gaps | Gap analyzer workbook | Four gap categories identified |
| Stay within policy limits | Optimization agent consolidation | 240-policy tenant max |
| Classify/encrypt data | Purview/DLP (not CA) | CA only blocks downloads indirectly |
| Prevent lockout | ≥2 break-glass accounts excluded but monitored | Resilience + assume breach |

## Exam traps
- **CA covers the Data pillar?** → Only indirectly (session download restrictions); classification/encryption requires Purview/DLP.
- **CA covers Infrastructure pillar?** → Only control-plane entry (Azure portal MFA); needs Defender for Cloud, Azure Policy, JIT VM access.
- **Security defaults vs Conditional Access** → mutually exclusive.
- **Break-glass accounts** → excluded from CA but must be monitored with alerts on sign-in.

# Securing Active Directory Domain Services

## Key concepts
- Attack categories: credential theft (hashes/Kerberos tickets), privilege escalation (DCSync, AdminSDHolder), lateral movement, persistence (group membership, service accounts, GPOs). Enabled by: anti-malware gaps, incomplete patching, legacy OS/apps, disabled host firewalls, standardized local admin passwords.
- Attack surface reduction:
  - Minimize Administrators/Domain Admins/Enterprise Admins (equally powerful); separate admin accounts; audit excessive privileges.
  - DC security: only domain admins sign in; **block DC internet access** (perimeter firewall, AppLocker); **Server Core**; prompt patching + GPO baselines; **Credential Guard**; TPM + BitLocker on all volumes; physical security; virtual DCs on isolated hosts; **RODCs** for branch offices.
  - Legacy protocols: restrict NTLM/disable NTLMv1 (prefer Kerberos); SMB signing + LDAP signing; disable DES/RC4 Kerberos; Kerberos Armoring; TLS 1.2 only.
- **Enterprise access model** (supersedes AD tier model) planes: Control (DCs, PKI, AD FS — legacy Tier 0), Management (member servers — split from Tier 1), Data/Workload (apps/data), User access (workstations). Credentials at one plane never exposed on lower planes.
- **PAWs** (via Intune/Autopilot), three levels: Enterprise (baseline + EDR), Specialized (no self-administration), Privileged (app control, Credential Guard, approved-destinations-only web). MFA for all privileged sign-ins.
- JIT: PIM covers Entra/Azure roles (incl. Hybrid Identity Administrator, Arc-enabled DC Azure roles) but **not on-prem AD DS groups** → use **time-limited group memberships** (Windows Server 2016 forest functional level) for Domain Admins.
- Monitoring: Windows Advanced Audit Policy (sign-in, privilege use, sensitive group changes, directory access) → SIEM; **Defender for Identity** (ITDR; sensors on DCs, AD FS, AD CS, Entra Connect servers; detects DCSync, golden ticket, pass-the-hash; integrates with Defender XDR; posture assessments; automatic response).
- Plan for compromise: offline protected backups + forest recovery testing; segregate critical assets into separate domains/forests; OUs + GPOs for baselines/delegation; **pristine forest strategy** for severely compromised environments.
- Supporting solutions: Entra Password Protection (banned passwords on-prem), **Windows LAPS** (rotates local admin passwords), Credential Guard, Sentinel (SIEM), Azure Arc (policy/monitoring for on-prem DCs).

## When to use what
| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Branch office with weak physical security | RODC | No writable credentials at risk |
| Standardized local admin passwords | Windows LAPS | Auto rotation, stops lateral movement |
| Detect DCSync/golden ticket/pass-the-hash | Defender for Identity | Real-time ITDR with DC sensors |
| JIT for on-prem AD groups | Time-limited group memberships (WS2016+) | PIM doesn't manage AD DS groups |
| Weak/common passwords on-prem | Entra Password Protection | Cloud banned list extended to AD DS |
| Severely compromised forest | Pristine forest strategy | Clean rebuild, migrate assets |
| Prevent hash extraction from memory | Credential Guard | Virtualization-based isolation |

## Exam traps
- **PIM vs time-limited group memberships** → PIM = Entra ID/Azure roles only; on-prem AD DS privileged groups need native time-limited memberships.
- **Tier model vs enterprise access model** → enterprise access model supersedes the tier model; adds multicloud + user access plane.
- **Defender for Identity sensor placement** → DCs, AD FS, AD CS, and Entra Connect servers.

# Secrets, Keys, and Certificates Management

## Key concepts
- Asset types: secrets (connection strings, API keys, passwords, SAS tokens), keys (symmetric/asymmetric), certificates (TLS/SSL, code signing, auth).
- Key management tiers:
  | Service | Protection | FIPS | Tenancy |
  |---|---|---|---|
  | Key Vault Standard | Software | 140-2 L1 | Multitenant |
  | Key Vault Premium | HSM (Marvell) | 140-3 L3 | Multitenant |
  | Managed HSM | Single-tenant HSM | 140-3 L3 | Single-tenant |
  | Azure Cloud HSM | Customer-owned HSM cluster | 140-3 L3 | Single-tenant |
- Managed HSM = key sovereignty + highest throughput; **Azure Cloud HSM = successor to Azure Dedicated HSM** (PKCS#11, OpenSSL APIs for on-prem HSM migration).
- Secret access: managed identities (apps), Entra RBAC (users), workload identity federation (CI/CD). Rotation via Event Grid + Azure Functions; expiration + Event Grid notifications; automatic versioning.
- Keys: **CMK** for Storage, SQL DB, Cosmos DB, Disk Encryption — keys stay in Key Vault/Managed HSM; rotation policy minimum **7 days**; new key versions for new operations, old data still accessible; **BYOK** imports HSM keys for compliance.
- Certificates: Key Vault-generated (self-signed or integrated CAs: DigiCert, GlobalSign) or imported (PFX/PEM); autorotation at % of lifetime (e.g., 80%) or days before expiry; store as **certificate objects, not secrets**; private keys in Key Vault, not app servers; plan for cert pinning.
- Data protection: **soft delete** (default, 7–90 days, default 90, cannot be disabled once enabled); **purge protection** (no one, including Microsoft, can override); regional + paired-region replication built in; manual backups only when required.
- Access control: **Azure RBAC recommended** (per-secret/key/certificate granularity) vs legacy vault access policies (vault-level only). Roles: Key Vault Administrator, Secrets User, Certificates Officer, Crypto Officer, Purge Operator.
- Network: private endpoints, firewall rules, disable public network access for production.
- Design: separate vaults per application/region/environment (blast radius); separate vault per tenant in multitenant SaaS; eliminate secrets via managed identities; Key Vault references (App Service, Functions, Container Apps); **App Configuration for nonsensitive settings** (not Key Vault); Azure Policy to enforce soft delete/purge protection; Defender for Key Vault for threat detection.

## When to use what
| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Most enterprise scenarios | Key Vault Premium | HSM-backed keys, FIPS 140-3 L3 |
| Key sovereignty, single-tenant HSM admin | Managed HSM | Single-tenant, highest throughput |
| Migrate on-prem HSM apps (PKCS#11) | Azure Cloud HSM | Successor to Dedicated HSM, industry APIs |
| App secrets without credentials | Managed identities | No stored secrets |
| Nonsensitive app configuration | Azure App Configuration | Key Vault is for secrets only |
| Prevent permanent deletion | Purge protection | No role can override |
| Fine-grained secret permissions | Azure RBAC | Per-object vs vault-level policies |

## Exam traps
- **Key Vault vs App Configuration** → secrets/keys/certs in Key Vault; general nonsensitive config in App Configuration.
- **RBAC vs access policies** → RBAC recommended (per-object); access policies = legacy, vault-level only.
- **Managed HSM vs Azure Cloud HSM** → Managed HSM = Key Vault-integrated single-tenant HSM; Cloud HSM = customer-owned cluster, successor to Dedicated HSM, PKCS#11/OpenSSL.
- **Soft delete** → enabled by default and cannot be disabled once on; purge protection blocks even Microsoft.
