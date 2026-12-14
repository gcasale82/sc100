# Secure Privileged Access

## Key concepts
- Privileged access compromise = **high impact + high likelihood**; top security priority because it undermines all other security assurances.
- **Zero Trust principles** for privileged access: verify explicitly (all data points), least privilege (JIT/JEA, risk-based adaptive policies), assume breach (minimize blast radius, segment, end-to-end encryption, analytics).
- **Cloud as source of security**: better capabilities, faster adoption, less maintenance, continuous improvement vs. on-premises isolation.
- Strategy = incremental **"closed loop"**: only trustworthy devices, accounts, and intermediary systems can reach sensitive systems.
- Two goals: (1) strictly limit privileged actions to a few authorized pathways; (2) protect and closely monitor those pathways.
- Two pathway types: **user access** (productivity) vs. **privileged access** (administration of business-critical systems); attack surface = identity systems + authorized elevation paths (e.g., JIT approval in PIM/PAM).
- **Four strategic initiatives** with success criteria:
  1. End-to-end session security – every account/device validated per session.
  2. Protect & monitor identity systems – protection proportional to business impact.
  3. Mitigate lateral traversal – compromising one device must not compromise many.
  4. Rapid threat response – MTTR for privileged-access incidents near zero.
- **AI considerations**: model admin needs scoped access to training data/parameters; AI agents need least-privilege scoped identities; prompt injection can escalate privileges; AI privileged operations need same logging/monitoring as human admins (Cloud Adoption Framework guidance).

## When to use what
| Requirement / scenario | Service or solution | Why |
|---|---|---|
| JIT activation of Entra/Azure roles, eliminate standing privileges | Privileged Identity Management (PIM) | Role-level protection, time-bound, approval, MFA, justification, audit trail |
| Task-level JIT for specific M365 operations | Microsoft Purview PAM | Per-task approval records; zero standing privileges for sensitive tasks |
| Govern group membership via JIT (e.g., CA exclusion groups) | PIM for Groups | Same JIT/approval model for security and M365 groups |
| Bundle resources for onboarding (incl. external partners) | Entitlement management (access packages) | Policy-driven, time-limited, auditable grants; replaces manual provisioning |
| Periodic recertification of granted access | Microsoft Entra access reviews | Detects stale/excessive privileges; ML recommendations; auto-removal |
| Manage customer Azure resources from a managing tenant | Azure Lighthouse | Delegated scoped access; no directory switching; logs stay in customer tenant; customer can audit/revoke |
| RDP/SSH to Azure VMs without public IPs | Azure Bastion | Standard: native client, custom ports, file transfer; Premium: session recording, private-only |
| Centralized virtual desktop for privileged sessions | Azure Virtual Desktop / Windows 365 | Dedicated host pools, single-session hosts, CA policies |
| Multicloud permission visibility and right-sizing | Defender for Cloud CIEM (in Defender CSPM plan) | Effective permissions across Azure/AWS/GCP; attack path analysis |
| Cross-cloud admin log correlation | Microsoft Sentinel | Unified threat detection across platforms |
| SaaS admin activity monitoring | Microsoft Defender for Cloud Apps | Cross-SaaS anomaly detection |
| Federate AWS/GCP identity | Entra ID federation with AWS IAM Identity Center / GCP Cloud Identity | Consistent identity and policies across clouds |
| Hardened device for administrators | Privileged Access Workstation (PAW) | Isolates admin tasks from email/web attack vectors |
| AI agent permissions | Managed identities with minimal permissions | Avoid shared credentials; comprehensive logging |

## Design patterns and best practices
- **Enterprise Access Model planes**: Data/Workload plane (business value), management plane (IT-managed infrastructure), control plane (centralized identity, supplemented by network control for OT). Pathways: user, application (APIs), privileged. Enforce hierarchy so lower planes cannot control higher planes; audit for escalation paths.
- **Role assignment principles**: separation of duties (no account spans multiple planes); JIT activation with time limits; approval workflows for high-impact roles (e.g., Global Administrator); scope limitation via Entra administrative units; **break-glass accounts** = permanent Global Admin, unique credentials, physical security tokens.
- **PIM design**: prefer **eligible** assignments (require action/MFA before use) over active; configure activation alerts for highly privileged roles.
- **Tenant administration** (per MCSB v2): separate identities per administrative boundary (PA-1); plan JIT/approvals across tenants, time zones, and emergency access to customer tenants (PA-2, PA-7); decide where admin logs reside for sovereignty; correlate identity across federated systems; detect anomalous cross-tenant admin patterns.
- **M365 tenant hardening**: phishing-resistant MFA (FIDO2, Windows Hello), Conditional Access (device compliance, trusted locations, risk), dedicated admin accounts separate from productivity accounts, break-glass monitoring, unified audit log + Defender XDR.
- **SaaS**: Entra ID as identity provider (SAML/OIDC/SCIM), SSO to eliminate separate credentials, extend PIM to SaaS app roles via Entra ID Governance.
- **CIEM design**: multicloud visibility (human + service principals/managed identities/service accounts), effective-permission analysis and right-sizing, lifecycle hygiene (inactive/guest/orphaned accounts), risk prioritization via attack path analysis. Tools: Cloud Security Explorer, Attack Path Analysis, Recommendations, CIEM Workbook. Aligns to MCSB PA-1–PA-7.
- **PAW device tiers**:
  | Control | Enterprise | Specialized | Privileged |
  |---|---|---|---|
  | Deny BYOD enrollment | No | Yes | Yes |
  | Local admin rights removed | No | Yes | Yes |
  | App control (AppLocker/WDAC) | No | Audit | Enforced |
  | Web browsing | Allow most | Allow most | Deny default |
- PAW principles: hardware-rooted trust (TPM, Secure Boot, attestation); assume standard devices are compromised; PAW users need separate accounts/devices for productivity. Start with Tier 0 (identity/domain admins); Autopilot for trusted provisioning; Intune or Config Manager for management.
- **Remote access**: phishing-resistant auth (FIDO2/CBA), device health validation, time-limited sessions via PIM, network segmentation, session recording. Bastion: zone-redundant, NSG source-IP restriction, PIM integration. Layer PAW + virtual desktop for defense in depth.
- **Access reviews**: up to **three stages**; per-stage durations; "Reviewees going to the next stage" filters who later stages see; last recorded decision wins; decisions applied only at end of review (auto-apply or manual). Use cases: independent consensus (both stages must approve), alternate reviewers for undecided users, filtered-down lists to reduce reviewer burden, B2B guest cleanup. For Global Administrator: recurring reviews requiring justification.

## Exam traps
- **PIM vs. PAM** → PIM protects at **role level** (Entra/Azure roles); Microsoft Purview PAM protects at **task level** within Microsoft 365. Both together = defense in depth.
- **Eligible vs. active PIM assignment** → eligible requires an action (MFA/approval) before use and gives stronger security; active grants immediate access.
- **Entitlement management vs. access reviews** → entitlement management grants access via packages; access reviews periodically recertify and revoke access.
- **Azure Lighthouse log location** → activity logs remain in the **customer tenant**; managing tenant views cross-tenant activity in "My customers."
- **Bastion Standard vs. Premium** → Premium adds **session recording** and private-only deployment.
- **Specialized vs. Privileged device profile** → Specialized = app control in **audit** mode; Privileged = **enforced** + web browsing denied by default.
- **CIEM vs. PIM** → CIEM (Defender for Cloud CSPM) analyzes effective permissions and overprovisioning across clouds; PIM activates roles just-in-time.
- **Break-glass accounts vs. JIT** → break-glass accounts are the intentional exception: permanent Global Admin with unique credentials and physical tokens.
- **AI agent identities** → use managed identities with least privilege, not shared credentials; AI privileged operations require the same monitoring as human admins.
- **Multi-stage review decisions** → decisions apply only at the **end of the overall review**; the last recorded decision for a reviewee is applied; first-stage-approved users may not progress if filtered.
