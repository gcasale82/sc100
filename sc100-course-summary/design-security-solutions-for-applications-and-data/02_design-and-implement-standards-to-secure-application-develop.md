# Securing Applications and the Development Lifecycle

## Key concepts

### Microsoft SDL — 10 practices
Continuous improvement model; security embedded in every stage (Design, Code, Build/Deploy, Run) under Zero Trust: assume breach, verify explicitly, least privilege.
1. **Security standards, metrics, governance** — define "secure enough," enforce accountability.
2. **Proven security features/languages/frameworks** — approved/prohibited lists enforced via pipeline guardrails.
3. **Security design review + threat modeling** — STRIDE + data flow diagrams at design phase (cheapest remediation).
4. **Cryptography standards** — algorithms, key lengths, key management; prohibit DES and MD5.
5. **Secure software supply chain** — verify provenance/integrity; SBOM; continuous dependency scanning.
6. **Secure engineering environment** — protect workstations, build agents, repos like production.
7. **Security testing** — SAST + DAST in CI/CD; manual penetration testing for high-risk apps.
8. **Operational platform security** — baselines/hardening; least privilege for runtime identities.
9. **Security monitoring and response** — logging forwarded to centralized SIEM.
10. **Security training** — secure coding training; Security Champions program per team.

### MCSBv2 DevOps Security controls (DS-1…DS-7)
| Control | Focus | Key mechanisms |
|---|---|---|
| DS-1 Threat modeling | Design phase | STRIDE, DFDs, Microsoft Threat Modeling Tool, outputs as work items with ownership |
| DS-2 Supply chain | Dependencies | Direct + transitive scanning; SBOM (SPDX, CycloneDX); Dependabot; Azure Artifacts signature verification + dependency pinning; Defender for Cloud DevOps Security (code-to-cloud) |
| DS-3 DevOps infrastructure | Pipeline | Key Vault secrets; managed identities / workload identity federation; JIT access + approval gates; hardened self-hosted agents; IaC scanning |
| DS-4 SAST | Code | Multiple scanners (no single tool catches all); GitHub CodeQL (semantic analysis, e.g., SQLi across function calls); secret scanning with push protection; severity-based quality gates; Microsoft Security DevOps Extension orchestrates Bandit, BinSkim, Checkov, ESLint, Template Analyzer, Terrascan, Trivy |
| DS-5 DAST | Runtime | Staging mirroring production; focus: auth bypass, authorization failures, session management, business logic flaws; Defender for Containers for containerized workloads |
| DS-6 Workload security | Artifacts | Immutable infrastructure; minimal base images + multi-stage builds; scan + quarantine images with critical CVEs; cryptographic signing; ACR + Defender for Containers content trust |
| DS-7 Logging/monitoring | DevOps events | Auth events, commits, pipeline changes, deployments, secret access, permission changes → Microsoft Sentinel; behavioral analytics (after-hours changes, privilege escalations) |

### Full lifecycle strategy (Well-Architected Security pillar)
- **Requirements**: functional (authn, authz, data protection) + nonfunctional (availability, compliance); document tradeoffs explicitly (e.g., WAF not approved = business accepts risk); reflect in backlog.
- **Design**: overlay controls on isolation boundaries; use platform affordances per shared responsibility (WAF via Application Gateway/Front Door, Key Vault, managed identities — don't build custom); approved/prohibited dependencies; security design patterns (e.g., Quarantine); threat modeling is continuous, not one-time.
- **Develop/test**: role-specific training (XSS for web/API devs, SQL injection for backend); SAST + DAST automated in CI/CD; OWASP standards; linters prevent credentials in repos; write minimal code (reuse validated libraries, managed services); protect dev environments — prefer **Microsoft-hosted build agents** (clean VM per run) over self-hosted.
- **Pipelines**: component inventory stored **outside** the build environment; tasks from trusted sources (Azure Marketplace); segment secrets per stage (dev pipelines never access prod secrets); workload identities for pipeline auth; separate environments (never prod data in lower envs); progressive exposure to contain blast radius.
- **Production**: versioned artifact catalogs (triage, rollback, CVE correlation); emergency release path — accelerated approvals but keep testing safeguards, no regressions.
- **Maintain**: patching, continuous improvement, decommission unused assets, feed production incidents back into development.

### Portfolio posture evaluation
**Defender for Cloud = CNAPP** = CSPM + DevSecOps + CWPP.
- Foundational CSPM (free): policy management, secure score, multicloud.
- **Defender CSPM (paid)**: attack path analysis, Cloud Security Explorer (graph queries, e.g., internet-exposed apps with vulnerabilities), security governance (remediation tasks with owners/deadlines), regulatory compliance (MCSB, NIST SP 800-53, PCI-DSS, ISO 27001).
- DevSecOps: connect Azure DevOps, GitHub, GitLab → IaC misconfigurations + exposed secrets, correlated with runtime posture (code-to-cloud).
- Workload plans: Defender for App Service, Containers, APIs, Key Vault.

**Defender for Cloud Apps = CASB** for SaaS (Microsoft 365 + Salesforce, Box, ServiceNow). Four pillars:
1. Fundamental CASB — Cloud Discovery (traffic logs, 31,000+ apps, Shadow IT), 90+ risk factors, Purview integration, data residency.
2. SSPM — SaaS misconfigurations + recommendations.
3. Advanced threat protection — Defender XDR signals: impossible travel, suspicious inbox rules, ransomware, compromised accounts.
4. App-to-app protection — OAuth app governance: overprivileged/unused apps, unmanaged generative AI.

Architecture: Cloud Discovery (traffic logs) + app connectors (API integration) + Conditional Access App Control (session proxy).

**Evaluation approach**: baseline (MCSB) → classify by risk (data sensitivity, external exposure, business criticality, user population) → assess (secure score, systemic patterns) → prioritize by **attack path**, not finding severity alone → track/report (governance, score trends, compliance) → DevOps feedback loop.

### Threat modeling
Four questions: What are you building? What can go wrong? What are you going to do about it? Did you do a good enough job?

| STRIDE | Example |
|---|---|
| **S**poofing | Forged auth tokens impersonating a user |
| **T**ampering | Modified API payloads in transit |
| **R**epudiation | User denies order; audit logs don't capture it |
| **I**nformation disclosure | API returns more fields than required |
| **D**enial of service | Flooding API exhausts backend connection pools |
| **E**levation of privilege | Misconfigured role assignment → admin access |

Process: **1)** DFD — external entities, processes, data stores, data flows, **trust boundaries** (every crossing needs authn + authz + validation) → **2)** identify threats (STRIDE per element; Threat Modeling Tool auto-generates) → **3)** prioritize (attack complexity, impact severity, existing controls) and mitigate (least privilege, defense in depth, fail securely, validate inputs) → **4)** validate with dev + security stakeholders; track as work items with ownership/acceptance criteria.

Tool: templates, automated threat generation, reporting, STRIDE per Element; models versioned in source control. Scaling: risk questionnaire at project initiation; PR-triggered reviews for boundary/auth/data changes; Security Champions; threat models as code (JSON/YAML).

| Architecture | Threat focus |
|---|---|
| Microservices | Inter-service comms, service mesh, API gateway, blast radius |
| Serverless | Event source injection, function chaining abuse, overprivileged roles |
| Containers | Image integrity, container escape, host isolation, network policies |
| API-first | Input validation, rate limiting, gateway authn/authz, excessive data exposure |

### Workload identities
- **Application object** = global definition (tokens, resources, actions); **service principal** = tenant-local instance; **managed identity** = service principal with Azure-managed credentials/rotation.
- Workload identities outnumber humans, have broader access, weaker controls → prime attacker target.
- **System-assigned MI**: tied to one resource, deleted with it. **User-assigned MI**: standalone, shared across resources, independent lifecycle.
- **Workload identity federation**: Entra ID trusts external IdP tokens (OIDC) — GitHub Actions, Kubernetes (AKS/EKS/GKE/on-prem), AWS/GCP; configured on user-assigned MI or app registration; no secrets stored or rotated; restrict federated subject to repo/branch/environment, never wildcards.
- **Conditional Access for workload identities**: only single-tenant service principals you own; NOT managed identities, third-party SaaS, or multitenant apps; only grant control = **Block access** (workloads can't do MFA); CAE only for Microsoft Graph as resource, not managed identities.
- **Entra ID Protection for workloads**: leaked credentials, anomalous sign-ins/service principal activity, malicious apps, suspicious API traffic; managed identities NOT in scope.
- **PIM access reviews**: user scope = Service Principals; requires Workload Identities Premium + Entra ID P2 or ID Governance.

### API security (Azure API Management)
- Components: gateway (policy enforcement), management plane, developer portal; **self-hosted gateway** (container on-prem/other clouds, reports to management plane) for sovereignty/latency.
- AuthN/AuthZ: **OAuth 2.0 + Entra ID** (JWT validation: issuer, audience, expiry, scopes/roles; user-delegated + application permissions; granular scopes like `Orders.Read`, not broad `api.access`); **subscription keys** = shared secrets that don't identify callers → rate limiting/usage tracking only, scoped per product/API, never sole auth; **mTLS/client certificates** for high security; backend auth via managed identities on APIM, Key Vault for non-Azure backends.
- Network: **internal VNet mode** (no public IP; private endpoints/ExpressRoute/VPN) for internal APIs; **external VNet mode** (public gateway IP, private backends); private endpoints; IP filtering/NSGs.
- Policies: rate limiting (per subscription/IP/operation), request validation vs OpenAPI spec, IP filtering, CORS, header/payload transformation.
- Secrets: named values backed by Key Vault (MCSBv2 **IM-8**); never in policy expressions.
- Governance: versioning/deprecation timelines; disable/remove unused endpoints (MCSBv2 **AM-3**); subscription scoping.
- **Defender for APIs**: APIM inventory, PII exposure detection, runtime threats (auth attacks, exfiltration, volumetric), exposure-based prioritization.

### Azure WAF
WAF policy is its own Azure resource — no effect until associated with a hosting service.

| Hosting service | Scope | Notes |
|---|---|---|
| Application Gateway | Regional, L7 LB, VNet-integrated | Widest rule sets (CRS 3.x, DRS 2.x), rate-limit custom rules, bot protection, per-site/per-URI policies |
| Front Door | Global edge | Built-in L3/L4 DDoS; managed rule sets + bot protection = **Premium only** (Standard = custom rules only); rate limiting on both tiers; add Azure DDoS Protection for origin public IPs |
| Application Gateway for Containers | Kubernetes Gateway API | DRS 2.1 + Bot Manager 1.0/1.1 only; no custom block responses, no X-Forwarded-For in custom rules, no JS/Captcha challenges |

- WAF on CDN: closed to new customers → use Front Door.
- Rule order (Front Door): **custom rules first, act immediately on match**; then managed DRS. **DRS 2.0+ = anomaly scoring** (severity-based score accumulates, block at threshold); pre-2.0 = per-rule blocking.
- Custom rules: IP, geo, URI path, headers, query string, body; take priority over managed rules.
- Modes: **Detection** (log only — tune first, create exclusions) → **Prevention** (block).
- Bot Manager: good / bad / unknown bots. Logs → Azure Monitor/Sentinel; Defender for Cloud assesses WAF config.
- WAF complements, never replaces, secure coding (input validation, parameterized queries, output encoding). Compliance evidence for PCI-DSS, SOC 2.

## When to use what

| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Azure workload needs resource access | Managed identity | No credential storage/rotation |
| Identity shared across resources / outlives them | User-assigned MI | Standalone, independent lifecycle |
| Identity tied to one resource | System-assigned MI | Auto-deleted with resource |
| Non-Azure workload (GitHub Actions, EKS/GKE, AWS/GCP) → Azure | Workload identity federation | OIDC token trust; no stored secrets |
| Block risky/off-network service principal sign-ins | Conditional Access for workload identities | Only grant control = Block; single-tenant SPs only |
| Detect anomalous service principal activity | Entra ID Protection for workload identities | ML detections; managed identities out of scope |
| Review/remove standing workload privileges | PIM access reviews (Service Principals scope) | Needs Workload Identities Premium + P2/ID Governance |
| Internal API, never internet-exposed | APIM internal VNet mode + private endpoints | No public IP |
| OWASP Top 10 protection, single region / VNet | WAF on Application Gateway | Regional L7, widest rule sets, per-site policies |
| Global app, edge protection + DDoS | WAF on Front Door Premium | Edge inspection, built-in L3/L4 DDoS |
| Containerized workloads (Kubernetes Gateway API) | WAF on Application Gateway for Containers | DRS 2.1 only, feature limitations |
| Design-phase threat identification | STRIDE + DFD + Microsoft Threat Modeling Tool | Cheapest remediation, systematic coverage |
| Multi-scanner SAST in one pipeline task | Microsoft Security DevOps Extension | Orchestrates Bandit, BinSkim, Checkov, ESLint, Template Analyzer, Terrascan, Trivy |
| Complex code vulnerabilities (data flow) | GitHub CodeQL | Semantic analysis across function calls |
| Block credential commits | GitHub secret scanning + push protection | Blocks at commit time |
| Dependency vulnerabilities + provenance | Dependabot, Azure Artifacts, SBOM (SPDX/CycloneDX) | Direct + transitive deps, pinning, signature verification |
| Pipeline secrets | Key Vault + managed identity/federation | No hardcoded credentials |
| Portfolio posture, attack paths, governance | Defender for Cloud (Defender CSPM plan) | Attack path analysis, Cloud Security Explorer, remediation tracking |
| SaaS visibility, Shadow IT, OAuth app governance | Defender for Cloud Apps (CASB) | Cloud Discovery, SSPM, XDR signals, app-to-app |
| API threat detection + PII exposure | Defender for APIs | APIM-aware, runtime detection |
| Container runtime + image vulnerability scanning | Defender for Containers | Pre-deployment scan + runtime behavior |
| DevOps audit events | Azure DevOps Audit Streaming → Sentinel | Forensics, behavioral analytics |
| L3/L4 volumetric DDoS on origin public IPs | Azure DDoS Protection | Complements WAF (L7 only) |

**Reference stacks**: Internet-facing web app = Front Door WAF + App Gateway WAF + Entra ID/CA + managed identities + Key Vault + Defender CSPM + Defender for App Service. Internal API platform = APIM internal VNet + OAuth 2.0 + managed identities + policies + Defender for APIs + scoped subscription keys. Containerized microservices = ACR scanning/quarantine + Defender for Containers + workload identity federation + network policies + SAST/DAST + image signing. CI/CD pipeline = Key Vault + federation + Security DevOps Extension + GitHub Advanced Security + Audit Streaming to Sentinel + approval gates.

## Design patterns and best practices
- Zero Trust at every lifecycle stage: assume breach, verify explicitly, least privilege for users, service identities, components.
- Tier controls by risk (data sensitivity, external exposure, regulatory scope); critical/high findings block pipelines, medium/low advisory.
- Centralized pipeline templates for consistency (with exception governance) vs team-managed flexibility.
- Defense in depth at the edge: chain Front Door WAF + Application Gateway WAF.
- Trust boundaries: every crossing gets authentication, authorization, validation.
- Code-to-cloud: connect repos to Defender for Cloud; correlate build findings with runtime posture.
- Pipeline hygiene: inventory outside build env, secrets segmented per stage, no prod data in lower environments, progressive exposure, emergency path with safeguards.
- Prefer platform affordances and managed services over custom code; minimal code = smaller attack surface.
- Federation subjects narrow (repo/branch/environment); wildcard federation ≈ overshared secret.
- Threat models as versioned code; Security Champions scale the practice; PR triggers re-review on boundary/auth/data changes.
- Granular OAuth scopes; subscription keys scoped per product/API.
- Gap analysis: requirements without technology → add controls; technology without requirement → cut cost; overlapping tech → keep only if defense in depth; trust boundary without controls → fix.

## Exam traps
- **Managed identities + Conditional Access** → CA for workload identities does NOT cover managed identities (or third-party SaaS/multitenant apps); only single-tenant SPs you own; only grant control is Block (workloads can't do MFA).
- **ID Protection / CAE scope** → managed identities are out of scope for both; CAE for workload identities applies only to Microsoft Graph as resource.
- **System- vs user-assigned MI** → tied to one resource's lifecycle vs standalone and shareable across resources.
- **Federation vs client secrets** → external workloads authenticate via OIDC token exchange with no stored secrets; configured on user-assigned MI or app registration.
- **SAST vs DAST** → static code analysis in the pipeline vs runtime testing of a running app in staging.
- **Defender for Cloud vs Defender for Cloud Apps** → IaaS/PaaS CNAPP (CSPM+DevSecOps+CWPP) vs SaaS CASB (Shadow IT, SSPM, OAuth governance).
- **Foundational vs Defender CSPM** → attack path analysis, Cloud Security Explorer, governance, regulatory compliance = paid Defender CSPM only.
- **WAF Front Door vs Application Gateway** → edge/global vs regional/VNet-integrated; Front Door Standard = custom rules only; Premium = managed rule sets + bot protection.
- **Custom vs managed WAF rules** → custom rules evaluated first and act immediately; DRS 2.0+ managed rules use anomaly scoring (accumulate score to threshold), not per-rule blocking.
- **Subscription keys vs OAuth** → keys are shared secrets that don't identify callers; use for rate limiting/usage tracking, never sole authentication.
- **APIM internal vs external VNet mode** → internal = no public IP (internal APIs); external = public gateway IP with private backends.
- **App object vs service principal** → global definition of tokens/permissions vs tenant-local instance of what the app can do.
- **STRIDE distinctions** → Repudiation = denying an action (audit log gap); Spoofing = impersonation; Tampering = modifying data/code; Elevation of privilege = gaining higher access.
- **Trust boundary crossing** → always requires authentication + authorization + validation.
- **Build agents** → prefer Microsoft-hosted (clean VM per run) over self-hosted (requires hardening/maintenance).
- **WAF policy** → standalone resource with no effect until associated with a hosting service; WAF on CDN closed to new customers.
- **Defender for Cloud Apps components** → Cloud Discovery analyzes traffic logs (Shadow IT); app connectors = API integration; Conditional Access App Control = session proxy.
- **SBOM formats** → SPDX and CycloneDX. **Prohibited crypto** → DES and MD5.
