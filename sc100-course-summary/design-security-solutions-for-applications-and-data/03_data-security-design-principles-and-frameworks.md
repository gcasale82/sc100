# Data Security Design (SC-100)

## Key concepts

**Zero Trust applied to data**
- Verify explicitly → requires knowing your data (discovery/classification first)
- Least privilege → granular controls at each layer
- Assume breach → encrypt in every state (at rest, in transit, in use); defense in depth so no single compromise exposes data
- Automate protection: classification, labeling, and enforcement don't scale manually

**Frameworks**
- **CAF**: data governance, classification, protection in Govern/Manage phases; CAF Secure methodology = defense-in-depth layers aligned to Zero Trust
- **WAF Security pillar**: classification drives risk-based controls, segmentation, encryption choices
- **MCRA**: technical reference architectures for integrating Microsoft security capabilities
- **MCSB**: 8 data protection controls (DP-1…DP-8)

**MCSB v2 data protection controls**

| Control | Criticality | Purpose |
|---|---|---|
| DP-1 Discover, classify, label | Must have | Inventory of sensitive data; enables all downstream controls |
| DP-2 Monitor anomalies/threats to sensitive data | Must have | Detect exfiltration, insider misuse, bulk access |
| DP-3 Encrypt data in transit | Must have | TLS 1.2+ everywhere |
| DP-4 Encrypt data at rest by default | Must have | AES-256 on all data stores |
| DP-5 Customer-managed keys when required | **Should have** (only one) | Key custody, rotation, revocation; operational overhead |
| DP-6 Secure key management | Must have | Centralize lifecycle in Key Vault |
| DP-7 Secure certificate management | Must have | Automate issuance/renewal/revocation |
| DP-8 Secure key/cert repository | Must have | Least-privilege RBAC, network isolation, soft delete, purge protection, logging |

**Discovery & classification**
- Taxonomy is organization-driven (no universal standard); must align with business needs, regulations (HIPAA, PCI-DSS, CCPA, SOX), automation, and scale
- Label categories: sensitivity levels (Public → Secret), information types (financial, health, PII…), compliance scope
- Classification scope must include: column/table granularity, **backups, caches, analytical/derived data, preproduction environments**
- Detection methods: built-in sensitive information types (300+ in Purview), custom SITs, trainable classifiers (ML from examples), Exact Data Match (your actual values)
- Labeling modes: manual, automatic, recommended, default
- Labels must **persist with data** as it moves; stale metadata → compliance issues and wrong risk assessments

**Tools for discovery/classification**
- **Microsoft Purview Information Protection**: SITs, trainable classifiers, sensitivity labels, auto-labeling (Microsoft 365 focus)
- **Microsoft Purview Data Map**: multicloud scanning (Azure, AWS, GCP), on-premises (file shares, SQL, SAP), lineage, glossary
- **Microsoft Defender for Cloud**: data-aware posture, risk prioritization, uses Purview classifications
- **Azure SQL Data Discovery & Classification**: column-level classification, built-in recommendations, Purview sync

**Encryption architecture**
- Envelope encryption: DEK encrypts data; KEK (in Key Vault) encrypts the DEK. Core decision = who controls the KEK
- Azure default: AES-256 at rest, all datacenter-to-datacenter traffic encrypted

| | PMK | CMK |
|---|---|---|
| KEK control | Microsoft | Customer (Key Vault / Managed HSM) |
| Rotation | Automatic (every 2 years) | Customer-configured, auto-rotation supported |
| Overhead | None | Key lifecycle management |
| Crypto-erasure | Not available | Disable KEK = erases all wrapped data |
| Use case | Default for most workloads | Regulated data, sovereignty, crypto-erase |

- **BYOK**: import keys generated in on-premises HSMs; use when compliance requires keys originate outside Azure

**Key Vault tiers**

| Tier | FIPS | HSM tenancy | Key types | Best for |
|---|---|---|---|---|
| Standard | FIPS 140-2 L1 (software) | N/A | RSA, EC (software) | Dev/test, secrets, certificates |
| Premium | FIPS 140-3 L3 | Shared (multitenant) | RSA, EC (software + HSM) | Production CMK workloads |
| Managed HSM | FIPS 140-3 L3 | **Single-tenant**, dedicated security domain | RSA, EC, symmetric (HSM only) | Highest regulatory bar, crypto-isolation |

- RSA 3072 ≈ EC 256 strength; FIPS 140-3 L3 = tamper-resistant HSM, keys non-extractable

**Encryption layers**
- **Double/infrastructure encryption**: service-level encryption (PMK/CMK) + second independent layer with separate Microsoft-managed key; supported on Azure Storage, Azure SQL Database, Azure Managed Disks; **enable at resource creation only — cannot be added later**
- **In transit**: TLS 1.2+ (Perfect Forward Secrecy, RSA 2048 / ECC 256); **MACsec (802.1AE)** automatic on all Azure datacenter-to-datacenter traffic, no configuration; IPsec VPN or ExpressRoute + MACsec for site-to-site

**Threat prioritization**
- MCSB criticality = baseline; adjust with MITRE ATT&CK mapping: Credential Access (TA0006) → DP-6/DP-8; Collection (TA0009) → DP-1/DP-4; Exfiltration (TA0010) → DP-2/DP-3; Defense Evasion (TA0005) → DP-3/DP-6/DP-8; Impact (TA0040) → DP-8
- **Defender for Cloud** runtime risk factors: internet exposure, data sensitivity, lateral movement, attack paths → risk levels Critical…Not evaluated
- **Defender CSPM** (data-aware): attack path analysis, Cloud Security Explorer (e.g., public + confidential storage accounts), sensitivity-aware alerting; multicloud AI discovery (AWS Bedrock, GCP Vertex AI)

**Azure SQL Database / Managed Instance**
- Network: IP firewall rules, VNet service endpoints, private endpoints (Private Link), Network Security Perimeter (preview); firewall rules do **not** apply to SQL Managed Instance
- Auth: Microsoft Entra (preferred: MFA, Conditional Access); Windows/Kerberos (MI only); SQL auth = legacy only
- Authorization: server-level roles (MI), database roles, row-level security, column-level permissions, dynamic data masking
- Encryption: TDE (default service-managed; CMK option), **Always Encrypted** (client-side only; protects from DBAs), TLS always enforced (TDS 8.0 Strict)
- Threat protection: auditing, Advanced Threat Protection (SQL injection, data infiltration, brute force, privilege-escalation anomalies), vulnerability assessment (Defender for SQL)

**Azure Synapse Analytics** — five security layers: data protection (SSE+CMK, TDE, TLS 1.2/AES-256, double encryption), access control (Synapse RBAC, SQL RLS/column-level, Azure RBAC, exfiltration protection), authentication (Entra, managed identities, service principals), network security (managed workspace VNet, managed private endpoints), threat protection (Defender for SQL, auditing, vulnerability assessment)

**Azure Cosmos DB**
- Disable public network access; private endpoints only; Network Security Perimeter
- Managed identities; control-plane RBAC + native **data-plane RBAC**; **separate identities for control plane vs data plane** (prevents privilege escalation)
- TLS 1.3 supported (minimum enforceable = TLS 1.2); service-managed keys default, CMK option; Always Encrypted for client-side encryption
- Continuous backup/restore to any point in time; test restores
- Defender for Azure Cosmos DB: exfiltration, SQL injection, anomalous access; Sentinel integration

**AI workloads (Azure OpenAI)**
- Risk dimensions: RAG grounding data, prompts, responses, fine-tuning data, interaction history
- Network isolation: private endpoints, VNet integration, NSGs; managed identities; RBAC (Cognitive Services User = inference, Contributor = management); Conditional Access
- "On your data" (RAG): data not copied, user permissions flow through (document-level access control), encryption maintained, private connectivity between OpenAI/AI Search/storage
- Data residency: standard = your geography; global = may process in any region with the model; data zone = specified zone (e.g., EU); **data at rest always in your designated geography**
- **Defender for Cloud AI threat protection**: prompt injection, jailbreak, data leakage, credential theft; alerts to Defender XDR
- **Azure AI Content Safety** (guardrails): Prompt Shields, groundedness detection, protected material detection, content filtering
- **Microsoft Purview**: DSPM for AI (discover AI usage, one-click policies); sensitivity labels flow into AI responses — encryption with usage rights blocks AI access unless user has **EXTRACT** permission; Endpoint DLP blocks pasting sensitive data into third-party AI; prompts/responses stored in user mailboxes → retention + eDiscovery

**Azure Storage**
- Network: firewall rules (IPs), VNet rules (subnets), private endpoints (full isolation), service endpoints (high bandwidth); disable public blob access; DNS via Private DNS zones / forwarders / A records
- Encryption at rest: AES-256 default; Microsoft-managed keys, CMK (Key Vault), customer-provided keys (per-request); infrastructure encryption at account creation
- In transit: require secure transfer (HTTPS), minimum TLS 1.2, SMB 3.0 for Azure Files
- Auth: Microsoft Entra ID (preferred), Shared Key (legacy), SAS, AD DS/Entra Domain Services for Azure Files identity-based access
- Data-plane RBAC roles: Storage Blob Data Owner / Contributor / Reader, Storage Queue Data Contributor
- SAS: prefer **user delegation SAS** (Entra-backed); shortest validity, minimum permissions, stored access policies
- Access tiers (Hot/Cool/Cold/Archive) affect cost only — same encryption; Archive needs rehydration
- **Defender for Storage**: activity monitoring (behavioral analytics + threat intelligence), sensitive data threat detection (with Defender CSPM), malware scanning (on-upload + on-demand, up to 50 GB, hash reputation, Event Grid response); subscription-level or resource-level; priced per GB scanned
- **Immutable blob storage**: time-based retention (locked = cannot shorten), legal hold, version-level immutability; for SEC 17a-4, HIPAA retention, litigation hold

**Defender for Databases**
- Plans: Defender for Azure SQL (SQL DB, MI, SQL on VMs), open-source databases (PostgreSQL, MySQL, MariaDB), Azure Cosmos DB
- Azure SQL: vulnerability assessment (MCSB PV-5) + Advanced Threat Protection; alert severity High/Medium/Low
- Deployment strategies: subscription-wide (full coverage, auto-protects new resources), resource-selective (cost optimization, coverage gaps), hybrid
- Integrate with Microsoft Sentinel for correlation and workflow automation (Logic Apps/Functions)

## When to use what

| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Discover/classify data across Azure, AWS, GCP, on-premises | Microsoft Purview Data Map | Multicloud + on-prem scanning, lineage |
| Label and protect Microsoft 365 content | Purview Information Protection | Sensitivity labels + auto-labeling that persist |
| Column-level classification in Azure SQL | SQL Data Discovery & Classification | Built-in recommendations, Purview sync |
| Regulation demands key custody / crypto-erasure | CMK (DP-5) | Disable KEK cryptographically erases wrapped data |
| Keys must originate outside Azure | BYOK | Import on-premises HSM keys into Key Vault |
| Highest regulatory bar, single-tenant HSM | Azure Key Vault Managed HSM | Dedicated HSM, security domain, symmetric keys |
| Production CMK workloads | Key Vault Premium | FIPS 140-3 L3 shared HSM |
| Most sensitive data needing two encryption layers | Infrastructure (double) encryption | Independent second key; enable at creation |
| Block DBAs from reading specific columns | Always Encrypted | Decrypts only in client app with the key |
| Hide sensitive data from nonprivileged users | Dynamic data masking | Obfuscation, not encryption |
| Control row access by user/context | Row-level security | Per-row authorization |
| Fully isolate storage from public internet | Private endpoints + disable public blob access | Private IP in VNet (MCSB NS-2) |
| Delegated storage access without account keys | User delegation SAS | Backed by Microsoft Entra credentials |
| Records must be write-once for SEC 17a-4 / HIPAA | Immutable blob storage (time-based retention / legal hold) | Locked policies cannot be shortened |
| Detect malware in uploaded blobs | Defender for Storage malware scanning | On-upload/on-demand scanning, Event Grid response |
| Detect SQL injection / brute force / exfiltration | Defender for SQL (Advanced Threat Protection) | Log analysis + alerts by severity |
| Detect prompt injection / jailbreak attacks | Defender for Cloud AI threat protection | AI-specific threat detection, alerts to Defender XDR |
| Filter harmful/ungrounded AI content | Azure AI Content Safety | Prompt Shields, groundedness, content filtering |
| Govern and block sensitive data in AI prompts | Microsoft Purview DSPM for AI + Endpoint DLP | AI usage insights, one-click policies, paste blocking |
| Restore Cosmos DB to any point in time | Continuous backup | Point-in-time restore within retention |
| Prioritize vulnerabilities on exposed sensitive data | Defender for Cloud / Defender CSPM | Risk factors: exposure, sensitivity, attack paths |

## Design patterns and best practices

**Defense-in-depth layers for data (CAF Secure)** — each layer compensates for adjacent layer failure:

| Layer | Controls | Key services |
|---|---|---|
| Classification | DP-1 | Purview Data Map, Data Catalog, Information Protection |
| Encryption | DP-3, DP-4, DP-5 | Storage SSE, SQL TDE, Disk Encryption, Front Door |
| Key/cert management | DP-6, DP-7, DP-8 | Key Vault, Managed HSM |
| Monitoring | DP-2 | Purview DLP, Defender for Storage, Defender for SQL |

- Interdependence: classification feeds encryption/DLP policy; encryption depends on key management; monitoring validates all layers

**Recommended implementation sequence**: DP-1 first (everything depends on classification) → DP-3 + DP-4 (broadest risk reduction) → DP-6 + DP-8 in parallel (encryption only as strong as key management) → DP-2 + DP-7 concurrently → **DP-5 last** (CMK requires mature key management; deploying earlier increases risk)

**Key Vault design**: separate vaults per environment; soft delete + purge protection; managed identities for access; RBAC over access policies; logging to Azure Monitor; Private Link for network access; automated certificate rotation (DigiCert, GlobalSign) per DP-7

**Zero Trust for data workloads**: Microsoft Entra auth over shared keys/connection strings; RBAC least privilege instead of admin accounts; threat detection + encryption + anomaly monitoring everywhere

**Classification hygiene**: extend scope to backups, caches, analytical stores, preproduction; labels persist with data (including removing PII from logs); classification only has value when it triggers protection (encryption choice, DLP, segmentation, masking)

**Storage pattern**: private endpoints per service (blob, file, queue, table) + NSGs + Azure Firewall/NVA inspection; lifecycle policies for tiering; diagnostic logs (StorageRead/Write/Delete) to Log Analytics, storage, or Event Hub

**Defender deployment pattern**: subscription-wide for production with sensitive data; route alerts to Sentinel; automate responses (quarantine malware blobs, block SQL injection IPs, investigate access anomalies)

## Exam traps

- **TDE vs Always Encrypted** → TDE protects at rest from offline access to files/backups (data visible to privileged users); Always Encrypted protects data **from DBAs/privileged users** — decrypted only client-side
- **Dynamic data masking vs Always Encrypted** → masking obfuscates for nonprivileged users (data still stored in clear); Always Encrypted is true encryption
- **Key Vault Premium vs Managed HSM** → Premium = multitenant/shared HSM; Managed HSM = single-tenant with dedicated security domain and symmetric key support
- **PMK vs CMK** → PMK is the default (auto-rotation every 2 years, no crypto-erasure); choose CMK only when regulations demand key custody or crypto-erasure; CMK (DP-5) is the **only "Should have"** DP control and deploys **last**
- **Service encryption vs infrastructure encryption** → infrastructure encryption is a second independent layer with a separate Microsoft-managed key; must be enabled **at resource creation**, cannot be added later
- **Private endpoint vs service endpoint** → private endpoint = private IP, complete isolation; service endpoint = optimized route for high bandwidth, not full isolation
- **Global vs standard Azure OpenAI deployment** → global may process data in any region where the model exists; data **at rest** always stays in your designated geography
- **Defender for Cloud AI threat protection vs Azure AI Content Safety** → Defender detects threats (prompt injection, jailbreak alerts); Content Safety provides runtime guardrails (Prompt Shields, filtering, groundedness)
- **Trainable classifiers vs SITs vs EDM** → trainable = ML from examples; SIT = patterns (credit card, SSN); EDM = matching your exact sensitive data values
- **Storage access tiers vs security** → Hot/Cool/Cold/Archive use identical encryption; tiers affect cost/availability only
- **Firewall rules on SQL Managed Instance** → do not apply (unlike SQL Database); use networking configuration for MI
- **Row-level security vs column-level permissions** → RLS filters rows by user/execution context; column-level restricts specific columns
- **MACsec vs TLS** → MACsec is data-link layer, automatic between Azure datacenters, no configuration; TLS is application layer, must set minimum version
- **Sensitivity labels + AI** → AI cannot access protected content unless the user has the **EXTRACT** usage right; labels flow through to AI responses
- **CMK before key management maturity** → deploying DP-5 before DP-6/DP-8 processes exist increases risk, not reduces it
