# Security Baselines & Workload-Specific Security Requirements

## Key concepts

**Shared responsibility model**
- IaaS: you manage VMs, OS, applications. PaaS: Microsoft manages OS/infra; you own app configuration and access controls. SaaS: you focus on data protection and identity management.
- Always your responsibility regardless of model: data protection, identities, access controls, endpoints.
- AI shared responsibility — three layers: **AI platform** (Microsoft: infrastructure, safety systems), **AI application** (customer: RAG security, plugin permissions, content safety, grounding data), **AI usage** (customer: acceptable use policies, misuse monitoring).
- SaaS AI (Microsoft Copilot): Microsoft manages full stack incl. model lifecycle; you own access governance, data protection, use policies, user education. PaaS AI (Azure OpenAI): you own model selection, prompt engineering, safety systems, data grounding, plugins. IaaS AI: everything above the hypervisor.
- All AI deployments: governance policies, protect sensitive data, mitigate prompt injection, validate outputs; apply Zero Trust (least privilege, continuous verification).

**Microsoft Cloud Security Benchmark (MCSB)**
- Canonical framework for Azure security baselines; aligned to CIS Controls, NIST SP 800-53, PCI-DSS, ISO 27001.
- 12 domains: network security, identity management, privileged access, data protection, asset management, logging & threat detection, incident response, posture & vulnerability management, endpoint security, backup & recovery, DevOps security, AI security.
- Every Azure service has a published service-specific baseline mapping to MCSB. MCSB v2 adds a dedicated AI domain with 7 controls (AI-1 through AI-7).

**IaaS baseline**: Azure Policy at management group/subscription (inherited); Azure RBAC built-in roles, least privilege; Microsoft Entra authentication for Linux VMs; Microsoft Defender for Endpoint + Defender for Cloud monitoring; Azure Update Manager (Windows/Linux, Azure/on-premises/other clouds); encryption at host (platform-managed keys by default; customer-managed keys in Key Vault or Key Vault Managed HSM); NSG segmentation; just-in-time (JIT) VM access for management ports.

**PaaS baseline**: identity is the primary security perimeter. Managed identities (no credentials in code/config); Conditional Access; MFA with phishing-resistant methods (passkeys, FIDO2) for privileged roles; PIM to eliminate standing admin access; Key Vault for keys/secrets/certificates; App Service: Entra ID via OAuth 2.0/OIDC, HTTPS-only, TLS 1.2+, Azure WAF; Private Link + VNet integration, disable public access; STRIDE threat modeling during design (SDL); Azure Monitor + Application Insights (KQL).

**SaaS baseline**: Microsoft Defender for Cloud Apps for app discovery and risk assessment; Conditional Access; sensitivity labels + DLP; real-time session controls.

**Continuous monitoring**: Defender for Cloud — automatic assessment against MCSB, regulatory compliance dashboard, recommendations, secure score; Foundational CSPM plan; paid Defender plans add workload threat protection; regular penetration testing, vulnerability scanning, drift detection and remediation.

**IoT workloads**
- Challenges: no visibility (devices can't run agents), limited compute, proprietary protocols, long lifecycles, physical exposure.
- Authentication: X.509 certificates (stored in HSM/TPM, chain-of-trust, individual revocation, private keys never leave device); disable SAS token auth; Device Provisioning Service (DPS) for zero-touch provisioning; unique credentials per device; rotation; revocation via DPS/IoT Hub.
- Network: private endpoints, disable public network access, IP filtering, TLS 1.2 only. OT: separate IT/OT networks, functional zones, monitor inter-zone traffic, jump servers/PAWs for admin access.
- Microsoft Defender for IoT: agentless device discovery, vulnerability assessment, behavioral analytics, industrial threat intelligence (Stuxnet, Triton, NotPetya). Sensors on SPAN ports/TAPs; cloud-connected vs locally managed (air-gapped); organized into sites/zones; alerts forwarded to Microsoft Sentinel.
- Lifecycle: Device Update for IoT Hub (over-the-air updates, staging, rollback); decommissioning = revoke credentials → wipe data → document.
- Enforcement: Azure Policy, Azure security baseline for IoT Hub, logs to Azure Monitor.

**Web workloads**
- Network: private endpoints, VNet integration, disable public access; IP restrictions + service endpoints for public apps.
- Azure WAF via Azure Front Door or Application Gateway; deploy in detection mode first, then prevention; managed rule sets incl. Microsoft Threat Intelligence Collection; Azure DDoS Protection; prevent WAF bypass by restricting App Service to WAF IPs only.
- Identity: Entra ID + App Service built-in authentication; disable local authentication; managed identity per application (never shared); RBAC least privilege; Customer Lockbox for Microsoft support access.
- Data: HTTPS-only, TLS 1.2+, certificates in Key Vault, mutual TLS for B2B; Key Vault references; customer-managed keys for compliance.
- Deployment: controlled pipelines, SAST + dependency scanning; disable remote debugging, FTP (or FTPS-only), basic auth; isolation via separate App Service Plans, App Service Environment, or separate subscriptions.

**Containers and orchestration**
- Identity: Entra ID integration; Kubernetes RBAC (pods, deployments, namespaces) + Azure RBAC (scaling, upgrades, credential retrieval), separated; workload identities (federated token-based, replaces legacy pod-managed identity).
- Network: private clusters or authorized IP ranges for API server; network policies with default-deny posture (Cilium with eBPF + Layer 7, Azure Network Policy Manager, or Calico); egress through Azure Firewall (FQDN filtering, threat intelligence) enforced via UDRs.
- Images: private Azure Container Registry (token or managed identity auth, private endpoints); scanning at registry, CI/CD, and runtime; severity thresholds block deployment; minimal base images (Alpine, distroless); signed images validated by admission controllers.
- Runtime: Microsoft Defender for Containers sensor (audit logs, process execution, network; 60+ MITRE ATT&CK scenarios); posture management vs MCSB + CIS Kubernetes Benchmark; binary drift detection; gated deployment via Azure Policy for Kubernetes (Gatekeeper); integrate with Defender XDR and Sentinel.
- Pods: Pod Security Standards — Privileged (system only), Baseline (dev), Restricted (sensitive production namespaces) — enforced at namespace level via Pod Security Admission; no root, read-only root filesystems, AppArmor/seccomp.
- Secrets: Azure Key Vault + Secrets Store CSI Driver mounts secrets as volumes without persisting to disk; workload identity for Key Vault auth.

**AI workloads (MCSB v2 AI controls)**
- Identity: Entra ID over API keys (keys lack fine-grained control and user audit); Cognitive Services OpenAI User = inference-only vs Contributor = model deployment/management; managed identities; Microsoft Entra Agent ID for agent identity lifecycle.
- Content safety: Prompt Shields (direct and indirect prompt injection); content filters with severity thresholds + protected material detection; groundedness detection (+ correction) for RAG outputs; Task Adherence API for misaligned agent tool use; safety meta-prompts prioritizing system instructions and spotlighting untrusted data (AI-3).
- Governance: Azure Policy "approved Registry Models" + disable local key auth; model provenance tracking (AI-1); agent capability manifests, deny-by-default, sandboxed execution (AI-4); human-in-the-loop for critical actions (AI-5).
- Threat protection: Defender CSPM discovers AI workloads (Azure OpenAI, Microsoft Foundry, Azure Machine Learning, Amazon Bedrock, Google Vertex AI) with AI Bill of Materials (AI-6); Defender for Cloud Apps catalog of 1,000+ generative AI apps; runtime detection of prompt injection, data leakage, poisoning, wallet abuse/DoS; alerts to Defender XDR/Sentinel.
- Red teaming: MITRE ATLAS + OWASP Top 10 for LLM Applications; PyRIT and Azure AI Red Teaming Agent; integrated into CI/CD (AI-7).
- Data/availability: CMK, data residency, Microsoft Purview DSPM, sensitivity labels/DLP on prompts, Insider Risk Management "Risky AI usage" policy, training data deletion after fine-tuning; quota monitoring, Azure API Management as AI gateway (rate limiting, prompt schema validation), DDoS Protection.

**Microsoft Foundry**
- Two-level architecture: **Foundry resource** (governance: networking, encryption, Azure Policy, model deployments) + **Projects** (isolated development boundaries inheriting resource security).
- RBAC split by plane: Foundry User (least privilege, data plane only), Foundry Project Manager (create projects, manage deployments), Foundry Account Owner/Foundry Owner (full resource management; Owner adds data plane access).
- Project managed identities: Storage Blob Data Contributor, Search Index Data Contributor, Key Vault Secrets User.
- Connections: managed identity preferred > service principal > API key/SAS token; dedicated Key Vault for Foundry secrets only; project-scoped connections limit blast radius.
- Network: public access disabled + private endpoints + private DNS; managed VNet isolation modes — Allow Internet Outbound, Allow Only Approved Outbound (most restrictive, required for regulated environments), Disabled (not for production with sensitive data); FQDN outbound rules; connected resources (storage, Key Vault, registry, search) also isolated.
- Data: CMK via Key Vault; secrets not retrievable across projects; shared vulnerability management — Microsoft patches platform, you update custom images/environments and recreate compute.
- Monitoring: diagnostic categories Audit, RequestResponse, AllMetrics → Log Analytics; Azure Activity Log for control plane; Defender for Cloud coverage.

## When to use what

| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Define Azure security baselines | Microsoft Cloud Security Benchmark | Canonical, industry-aligned framework; per-service baselines published |
| Patch VMs across Azure, on-prem, other clouds | Azure Update Manager | Single orchestration across all environments |
| Encrypt new VMs | Encryption at host (+ CMK in Key Vault/Managed HSM) | End-to-end encryption incl. temp disks and caches; Azure Disk Encryption is retiring |
| Reduce management port exposure | Just-in-time VM access | Limits brute-force attack window |
| Remove credentials from applications | Managed identities + Azure Key Vault | No stored secrets; centralized key/secret/certificate lifecycle |
| Protect web apps from OWASP exploits | Azure WAF (Front Door or Application Gateway) | SQL injection/XSS protection; detection → prevention rollout |
| Volumetric + application-layer attacks | DDoS Protection + WAF | DDoS protects network layers; WAF covers layer 7 |
| Internal-only apps | Private Link private endpoints + public access disabled | Eliminates internet exposure |
| Discover and govern SaaS/generative AI apps | Microsoft Defender for Cloud Apps | Risk-scored catalog, sanction/block, adoption policies |
| Production IoT device authentication | X.509 certificates + DPS | HSM/TPM protection, individual revocation, zero-touch scale |
| Detect threats in OT/industrial networks | Microsoft Defender for IoT | Agentless discovery, behavioral analytics, industrial malware intel |
| Monitor air-gapped OT networks | Locally managed Defender for IoT sensors | No cloud connectivity permitted |
| Restrict pod-to-pod traffic | Kubernetes network policies, default-deny | NSGs don't filter at pod layer |
| Control cluster egress | Azure Firewall + UDRs | FQDN filtering, threat intel, single egress point |
| Block vulnerable images | Scanning at registry/CI/CD/runtime + severity thresholds | Supply chain defense at every stage |
| Detect running unauthorized binaries | Binary drift detection (Defender for Containers) | Executables not in original image indicate active attack |
| Harden sensitive namespaces | Pod Security Standards: Restricted | Strongest restriction level |
| Pods consuming Key Vault secrets | Workload identity + Secrets Store CSI Driver | Federated tokens; secrets not persisted on disk |
| Authenticate AI services | Microsoft Entra ID, disable API keys | Conditional Access, MFA, per-user audit trails |
| Inference-only AI access | Cognitive Services OpenAI User | Least privilege vs Contributor role |
| Resist prompt injection | Prompt Shields + safety meta-prompts + spotlighting | Covers direct and indirect attacks |
| Prevent unsupported RAG answers | Groundedness detection (+ correction) | Flags outputs not supported by source data |
| Constrain AI agents | Capability manifests, sandboxing, Task Adherence API, human-in-the-loop | Least privilege and oversight for agent actions |
| Control which models deploy | Azure Policy: approved Registry Models | Blocks unverified/poisoned models |
| Validate AI resilience | PyRIT, Azure AI Red Teaming Agent, MITRE ATLAS, OWASP LLM Top 10 | Continuous adversarial testing in CI/CD |
| Central AI gateway | Azure API Management | Rate limiting, prompt schema validation, consistent policy |
| Regulated Foundry workloads | Managed VNet "Allow Only Approved Outbound" + CMK | Most restrictive egress + customer key control |
| Developer access to Foundry | Foundry User role | Data plane only, least privilege |
| Approve Microsoft support access to data | Customer Lockbox | Customer approval required |

## Design patterns and best practices
- **Identity as primary perimeter**: assume network breach; lead with strong auth, managed identities, PIM, phishing-resistant MFA.
- **Private-by-default**: private endpoints + private DNS + public access disabled, applied consistently to the workload and all connected resources.
- **Defense in depth across the lifecycle**: containers secured from image build → admission → runtime; AI from input filtering → processing → output validation.
- **Policy as guardrail**: Azure Policy at management group scope for inheritance; enforce approved models, disable local auth, require diagnostics.
- **No standing privilege**: PIM for admins, JIT for VM ports, least-privilege built-in roles, unique identity per app/device.
- **Default-deny networking**: explicit allow rules for pod traffic, IP filtering, egress through a single inspected point.
- **Detection before enforcement**: WAF detection mode → prevention; test updates in staging before production.
- **Limit blast radius**: project-scoped connections, separate App Service Plans/subscriptions, project data isolation, unique credentials per device.
- **Continuous posture management**: Defender for Cloud secure score, regulatory compliance dashboard, drift remediation, red teaming, penetration testing.
- **Zero Trust for AI**: least privilege, continuous verification, validate AI-generated outputs, human oversight for critical actions.

## Exam traps
- **Azure Disk Encryption vs encryption at host** → encryption at host for new VMs; Azure Disk Encryption (BitLocker/DM-Crypt) is scheduled for retirement.
- **DDoS IP Protection vs DDoS Network Protection** → IP = specific public IPs, smaller deployments; Network = full VNet coverage, advanced mitigation, enterprise scale.
- **Kubernetes RBAC vs Azure RBAC** → Kubernetes RBAC governs in-cluster resources (pods, namespaces); Azure RBAC governs cluster scaling, upgrades, credential retrieval.
- **Workload identity vs pod-managed identity** → workload identity is the federated token-based replacement for legacy pod-managed identity.
- **Cognitive Services OpenAI User vs Contributor** → User = inference only; Contributor = model deployment and management.
- **Foundry User vs Project Manager vs Owner** → User = data plane only; Project Manager = projects + deployments; Account Owner/Owner = full resource management (Owner also data plane).
- **SaaS AI vs PaaS AI responsibility** → Copilot: Microsoft manages model lifecycle and safety; Azure OpenAI: you own model selection, prompt engineering, grounding.
- **Defender for Cloud vs Defender for Cloud Apps** → Cloud = Azure posture management and workload protection; Cloud Apps = SaaS/generative AI app discovery and governance.
- **Cloud-connected vs locally managed IoT sensors** → locally managed only when air-gapped (no cloud connectivity).
- **WAF detection vs prevention mode** → detection first to validate rules without blocking; prevention for validated production workloads.
- **Private endpoint vs service endpoint** → private endpoint eliminates public internet exposure via Private Link; service endpoint only restricts inbound to specific VNet subnets.
- **Direct vs indirect prompt injection** → direct = user attempts to change system rules; indirect = attacks embedded in documents/grounding data.
- **Groundedness detection vs content filtering** → groundedness = outputs unsupported by source material (RAG accuracy); content filter = harmful content categories.
- **Task Adherence API vs Prompt Shields** → Task Adherence = misaligned agent tool use; Prompt Shields = prompt injection detection.
- **Foundry managed VNet modes** → "Allow Only Approved Outbound" for regulated environments; "Allow Internet Outbound" not recommended for regulated; "Disabled" not for sensitive production.
- **Foundry resource vs project** → governance (networking, CMK, policy) scoped at resource; development isolated in projects that inherit security.
- **Defender for IoT** → agentless by design; devices often cannot run agents.
- **Encryption at host keys** → platform-managed by default; customer-managed keys optional via Key Vault/Managed HSM.
