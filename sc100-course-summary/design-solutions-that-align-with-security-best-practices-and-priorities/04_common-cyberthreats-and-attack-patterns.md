# Threat Landscape, Business Resiliency, Ransomware Mitigation, BCDR, and Security Updates

## Key concepts

**Threat landscape**: All digital assets that represent attack entry points — email, social media, mobile devices, infrastructure, cloud services, AI/ML systems, people.

**Attack vectors** (entry routes): email (most common; AI makes phishing more convincing), removable media (USB), browser (malicious sites/extensions), cloud services (compromised accounts), insiders (intentional or via social engineering), AI systems (prompt injection, adversarial inputs, supply chain of models/training data).

**Security breach** = unauthorized access to devices, services, or networks. Forms: social engineering (deepfakes), browser attacks, password attacks, supply chain attacks.
**Data breach** = attacker gains access to or control of data (ransom, reputational/financial harm, exfiltration; in AI: model weights, training data, inference outputs).

**Attack chain modeling**
- MCRA includes an attack chain diagram: external attack steps (top) + insider risk leading indicators mapped to Microsoft Purview Insider Risk Management (bottom).
- Most major incidents include privilege escalation via credential theft → mitigated by securing privileged access.

**Attack chain frameworks**
| Framework | Purpose |
|---|---|
| MITRE ATT&CK | Most widely adopted; matrix of TTPs for detective control mapping and coverage gaps |
| Lockheed Martin Cyber Kill Chain | 7 sequential phases: reconnaissance, weaponization, delivery, exploitation, installation, command and control, actions on objectives |
| PETE (Microsoft) | Simplified for business leaders/non-security: Prepare, Enter, Traverse, Execute |

**AI-specific threats (MITRE ATLAS)**: prompt injection (direct = targets model; indirect = malicious instructions in processed data), model/data poisoning (backdoors/biases via training data or model repositories), jailbreaking (circumvent safety restrictions), adversarial perturbation (inputs look normal to humans, cause wrong predictions), model theft/inversion (extract parameters via querying; reconstruct training data), training data exfiltration. Threat-model AI across full lifecycle: data collection, training, deployment, inference.

**Business resiliency lifecycle**
- Before: continuously improve posture; force attackers to develop new techniques (raises their cost).
- During: (1) protect critical operations, (2) prevent further damage — discover full attacker access, rapidly evict.
- After: repair immediately, even restoring without lost data (ransomware, NotPetya).
- Feedback loop: block/detect/respond/recover from previously used techniques.

**Business-critical asset categories (priority order)**: identity systems (AD, Entra Connect, domain controllers) → human life systems → financial systems → product/service enablement → security systems (minimum, prevent reattack of restored systems). Also account for AI systems supporting business decisions.

**Asset criticality (Microsoft Security Exposure Management)**: Very High (survival/continuity, catastrophic), High (core operations, significant disruption), Medium, Low.

**Assume breach**: core Zero Trust principle; drives changes across people, process, technology (education, exercises, incident preparation). Replaces the "perfectly safe perimeter network" mindset.

**Ransomware mitigation — 3 phases**
1. **Prepare recovery plan**: restore enterprise from immutable storage; prioritized backup list = prioritized restore list (identity first — all systems depend on it); protect backups: strong protection = out-of-band MFA/PIN before modifying online backups; strongest = immutable or fully offline/off-site; protect recovery docs (restoration procedures, CMDB, network diagrams); exercise BC/DR plan like natural disasters.
2. **Limit scope of damage** (privileged access): end-to-end session security (Conditional Access); protect/monitor identity systems; mitigate lateral traversal (randomize local account passwords, service account isolation); secure privileged accounts (MFA, passwordless, risk-based CA); JIT/JEA via Entra PIM; PAWs; detection/response with Microsoft Defender XDR (monitor disabling of security controls, don't ignore commodity malware, isolate devices with Defender for Endpoint).
3. **Make it hard to get in**: email security, endpoint protection, identity protection (MFA for all), remote access (secure RDP, VPN+MFA or Zero Trust network access), patch management. Must not slow down phases 1 and 2.

**BCDR design considerations**: RTO/RPO per workload; active-active/active-passive; PaaS native DR/HA and geo-replication; availability zones vs sets (data dependencies, update domains, % under maintenance, SKU/zone requirements); centralized backup vaults; network bandwidth for failover (ExpressRoute); IP consistency after failover/failback; DR for secrets management; data residency (same-geography regions for cross-region replication).

**Secure backup architecture**: immutable backup storage (survives compromised admin credentials), multi-person authorization (separation of duties), air-gapped/offline copies (last line of defense), regular restoration testing against RTO.

**Ransomware protection layers in cloud-native backup**: immutable vaults, multi-person authorization, soft delete (~14 days retention of deleted backups), security PIN/MFA, encryption at rest and in transit. Azure Backup provides all natively.

**Patch management strategy (4 areas)**: discovery/assessment → prioritization (severity, exploitability, asset criticality; CVSS) → deployment (maintenance windows, staged rollouts, rollback) → verification/reporting.

**Update solution capabilities**: automatic guest patching (critical/security only), hot patching (no reboot), scheduled patching (dynamic scoping by tags/location), periodic assessment, single pane of glass, Azure Policy governance, hybrid via Azure Arc. Azure Update Manager: Windows/Linux, Azure + on-premises + other clouds via Arc, no onboarding, built-in RBAC.

**CSPM integration**: Defender for Cloud surfaces missing patches as security recommendations; policy enforces periodic assessment/automatic patching.

## When to use what

| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Map detective controls, find coverage gaps | MITRE ATT&CK | Comprehensive TTP matrix |
| Explain attack chain to business leaders | PETE | Simplified, non-technical |
| Adversarial threats against AI systems | MITRE ATLAS | AI-specific knowledge base complementing ATT&CK |
| Identify/triage risky insider activity | Microsoft Purview Insider Risk Management | Maps insider risk leading indicators |
| Classify asset criticality | Microsoft Security Exposure Management | Very High–Low classification for prioritization |
| Time-limited, approval-based admin access | Microsoft Entra PIM (JIT/JEA) | Reduces standing privileged access |
| Isolate administrative tasks | Privileged Access Workstations (PAW) | Separates privileged from standard user activity |
| Rapidly isolate compromised devices | Microsoft Defender for Endpoint | Limits lateral traversal; minutes matter |
| Cross-region DR for VMs with test drills | Azure Site Recovery | Real-time replication, low RPO/RTO, recovery drills, Azure Policy |
| Ransomware-resilient backup (Azure) | Azure Backup | Immutable vaults, soft delete, multi-person auth, PIN/MFA, encryption |
| Unified BCDR across on-prem/multicloud | Azure Backup + Azure Arc | Single management plane for non-Azure servers/Kubernetes |
| Patching across Azure, on-prem, other clouds | Azure Update Manager (+ Azure Arc) | Cloud-native, no onboarding, RBAC, Azure Policy |
| Legacy Windows environments | WSUS / Microsoft Configuration Manager | Granular control, familiar tools |
| Update compliance recommendations | Microsoft Defender for Cloud (CSPM) | Correlates patches with vulnerabilities/misconfigurations |
| Data residency in cross-region replication | Regions within same geography | Meets tax/law enforcement requirements |

## Design patterns and best practices

- Assume breach (Zero Trust) drives people, process, and technology changes.
- Ransomware: prioritize BCDR + privileged access first; hardening entry points (phase 3) must never delay recovery prep and damage limitation.
- Restore order follows technical dependencies: identity systems first.
- Layered backup defense: online backups with strong protection → immutable/offline (strongest) → air-gapped copies for most critical systems.
- Test restorations regularly, including ransomware scenarios; measure against RTO; rehearse sequencing and dependencies.
- Avoid overlapping IP ranges between production and DR; build concurrent connectivity and redundant interconnects/peering locations.
- Prefer native PaaS DR and cloud-native site recovery; enforce via policy-based governance.
- Hybrid/multicloud: consistent protection policies, encrypted backup traffic, private paths, integrate with existing backup tools (no rip-and-replace).
- AI resiliency: map AI dependencies and fallback/degraded-mode procedures; validate model integrity after incidents (baseline behavior metrics); ensure data pipeline redundancy; maintain AI governance during incidents; evaluate third-party AI vendor resiliency.
- Include AI assets (model weights, training data, inference endpoints) in backup scope and patch AI frameworks (PyTorch, TensorFlow, ONNX Runtime) and container images.
- AI-powered defense: anomaly detection in backups; Security Copilot/Sentinel reduce MTTD/MTTR.

## Exam traps

- **MITRE ATT&CK vs MITRE ATLAS** → ATT&CK = traditional systems TTPs; ATLAS = adversarial threats against AI systems.
- **Cyber Kill Chain vs PETE** → Kill Chain = 7 sequential military-derived phases; PETE = Microsoft's 4-phase model (Prepare, Enter, Traverse, Execute) for business communication.
- **Security breach vs data breach** → security breach = unauthorized access to devices/services/networks; data breach = access/control of data.
- **Strong vs strongest backup protection** → strong = out-of-band MFA/PIN on online backups; strongest = immutable storage or fully offline/off-site.
- **Soft delete vs immutability** → soft delete retains deleted backups ~14 days; immutability prevents deletion/modification during retention period.
- **RTO vs RPO** → RTO = how fast systems must be restored; RPO = acceptable data loss measured in time; both driven by business requirements, not technical convenience.
- **Entra PIM vs PAW** → PIM = time-limited, approval-based (JIT/JEA) access; PAW = dedicated isolated workstation for admin tasks.
- **Phase 3 vs phases 1–2 (ransomware)** → hardening entry points must not slow recovery plan and privileged access work; BCDR is the most immediate action.
- **Azure Update Manager vs WSUS/Config Manager** → cloud-native unified/hybrid patching vs legacy Windows granular control.
- **Availability zones vs availability sets** → evaluate data dependencies between zones, update domain impact, and % of workloads under maintenance simultaneously.
- **Direct vs indirect prompt injection** → direct targets the model itself; indirect hides malicious instructions in data the model processes.
- **Hot patching vs automatic guest patching** → hot patching = no reboot required; automatic guest patching = auto-install of critical/security updates.
- **Overlapping IP ranges prod/DR** → complicates and delays failover; plan concurrent connectivity instead.
