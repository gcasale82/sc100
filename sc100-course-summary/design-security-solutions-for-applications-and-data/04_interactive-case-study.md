# Multicloud Application and Data Security — Fabrikam Case Study

## Key concepts
- Fabrikam Inc.: e-commerce organization running microservices in AKS (Azure) and EKS (AWS) — a multicloud environment.
- Identified security gaps:
  - Static Kubernetes secrets and long-lived tokens for service-to-service auth; manual rotation, limited visibility.
  - Public database endpoints and connection strings; no network-layer isolation.
  - CI/CD pipelines without centralized security governance; misconfigurations reach production.
  - Manual open-source dependency management; no integrated scanning.
  - Fragmented monitoring; inconsistent triage, limited threat detection.
- Resulting threats:
  - Credential exposure (manual secret handling, static tokens).
  - Misconfigurations in IaC and admission policies.
  - Supply chain risks (unscanned dependencies, insecure CI/CD).
  - Data exposure (public endpoints, insufficient encryption).
  - Delayed incident detection (fragmented monitoring, reactive diagnostics).
- Solution: Zero Trust–aligned DevSecOps framework with integrated Microsoft tools.

## When to use what
| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Extend governance and policy enforcement to AWS EKS clusters | Azure Arc | Policy consistency across clouds |
| Shift-left security: code and infrastructure scanning | GitHub Advanced Security + Microsoft Defender for Cloud DevOps | Catch vulnerabilities before production |
| Replace static credentials for service-to-service auth | Workload identities (short-lived tokens tied to pod identities) | Eliminates credential sprawl and manual rotation |
| Protect secrets, keys, and connection strings | Azure Key Vault | Centralized secret management |
| Protect sensitive data at rest/in use | Always Encrypted | Data protection |
| Isolate database connectivity, remove public endpoints | Azure Private Link | Network-layer isolation and secure connectivity |
| Unified threat detection across pipelines, runtimes, cloud apps | Microsoft Sentinel | Correlates fragmented telemetry |

## Design patterns and best practices
- Zero Trust + DevSecOps as the guiding framework for multicloud app/data security.
- Shift-left: integrate scanning into code and CI/CD pipelines rather than relying on developer vigilance.
- Replace long-lived secrets with short-lived, identity-bound tokens.
- Enforce policy centrally and consistently across all clouds (Azure Arc for non-Azure Kubernetes).
- Secure data with layered controls: Key Vault (secrets) + Always Encrypted (data) + Private Link (network).
- Consolidate telemetry into a single SIEM (Sentinel) for consistent triage and faster detection.
- Architecture pillars: automation and continuous validation; policy consistency across clouds; integrated telemetry and threat detection.

## Exam traps
- **AKS vs EKS governance** → Azure Arc extends Azure policy/governance to non-Azure Kubernetes (EKS); Defender for Cloud DevOps/GitHub Advanced Security handle code-level scanning, not cross-cloud policy.
- **Workload identities vs Key Vault** → workload identities solve service-to-service authentication (replace static tokens); Key Vault stores and protects secrets — they complement, not replace, each other.
- **Private Link vs Always Encrypted** → Private Link addresses network-layer exposure (public endpoints); Always Encrypted addresses data confidentiality — different layers of data protection.
- **Fragmented monitoring vs delayed detection** → the fix is unified correlation in Microsoft Sentinel, not adding more cloud-native per-cloud tools.
