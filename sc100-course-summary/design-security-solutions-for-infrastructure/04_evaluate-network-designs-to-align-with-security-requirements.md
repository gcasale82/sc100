# Network Security Architecture and Global Secure Access (SC-100)

## Key concepts

**Zero Trust evaluation principles** — a design relying only on perimeter firewalls + VPN fails Zero Trust. Assess:
- *Verify explicitly*: authenticate/authorize every request using identity, device health, location, workload context.
- *Least privilege*: just-in-time and just-enough-access.
- *Assume breach*: segmentation to minimize blast radius, end-to-end encryption, analytics for threat detection.

**MCSB v2 Network Security (NS) controls** — use as evaluation checklist; maps to CIS v8.1, NIST 800-53 r5, PCI-DSS v4, NIST CSF 2.0, ISO 27001:2022, SOC 2:

| Control | Focus |
|---|---|
| NS-1 | Segmentation boundaries (VNets, NSGs, ASGs, subnet isolation) |
| NS-2 | Secure PaaS (private endpoints, disabled public access, Network Security Perimeter) |
| NS-3 | Edge firewall (Azure Firewall, UDRs) |
| NS-4 | IDS/IPS (Azure Firewall Premium IDPS, host EDR) |
| NS-5 | DDoS Protection on internet-facing VNets |
| NS-6 | WAF (Application Gateway / Front Door) |
| NS-7 | Central management (Virtual Network Manager, Firewall Manager, flow logs, Traffic Analytics) |
| NS-8 | Detect insecure protocols (Sentinel) |
| NS-9 | Private hybrid connectivity (ExpressRoute, VPN, peering) |
| NS-10 | DNS security (Private DNS, DNS Private Resolver, Defender for DNS) |

**Segmentation layers (isolation strength, broad → narrow)**
- *Subscriptions/management groups*: broadest boundary; no default connectivity; Policy + RBAC at scale.
- *Virtual networks*: no traffic between VNets by default (security advantage).
- *Subnets + NSGs*: deny-by-default port/protocol/IP filtering; *ASGs* group VMs by role to simplify rules.
- *Azure Network Security Perimeter*: logical boundary around multiple PaaS resources; outside traffic denied by default; adds data-exfiltration controls beyond private endpoints. GA: Storage, Key Vault, Event Hubs, Service Bus, AI Search, Azure Monitor, Microsoft Foundry; preview: SQL DB, Cosmos DB.

**Topologies**
- Single VNet with subnets: simple, limited central control.
- Multiple VNets with peering: peering is **non-transitive**; stronger isolation, multiregion.
- Hub-and-spoke: Azure Firewall in hub, UDRs on spokes; deny-by-default between spokes, centralized logging, asymmetric-routing protection (stateful firewall drops return packets).
- Azure Virtual WAN: managed global hub-and-spoke with routing, VPN, ExpressRoute, Firewall integration.

**Azure Virtual Network Manager (AVNM)**
- *Network groups* (dynamic membership via Azure Policy) + connectivity configurations (mesh or hub-and-spoke).
- *Security Admin Rules*: evaluated **before** NSGs; actions = Allow (then NSG applies), Deny (NSG not applied), Always Allow (bypasses NSG). Use to block RDP 3389/SSH 22/SMB 445 from internet, enforce inter-VNet segmentation, Always Allow for hub services (Firewall, Bastion).
- *Network verifier*: static reachability analysis across NSG, ASG, Security Admin Rules, peering, route tables, service/private endpoints, Virtual WAN, Azure Firewall (static L4).

**NSG mechanics**
- Stateful; five-tuple match; first match wins; priority 100–4096 (defaults ≥65000).
- Inbound: subnet NSG → NIC NSG (both must allow). Outbound: NIC → subnet. Prefer **one** association level (subnet preferred).
- Default rules: `DenyAllInBound` (good), `AllowInternetOutBound` (override for outbound control via Azure Firewall FQDN filtering). Intra-subnet allowed by `AllowVNetInBound` — add explicit denies to block.
- *Service tags*: AzureActiveDirectory, AzureMonitor, Sql, Storage, AzureKeyVault; regional scoping (e.g., `Storage.WestUS`).
- *Augmented rules*: multiple IPs/ranges/tags/ports per rule; mind per-rule/per-NSG limits.
- ASGs: all NICs in one ASG must be in the **same VNet**.

**Defense-in-depth controls**
- Azure Firewall: central egress + east-west filtering; network rules (L3/L4), application rules (FQDN), threat intelligence; Premium adds TLS inspection + IDPS; Firewall Manager parent-child policies (base + child overrides).
- WAF on Application Gateway or Front Door: L7/OWASP for web-facing apps.
- DDoS Protection: **IP Protection** = targeted deployments; **Network Protection** = enterprise-wide.
- Private Link/private endpoints: PaaS without public exposure; endpoint maps to a specific resource instance (prevents exfiltration to other accounts).
- Azure Bastion + JIT VM access: no exposed management ports.
- ExpressRoute (MACsec on ExpressRoute Direct) / VPN (IPsec); TLS 1.2+ everywhere; virtual network encryption for VM-to-VM (requires Accelerated Networking).
- DNS: Azure Private DNS, DNS Private Resolver (conditional forwarding), Azure Firewall DNS proxy (anti-exfiltration).

**Global Secure Access (Microsoft's SSE)** — two components:
- *Microsoft Entra Internet Access*: SWG for internet/SaaS + Microsoft 365 traffic.
- *Microsoft Entra Private Access*: ZTNA to private resources (VPN replacement).

**Entra Internet Access**
- Traffic forwarding profiles: *Internet access profile* (general internet/SaaS) and *Microsoft traffic profile* (prepopulated FQDN/IP groups: Exchange Online, SharePoint/OneDrive, Teams, Microsoft 365 Common; forward or bypass per group; bypassed traffic doesn't fall through to internet profile).
- Web content filtering policies → security profiles (priority 100 highest, 65,000 lowest; first match wins; space by 100) → linked to Conditional Access via session controls ("All internet resources with Global Secure Access"). *Baseline security profile* = catch-all for all traffic, lowest priority. New profile assignments propagate in 60–90 min (profile ID embedded in token).
- Inspection: full URL for HTTP; SNI for HTTPS.
- *Source IP restoration*: preserves user's real egress IP for IP-based Conditional Access, Entra ID Protection risk detections, sign-in/audit logs.
- *Compliant network check*: verifies connection via Global Secure Access; authentication plane (blocks stolen refresh token replay at sign-in) + data plane (CAE rejects replayed access tokens near-real time). No egress IP list maintenance (unlike IP named locations).
- *Universal tenant restrictions* (tenant restrictions v2): tags Entra ID/Graph traffic to block authentication to unauthorized external tenants (all Entra-integrated apps) and reject replayed tokens (data plane); requires Microsoft traffic profile + client or remote network.

**Entra Private Access (ZTNA)**
- *Private network connectors*: lightweight agents on Windows Server 2016+ (.NET 4.7.2+, TLS 1.2, outbound 80/443 only — no inbound firewall ports); ~2,000 req/s; recommended 4 cores/8 GB; connector groups per region/application isolation; ≥2 connectors per group for HA; keep utilization <70%.
- *Quick Access*: single enterprise app container — fastest VPN replacement (transition step).
- *Per-app access*: individual enterprise apps with own segments + connector group → per-app Conditional Access (e.g., MFA for RDP, SSO-only for intranet), least privilege, dedicated connector groups. Per-app takes priority over Quick Access on overlapping segments (enables gradual carve-out). Max 500 segments per app (IP, CIDR, IP-to-IP, FQDN, wildcard FQDN).
- *Private DNS*: DNS suffixes in Quick Access route queries to internal DNS servers (short names/internal FQDNs).
- *Kerberos SSO*: password auth works via UPN/password sync; Windows Hello for Business needs **Hybrid Cloud Kerberos Trust** (partial TGT from Entra ID exchanged for full TGT on-premises). Publish DCs as segments (Kerberos 88, LDAP 389/636, SMB 445, RPC ephemeral) only in AD sites with connectors.
- Conditional Access per app: MFA, device compliance, hybrid join, risk-based. Exclude break-glass accounts; nested groups not supported.

**Network posture management (Defender for Cloud)**
- *Foundational CSPM (free)*: inventory, MCSB recommendations, secure score, core network checks.
- *Defender CSPM (paid)*: attack path analysis, risk prioritization, cloud security explorer, external attack surface management, internet exposure analysis, governance rules.
- *Adaptive network hardening*: compares actual traffic vs NSG rules, recommends tightening (requires Defender for Servers).
- *JIT VM access*: locks RDP/SSH by default; time-limited, source-IP-scoped opening; enforced via NSG + Azure Firewall policies.
- *Attack path analysis*: graph-based chains to sensitive assets; risk levels via data sensitivity, internet exposure, lateral movement; highlights **choke points**. *Cloud security explorer*: custom KQL-style graph queries.
- Governance: regulatory compliance dashboard (MCSB, PCI-DSS, NIST 800-53, ISO 27001); Defender CSPM governance rules (owners + due dates); Azure Policy denies non-compliant resources (closed loop with recommendations).

**Network monitoring**
- *Virtual network flow logs*: L4 metadata, 1-min intervals, VNet-level scope; show Security Admin Rule decisions and encryption status; replace NSG flow logs (**retiring Sept 30, 2027; no new NSG flow logs after June 30, 2025**). Storage account: same region + same subscription/Entra tenant, standard tier only. Gaps: Container Instances, Container Apps, Functions, Logic Apps, App Service. Private endpoint traffic: capture at source VM. Cost: per GB, 5 GB/month free per subscription.
- *Traffic Analytics*: aggregates/enriches flow logs into Log Analytics (KQL + dashboard); who communicates, blocked flows, open internet ports, anomalies; 1-min or 10-min processing.
- *Connection Monitor*: continuous end-to-end probes (TCP/ICMP/HTTP) for packet loss, latency, round-trip time, hop-by-hop path; Azure VMs, scale sets, Arc on-premises, external URLs; alert on `ChecksFailedPercent` and `RoundTripTimeMs`.
- *Azure Firewall structured logs*: resource-specific tables (up to 80% cheaper than legacy diagnostics) — network rule, application rule, threat intelligence, IDPS signature, DNS proxy, top flow (fat flows). Azure Firewall Workbook + Policy Analytics (unused/overly broad rules).
- *Microsoft Sentinel*: central SIEM — correlate flow logs/Traffic Analytics, Firewall logs, DDoS logs, WAF logs, Defender for Cloud alerts into high-confidence incidents.

## When to use what

| Requirement / scenario | Service or solution | Why |
|---|---|---|
| Isolate environments, org units, regulatory boundaries | Subscriptions + management groups | Broadest boundary; no default connectivity; Policy/RBAC at scale |
| Filter traffic between subnets/tiers | NSGs on subnets + ASGs | Stateful, deny-by-default, role-based rules |
| Simplify NSG rules for app roles | Application security groups | Reference groups instead of IPs; scale without rule changes |
| Protect PaaS, block exfiltration | Network Security Perimeter (+ Private Link) | Perimeter-level deny-by-default around multiple PaaS resources |
| Remove PaaS public exposure per resource | Azure Private Link / private endpoints | Traffic on Azure backbone; endpoint maps to specific instance |
| Centralized control, deny-by-default between spokes | Hub-and-spoke + Azure Firewall + UDRs | Central rules, logging, asymmetric-routing protection |
| Global multi-region transit with integrated security | Azure Virtual WAN | Managed hub-and-spoke with VPN/ExpressRoute/Firewall |
| Guardrails teams cannot override | AVNM Security Admin Rules | Evaluated before NSGs; Deny/Always Allow hierarchy |
| Block internet RDP/SSH/SMB | Security Admin Rules + Bastion/JIT | Central deny; exceptions via secure access |
| L7 web protection (OWASP) | Azure WAF on Application Gateway or Front Door | Web-layer filtering |
| Targeted vs enterprise-wide DDoS | DDoS IP Protection / Network Protection | Per-IP vs org-wide coverage |
| Deep packet inspection at edge | Azure Firewall Premium (TLS inspection + IDPS) | Meets NS-4 |
| Hybrid private connectivity | ExpressRoute (MACsec on Direct) or VPN (IPsec) | Keeps sensitive traffic off public internet |
| Replace VPN with identity-based access | Entra Private Access (ZTNA) | Per-app access, Conditional Access, no network-level access |
| Filter internet/SaaS/M365 traffic by identity | Entra Internet Access | SWG tied to Conditional Access, follows the user |
| Prevent exfiltration to external tenants | Universal tenant restrictions | Auth + data plane enforcement, no proxy needed |
| Mitigate token theft/replay | Compliant network check | Denies sign-ins and CAE resources outside compliant network |
| Keep IP-based CA and logs accurate behind SSE | Source IP restoration | Real user egress IP reaches Entra ID/Graph |
| Prove whether traffic can reach a destination | AVNM Network verifier | Static analysis of all policy types, design + post-deployment |
| Troubleshoot a specific packet allow/deny | Network Watcher IP flow verify / NSG diagnostics | Identifies the responsible rule |
| Visualize actual resource relationships | Network Watcher Topology | Verify design matches intent |
| Tighten NSGs based on real traffic | Adaptive network hardening (Defender for Servers) | Reduces attack surface without breaking workloads |
| Limit management-port exposure | JIT VM access | Ports open only on request, time-limited, source-scoped |
| Find exploitable misconfiguration chains | Defender CSPM attack path analysis + cloud security explorer | Graph-based risk prioritization, choke points |
| Enforce network standards at creation | Azure Policy | Deny non-compliant resources; closes loop with Defender for Cloud |
| Full traffic visibility + threat detection | VNet flow logs → Traffic Analytics → Sentinel | Centralized correlation across sources |
| Continuous connectivity testing | Connection Monitor | Detects degradation before users; hop-by-hop path |

## Design patterns and best practices

- Evaluation flow: document architecture and traffic flows → assess against Zero Trust + MCSB v2 NS controls → prioritize gaps by exposure/impact (internet-facing, sensitive/regulated data, compliance-mapped) → actionable recommendations. Use Defender for Cloud secure score + attack path analysis for sequencing.
- Deny-by-default everywhere: override `AllowInternetOutBound`; route outbound through Azure Firewall for FQDN control; explicit denies for intra-subnet traffic when needed.
- Microsegmentation within workloads: tier-to-tier NSG rules (web→app→db only), private endpoints per resource, Bastion instead of direct RDP/SSH, virtual network encryption.
- Firewall policy hierarchy: base policy for org-wide rules, child policies for environment overrides (Firewall Manager).
- Flow log strategy: enable on all VNets with production/sensitive workloads; Traffic Analytics at 1-min for security-critical; plan alternatives for unsupported services; capture private endpoint traffic at source VM.
- Monitoring: structured firewall logs in resource-specific mode with IDPS + threat intelligence enabled; all network data to one Log Analytics workspace connected to Sentinel; avoid custom traffic mirroring — use native tools, add Marketplace partners only for gaps.
- Internet Access: enable both profiles (internet profile doesn't cover M365 destinations); baseline security profile blocks malicious categories for all, role-specific exceptions via higher-priority profiles + Conditional Access; enable source IP restoration; require compliant network check; pilot universal tenant restrictions with a small group.
- Private Access: start with Quick Access → migrate high-value apps to per-app for segmentation; ≥2 connectors per group, placed near app servers, <70% sustained utilization; enable private DNS with top-level suffixes of all synced AD forests; publish DCs as dedicated segments; per-app Conditional Access (true identity-based microsegmentation); deploy new CA policies in report-only mode first.
- Governance: assign remediation owners and due dates (governance rules); combine Azure Policy prevention with Defender for Cloud detection.

## Exam traps

- **Security Admin Rules vs NSG rules** → Security Admin Rules evaluate *before* NSGs; Deny drops traffic without NSG evaluation; Always Allow bypasses NSGs entirely.
- **Subnet NSG vs NIC NSG** → inbound: subnet first, then NIC (both must allow); outbound: NIC first. Avoid applying both — conflicts are hard to troubleshoot; subnet-level is preferred.
- **NSG flow logs vs virtual network flow logs** → NSG flow logs retire Sept 30, 2027 (no new ones after June 30, 2025); design with virtual network flow logs (VNet-level scope, Security Admin Rule + encryption signals).
- **DDoS IP Protection vs Network Protection** → targeted single-IP deployments vs enterprise-wide coverage.
- **Azure Firewall vs WAF** → Firewall = network/application rules, egress + east-west, IDPS; WAF = L7 OWASP protection on web apps (Application Gateway/Front Door).
- **Private endpoints vs Network Security Perimeter** → per-resource private access vs perimeter-level boundary with exfiltration control across multiple PaaS resources.
- **Peering vs hub-and-spoke** → peering is non-transitive (each pair explicit); hub-and-spoke centralizes security and denies inter-spoke by default.
- **Entra Internet Access vs Private Access** → Internet Access = SWG for internet/SaaS/M365; Private Access = ZTNA to private/on-premises resources (VPN replacement).
- **Compliant network check vs IP-based named locations** → compliant network check needs no egress IP lists and mitigates token theft at both authentication and CAE data planes.
- **Quick Access vs per-app access** → Quick Access = fast VPN replacement (transition); per-app = per-application Conditional Access and segmentation; per-app wins on overlapping segments.
- **Adaptive network hardening vs JIT** → hardening tightens NSGs from observed traffic; JIT opens management ports on demand.
- **Attack path analysis vs cloud security explorer** → automated graph-based exploit chains with choke points vs custom user-defined queries on the security graph.
- **Connection Monitor vs flow logs** → Connection Monitor tests whether traffic *can* flow (probes, latency, loss); flow logs record what *did* flow (L4 metadata, allow/deny).
- **Source IP restoration** → without it, services see the SSE proxy egress IP, breaking IP-based Conditional Access and skewing risk detections/logs.
- **Universal tenant restrictions enforcement planes** → authentication plane blocks sign-in to unauthorized tenants; data plane rejects replayed tokens (CAE-supported services like Microsoft Graph).
- **Kerberos SSO with Windows Hello for Business** → requires Hybrid Cloud Kerberos Trust (partial TGT from Entra ID exchanged for full TGT on-premises); password-based sync works without extra config.
- **ASG scope** → all NICs in one ASG must be in the same virtual network; nested groups not supported for Private Access assignments.
