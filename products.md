# Microsoft Security Tools Reference Guide for Exam SC-100

A comprehensive reference of Microsoft security, identity, compliance, and governance services featured in the **Microsoft Cybersecurity Architect (SC-100)** exam materials.

---

## 1. Microsoft Defender XDR Suite & Defender for Cloud

* **Microsoft Defender XDR** (formerly Microsoft 365 Defender): Unified XDR solution providing detection, prevention, and response across endpoints, identities, email, and cloud apps.
* **Microsoft Defender for Cloud**: Cloud Security Posture Management (CSPM) and Cloud Workload Protection Platform (CWPP) across multi-cloud environments (Azure, AWS, GCP).
* **Microsoft Defender for Endpoint (MDE)**: Endpoint protection, Endpoint Detection and Response (EDR), and deception rules.
* **Microsoft Defender for Identity (MDI)**: Threat monitoring and response for on-premises Active Directory and hybrid identities.
* **Microsoft Defender for Office 365 (MDO)**: Protection against malicious emails, phishing, spear-phishing, and spoofing.
* **Microsoft Defender for Cloud Apps (MDA)**: Cloud Access Security Broker (CASB) providing visibility, data control, and threat protection across SaaS applications.
* **Microsoft Defender for Servers**: Threat protection and monitoring for virtual machines across Azure and multi-cloud environments.
* **Microsoft Defender for Containers**: Vulnerability management and runtime protection for containerized workloads and Azure Container Registry (ACR).
* **Microsoft Defender for App Service**: Threat detection and vulnerability management for Azure App Service web apps.
* **Microsoft Defender External Attack Surface Management (Defender EASM)**: Discovers and maps an organization's Internet-facing attack surface.
* **Microsoft Defender Vulnerability Management**: Continuous asset discovery, risk-based vulnerability assessment, and remediation tracking.
* **Microsoft Defender CSPM**: Advanced Cloud Security Posture Management, including Cloud Infrastructure Entitlement Management (CIEM) and attack path analysis.

---

## 2. Microsoft Entra (Identity & Access Management)

* **Microsoft Entra ID** (formerly Azure Active Directory / Azure AD): Cloud-based identity and access management service.
* **Microsoft Entra ID Protection**: Automates the detection and remediation of identity-based risks (user risk, sign-in risk, service principal risk).
* **Microsoft Entra Conditional Access**: Context-aware access control policies based on user, device compliance, location, and risk context.
* **Microsoft Entra Privileged Identity Management (PIM)**: Just-In-Time (JIT) access management and approval workflows for privileged roles.
* **Microsoft Entra Application Proxy**: Provides secure remote access to on-premises web applications without a VPN.
* **Microsoft Entra Domain Services**: Managed domain services such as domain join, group policy, LDAP, and Kerberos/NTLM authentication.
* **Microsoft Entra Workload ID**: Secures and manages non-human identities, such as application identities and service principals.
* **Microsoft Entra External ID / Azure AD B2C**: Customer identity and access management (CIAM) with brute-force protection and external identity provider integration.
* **Microsoft Entra Internet Access / Global Secure Access (GSA)**: Security Service Edge (SSE) solution providing secure access to internet, SaaS, and Microsoft 365 resources.

---

## 3. Microsoft Purview (Data Security, Governance & Compliance)

* **Microsoft Purview Information Protection**: Data classification, labeling, and encryption using sensitivity labels.
* **Microsoft Purview Data Loss Prevention (DLP) / Endpoint DLP**: Prevents unauthorized sharing and exfiltration of sensitive data across endpoints, email, SharePoint, and Teams.
* **Microsoft Purview Compliance Manager**: Automates risk assessments and provides step-by-step guidance to meet regulatory compliance standards.
* **Microsoft Purview Information Barriers (IB)**: Restricts communication and collaboration between specific internal groups to prevent conflicts of interest.
* **Microsoft Purview Content Explorer**: Tool to locate and analyze items containing sensitive data across Exchange, SharePoint, and Teams.
* **Microsoft Purview Data Map**: Automated data discovery and classification across multi-cloud and hybrid data stores.
* **Microsoft Purview Data Security Posture Management for AI (DSPM for AI)**: Discovers, monitors, and secures sensitive data used within generative AI applications.

---

## 4. Microsoft Intune & Endpoint Management

* **Microsoft Intune**: Cloud-based Unified Endpoint Management (UEM), Mobile Device Management (MDM), and Mobile Application Management (MAM) with device compliance policy enforcement.
* **Microsoft Intune Endpoint Privilege Management (EPM)**: Enables standard users to run approved applications with elevated privileges without full admin rights.

---

## 5. SIEM & Security Analytics

* **Microsoft Sentinel**: Cloud-native Security Information and Event Management (SIEM) and Security Orchestration, Automation, and Response (SOAR) platform.

---

## 6. Azure Infrastructure & Network Security

* **Azure Arc**: Extends Azure management, security, and governance capabilities (including Defender for Cloud) to hybrid and multi-cloud servers and clusters.
* **Azure Key Vault**: Secure cloud repository for managing keys, secrets, certificates, and passwords.
* **Azure Firewall**: Managed cloud-native network firewall providing stateful inspection and FQDN filtering in hub-and-spoke architectures.
* **Azure Web Application Firewall (WAF) / Application Gateway WAF**: Protects web applications from OWASP top 10 vulnerabilities, SQL injection, and cross-site scripting (XSS).
* **Azure Front Door**: Global Content Delivery Network (CDN) and web security service supporting Service Tags and custom header validation.
* **Azure App Service Environment (ASE)**: Fully isolated and dedicated environment for running Azure App Service apps securely within a Virtual Network (VNet).
* **Azure Virtual Desktop (AVD)**: Secure desktop and app virtualization service providing controlled administrative jump hosts.
* **Azure Event Hubs**: High-throughput event streaming platform used to export Sentinel security logs to external SIEMs or storage.
* **Azure Policy**: Enforces organizational standards and compliance rules automatically across management groups and subscriptions.

---

## 7. DevSecOps & Development Tools

* **Microsoft Threat Modeling Tool**: Identifies security vulnerabilities in software design using Data Flow Diagrams (DFD) and STRIDE threat modeling.
* **Azure Repos / Azure DevOps**: Source code repositories and CI/CD pipelines integrated with static and dynamic security scanning tools (SAST/DAST).
* **Dependabot (GitHub Advanced Security / Microsoft)**: Automated dependency monitoring that detects and alerts on vulnerable software dependencies to mitigate supply chain risks.
