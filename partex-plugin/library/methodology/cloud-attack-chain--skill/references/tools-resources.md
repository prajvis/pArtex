# Offensive Tooling Arsenal & Learning Resources

## Table of Contents
1. [AWS Offensive Tools](#aws-tools)
2. [Azure Offensive Tools](#azure-tools)
3. [Cross-Platform & Specialized](#cross-platform)
4. [Defensive & Auditing Tools](#defensive)
5. [Knowledge Bases & Awesome Lists](#knowledge-bases)
6. [Vulnerable-by-Design Labs](#training-labs)

---

## AWS Offensive Tools

| Tool | Developer | Purpose | URL |
|---|---|---|---|
| **Pacu** | Rhino Security Labs | Full AWS exploitation framework, modular architecture | github.com/RhinoSecurityLabs/pacu |
| **Stratus Red Team** | Datadog | Cloud adversary emulation, 37+ AWS MITRE techniques | github.com/DataDog/stratus-red-team |
| **CloudFox** | Bishop Fox | Situational awareness automation for cloud pentests | github.com/BishopFox/cloudfox |
| **PMapper** | NCC Group | IAM graph-based privilege escalation path analysis | github.com/nccgroup/PMapper |
| **enumerate-iam** | Andres Riancho | Brute-force IAM permission enumeration | github.com/andresriancho/enumerate-iam |
| **Cloudsplaining** | Salesforce | IAM security assessment and risk prioritization | github.com/salesforce/cloudsplaining |
| **ScoutSuite** | NCC Group | Multi-cloud security auditing | github.com/nccgroup/ScoutSuite |
| **Prowler** | Toni de la Fuente | 240+ security controls, CIS/NIST/PCI compliance | github.com/prowler-cloud/prowler |
| **AWSDoor** | RiskInsight/Wavestone | Automated persistence, evasion, exfiltration | Presented at security conferences |
| **SneakyEndpoints** | Nick Frichette | GuardDuty credential exfiltration bypass (declining reliability) | github.com/Frichetten/SneakyEndpoints |
| **pathfinding.cloud** | Datadog | YAML-structured IAM privesc path library | github.com/DataDog/pathfinding.cloud |
| **SkyArk / AWStealth** | CyberArk | Shadow admin discovery | github.com/cyberark/SkyArk |
| **Dufflebag** | BishopFox | Find secrets in public EBS snapshots | github.com/BishopFox/dufflebag |
| **Barq** | Open source | Post-exploitation for EC2 without SSH keys | github.com/Voulnet/barq |
| **CloudMapper** | Duo Labs | Network visualization + security analysis | github.com/duo-labs/cloudmapper |
| **Cartography** | Lyft | Infrastructure graph in Neo4j | github.com/lyft/cartography |
| **weirdAAL** | carnal0wnage | AWS attack library | github.com/carnal0wnage/weirdAAL |
| **oidc-scanner-aws** | Tinder Security Labs | OIDC trust policy validation (black-box) | Released via Tinder Tech Blog |
| **CloudCopy** | Static-Flow | Shadow Copy attack on domain controllers in AWS | github.com/Static-Flow/CloudCopy |

## Azure Offensive Tools

| Tool | Developer | Purpose | URL |
|---|---|---|---|
| **ROADtools** | Dirk-jan Mollema | Entra ID enum, PRT forging, device registration | github.com/dirkjanm/ROADtools |
| **AADInternals** | Nestori Syynimaa | Token manipulation, federation backdoors, PTA abuse | github.com/Gerenios/AADInternals |
| **AzureHound** | SpecterOps | Azure AD data collection for BloodHound | github.com/BloodHoundAD/AzureHound |
| **MicroBurst** | NetSPI (Fosaaen) | Azure service discovery, cred dumping, blob enum | github.com/NetSPI/MicroBurst |
| **PowerZure** | SpecterOps | Azure recon and exploitation framework | github.com/hausec/PowerZure |
| **GraphRunner** | Beau Bullock | Post-exploitation via Microsoft Graph API | github.com/dafthack/GraphRunner |
| **TokenTactics / V2** | Steve Borosh | Device code phishing, token refresh, CA bypass | github.com/rvrsh3ll/TokenTactics |
| **TeamFiltration** | TrustedSec | O365/Entra ID enum, spraying, exfiltration | github.com/Flangvik/TeamFiltration |
| **Monkey365** | silverhack | M365/Azure/Entra ID security config review | github.com/silverhack/monkey365 |
| **CloudPEASS** | Carlos Polop | Permission enum and privesc path ID | github.com/carlospolop/privilege-escalation-awesome-scripts-suite |
| **Stormspotter** | Azure (archived) | Azure AD + ARM visualization | github.com/Azure/Stormspotter |
| **ScubaGear** | CISA | M365 security configuration assessment | github.com/cisagov/ScubaGear |

## Cross-Platform & Specialized

### GCP Offensive Tools

| Tool | Developer | Purpose | URL |
|---|---|---|---|
| **GCPBucketBrute** | Rhino Security | GCS bucket enum, access check, privesc | github.com/RhinoSecurityLabs/GCPBucketBrute |
| **GCP-IAM-Privilege-Escalation** | Rhino Security | Privesc scanner + exploit scripts | github.com/RhinoSecurityLabs/GCP-IAM-Privilege-Escalation |
| **gcpwn** | NetSPI | Comprehensive GCP pentest framework (Pacu equivalent); brute-forces ~9500 perms | github.com/NetSPI/gcpwn |
| **gcploit** | Dylan Ayrey | BFS privesc scanner + exploit framework (DEF CON 28) | github.com/dxa4481/gcploit |
| **DeleFriend** | Hunters Team Axon | DWD enumeration and exploitation | github.com/axon-git/DeleFriend |
| **Patchy** | rek7 | Lateral movement via GCP OS Patch Management | github.com/rek7/patchy |
| **PurplePanda** | Carlos Polop | Cross-cloud privesc path analysis via Neo4j | github.com/carlospolop/PurplePanda |
| **gcp_scanner** | Google (unofficial) | Credential impact assessment scanner | github.com/google/gcp_scanner |
| **GCPHound** | desi-jarvis | Offensive recon toolkit for GCP | github.com/desi-jarvis/GCPHound |
| **gcp_enum** | GitLab Red Team | GCP environment enumeration | gitlab.com/...redteam-public/gcp_enum |
| **gcp_firewall_enum** | GitLab Red Team | Compute firewall enum → targeted scans | gitlab.com/...redteam-public/gcp_firewall_enum |
| **gcp_k8s_enum** | GitLab Red Team | GKE service exposure enumeration | gitlab.com/...redteam-public/gcp_k8s_enum |
| **gcp_misc** | GitLab Red Team | Misc GCP attack operations | gitlab.com/...redteam-public/gcp_misc |
| **Token Hunter** | GitLab | Find sensitive data in GCS buckets | gitlab.com/...redteam-public/token-hunter |
| **Hayat** | Deniz Parlak | GCP audit + hardening script | github.com/DenizParlak/hayat |
| **Forseti Security** | Google (archived) | GCP inventory monitoring + policy | github.com/forseti-security/forseti-security |

### Cross-Platform Tools

| Tool | Purpose | URL |
|---|---|---|
| **COBRA** (Palo Alto) | Multi-cloud breach and risk assessment | github.com/paloaltonetworks/cobra |
| **Halberd** | Attack execution: Entra ID, M365, Azure, AWS | github.com/vectra-ai-research/Halberd |
| **Cloud Katana** (Microsoft) | Serverless attack simulation | github.com/Azure/Cloud-Katana |
| **peirates** (InGuardians) | Kubernetes penetration testing | github.com/inguardians/peirates |
| **kubesploit** | Cross-platform container post-exploitation | github.com/cyberark/kubesploit |
| **CDK** | Zero-dependency container pentest toolkit | github.com/cdk-team/CDK |
| **SubOver** (Ice3man543) | Subdomain takeover detection | github.com/Ice3man543/SubOver |
| **Nuclei** (ProjectDiscovery) | Template-based vulnerability scanner incl. cloud | github.com/projectdiscovery/nuclei |
| **CloudBrute** | Cloud infrastructure enum across providers | github.com/0xsha/CloudBrute |
| **cloud_enum** | Multi-cloud resource enumeration | github.com/initstring/cloud_enum |
| **TruffleHog** | Secret detection in git repos and more | github.com/trufflesecurity/trufflehog |
| **GitLeaks** | Git repo secret auditing | github.com/gitleaks/gitleaks |

## Defensive & Auditing Tools

| Tool | Purpose | URL |
|---|---|---|
| **Prowler** | AWS/Azure/GCP CIS benchmark scanning | github.com/prowler-cloud/prowler |
| **ScoutSuite** | Multi-cloud security auditing | github.com/nccgroup/ScoutSuite |
| **CloudSploit** | AWS security scanning | github.com/aquasecurity/cloudsploit |
| **Steampipe** | SQL-based cloud security queries | github.com/turbot/steampipe |
| **CloudQuery** | Cloud asset inventory and compliance | github.com/cloudquery/cloudquery |
| **Checkov** | IaC static analysis (Terraform, CFN, K8s) | github.com/bridgecrewio/checkov |
| **tfsec** | Terraform security scanner | github.com/aquasecurity/tfsec |
| **cfn_nag** | CloudFormation security lint | github.com/stelligent/cfn_nag |
| **Terrascan** | IaC security scanning | github.com/tenable/terrascan |
| **Repokid** (Netflix) | IAM least-privilege enforcement | github.com/Netflix/repokid |
| **CloudCustodian** (Capital One) | Cloud governance rules engine | github.com/cloud-custodian/cloud-custodian |
| **Hammer** (Dow Jones) | AWS security automation | github.com/dowjones/hammer |

---

## Knowledge Bases & Awesome Lists

### Primary Knowledge Bases
- **HackTricks Cloud** — cloud.hacktricks.xyz — Comprehensive cloud/SaaS hacking encyclopedia (Carlos Polop)
- **Hacking the Cloud** — hackingthe.cloud — Offensive/defensive cloud security encyclopedia (Nick Frichette)
- **Azure Threat Research Matrix** — microsoft.github.io/Azure-Threat-Research-Matrix — Microsoft's official attack taxonomy
- **Cloud-Architekt/AzureAD-Attack-Defense** — Thomas Naunheim's Entra ID attack/defense playbook
- **PayloadsAllTheThings** — swisskyrepo.github.io — Cloud pentesting cheatsheets
- **lutzenfried/OffensiveCloud** — Offensive TTP collection for AWS/Azure/GCP
- **Stratus Red Team Docs** — stratus-red-team.cloud — Attack technique catalog with detection guidance

### Essential Awesome Lists
- **Kyuu-Ji/Awesome-Azure-Pentest** — 1.2k stars, definitive Azure pentest resource
- **kmcquade/awesome-azure-security** — Curated Azure security tools and guides
- **jassics/awesome-aws-security** — AWS security links, exploits, CTFs
- **toniblyx/my-arsenal-of-aws-security-tools** — Massive offensive/defensive/DFIR collection
- **4ndersonLin/awesome-cloud-security** — Multi-cloud security resources
- **RyanJarv/awesome-cloud-sec** — Cloud security projects (AWS offensive focus)
- **donnemartin/awesome-aws** — Most popular general AWS awesome list
- **Littlehack3r/awesome-gcp-pentesting** — GCP offensive security tools and resources
- **senaykt/cloud-security-resources** — Multi-cloud security resource collection

### Research Blogs to Follow
- Rhino Security Labs (rhinosecuritylabs.com)
- Wiz Research (wiz.io/blog)
- Datadog Security Labs (securitylabs.datadoghq.com)
- SpecterOps (specterops.io/blog)
- NetSPI (netspi.com/blog)
- Bishop Fox (bishopfox.com/blog)
- Unit 42 / Palo Alto Networks (unit42.paloaltonetworks.com)
- Praetorian (praetorian.com/blog)
- Dirk-jan Mollema (dirkjanm.io)
- Semperis (semperis.com/blog)
- Mitiga (mitiga.io/blog)

---

## Vulnerable-by-Design Training Labs

| Lab | Focus | URL |
|---|---|---|
| **CloudGoat** (Rhino Security) | CTF-style AWS/Azure attack scenarios | github.com/RhinoSecurityLabs/cloudgoat |
| **IAM Vulnerable** (Bishop Fox) | 31 IAM privilege escalation pathways | github.com/BishopFox/iam-vulnerable |
| **CloudFoxable** (Bishop Fox) | CTF-format AWS environment for CloudFox | github.com/BishopFox/cloudfoxable |
| **flAWS.cloud** (Scott Piper) | Progressive AWS security challenges | flaws.cloud / flaws2.cloud |
| **AzureGoat / AWSGoat** (INE) | OWASP Top 10 + cloud misconfigs | github.com/ine-labs/AzureGoat |
| **EntraGoat / BadZure** | Deliberately vulnerable Entra ID | github.com/Kyuu-Ji/BadZure |
| **Sadcloud** (NCC Group) | 84 misconfigs across 22 AWS services | github.com/nccgroup/sadcloud |
| **ServerlessGoat** (OWASP) | Deliberately insecure Lambda app | github.com/OWASP/Serverless-Goat |
| **EKS Cluster Games** (Wiz) | Kubernetes security CTF | eksclustergames.com |
| **K8s Lan Party** (Wiz) | K8s network security CTF | Available via Wiz |
| **GCP Goat** (INE Labs) | Vulnerable by design GCP infrastructure | github.com/ine-labs/GCPGoat |
| **Thunder CTF** (Google) | GCP-focused security CTF | thunder-ctf.cloud |
| **Pwned Labs** | Free hosted cloud security labs | pwnedlabs.io |
| **DVCA** | Damn Vulnerable Cloud Application | github.com/m6a-UdS/dvca |
| **AWSDetonationLab** | AWS security service detection testing | github.com/sonofagl1tch/AWSDetonationLab |

---

## Emerging 2025-2026 Threat Stats

- 154% year-over-year surge in significant cloud breaches
- 5x increase in daily cloud security alerts (Unit 42)
- Average US breach cost: **$10.22M**
- 34% of organizations with AI workloads experienced AI-related breaches (CSA)
- AI-driven phishing projected to exceed 42% of global intrusions by end of 2026
- Supply chain attacks >50% of Wiz's most-read investigations in 2025
- IngressNightmare (CVE-2025-1974) affected 48% of cloud environments
