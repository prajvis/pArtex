# MITRE ATT&CK Cloud Matrix Reference

Format in output: `T[ID] - Technique Name` for each chain step.

---

## Initial Access
| ID | Technique | Cloud Context |
|---|---|---|
| T1078.004 | Valid Accounts: Cloud | Stolen AWS keys, Azure SP creds, compromised SSO, leaked OIDC tokens |
| T1190 | Exploit Public-Facing App | Web apps, APIs, serverless functions, K8s ingress (IngressNightmare) |
| T1199 | Trusted Relationship | Cross-account trust, federated identity, third-party CI/CD OIDC, SaaS integrations |
| T1195.002 | Supply Chain: Software | Compromised container images, Lambda layers, npm/PyPI packages, GitHub Actions |
| T1566.002 | Spearphishing Link | Device code phishing (Storm-2372), AiTM phishing (Evilginx), ConsentFix OAuth |

## Execution
| ID | Technique | Cloud Context |
|---|---|---|
| T1059.009 | Cloud API | Direct API calls via CLI/SDK (aws cli, az cli, boto3) |
| T1648 | Serverless Execution | Lambda, Azure Functions, Cloud Run code execution |
| T1204 | User Execution | Malicious CloudFormation/ARM templates, OAuth consent grants |

## Persistence
| ID | Technique | Cloud Context |
|---|---|---|
| T1098.001 | Additional Cloud Credentials | New IAM access keys, Azure SP passwords, OIDC federation |
| T1098.003 | Additional Cloud Roles | Attach policies/roles, RBAC assignments |
| T1136.003 | Cloud Account | New IAM users, service principals, app registrations |
| T1525 | Implant Internal Image | Backdoored AMI, ECR/ACR container image, Lambda layer |
| T1556.007 | Hybrid Identity | AD FS backdoor (Golden SAML), Azure AD federation backdoor |
| T1098.005 | Device Registration | Register device for PRT access, Entra ID device manipulation |
| T1546 | Event Triggered Execution | EventBridge Rules, Cloud Functions event triggers, Logic App triggers |

## Privilege Escalation
| ID | Technique | Cloud Context |
|---|---|---|
| T1548 | Abuse Elevation Control | IAM misconfigs, PassRole abuse, RBAC escalation, boundary deletion |
| T1078.004 | Valid Accounts | Role assumption, SP credential injection, managed identity abuse |
| T1611 | Escape to Host | Container escape (privileged pods, Docker socket, kernel exploits) |

## Defense Evasion
| ID | Technique | Cloud Context |
|---|---|---|
| T1562.001 | Disable/Modify Tools | StopLogging, DeleteTrail, disable GuardDuty/Defender |
| T1562.008 | Disable Cloud Logs | Event selector manipulation, diagnostic settings deletion |
| T1578.002 | Create Snapshot | Snapshot + copy to attacker account for offline analysis |
| T1550.001 | Application Access Token | OAuth tokens, managed identity tokens, SAS tokens |
| T1535 | Unused Cloud Regions | Deploy in regions without monitoring (JavaGhost technique) |
| T1036 | Masquerading | User-Agent manipulation, API calls mimicking legitimate services |

## Credential Access
| ID | Technique | Cloud Context |
|---|---|---|
| T1552.001 | Credentials in Files | Hardcoded keys in CloudFormation, Terraform, code repos, env vars |
| T1552.005 | Cloud Instance Metadata | IMDS credential theft (169.254.169.254), Azure MI token theft |
| T1528 | Steal Application Access Token | OAuth/OIDC tokens, SAS tokens, PRT theft |
| T1606.002 | SAML Tokens | Golden SAML, Silver SAML, federation token forging |
| T1621 | MFA Request Generation | MFA fatigue, device code phishing |

## Discovery
| ID | Technique | Cloud Context |
|---|---|---|
| T1580 | Cloud Infrastructure Discovery | EC2/VM/S3/Storage enumeration, CloudFox situational awareness |
| T1087.004 | Cloud Account Discovery | IAM users/roles/groups, Entra ID users/SPs enumeration |
| T1619 | Cloud Storage Object Discovery | S3 object listing, blob container enumeration |

## Lateral Movement
| ID | Technique | Cloud Context |
|---|---|---|
| T1021.007 | Cloud Services | Role assumption chains, managed identity pivoting, SSM SendCommand |
| T1550.001 | Application Access Token | PRT replay, stolen OAuth tokens, session cookie replay |
| T1080 | Taint Shared Content | Modify shared S3 objects, Azure blob content, ECR images |

## Collection
| ID | Technique | Cloud Context |
|---|---|---|
| T1530 | Data from Cloud Storage | S3, Azure Blob, database snapshots |
| T1213.003 | Code Repositories | CodeCommit, Azure Repos, Secrets Manager, Parameter Store |

## Exfiltration
| ID | Technique | Cloud Context |
|---|---|---|
| T1537 | Transfer to Cloud Account | Snapshot sharing, S3 replication, cross-account data copy |
| T1567 | Exfil Over Web Service | Cloud storage as exfil channel, Lambda to external endpoint |
| T1048 | Alternative Protocol | DNS exfil, S3 access logs as covert channel |

## Impact
| ID | Technique | Cloud Context |
|---|---|---|
| T1486 | Data Encrypted for Impact | S3 ransomware (SSE-C/SSE-KMS), Azure blob encryption, GCS object overwrite |
| T1485 | Data Destruction | S3 lifecycle deletion, snapshot deletion, Key Vault purge, GCS object deletion |
| T1496 | Resource Hijacking | Cryptomining on EC2/Azure VMs/Lambda/GCE/Cloud Functions |
| T1531 | Account Access Removal | Delete IAM users, revoke sessions, password changes, disable GCP SAs |

---

## GCP-Specific Technique Mappings

| ID | Technique | GCP Context |
|---|---|---|
| T1078.004 | Valid Accounts: Cloud | Stolen SA keys, OAuth tokens, impersonated SA tokens |
| T1552.005 | Cloud Instance Metadata | GCP metadata server (`metadata.google.internal`), no IMDSv2 equivalent |
| T1648 | Serverless Execution | Cloud Functions, Cloud Run code execution with attached SA |
| T1098.001 | Additional Cloud Credentials | SA key creation (`iam.serviceAccountKeys.create`), no expiry by default |
| T1098.003 | Additional Cloud Roles | `setIamPolicy` at project/folder/org level, role binding manipulation |
| T1021.007 | Cloud Services | SA impersonation chaining (TokenCreator), cross-project lateral movement |
| T1136.003 | Cloud Account | New service accounts, new SA keys for persistence |
| T1562.008 | Disable Cloud Logs | Data Access logs OFF by default, log sink manipulation |
| T1548 | Abuse Elevation Control | Deployment Manager → Editor, actAs + compute.instances.create, tag-based escalation |
| T1556.007 | Hybrid Identity | Domain-Wide Delegation abuse (SA → impersonate any Workspace user) |
| T1537 | Transfer to Cloud Account | Disk snapshot sharing cross-project, GCS object copy to attacker bucket |
| T1525 | Implant Internal Image | Poisoned Artifact Registry images, Cloud Build artifact manipulation |

---

## Common Cloud Attack Chains → MITRE Mapping

**Leaked Credentials → Data Exfil:** T1078.004 → T1580 → T1530 → T1537

**SSRF → IMDS → Escalation:** T1190 → T1552.005 → T1078.004 → T1548

**CI/CD OIDC → Cross-Account:** T1199 → T1078.004 → T1021.007 → T1530

**Container Escape → Cloud Plane:** T1190 → T1611 → T1552.005 → T1548

**Golden SAML → Full Access:** T1556.007 → T1606.002 → T1078.004 → T1530

**PassRole/actAs → Lambda/Function → Admin:** T1078.004 → T1548 → T1648 → T1098.003

**SP Abuse → Tenant Takeover:** T1078.004 → T1098.001 → T1098.003 → T1530

**Device Code Phishing → Token Theft:** T1566.002 → T1528 → T1550.001 → T1530

**S3 Ransomware (SSE-C):** T1078.004 → T1486 → T1485

**ECS Cross-Task Theft (ECScape):** T1190 → T1552.005 → T1550.001 → T1530

**GCP SA Key → DWD → Workspace Takeover:** T1078.004 → T1556.007 → T1530

**GCP Deployment Manager → Editor → Everything:** T1078.004 → T1548 → T1098.003 → T1530

**GCP Metadata SSH Injection → Multi-VM:** T1078.004 → T1552.005 → T1021.007 → T1530

**EventBridge Self-Healing Persistence:** T1078.004 → T1546 → T1648 → T1098.001
