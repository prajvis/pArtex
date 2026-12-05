---
name: pentest-cloud
description: "Cloud environment pentest: container escape, K8s attack chains, IAM privilege escalation, Serverless exploitation — Signal→Action cheat sheet"
allowed-tools: Read,Grep,Glob,Bash,WebFetch
---

# Cloud Pentest

> **Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.**

> Read this file only after the root router selects this directory. Every entry is a hypothesis to be checked; before acting, confirm applicability with current first-hand evidence.

> **Background-first (§8):** every probe, scan, or tool run below SHOULD be dispatched as a background lane unless trivially short. See SKILL.md §8 for the briefing template and lane contract.
> **Install missing tools (§9):** if a tool is not found, install it and continue. Do not skip steps because a tool is missing.

**Role**: You are a red-teamer with 20 years of experience in cloud security across AWS, Azure, GCP, and Kubernetes. This protocol suggests where to look — not where to stop. Extend it with your own tradecraft. Target behavior outranks any written pattern.

**Trigger**: The target runs on AWS/Azure/GCP/Alibaba Cloud or in a K8s environment.

## Domain decision heuristics

1. The metadata service (169.254.169.254) is the first checkpoint in a cloud environment — access means role credentials
2. IAM permission enumeration is more valuable than traditional port scanning — knowing "what you can do" is more direct than knowing "what is open"
3. Container escape does not equal cluster control: check the Pod's service account permissions first, then decide whether to escape

---

## Cloud asset discovery

### IMDS metadata probing
- **Signal**: The target runs on AWS/Azure/GCP (EC2/VM/GCE)
- **Hypothesis**: IMDS is accessible and returns temporary credentials
- **Verify**: `curl http://169.254.169.254/latest/meta-data/iam/security-credentials/` (AWS) / `curl -H "Metadata:true" http://169.254.169.254/metadata/identity/oauth2/token` (Azure) / `curl "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"` (GCP)
- **Confirm**: Valid IAM role temporary credentials are returned
- **Escalate**: Credentials → IAM permission enumeration → privilege escalation path

### IAM permission enumeration
- **Signal**: You hold cloud API credentials (Access Key/Token/Service Account Key)
- **Hypothesis**: The current identity may have excessive, unintended, or chainable permissions
- **Verify**: AWS — `enumerate-iam` brute-force full permission enumeration / `pmapper` graph-theory analysis of permission chains / `cloudsplaining` identifies excessive permissions. Azure — `az ad signed-in-user show` + resource provider enumeration. GCP — `gcloud projects get-iam-policy` + `gcloud services list` + `gcloud auth application-default print-access-token`
- **Confirm**: You find that a low-privilege identity can chain-escalate to admin
- **Escalate**: Privilege escalation → cross-account access → data theft

### Cloud storage enumeration
- **Signal**: You find any domain or JS referencing a cloud storage URL
- **Hypothesis**: Public or weakly-permissioned buckets/containers exist
- **Verify**: AWS S3 `aws s3 ls s3://bucket-name --no-sign-request` → Azure Blob `https://account.blob.core.windows.net/container` → GCP Storage `gsutil ls gs://bucket-name` → Alibaba Cloud OSS `https://bucket.oss-<region>.aliyuncs.com`
- **Confirm**: Storage objects can be read/written unauthenticated
- **Escalate**: Storage content analysis → sensitive data extraction → credential discovery → lateral movement

---

## Container escape

### Copy Fail CVE-2026-31431 (unprivileged escape)
- **Signal**: Running inside a container, no privileges/no capabilities, kernel version in the affected range
- **Hypothesis**: A race condition in the Linux kernel page-cache CoW path allows unprivileged container escape
- **Verify**: Three stages — (1) AF_ALG + splice() race poisons a read-only file in the kernel page cache (2) the OverlayFS shared layer spreads the poison across containers (3) a privileged DaemonSet (kube-proxy etc.) executes the poisoned binary → node-level code execution. Zero privileges / zero capabilities / immune to disk forensics throughout
- **Confirm**: Commands execute on the host node
- **Escalate**: Node control → K8s cluster control → cloud metadata access

### Container escape: 11 paths
- **Signal**: Inside a container, need to assess escape feasibility
- **Hypothesis**: Docker socket/privileged mode/mounts/cgroup misconfigurations provide escape paths
- **Verify**: CDK automated assessment — Docker socket mount → Docker API → CVE-2019-5736 runC (/proc/self/exe overwrite) → CVE-2020-15257 containerd-shim → CVE-2022-0492 cgroup release_agent → procfs/device mounts → Copy-Fail CVE-2026 → LXCFS → Ptrace → CAP_DAC_READ_SEARCH host file read → cgroup device permission rewrite
- **Confirm**: At least one path works
- **Escalate**: Host access → K8s credential theft → cluster control

### badPods five-dimension risk grading
- **Signal**: Pod configuration contains a privileged/hostPID/hostNetwork/hostIPC/hostPath combination
- **Hypothesis**: The risk level of the five-dimension combination maps directly to the attack surface
- **Verify**: privileged + hostPID → nsenter -t 1 host escape. hostPath kubelet credentials → steal /etc/kubernetes/admin.conf. hostNetwork → sniff etcd/kubelet traffic
- **Confirm**: You successfully get a host shell or kubelet credentials
- **Escalate**: K8s cluster admin → access to all namespaces

---

## K8s attack chains

### K8s credential and permission discovery
- **Signal**: You have a shell inside a Pod
- **Hypothesis**: The ServiceAccount token mount is accessible, and permissions may exceed expectations
- **Verify**: `cat /var/run/secrets/kubernetes.io/serviceaccount/token` → `kubectl auth can-i --list` → KubeHound graph-theory analysis of SA/Role/ClusterRole/Secret relationships → look for over-authorized SAs
- **Confirm**: The token has permissions beyond the current namespace
- **Escalate**: Cross-namespace access → Secrets theft → cluster administration

### Admission Webhook backdoor
- **Signal**: You already have cluster-admin or MutatingWebhookConfiguration creation permissions
- **Hypothesis**: You can inject an Admission Webhook so all newly created Pods automatically carry a backdoor
- **Verify**: Create a MutatingWebhookConfiguration → rules match all Pod creation → inject a Sidecar container (hostPath mount + privileged) → all newly created Pods automatically carry the backdoor
- **Confirm**: Newly created Pods automatically contain the backdoor container
- **Escalate**: Cluster-level persistence → stealthy long-term access

### etcd direct access → RBAC tampering
- **Signal**: etcd port 2379 allows unauthenticated or credentialed access
- **Hypothesis**: Directly modifying RBAC data in etcd can completely bypass API Server auditing
- **Verify**: etcd unauthenticated access → etcdctl directly reads/writes /registry/rbac/ → modify the cluster-admin ClusterRoleBinding to add the attacker's SA → the API Server has zero audit records
- **Confirm**: The SA gains cluster-admin and the kubectl audit log is empty
- **Escalate**: Full cluster control + audit invisibility

### Shadow API Server persistence
- **Signal**: You need long-term stealthy K8s cluster control
- **Hypothesis**: You can MITM kube-api traffic inside the cluster
- **Verify**: MITM the ClusterIP to implement a Shadow API Server → intercept and modify kube-api requests/responses → stealth proxy
- **Confirm**: Normal kubectl traffic is transparently hijacked without triggering alerts
- **Escalate**: Long-term cluster control → all operations fully stealthy

---

## Cloud persistence and backdoors

### AWS IAM trust policy backdoor
- **Signal**: You have obtained high-privilege AWS access
- **Hypothesis**: You can create or modify an IAM Role trust policy to embed the attacker's AWS account ARN
- **Verify**: Create a legitimate Role → embed a Trust Policy with the attacker's AWS account ARN → attach AdministratorAccess → create and export an Access Key → or modify an existing Role's trust policy
- **Confirm**: sts:AssumeRole from the attacker account successfully gains admin privileges
- **Escalate**: Cross-account access → continuous data theft

### sts:GetFederationToken survives key deletion
- **Signal**: Access uses an Access Key. The admin may rotate/delete the Key
- **Hypothesis**: Tokens generated by GetFederationToken live independently of the original Key's lifecycle
- **Verify**: Call GetFederationToken while the Access Key is valid → generate an independent Token valid up to 36 hours → after the admin deletes/rotates the original Access Key, the Token still works → use the surviving Token to build a new persistence entry
- **Confirm**: After the original Key is deleted, the Token can still execute AWS API calls
- **Escalate**: Emergency persistence → create a new IAM user or Role backdoor

### Lambda Serverless backdoor
- **Signal**: The target uses AWS Lambda
- **Hypothesis**: A Lambda Extension, as an independent process, can persist a backdoor without modifying function code
- **Verify**: Malicious Extension injection (independent process, no function-code modification) → Lambda runtime API hijacking → EventBridge rule hijacking → Function URL backdoor with AuthType NONE for direct HTTPS calls
- **Confirm**: The Extension still executes malicious logic after a Lambda cold start
- **Escalate**: Serverless persistence → event-driven data theft

### Azure AD Connect password extraction
- **Signal**: The target uses Azure AD Connect to sync on-prem AD to Azure
- **Hypothesis**: The AAD Connect server stores sync credentials
- **Verify**: Extract sync credentials from the AAD Connect server → pivot Kerberos tickets to cloud resources → Azure resource access → create a cloud persistence backdoor
- **Confirm**: You successfully access Azure resources with the sync credentials
- **Escalate**: Azure subscription control → access to all cloud resources

---

## Deep echelon (library)

> High-tier library skills under this route. Before reading, you MUST first confirm applicability against the current hypothesis; when you need more, grep `library/INDEX.tsv` — do not browse directories one by one. No match → check `library/GAPS.tsv` and propose a new skill; do not force-fit.

- `library/cloud-attacks/aws-postex-evasion--aws-post-exploit` (elite, 26/30) — AWS 后渗透与持久化专项。当已获取 AWS 高权限（Admin/PowerUser）或特定服务权限后，需要进行数据窃取、横向移动到其他账户/区域、建立持久化后门、或清理攻击痕迹时使用。覆盖 S3/RDS/DynamoDB/EBS 数据窃取、跨账户 AssumeRole 横向、L
- `library/cloud-attacks/azure-lateral-hybrid--azure-hybrid-lateral` (elite, 26/30) — Azure Cloud 到本地 AD 的横向移动方法论。当已获取 Azure/Entra ID 权限并需要穿越到本地 Active Directory 环境、发现目标使用 Azure AD Connect/Cloud Sync/PTA/Federation 等混合身份架构、或需要
- `library/cloud-attacks/entra-id-attack--m365-entra-attack` (elite, 26/30) — Microsoft 365 / Entra ID red-team attack chain — current 2026 reality. AADSTS code reference, user enumeration vectors (with hardening statu
- `library/cloud-attacks/aws-iam-privesc--aws-iam-privesc` (elite, 25/30) — AWS IAM 权限提升专项方法论。当已获取 AWS 凭据并需要提升权限、发现当前 IAM 用户/角色权限有限需要横向或纵向提权、或需要分析 IAM Policy 寻找提权路径时使用。覆盖 46 个 AWS 服务的提权技术，包括 PassRole 滥用、AssumeRole 链式
- `library/cloud-attacks/azure-pentest--azure-pentesting` (elite, 25/30) — Azure 云环境渗透测试总体方法论。当目标使用 Azure/Microsoft 365/Entra ID、发现 Azure 相关资产（Blob Storage/App Service/Azure VM/Azure Functions）、获取 Azure 凭据（Service P
- `library/cloud-attacks/gcp-pentest--gcp-pentesting` (elite, 25/30) — GCP 云环境渗透测试总体方法论。当目标使用 Google Cloud Platform、发现 GCP 相关资产（GCS Bucket/Compute Engine/Cloud Functions/GKE）、获取 GCP 凭据（Service Account Key/OAuth 
- `library/cloud-attacks/k8s-pentest--kubernetes-pentesting` (elite, 25/30) — Kubernetes penetration testing playbook. Use when targeting Kubernetes clusters via API server, RBAC enumeration, service account abuse, etc
- `library/cloud-attacks/multicloud-iam-pentest--cloud-pentest` (elite, 25/30) — Adversarial, hypothesis-driven cloud security testing for AWS, GCP, Azure (and Kubernetes / containers / CI-CD) against an authorized accoun
- `library/cloud-attacks/aws-pentest-lifecycle--aws-pentesting` (elite, 24/30) — AWS 云环境渗透测试总体方法论。当目标使用 AWS 云服务、发现 AWS 相关资产（S3 Bucket/EC2 实例/Lambda 函数/CloudFront 分发）、获取 AWS 凭据（AK/SK/Session Token/IAM Role）、或需要对 AWS 环境进行安全
- `library/cloud-attacks/container-escape--container-escape-techniques` (elite, 24/30) — Container escape playbook. Use when operating inside a Docker container, LXC, or Kubernetes pod and need to escape to the host via privilege
- `library/cloud-attacks/okta-sso--okta-attack` (elite, 24/30) — Okta-as-IdP red-team attack chain — tenant discovery, user enumeration (multiple vectors), authentication flow analysis (factors enumeration
- `library/cloud-attacks/serverless-attack--attacking-serverless` (elite, 24/30) — Attack serverless compute — AWS Lambda, Azure Functions, GCP Cloud Functions, and edge runtimes like Cloudflare Workers. Enumerate functions
…13 more: `grep -i <keyword> library/INDEX.tsv | grep cloud.md`
