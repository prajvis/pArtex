# Cloud offensive security with Python

## Contents

- Shared responsibility and test scope
- AWS enumeration and misconfiguration
- Azure and GCP patterns
- IAM abuse
- Serverless and IaC exposure
- Cloud metadata endpoints
- Safe operation

## Shared responsibility and test scope

Cloud offensive testing requires authorization from the account owner, not just the application team. Misconfigurations in IAM, storage, or networking often affect shared infrastructure. Confirm:
- Which account(s), regions, and resource types are in scope.
- Whether the test window covers production or a dedicated test environment.
- Whether credential-based enumeration (API calls) and active exploitation are both authorized.

## AWS enumeration and misconfiguration

Use `boto3`. Always initialize with explicitly scoped credentials — do not rely on ambient instance credentials unless the test specifically targets metadata-based credential theft.

```python
import boto3

def list_s3_buckets(session: boto3.Session) -> list[dict]:
    s3 = session.client("s3")
    buckets = s3.list_buckets().get("Buckets", [])
    results = []
    for b in buckets:
        name = b["Name"]
        try:
            acl = s3.get_bucket_acl(Bucket=name)
            public = any(
                g.get("URI", "") in (
                    "http://acs.amazonaws.com/groups/global/AllUsers",
                    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
                )
                for grant in acl.get("Grants", [])
                for g in [grant.get("Grantee", {})]
            )
        except Exception:
            public = None
        results.append({"bucket": name, "public_acl": public})
    return results
```

Common misconfiguration checks:

| Check | boto3 call |
|---|---|
| Public S3 bucket ACL | `s3.get_bucket_acl` |
| S3 public access block disabled | `s3.get_public_access_block` |
| Security group with 0.0.0.0/0 inbound | `ec2.describe_security_groups` |
| IAM users with console access and no MFA | `iam.list_users` + `iam.list_mfa_devices` |
| Exposed secrets in EC2 user-data | `ec2.describe_instance_attribute(Attribute='userData')` |
| RDS instance publicly accessible | `rds.describe_db_instances` → `PubliclyAccessible` |
| CloudTrail disabled in a region | `cloudtrail.get_trail_status` |

Always catch `ClientError` from boto3 — a 403 means no access, not that the resource is safe. Log the error and mark the check as inconclusive.

## Azure and GCP patterns

**Azure:** Use `azure-identity` + `azure-mgmt-*` SDK packages. Authenticate with `DefaultAzureCredential` in authorized environments or `ClientSecretCredential` for explicit service principal testing.

Key misconfiguration targets: storage account public blob access, NSG rules allowing 0.0.0.0/0, Key Vault access policies granting broad list/get, managed identity over-permission.

**GCP:** Use `google-cloud-*` SDK packages. Authenticate via `google.oauth2.service_account.Credentials` with an authorized service account key.

Key targets: public GCS bucket IAM bindings (`allUsers`, `allAuthenticatedUsers`), compute instance service account scopes (full API access), project-level IAM bindings.

## IAM abuse

IAM enumeration identifies what the current credentials can do:

```python
import boto3, json

def enumerate_iam_permissions(session: boto3.Session) -> dict:
    iam = session.client("iam")
    sts = session.client("sts")
    identity = sts.get_caller_identity()
    try:
        # For an IAM user, list attached and inline policies
        username = identity["Arn"].split("/")[-1]
        attached = iam.list_attached_user_policies(UserName=username)["AttachedPolicies"]
        return {"identity": identity["Arn"], "attached_policies": attached}
    except Exception as e:
        return {"identity": identity["Arn"], "error": str(e)}
```

Privilege escalation via IAM: look for policies that allow `iam:PassRole`, `iam:CreatePolicyVersion`, `iam:AttachUserPolicy`, `sts:AssumeRole` without conditions, or `lambda:CreateFunction` + `iam:PassRole` together. These combinations can allow a lower-privilege identity to escalate to admin.

Do not attempt privilege escalation against production IAM without explicit written authorization. Even read-only enumeration of IAM policies can be sensitive.

## Serverless and IaC exposure

**Lambda environment variables** often contain credentials or connection strings. If you have `lambda:GetFunction`, check:

```python
def check_lambda_env(session: boto3.Session) -> list[dict]:
    lm = session.client("lambda")
    findings = []
    for fn in lm.list_functions()["Functions"]:
        env = fn.get("Environment", {}).get("Variables", {})
        sensitive_keys = [k for k in env if any(
            s in k.upper() for s in ("SECRET", "KEY", "TOKEN", "PASSWORD", "PASS", "DB_")
        )]
        if sensitive_keys:
            findings.append({"function": fn["FunctionName"], "sensitive_env_keys": sensitive_keys})
    return findings
```

**IaC files** (Terraform `.tf`, CloudFormation templates, CDK outputs) may contain hardcoded values or overly permissive policies. Scan locally with `grep` or programmatically before deployment:

```python
import re, pathlib

PATTERNS = [re.compile(p) for p in [
    r'(?i)(aws_access_key_id|aws_secret_access_key)\s*=\s*["\']?[A-Z0-9/+]{16,}',
    r'(?i)password\s*=\s*["\'][^"\']{6,}',
    r'"Effect"\s*:\s*"Allow".*"Action"\s*:\s*"\*".*"Resource"\s*:\s*"\*"',
]]

def scan_iac_files(root: str) -> list[dict]:
    findings = []
    for path in pathlib.Path(root).rglob("*.tf"):
        text = path.read_text(errors="replace")
        for pat in PATTERNS:
            for m in pat.finditer(text):
                findings.append({"file": str(path), "match": m.group()[:80]})
    return findings
```

## Cloud metadata endpoints

On EC2, GCE, or Azure IMDS: if you have code execution on a cloud instance (via SSRF or shell), the metadata endpoint may yield the instance's IAM role credentials.

```python
import requests

def fetch_aws_metadata_credentials() -> dict | None:
    """Only call from an authorized EC2 instance or SSRF PoC context."""
    base = "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
    try:
        role = requests.get(base, timeout=2).text.strip()
        if role:
            creds = requests.get(base + role, timeout=2).json()
            return {"role": role, "access_key_id": creds.get("AccessKeyId"),
                    "expiration": creds.get("Expiration")}
    except Exception:
        pass
    return None
```

Never exfiltrate live credentials from a production instance. Demonstrate reachability and return the role name as evidence; do not extract and use the actual key material.

## Safe operation

- Set `--region` explicitly — do not scan all regions unless authorized.
- Use read-only IAM policies for enumeration phases when possible.
- Log every API call made during the assessment with timestamp and parameters.
- Roll back any changes made during testing (e.g., test S3 objects uploaded, test Lambda functions created).
- Rate-limit API calls: AWS enforces per-API throttling limits; hitting them can affect production operations.
