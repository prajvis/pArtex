# Cloud Service Cookie Tossing via PSL Misconfiguration and Session Fixation

## Overview

Cloud services from AWS, Azure, and GCP share parent domains (e.g., `.amazonaws.com`) across customers and services. When these domains are not listed in Public Suffix List (PSL), any customer running client-side code on subdomain can set cookies for entire parent domain ("cookie tossing"). Combined with session fixation, this enables one-click account takeover of other customers' management panels. FlowFixation vulnerability demonstrated this on AWS Managed Workflows for Apache Airflow (MWAA).

## Indicators of Vulnerability

- Target application is hosted on cloud provider subdomain (e.g., `*.amazonaws.com`, `*.azurewebsites.net`, `*.googleusercontent.com`)
- parent domain is **not** listed in Public Suffix List (PSL): https://publicsuffix.org/list/public_suffix_list.dat
- attacker can execute client-side JavaScript on any sibling subdomain under same parent domain (e.g., via API Gateway endpoint, S3 static hosting, Cloud Functions)
- target service does not rotate session cookies after authentication (session fixation is present)

## How It Works

### Same-Site Attack Surface in Cloud

"site" in browser security considers only scheme and TLD+1 (e.g., `https://amazonaws.com`). All services under `.amazonaws.com` share same "site" — API Gateway, MWAA, SageMaker, Amplify, etc.

If `amazonaws.com` subdomains are not in PSL, JavaScript running on one subdomain can:
- Set cookies for `.amazonaws.com` (cookie tossing / supercookies)
- Bypass `SameSite` cookie protections
- Bypass CSRF protections that rely on same-site checks

### FlowFixation Exploit Chain

1. **Get unauthenticated session cookie**: Request MWAA SSO endpoint to obtain unpopulated session cookie:
   ```
   GET /aws_mwaa/aws-console-sso?login=true
   Host: victim-airflow.c3.eu-central-1.airflow.amazonaws.com
   ```
 Returns `session` cookie that is not yet authenticated.

2. **Toss cookie**: From attacker-controlled subdomain (e.g., API Gateway endpoint also under `.amazonaws.com`), set known session cookie with more specific path for browser priority:
   ```javascript
   // Browsers prioritize cookies with more specific paths — this overrides the legitimate cookie
   document.cookie = "session=<known-uuid>; domain=.amazonaws.com; path=/aws_mwaa/login";
   ```

3. **Force SSO login**: Redirect victim to AWS MWAA SSO URL:
   ```
   https://eu-central-1.console.aws.amazon.com/mwaa/home?region=eu-central-1#environments/VictimAirflow/sso
   ```
 Victim authenticates automatically (if already logged into AWS), but uses attacker's pre-set session cookie.

4. **Hijack session**: attacker uses now-authenticated session cookie to access victim's MWAA web panel, read connection strings, trigger DAGs, and potentially achieve RCE.

## Affected Cloud Service Domains

These domains were identified as not in PSL at time of disclosure, making them susceptible to cookie tossing across customer subdomains. Check PSL before testing — some have since been added.

**AWS:**
- `airflow.amazonaws.com` (MWAA)
- `execute-api.$region.amazonaws.com` (API Gateway)
- `sagemaker.aws`
- `amplifyapp.com`

**Azure:**
- `azure-api.net`, `azureedge.net`, `azurefd.net`, `blob.core.windows.net`, `cloudapp.azure.com`, `servicebus.windows.net`, `trafficmanager.net`

**GCP:**
- `googleusercontent.com` (Compute Engine, Cloud Composer, JupyterLab)

## Exploitation Methodology

1. Identify cloud service domains used by target application
2. Check whether parent domain is in PSL: https://publicsuffix.org/list/public_suffix_list.dat
3. Find services on same parent domain that allow client-side code execution (S3 static hosting, API Gateway, Cloud Functions)
4. Test cookie tossing: from controlled subdomain, attempt to set `document.cookie = "test=1; domain=.parentdomain.com"` and verify it is sent to sibling subdomains
5. Test for session fixation: obtain unauthenticated session cookie, complete authentication, and check whether cookie value changes — if unchanged, session fixation is confirmed
6. Chain cookie tossing + session fixation: pre-set known session value on victim's browser via attacker-controlled subdomain, then trigger authentication

## Validation and Impact Demonstration

- Confirm cookie tossing: inspect browser DevTools → Application → Cookies on sibling subdomain and verify tossed cookie is present with `domain=.parentdomain.com`
- Confirm session fixation: log in with pre-set session value and verify application accepts it as authenticated
- Access victim's management panel with attacker's session cookie to demonstrate full account takeover
- Document which specific resources are accessible (DAG triggers, connection strings, compute instances, storage buckets)

## Key Takeaways

- PSL is browser-side defense — if cloud provider does not submit subdomains to PSL, all customers sharing that domain are exposed to cross-customer cookie tossing
- Cookie tossing alone is not exploitable — it requires session fixation (service must not rotate session cookies after authentication)
- Browsers prioritize cookies by path specificity, allowing attacker-set cookie to override legitimately issued one
- Even with PSL coverage, other same-site risks remain: XS-Leaks, CORS misconfigurations, and postMessage abuse
- This attack pattern applies to any multi-tenant service sharing parent domain — not limited to cloud providers
