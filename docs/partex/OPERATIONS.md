# Operating partex

How to install, run and upgrade partex on Kubernetes.

## What the chart deploys

Release namespace (for example partex):

- partex-gateway (Deployment), one process with two MCP endpoints:
  - User MCP, port 9400, Service partex-gateway-user. Agents connect with a tenant bearer and are routed to their backend.
  - Admin MCP, port 9500, Service partex-gateway-admin. Creates and manages tenants; accepts only gateway.adminToken.
  - Also runs the tenant provisioner and the idle reaper.
- partex-postgres (StatefulSet), one server holding the tenant registry (partex_control) and one database per tenant.
- RBAC scoped to the tenant namespace.

Tenant namespace (namespaces.tenants, default partex-tenants), per tenant NAME: Deployment, Service and Secret artex-NAME, PVC artex-NAME-data (2Gi at /app/data), and NetworkPolicy artex-NAME.

## Install

    helm install partex oci://ghcr.io/prajvis/charts/partex \\
      --namespace partex --create-namespace \\
      --set postgres.password=<postgres-password> \\
      --set gateway.adminToken=<admin-token> \\
      --set gateway.ingress.enabled=true \\
      --set gateway.ingress.host=partex.example.com \\
      --set gateway.userURL=https://partex.example.com/mcp \\
      --set gateway.adminIngress.host=partex-admin.example.com

Chart version 0.1.<build> pins ghcr.io/prajvis/partex-gateway:<sha> and ghcr.io/prajvis/partex-artex:<sha> from the same commit. Images and chart are public, so no pull secret is needed. The tenant image is about 670 MB, so the first tenant start on a node waits for the pull. Set clusterIssuer to a cert-manager ClusterIssuer that exists in your cluster.

## Endpoints

| Endpoint | URL | Auth |
|---|---|---|
| User MCP | https://<ingress.host>/mcp (in-cluster http://partex-gateway-user.<ns>.svc:9400/mcp) | Bearer <tenant bearer> |
| Admin MCP | https://<adminIngress.host>/mcp (in-cluster http://partex-gateway-admin.<ns>.svc:9500/mcp) | Bearer <gateway.adminToken> |

All tenants share one User MCP URL; the bearer selects the tenant. The admin ingress is on by default but renders only once adminIngress.host is set, so an install without a host gets no route to the admin service.

## Tenants

Admin MCP tools:

| Tool | Arguments | Effect |
|---|---|---|
| create_tenant | name (^[a-z][a-z0-9-]{1,30}$), goal, targets (CIDR list) | Creates the tenant database and backend. Returns bearer and mcp_url. |
| list_tenants | none | All tenants with status. |
| tenant_status | name | One tenant, from the registry and from Kubernetes. |
| rotate_bearer | name | Issues a new tenant bearer; the old one stops working immediately. |
| delete_tenant | name, drop_db | Removes the backend workloads, and the database too when drop_db is true. |

mcp_url comes from gateway.userURL, so set that to the public User MCP URL. Add the returned bearer to the agent as a remote MCP with Authorization: Bearer <bearer>. A tenant idle for gateway.idleMinutes (default 180) scales to zero; the next User MCP request wakes it and waits until ready.

## Network isolation

Each tenant NetworkPolicy allows ingress only from gateway pods on the tenant port, and egress only to cluster DNS, the shared Postgres pod, and the public part of each targets CIDR.

Internal address space is never reachable through targets: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 (RFC 1918, including the pod and service networks), 169.254.0.0/16 (link-local and cloud metadata), and 100.64.0.0/10 (CGNAT). These ranges are carved out of any target that contains them, and a target that sits entirely inside one of them is dropped. So 0.0.0.0/0 means the public internet with those ranges excluded, 203.0.113.0/24 is allowed as is, and 10.1.2.0/24 produces no rule.

To let a tenant reach one in-cluster service, add your own NetworkPolicy (policies are additive):

    apiVersion: networking.k8s.io/v1
    kind: NetworkPolicy
    metadata:
      name: artex-NAME-allow-target
      namespace: partex-tenants
    spec:
      podSelector:
        matchLabels: { app: partex-tenant, tenant: NAME }
      policyTypes: [Egress]
      egress:
        - to:
            - namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: TARGET_NS } }
              podSelector: { matchLabels: { TARGET_POD_LABELS } }
          ports:
            - { port: PORT, protocol: TCP }

The NetworkPolicy is the only control that covers raw sockets (nmap and the like), so the CNI must enforce NetworkPolicy. Inside the backend, run_command also checks the hosts in a command against the engagement scope before running.

## Sandbox runtime

run_command runs inside the tenant backend under the vendored executor and sends all HTTP(S), including headless chromium, through the recording proxy so traffic is captured as evidence. The image includes:

- Skill scripts at /opt/partex/skills/api-recon-scripts/ (harvest_static.py, spider_mpa.py, runtime_harvest.js, preload.js, build_perm_tree.py, extract_route_map.py, test_user_agent.py) with node_modules installed.
- Recon runtime: chromium, node with puppeteer-core, python3 with requests, beautifulsoup4 and charset-normalizer, and jq.
- Pentest tools: nmap, ldapsearch, smbclient, curl, wget, john, netcat, socat, ssh, dig, impacket, bloodhound-python, evil-winrm, nuclei and ffuf.

The operator skills that tell an agent how to drive these live in plugins/partex/.

## Upgrading

    helm upgrade partex oci://ghcr.io/prajvis/charts/partex -n partex --reset-then-reuse-values

Omitting --version takes the latest chart. Use --reset-then-reuse-values, not --reuse-values: the latter ignores defaults added by the new chart version, so new settings come out empty. On start the gateway moves every existing tenant backend onto the new artex image. Running tenants restart, which ends any run_command in progress; PVC and database data is kept. Tenants scaled to zero start on the new image at their next wake.

## Credentials

- Admin token: run helm upgrade with a new gateway.adminToken. The gateway pod carries a checksum of its secret, so it restarts and only the new token is accepted.
- Tenant bearer: call rotate_bearer on the Admin MCP.
- Admin source-IP allowlist: set gateway.adminIngress.allowCIDRs, e.g. --set gateway.adminIngress.allowCIDRs={203.0.113.10/32}. On Traefik this creates an ipAllowList middleware; otherwise it sets the nginx whitelist-source-range annotation. Clear it with --set-json gateway.adminIngress.allowCIDRs=[]. The ingress controller must see the real client IP (PROXY protocol, or externalTrafficPolicy Local), or every request looks like it comes from the load balancer.

## Troubleshooting

- Postgres or tenant PVC stays Pending: if more than one StorageClass is marked default, an empty storageClass is ambiguous. Set postgres.storageClass and tenant.storageClass explicitly.
- Gateway restarts a few times right after install: it waits for Postgres, then stays up.
- Admin URL returns 403: the source-IP allowlist is rejecting the caller. A 401 means a wrong or missing token.
- The public hostname times out from inside the same network: the name resolves to the site public address and many routers do not route a connection back to their own public address (NAT hairpinning). Use the in-cluster Service URL from inside, or test from outside.

## Values

| Key | Default | Meaning |
|---|---|---|
| postgres.password | (required) | Postgres password; set once, changing it later does not change an existing database. |
| gateway.adminToken | (required) | Admin MCP bearer; change it and upgrade to rotate. |
| gateway.userURL | "" | Public User MCP URL, returned by create_tenant as mcp_url. |
| gateway.idleMinutes | 180 | Idle minutes before a tenant scales to zero. |
| gateway.ingress.enabled/.host/.className/.clusterIssuer | false/""/traefik/cloudflare-prod | User MCP ingress. |
| gateway.adminIngress.enabled/.host/.className/.clusterIssuer | true/""/traefik/cloudflare-prod | Admin MCP ingress; renders once host is set. |
| gateway.adminIngress.allowCIDRs | [] | Optional source-IP allowlist for the admin ingress. |
| gateway.userService.type/.port | ClusterIP/9400 | User MCP Service. |
| postgres.storageClass / tenant.storageClass | "" | StorageClass; empty uses the cluster default. |
| postgres.storageSize | 5Gi | Postgres volume size. |
| namespaces.tenants | partex-tenants | Namespace for tenant backends. |
| images.gateway/.artex/.postgres/.pullPolicy | pinned per chart version | Image overrides. |
