# partex

**partex is a hardened, multi-tenant fork that combines two upstream projects:**

- **[ARTEX-CC](https://github.com/SREsAreHumanToo/ARTEX-CC)** — the base. A headless,
  Postgres-backed security-tooling MCP surface (~71 tools: exploration graph, scope,
  findings, evidence, traffic). This is the chassis.
- **[ARTEX](https://github.com/RuoJi6/ARTEX)** — the donor. Its `internal/toolguard`
  cgroup/memory/timeout execution sandbox is vendored here (see
  `internal/sandbox/PROVENANCE.md`) to replace ARTEX-CC’s naked `sh -c` executor.

On top of those, partex adds a Prajvis-owned layer so the whole thing runs as an
**authenticated, per-tenant, MCP-only platform on Kubernetes**, with an external agent
(Prajvis) as the brain:

- `gateway/` — the gateway: a **User MCP** (bearer → tenant routing) and an **Admin MCP**
  (create/delete/list tenants), plus a Kubernetes provisioner (per-tenant DB role, pod,
  Service, PVC, and egress NetworkPolicy) with wake-on-request and idle scale-to-zero.
- `charts/partex/` — Helm chart: one shared Postgres, the gateway, RBAC, and a tenant
  namespace with a baseline default-deny NetworkPolicy.
- `partex-plugin/` — an installable operator plugin (skills + per-platform manifests) + Claude Code / Codex wiring for driving
  a tenant over MCP (authorization-first, scope-bound, phased methodology).
- `.github/workflows/ci.yml` — test + image build (GitHub Actions).

Everything runs **MCP-only** by default (the web UI is gated behind `ARTEX_WEB=1`).
See **[MAINTAINING.md](MAINTAINING.md)** for how this fork is kept current with upstream.
See **[docs/partex/OPERATIONS.md](docs/partex/OPERATIONS.md)** for the full operator guide (tenants, network isolation, upgrades, values, troubleshooting).

Licensing: both upstreams are AGPL-3.0; partex is AGPL-3.0.

### Install partex on Kubernetes

```
helm install partex oci://ghcr.io/prajvis/charts/partex \
  --namespace partex --create-namespace \
  --set postgres.password=<postgres-password> \
  --set gateway.adminToken=<admin-mcp-token>
```

Each chart version (`0.1.<build>`) pins the gateway and artex images built from the same
commit: `ghcr.io/prajvis/partex-gateway:<sha>` and `ghcr.io/prajvis/partex-artex:<sha>`.
Pass `--version` to pick a release. Storage uses the cluster default StorageClass unless
`postgres.storageClass` / `tenant.storageClass` are set. Expose the User MCP with
`gateway.ingress.enabled=true` and `gateway.ingress.host=<host>`.

To upgrade, run `helm upgrade` against a newer chart (omit `--version` to take the latest).
The gateway rolls onto that build's images and, on start, moves every existing tenant
backend onto the matching artex image, so tenants restart on the new build too. Tenants
scaled to zero pick it up at their next wake.

The **Admin MCP** (create/list/delete tenants) gets its own HTTPS host so a control plane
outside the cluster can reach it. It is on by default and is created once a host is set:

```
--set gateway.adminIngress.host=<admin-host>          # https://<admin-host>/mcp
--set gateway.adminIngress.allowCIDRs={203.0.113.10/32}  # optional source-IP allowlist
```

Callers send `Authorization: Bearer <gateway.adminToken>`. To rotate the token, run
`helm upgrade` with a new `gateway.adminToken`; the gateway rolls automatically and only the
new token is accepted. `allowCIDRs` uses a Traefik `ipAllowList` middleware (or the nginx
`whitelist-source-range` annotation when `className` is not `traefik`).

---

_Below is the upstream ARTEX-CC README._

<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg">
    <img src="docs/brand/logo-light.svg" alt="ARTEX-CC" width="420">
  </picture>
</h1>

<div align="center">

**Use your Claude subscription to run pentests. No API key needed.**

[![CI](https://github.com/SREsAreHumanToo/ARTEX-CC/actions/workflows/ci.yml/badge.svg)](https://github.com/SREsAreHumanToo/ARTEX-CC/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/SREsAreHumanToo/ARTEX-CC?logo=github)](https://github.com/SREsAreHumanToo/ARTEX-CC/releases)
[![codecov](https://codecov.io/gh/SREsAreHumanToo/ARTEX-CC/graph/badge.svg)](https://codecov.io/gh/SREsAreHumanToo/ARTEX-CC)
[![Go Reference](https://pkg.go.dev/badge/github.com/SREsAreHumanToo/ARTEX-CC.svg)](https://pkg.go.dev/github.com/SREsAreHumanToo/ARTEX-CC)
[![Go 1.26+](https://img.shields.io/badge/go-1.26%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/dl/)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/SREsAreHumanToo/ARTEX-CC?style=flat&logo=github)](https://github.com/SREsAreHumanToo/ARTEX-CC/stargazers)

</div>

ARTEX is an autonomous penetration testing platform that exposes [upstream ARTEX](https://github.com/BaaRai/ARTEX)'s pentest model as MCP tools Claude Code calls through your existing Claude subscription. Asset graph, exploration tracking, finding management, coverage recording, traffic capture, and report generation, exposed as 70 MCP tools. No separate LLM API key, no token budget, no agent loop of its own.

You bring the brain. ARTEX brings the hands.

<p align="center">
  <strong><a href="https://artex-cc.com">Documentation</a></strong> ·
  <strong><a href="https://artex-cc.com/demo/">Live demo</a></strong> ·
  <strong><a href="https://artex-cc.com/docs/getting-started/">Getting started</a></strong>
</p>

<p align="center">
  <img src="docs/web-demo.gif" alt="ARTEX-CC web UI walkthrough: dashboard, exploration graph, findings, traffic, coverage, report" width="860">
</p>

> **Authorized use only.** This is an offensive security tool, for penetration
> testing, red teaming, CTFs and lab work. Use it only against systems you own
> or have explicit permission to test.

## How it works

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.svg">
    <img src="docs/architecture-light.svg" alt="Claude Code sessions call ARTEX-CC over MCP; their shell tools reach the target through the ARTEX recording proxy; ARTEX keeps engagement state in PostgreSQL" width="860">
  </picture>
</div>

Claude Code decides what to test, what tools to call, and in what order. ARTEX executes the calls: inserting assets, tracking the exploration graph, recording findings and credentials, logging coverage, and capturing HTTP traffic through its built-in recording proxy. The exploration graph keeps Claude oriented across long engagements, so a session you stop today resumes tomorrow with `graph_overview`.

```
$ claude
> Pentest example.com, starting with reconnaissance.

Claude calls: graph_overview → set_goals → insert_assets (domain: example.com)
         → add_intent (enumerate subdomains) → record_fact (found: api.example.com)
         → insert_assets (subdomain: api.example.com, service: https/443)
         → add_intent (test api.example.com for auth bypass)
         → traffic_hosts → traffic_search (host: api.example.com)
         → traffic_get (inspect the auth request)
         → traffic_replay (replay with modified auth header)
         → record_coverage (api /admin, idor, no_issue_found)
         → report_finding (severity: high, broken access control on /api/v2/users)
         → prove_goal (evidence: finding #1) → generate_report
```

### Eval: HTB Forest (blind, no writeups)

ARTEX + Claude Opus 5.5 against [Forest](https://app.hackthebox.com/machines/Forest), a classic Active Directory box, with no web searches, writeups or hints. AS-REP roast to a foothold, then Exchange Windows Permissions to DCSync and Domain Admin. Both flags in ~8 minutes, with cleanup afterwards. Full walkthrough: [artex-cc.com/evals/htb-forest](https://artex-cc.com/evals/htb-forest/).

## Web UI

`artex-cc serve --web` adds a dashboard on the same port as the MCP endpoint: the exploration graph, findings with their bound traffic, coverage, credentials, and a printable report, updated live. See [Web UI](https://artex-cc.com/docs/web-ui/).

| Exploration graph | Findings |
| :---: | :---: |
| ![Exploration graph](docs/screenshots/graph.png) | ![Findings with traffic evidence](docs/screenshots/finding-detail.png) |

| Traffic (recording proxy) | Coverage matrix |
| :---: | :---: |
| ![Traffic](docs/screenshots/traffic.png) | ![Coverage](docs/screenshots/coverage.png) |

<sub>Screenshots use a seeded demo engagement against reserved `*.example` names and documentation IP ranges.</sub>

## Install

```sh
brew install --cask sresarehumantoo/tap/artex-cc
```

Or run everything, web UI included, with Docker from a checkout:

```sh
docker compose up
```

The `artex` container prints the URL to open (`http://localhost:9400`) and a one-time setup token for the first login. If the containers were already running, print it again with `docker compose exec artex artex-cc web-info --data /app/data`.

Pre-built binaries, `go install` and more Docker options are covered in [Getting started](https://artex-cc.com/docs/getting-started/).

## Quick start

With PostgreSQL running:

```sh
createdb ccartex
artex-cc init --pg "postgres://localhost/ccartex" --goal "Pentest example.com"
```

Add the server to Claude Code (`~/.claude.json` or a project `.mcp.json`):

```json
{
  "mcpServers": {
    "artex": {
      "command": "artex-cc",
      "args": ["serve", "--stdio", "--pg", "postgres://localhost/ccartex", "--proxy", "127.0.0.1:8788"]
    }
  }
}
```

Start Claude Code and ask it to "pentest example.com, starting with reconnaissance". For Docker, other MCP clients and proxy CA trust, see [Getting started](https://artex-cc.com/docs/getting-started/).

## Documentation

Full documentation lives at **[artex-cc.com](https://artex-cc.com)**:

- [Getting started](https://artex-cc.com/docs/getting-started/): install, first engagement, Docker
- [MCP clients](https://artex-cc.com/docs/mcp-clients/): Claude Code, Cursor, Cline, Windsurf, Zed and others
- [Configuration](https://artex-cc.com/docs/configuration/): commands, flags, environment variables, credential encryption, proxy CA
- [Web UI](https://artex-cc.com/docs/web-ui/): dashboard, auth, chat
- [Hands-free mode](https://artex-cc.com/docs/hands-free/): let Claude run the engagement on a loop
- [Example walkthrough](https://artex-cc.com/docs/walkthrough/): a full engagement, phase by phase
- [Tool reference](https://artex-cc.com/docs/tools/): every tool and its parameters
- [Architecture](https://artex-cc.com/docs/architecture/): the exploration graph, codebase layout, comparisons
- [Troubleshooting](https://artex-cc.com/docs/troubleshooting/)
- [Evals](https://artex-cc.com/evals/), [changelog](https://artex-cc.com/changelog/) and [roadmap](https://artex-cc.com/roadmap/)

## Contributing and support

- [CONTRIBUTING.md](CONTRIBUTING.md) for build instructions and how to add a tool
- [GitHub Issues](https://github.com/SREsAreHumanToo/ARTEX-CC/issues) for bugs and feature requests
- [GitHub Discussions](https://github.com/SREsAreHumanToo/ARTEX-CC/discussions) for questions and ideas
- [SECURITY.md](SECURITY.md) for reporting vulnerabilities

## License

ARTEX-CC is licensed under the [GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0-only).

Parts of it, including the traffic proxy, egress governor, report generation and database schema, are derived from [ARTEX](https://github.com/BaaRai/ARTEX) by Autumn-27, BaaRai and the ARTEX contributors, which is also AGPL-3.0. [NOTICE](NOTICE) lists the derived files and third-party notices.

If you run a modified version as a network service, AGPL section 13 requires you to offer its users the corresponding source. The web UI links to the source for this reason.

Releases v0.1.0 through v0.3.0 were published with an MIT license file in error. They contain the same ARTEX-derived code and are distributed under AGPL-3.0 as well.
