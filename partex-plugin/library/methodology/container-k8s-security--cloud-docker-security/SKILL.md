---
name: cloud-docker-security
description: >
  Authorized Docker and container registry security assessment: registry
  enumeration, image layer analysis, Dockerfile misconfiguration, container
  runtime posture, build context abuse, secrets in layers, and runtime
  escape indicators. Triggers: docker pentest, container registry, dockerfile
  misconfig, image vulnerability, layer analysis, build context abuse, secrets
  in layers, docker.sock, runtime escape, containerd, runc, grype, trivy,
  dive, skopeo, container security.
version: 1.0.0
action_class: active_attack
gate_required: soft
maturity_level: practical_v1
review_status: peer_reviewed
---

# Cloud Docker Security Assessment

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**


## Philosophy
Docker images are snapshots of a system; registries are artifact stores. The
assessment evaluates what is embedded in images, how they are built, and what
the runtime allows.

Operator rules:
1. **Image layers are evidence.** Hidden credentials, secrets, and source code
   persist in layers even if removed in later layers.
2. **Registry enumeration is recon.** Pull access reveals image tags, sizes,
   and manifest histories; no push required.
3. **Runtime posture gates exploitation.** Docker socket exposure, privileged
   containers, and insecure capabilities enable escapes; validate them before
   attempting privileged actions.
4. **Build context is part of the attack surface.** `.dockerignore`, build
   args, and multi-stage build artifacts may leak secrets.
5. **Destructive changes (image mutation, registry deletion) are hard-gated.**

## MITRE ATT&CK Mapping

| Tactic | Technique | Context |
|---|---|---|
| TA0007 — Discovery | T1613 — Container and Resource Discovery | Image tags, manifests, layer history, registry enumeration |
| TA0006 — Credential Access | T1552 — Unsecured Credentials | Secrets in image layers, environment variables, build args |
| TA0004 — Privilege Escalation | T1610 — Escape to Host | Docker socket abuse, privileged container, hostPath mounts |
| TA0010 — Exfiltration | T1048 — Exfiltration Over Alternative Protocol | Registry pull as data exfiltration channel |
| TA0040 — Impact | T1496 — Resource Hijacking | Registry squatting, image poisoning |

## MITRE ATT&ACK Mapping

| Tactic | Technique | Context |
|---|---|---|
| TA0007 — Discovery | T1613 — Container and Resource Discovery | Image tags, manifests, layer history, registry enumeration |
| TA0006 — Credential Access | T1552 — Unsecured Credentials | Secrets in image layers, environment variables, build args |
| TA0004 — Privilege Escalation | T1610 — Escape to Host | Docker socket abuse, privileged container, hostPath mounts |
| TA0010 — Exfiltration | T1048 — Exfiltration Over Alternative Protocol | Registry pull as data exfiltration channel |
| TA0040 — Impact | T1496 — Resource Hijacking | Registry squatting, image poisoning |

## Phase 0: Scope and Authentication 0: Scope and Authentication

- Registries (Docker Hub, ECR, GCR, ACR, GitHub Container Registry, self-hosted)
  in scope.
- Authentication: docker login credentials, registry tokens, IAM permissions.
- Whether container runtime introspection (docker.sock, containerd socket) is
  in scope.

```bash
docker info
docker version
```

## Phase 1: Registry Enumeration

Enumerate accessible registries, repositories, and image tags without pushing
or mutating.

```bash
# List ECR repositories (AWS)
aws ecr describe-repositories --region <REGION>

# List image tags in a repository
aws ecr describe-images --repository-name <REPO> --region <REGION>

# Docker Hub via skopeo
skopeo list-tags docker://docker.io/<user>/<repo>

# GCR / Artifact Registry
gcloud artifacts docker images list <LOCATION>-docker.pkg.dev/<PROJECT>/<REPO>

# ACR
az acr repository list --name <ACR_NAME> --output table
```

## Phase 2: Image Layer Analysis

Inspect image layers, Dockerfile history, and file system for embedded secrets.

```bash
# Pull and inspect with dive
dive <image:tag>

# Manifest and layer history
skopeo inspect docker://<registry>/<image:tag>

# Extract and grep for secrets in a layer
docker save <image:tag> -o /tmp/image.tar
mkdir /tmp/image && tar xf /tmp/image.tar -C /tmp/image
find /tmp/image -type f | xargs grep -iE 'password|secret|token|key|aws_access_key_id' 2>/dev/null

# Trivy for vulnerability scanning (read-only)
trivy image <image:tag> --format json | tee evidence/<image>-vuln.json
```

**Hard gate:** Do not push modified images, overwrite tags, or delete layers.

## Phase 3: Dockerfile and Build Configuration Review

Review Dockerfiles for misconfigurations and build-time secret exposure.

```bash
# Dockerfile FROM image trust
# Prefer pinned digests over mutable tags
FROM alpine@sha256:abc123...

# Review .dockerignore effectiveness
cat .dockerignore

# Build args may leak in image history
docker history <image:tag> --no-trunc | grep -i arg
```

Common misconfigurations:
- `USER` not set (runs as root)
- Secrets added before `COPY` layers (leak in history)
- Build secrets not using `--mount=type=secret`
- Writable `/tmp`, `/var/tmp`, or `/dev/shm` without constraints

## Phase 4: Container Runtime Posture

Evaluate the container runtime security: seccomp, AppArmor, capabilities, and
cgroups.

```bash
# Container capabilities
docker inspect <container> --format='{{.HostConfig.CapAdd}} {{.HostConfig.CapDrop}}'

# Seccomp profile
docker inspect <container> --format='{{.HostConfig.SecurityOpt}}'

# AppArmor profile
docker exec <container> cat /proc/self/attr/current

# Docker socket exposure
docker ps --format "table {{.Names}}\t{{.Mounts}}" | grep docker.sock
```

**Hard gates:** Mounting docker.sock in a container, running with
`--privileged`, modifying seccomp/AppArmor profiles at runtime.

## Phase 5: Build Context Abuse

Assess whether the build environment (CI/CD builder, hosted builder) can be
abused.

```bash
# Dockerfile path traversal in build context
# (Abusing Docker Build Context in Hosted Builders)
# Requires evaluation of .dockerignore and build context scope
```

Reference: `kb-normalized/hacktricks-cloud/pentesting-ci-cd/docker-build-context-abuse.md`

## Appendix: Core Commands

```bash
# Grype for image vulnerability scanning
grype <image:tag> -o json | tee evidence/<image>-grype.json

# Syft for SBOM generation
syft <image:tag> -o spdx-json | tee evidence/<image>-sbom.json

# Container runtime exploit indicators
capsh --print  # inside container
cat /proc/self/status | grep Cap  # effective / permitted caps
```

## Pitfalls

1. **Layer caching hides history.** A `rm secret.txt` in a later layer does not
   remove the file from earlier layers.
2. **Multi-stage builds can still leak.** Build stages may contain secrets that
   persist in the final image if not carefully managed.
3. **Vulnerability scanners are noisy.** Trivy/Grype report many CVEs; focus on
   exploitable vulnerabilities in the running application, not every OS package.
4. **Docker.sock access is root access.** Any container with docker.sock mounted
   can create privileged containers and escape to the host.
5. **Build args are visible in image history.** `--build-arg PASSWORD=secret`
   appears in `docker history`; use `--mount=type=secret` for build-time secrets.

## OPSEC Notes

- `docker pull` and `docker push` generate registry audit logs.
- Image vulnerability scans (`trivy image`) are read-only and leave no trace.
- `docker save` extracts layer tarballs locally; clean up `/tmp` after analysis.
- Registry authentication tokens may expire quickly; store them encrypted.

## Detection Note (Blue Team)

- Registry audit logs show pull/push/delete operations by identity.
- Image signing and admission controllers (Notary, Cosign, Kyverno) prevent
  unsigned or unscanned images from running.
- Docker Content Trust (DCT) and Sigstore Cosign verify image provenance.
- Runtime security tools (Falco, Sysdig) alert on docker.sock mounts,
  privileged containers, and unexpected outbound connections from containers.
- Build environment logs (CI/CD pipelines) capture build args and
  Dockerfile modifications.
