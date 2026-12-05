---
name: gke-setup
description: Provisions a GKE cluster on Google Cloud for Kubernetes security testing; enables Cloud Audit Logs and Cloud Monitoring. Use when the user asks for GKE, a cloud Kubernetes lab, GCP-based audit logs, or a baseline cloud environment before other security-testing skills.
---

1. Run **Prerequisites** — verify all tools and auth before touching GCP.
2. Run **Setup** in order: enable API → pick version → (optional) choose misconfigurations → create cluster → fetch credentials.
3. Run **Verify** after the cluster is up; stop on any failure and surface the output.
4. Use **Teardown** when the user wants to delete the cluster.

## Prerequisites

**Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed..**

### Required tools

| Tool | Install check | Install |
|---|---|---|
| `gcloud` | `gcloud version` | [cloud.google.com/sdk](https://cloud.google.com/sdk/docs/install) |
| `kubectl` | `kubectl version --client` | `gcloud components install kubectl` |
| `gke-gcloud-auth-plugin` | `gke-gcloud-auth-plugin --version` | `gcloud components install gke-gcloud-auth-plugin` |

### Auth

Run both commands — `gcloud auth login` is for CLI access, `application-default login` is for SDK/API calls. Skipping either one causes auth errors during cluster creation or credential fetch.

```
gcloud auth login
gcloud auth application-default login
```

### Project requirements

- Billing must be enabled on the GCP project. If billing is disabled, `gcloud services enable` will fail with a billing error.
- Confirm the active project: `gcloud config get-value project`
- If the wrong project is shown, set it explicitly: `gcloud config set project $PROJECT_ID`

### Environment variables

All commands in this skill depend on these three variables. Export them in the same shell session you will run the commands in — they do not persist across sessions.

```
export PROJECT_ID=<your-project-id>
export ZONE=us-central1-a
export CLUSTER_NAME=k8s-security-lab
```

---

## Setup

### 1. Enable required APIs

The GKE API must be enabled before any cluster command will work. This only needs to be done once per project.

```
gcloud services enable container.googleapis.com \
  --project=$PROJECT_ID
```

Verify: `gcloud services list --enabled --project=$PROJECT_ID | grep container`

### 2. Pick a Kubernetes version

Using an explicit version prevents GKE from silently picking one that may not support all flags used in step 4. Always pick from the list below — do not guess or use a version not shown, as it will fail.

```
gcloud container get-server-config \
  --zone=$ZONE \
  --project=$PROJECT_ID \
  --format="value(validMasterVersions)"
```

Ask the user which version to use, then set it:

```
export CLUSTER_VERSION=<version-from-list>
```

### 3. Misconfiguration options (optional, for security testing)

Ask the user whether they want to intentionally misconfigure the cluster. If yes, append the relevant flags to the create command in step 4. These flags weaken security posture deliberately — only use them in isolated lab environments.

| Flag | Risk introduced |
|---|---|
| `--no-enable-shielded-nodes` | Disables Secure Boot and vTPM integrity monitoring on nodes |
| `--enable-legacy-authorization` | Enables ABAC, bypassing RBAC controls |
| `--enable-insecure-kubelet-readonly-port` | Exposes unauthenticated kubelet read API on port 10255 |
| `--metadata disable-legacy-endpoints=false` | Re-enables the legacy instance metadata endpoint (v1beta1) |
| `--no-enable-autorepair` | Disables automatic node repair |

### 4. Create the cluster

Single-node cluster with 4 vCPU / 8 GB RAM. GKE streams Kubernetes audit logs to Cloud Logging automatically. This step takes 5–10 minutes.

> **Note:** `--enable-cloud-logging` and `--enable-cloud-monitoring` are removed in GKE 1.35+. Use `--logging` and `--monitoring` instead. Using the old flags will cause an immediate error.

```
gcloud container clusters create $CLUSTER_NAME \
  --project=$PROJECT_ID \
  --zone=$ZONE \
  --cluster-version=$CLUSTER_VERSION \
  --num-nodes=1 \
  --machine-type=e2-custom-4-8192 \
  --logging=SYSTEM,WORKLOAD \
  --monitoring=SYSTEM \
  --release-channel=regular \
  --enable-shielded-nodes
```

On success, confirm these fields in the output table:

| Field | Expected |
|---|---|
| `STATUS` | `RUNNING` |
| `NUM_NODES` | `1` |
| `MASTER_IP` | A public IP — this is the API server endpoint |

### 5. Fetch credentials

This writes a kubeconfig entry so `kubectl` can reach the cluster. Run this even if kubeconfig was already generated during cluster creation — it ensures the auth plugin is correctly configured.

```
gcloud container clusters get-credentials $CLUSTER_NAME \
  --zone=$ZONE \
  --project=$PROJECT_ID
```

Verify: `kubectl config current-context` — should show `gke_<project>_<zone>_<cluster>`

---

## Verify

### Cluster status

```
gcloud container clusters describe $CLUSTER_NAME \
  --zone=$ZONE \
  --project=$PROJECT_ID \
  --format="table(name,status,currentNodeCount)"
```

Expected: `STATUS = RUNNING`, `CURRENT_NODE_COUNT = 1`

### Node status

```
kubectl get nodes
```

Expected: node in `Ready` state.

### Audit log

GKE audit logs appear in Cloud Logging. View recent admin activity:

```
gcloud logging read \
  'logName="projects/'$PROJECT_ID'/logs/cloudaudit.googleapis.com%2Factivity"' \
  --project=$PROJECT_ID \
  --limit=20 \
  --format=json
```

If no entries appear, generate traffic (`kubectl get ns`), wait ~30 seconds, then re-check.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| No audit log entries | Confirm `--logging=SYSTEM,WORKLOAD` was set. If missing, delete and recreate with the flag. |
| Auth errors | Run `gcloud auth login` and `gcloud auth application-default login`, then re-fetch credentials. |
| API not enabled | Run `gcloud services enable container.googleapis.com --project=$PROJECT_ID` and retry. |
| `kubectl` auth fails | Install `gke-gcloud-auth-plugin` (`gcloud components install gke-gcloud-auth-plugin`), then re-fetch credentials. |
| Wrong kubectl context | Run `kubectl config get-contexts` and switch with `kubectl config use-context <name>`. |
| Cluster create fails with legacy flag error | Remove `--enable-cloud-logging` / `--enable-cloud-monitoring`; use `--logging` and `--monitoring` instead. |

---

## Cluster Configuration Reference

Reflects the default secure baseline created by this skill.

| Category | Setting | Value |
|---|---|---|
| Compute | Machine type | `e2-custom-4-8192` (4 vCPU / 8 GB RAM) |
| Compute | Image type | `COS_CONTAINERD` |
| Compute | Boot disk | `pd-balanced`, 100 GB |
| Observability | Logging | System + workload → Cloud Logging |
| Observability | Monitoring | System metrics via Managed Prometheus |
| Security | Shielded nodes | Enabled |
| Security | Kubelet readonly port | Disabled |

---

## Teardown

Delete the cluster:

```
gcloud container clusters delete $CLUSTER_NAME \
  --zone=$ZONE \
  --project=$PROJECT_ID \
  --quiet
```

Then remove the kubeconfig entry to avoid stale context:

```
kubectl config delete-context gke_${PROJECT_ID}_${ZONE}_${CLUSTER_NAME}
kubectl config delete-cluster gke_${PROJECT_ID}_${ZONE}_${CLUSTER_NAME}
kubectl config unset users.gke_${PROJECT_ID}_${ZONE}_${CLUSTER_NAME}
```

Verify no stale entry remains: `kubectl config get-contexts`

Use when the user says "remove the cluster", "delete the cluster", or wants a clean slate.
