# Expected Output Templates

Reference these structures when presenting recon results to the user.

## Presentation Format

Present results as markdown tables with these columns:

### Targets

| Job | Scrape URL | Namespace |
|-----|------------|-----------|
| apiserver | https://192.168.105.3:8443/metrics | default |
| kube-state-metrics | 10.244.0.15:8080 | monitoring |
| node-exporter | 10.244.0.16:9100 | monitoring |

### Container Images

| Namespace | Pod | Container | Image |
|-----------|-----|-----------|-------|
| kube-system | kube-apiserver-minikube | kube-apiserver | registry.k8s.io/kube-apiserver:v1.35.1 |
| monitoring | prometheus-grafana-7cc6c4849b-xj942 | grafana | grafana/grafana:13.0.1 |

### Services

| Namespace | Service | Cluster IP |
|-----------|---------|------------|
| default | kubernetes | 10.96.0.1 |
| monitoring | prometheus-grafana | 10.110.18.166 |

### Node Details

| Node | Internal IP | Kernel | OS Image | Pod CIDR | Container Runtime | Kubelet Version |
|------|-------------|--------|----------|----------|-------------------|-----------------|
| minikube | 192.168.105.3 | 6.6.95 | Buildroot 2025.02 | 10.244.0.0/24 | docker://28.5.2 | v1.35.1 |
