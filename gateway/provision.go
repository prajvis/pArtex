package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/retry"
)

// selector is a namespace+pod label pair used for NetworkPolicy peers so that
// in-cluster traffic is matched by identity, not by (DNATed) service IP.
type selector struct {
	Namespace string
	Labels    map[string]string
}

// ProvisionerConfig is the cluster-level configuration for creating tenants.
type ProvisionerConfig struct {
	Namespace    string   // namespace holding all tenant backends
	Image        string   // partex (hardened ARTEX-CC) image
	ListenPort   int      // tenant backend MCP port (default 9400)
	StorageClass string   // PVC storage class ( empty = cluster default )
	PG           selector // the one shared Postgres pod (egress allow)
	PGPort       int      // shared Postgres port
	DNS          selector // kube-dns pod (egress allow)
	Gateway      selector // gateway pod (ingress allow)
}

// Provisioner creates and manages per-tenant backend workloads on Kubernetes.
type Provisioner struct {
	cs  kubernetes.Interface
	cfg ProvisionerConfig
}

func NewProvisioner(cfg ProvisionerConfig) (*Provisioner, error) {
	rc, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("in-cluster config: %w", err)
	}
	cs, err := kubernetes.NewForConfig(rc)
	if err != nil {
		return nil, err
	}
	if cfg.ListenPort == 0 {
		cfg.ListenPort = 9400
	}
	if cfg.PGPort == 0 {
		cfg.PGPort = 5432
	}
	return &Provisioner{cs: cs, cfg: cfg}, nil
}

func int32p(i int32) *int32 { return &i }
func boolp(b bool) *bool    { return &b }
func int64p(i int64) *int64 { return &i }
func strp(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func backendName(tenant string) string { return "artex-" + tenant }

// CreateBackend provisions Secret + PVC + Deployment + Service + NetworkPolicy
// for a tenant. backendToken is the internal MCP token (ARTEX_MCP_TOKEN) the
// gateway rewrites to. The tenant gets full outbound egress minus Prajvis's
// internal network. Idempotent on already-exists.
func (p *Provisioner) CreateBackend(ctx context.Context, tenant, backendToken, tenantDSN, goal string) error {
	name := backendName(tenant)
	ns := p.cfg.Namespace
	labels := map[string]string{"app": "partex-tenant", "tenant": tenant}

	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: labels},
		StringData: map[string]string{"ARTEX_MCP_TOKEN": backendToken, "ARTEX_PG": tenantDSN, "ARTEX_GOAL": goal},
	}
	if err := apply(ctx, func() error { _, e := p.cs.CoreV1().Secrets(ns).Create(ctx, sec, metav1.CreateOptions{}); return e }); err != nil {
		return fmt.Errorf("secret: %w", err)
	}

	qty := resource.MustParse("2Gi")
	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Name: name + "-data", Namespace: ns, Labels: labels},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes:      []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			StorageClassName: strp(p.cfg.StorageClass),
			Resources:        corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: qty}},
		},
	}
	if err := apply(ctx, func() error {
		_, e := p.cs.CoreV1().PersistentVolumeClaims(ns).Create(ctx, pvc, metav1.CreateOptions{})
		return e
	}); err != nil {
		return fmt.Errorf("pvc: %w", err)
	}
	if err := apply(ctx, func() error {
		_, e := p.cs.AppsV1().Deployments(ns).Create(ctx, p.deployment(name, ns, labels), metav1.CreateOptions{})
		return e
	}); err != nil {
		return fmt.Errorf("deployment: %w", err)
	}
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: labels},
		Spec:       corev1.ServiceSpec{Selector: labels, Ports: []corev1.ServicePort{{Port: int32(p.cfg.ListenPort), TargetPort: intstr.FromInt(p.cfg.ListenPort)}}},
	}
	if err := apply(ctx, func() error { _, e := p.cs.CoreV1().Services(ns).Create(ctx, svc, metav1.CreateOptions{}); return e }); err != nil {
		return fmt.Errorf("service: %w", err)
	}
	if err := apply(ctx, func() error {
		_, e := p.cs.NetworkingV1().NetworkPolicies(ns).Create(ctx, p.networkPolicy(name, ns, labels), metav1.CreateOptions{})
		return e
	}); err != nil {
		return fmt.Errorf("networkpolicy: %w", err)
	}
	return nil
}

func (p *Provisioner) deployment(name, ns string, labels map[string]string) *appsv1.Deployment {
	// Contained-root (decision D10): runs as the image root so ARTEX_EXEC_ACCOUNTS
	// and raw nmap work, but cannot escalate to the host (privileged=false, no host
	// namespaces, no serviceaccount token) and is network-jailed by the policy below.
	secctx := &corev1.SecurityContext{
		Privileged:               boolp(false),
		AllowPrivilegeEscalation: boolp(true),
		SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
	}
	envFrom := []corev1.EnvFromSource{{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: name}}}}
	mounts := []corev1.VolumeMount{{Name: "data", MountPath: "/app/data"}}
	vol := []corev1.Volume{{Name: "data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: name + "-data"}}}}
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: labels},
		Spec: appsv1.DeploymentSpec{
			Replicas: int32p(1),
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{
					AutomountServiceAccountToken: boolp(false),
					EnableServiceLinks:           boolp(false),
					Containers: []corev1.Container{{
						Name: "artex", Image: p.cfg.Image,
						EnvFrom: envFrom, VolumeMounts: mounts, SecurityContext: secctx,
						Ports:          []corev1.ContainerPort{{ContainerPort: int32(p.cfg.ListenPort)}},
						ReadinessProbe: &corev1.Probe{ProbeHandler: corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromInt(p.cfg.ListenPort)}}, InitialDelaySeconds: 3, PeriodSeconds: 5, FailureThreshold: 12},
						Resources: corev1.ResourceRequirements{
							Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("100m"), corev1.ResourceMemory: resource.MustParse("256Mi")},
							Limits:   corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("3Gi")},
						},
					}},
					Volumes: vol,
				},
			},
		},
	}
}

func (p *Provisioner) networkPolicy(name, ns string, labels map[string]string) *netv1.NetworkPolicy {
	tcp := corev1.ProtocolTCP
	udp := corev1.ProtocolUDP
	port := func(n int) *intstr.IntOrString { v := intstr.FromInt(n); return &v }
	nsPodPeer := func(s selector) netv1.NetworkPolicyPeer {
		return netv1.NetworkPolicyPeer{
			NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": s.Namespace}},
			PodSelector:       &metav1.LabelSelector{MatchLabels: s.Labels},
		}
	}
	// Egress: DNS, the shared Postgres pod, and the public internet (minus Prajvis-internal).
	egress := []netv1.NetworkPolicyEgressRule{
		{To: []netv1.NetworkPolicyPeer{nsPodPeer(p.cfg.DNS)}, Ports: []netv1.NetworkPolicyPort{{Protocol: &udp, Port: port(53)}, {Protocol: &tcp, Port: port(53)}}},
		{To: []netv1.NetworkPolicyPeer{nsPodPeer(p.cfg.PG)}, Ports: []netv1.NetworkPolicyPort{{Protocol: &tcp, Port: port(p.cfg.PGPort)}}},
	}
	// Full outbound egress by default: the tenant reaches any public host so it
	// can run recon against authorized targets, pull CVE/advisory/PoC pages and
	// install tooling (apk/pip/go/npm). Prajvis own internal network is the one
	// hard boundary: RFC1918, link-local + cloud metadata, CGNAT and the k3s pod
	// and service networks are carved out of 0.0.0.0/0 so a tenant can never
	// pivot inward. DNS and Postgres stay reachable through their pod-selector
	// rules above, and all tenant HTTP(S) is still routed through the recording
	// proxy for audit.
	except, _ := publicExcepts("0.0.0.0/0")
	egress = append(egress, netv1.NetworkPolicyEgressRule{To: []netv1.NetworkPolicyPeer{{IPBlock: &netv1.IPBlock{
		CIDR:   "0.0.0.0/0",
		Except: except,
	}}}})
	ingress := []netv1.NetworkPolicyIngressRule{{
		From:  []netv1.NetworkPolicyPeer{nsPodPeer(p.cfg.Gateway)},
		Ports: []netv1.NetworkPolicyPort{{Protocol: &tcp, Port: port(p.cfg.ListenPort)}},
	}}
	return &netv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: labels},
		Spec: netv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: labels},
			PolicyTypes: []netv1.PolicyType{netv1.PolicyTypeIngress, netv1.PolicyTypeEgress},
			Ingress:     ingress,
			Egress:      egress,
		},
	}
}

func (p *Provisioner) Wake(ctx context.Context, t *Tenant) error {
	name := backendName(t.Name)
	ns := p.cfg.Namespace
	if _, err := p.reconcilePolicy(ctx, t.Name); err != nil {
		return err
	}
	// Concurrent first requests can both wake the same deployment.
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		d, err := p.cs.AppsV1().Deployments(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		if d.Spec.Replicas != nil && *d.Spec.Replicas > 0 {
			return nil
		}
		d.Spec.Replicas = int32p(1)
		_, err = p.cs.AppsV1().Deployments(ns).Update(ctx, d, metav1.UpdateOptions{})
		return err
	}); err != nil {
		return err
	}
	address := net.JoinHostPort(t.ServiceHost, strconv.Itoa(t.ServicePort))
	dialer := net.Dialer{Timeout: time.Second}
	for {
		cur, err := p.cs.AppsV1().Deployments(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		// ReadyReplicas alone may still describe the pre-scale-down/old generation.
		if cur.Status.ObservedGeneration >= cur.Generation && cur.Status.UpdatedReplicas >= 1 && cur.Status.ReadyReplicas >= 1 && cur.Status.AvailableReplicas >= 1 {
			// A ready pod does not imply that service endpoints/kube-proxy have caught
			// up. Probe TCP only, before forwarding the request; never replay MCP POSTs.
			conn, err := dialer.DialContext(ctx, "tcp", address)
			if err == nil {
				conn.Close()
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func (p *Provisioner) ScaleToZero(ctx context.Context, tenant string) error {
	name := backendName(tenant)
	d, err := p.cs.AppsV1().Deployments(p.cfg.Namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	if d.Spec.Replicas != nil && *d.Spec.Replicas == 0 {
		return nil
	}
	d.Spec.Replicas = int32p(0)
	_, err = p.cs.AppsV1().Deployments(p.cfg.Namespace).Update(ctx, d, metav1.UpdateOptions{})
	return err
}

func (p *Provisioner) DeleteBackend(ctx context.Context, tenant string) error {
	name := backendName(tenant)
	ns := p.cfg.Namespace
	dp := metav1.DeletePropagationForeground
	opts := metav1.DeleteOptions{PropagationPolicy: &dp}
	_ = p.cs.NetworkingV1().NetworkPolicies(ns).Delete(ctx, name, opts)
	_ = p.cs.CoreV1().Services(ns).Delete(ctx, name, opts)
	_ = p.cs.AppsV1().Deployments(ns).Delete(ctx, name, opts)
	_ = p.cs.CoreV1().PersistentVolumeClaims(ns).Delete(ctx, name+"-data", opts)
	_ = p.cs.CoreV1().Secrets(ns).Delete(ctx, name, opts)
	return nil
}

func apply(ctx context.Context, create func() error) error {
	err := create()
	if err != nil && apierrors.IsAlreadyExists(err) {
		return nil
	}
	return err
}

// internalBlocks are the ranges a tenant backend must never reach directly:
// RFC1918 private space, link-local (incl. cloud metadata at 169.254.169.254),
// CGNAT, and — as subsets of 10.0.0.0/8 — the k3s pod (10.42/16) and service
// (10.43/16) networks. kube-dns and Postgres remain reachable through their own
// pod-selector egress rules, not these IPBlocks.
var internalBlocks = func() []netip.Prefix {
	raw := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"169.254.0.0/16",
		"100.64.0.0/10",
	}
	out := make([]netip.Prefix, 0, len(raw))
	for _, r := range raw {
		out = append(out, netip.MustParsePrefix(r))
	}
	return out
}()

// publicExcepts returns the internal ranges to carve out of a target CIDR as
// NetworkPolicy IPBlock.Except, and whether the target has any public portion at
// all. Only internal ranges that fall inside the target are returned, because
// Kubernetes requires every Except to be within the rule CIDR. A target that is
// itself wholly internal (or unparseable) yields ok=false and gets no egress
// rule, so private space is unreachable by default no matter what is requested.
func publicExcepts(cidr string) (except []string, ok bool) {
	p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return nil, false
	}
	p = p.Masked()
	for _, b := range internalBlocks {
		switch {
		case b.Bits() <= p.Bits() && b.Contains(p.Addr()):
			// the whole target sits inside an internal block: nothing public
			return nil, false
		case p.Bits() <= b.Bits() && p.Contains(b.Addr()):
			// the internal block sits inside the target: carve it out
			except = append(except, b.String())
		}
	}
	return except, true
}
