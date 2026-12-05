package main

import (
	"context"
	"errors"
	"net"
	"reflect"
	"strconv"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	netv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func testProvisioner() *Provisioner {
	return &Provisioner{cs: fake.NewSimpleClientset(), cfg: ProvisionerConfig{
		Namespace: "partex-tenants", ListenPort: 9400, PGPort: 5432,
		PG:      selector{Namespace: "partex", Labels: map[string]string{"app": "partex-postgres"}},
		DNS:     selector{Namespace: "kube-system", Labels: map[string]string{"k8s-app": "kube-dns"}},
		Gateway: selector{Namespace: "partex", Labels: map[string]string{"app": "partex-gateway"}},
	}}
}
func TestReconcileExistingPolicies(t *testing.T) {
	ctx := context.Background()
	p := testProvisioner()
	labels := map[string]string{"app": "partex-tenant", "tenant": "test"}
	d := tenantDeploy("artex-test", "image", labels)
	p.cs.AppsV1().Deployments(p.cfg.Namespace).Create(ctx, d, metav1.CreateOptions{})
	desired := p.networkPolicy("artex-test", p.cfg.Namespace, labels)
	old := desired.DeepCopy()
	old.Spec.Egress = old.Spec.Egress[:2]
	old.Annotations = map[string]string{"keep": "yes"}
	p.cs.NetworkingV1().NetworkPolicies(p.cfg.Namespace).Create(ctx, old, metav1.CreateOptions{})
	unrelated := &netv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "operator-policy", Namespace: p.cfg.Namespace}}
	p.cs.NetworkingV1().NetworkPolicies(p.cfg.Namespace).Create(ctx, unrelated, metav1.CreateOptions{})
	updated, err := p.ReconcilePolicies(ctx)
	if err != nil || len(updated) != 1 {
		t.Fatalf("%v %v", updated, err)
	}
	got, _ := p.cs.NetworkingV1().NetworkPolicies(p.cfg.Namespace).Get(ctx, "artex-test", metav1.GetOptions{})
	if !reflect.DeepEqual(got.Spec, desired.Spec) || got.Annotations["keep"] != "yes" {
		t.Fatal("spec or metadata wrong")
	}
	block := got.Spec.Egress[2].To[0].IPBlock
	if block.CIDR != "0.0.0.0/0" || len(block.Except) != 5 {
		t.Fatal("internal exclusions lost", block)
	}
	if got.Spec.Egress[0].Ports[0].Port.IntVal != 53 || got.Spec.Egress[1].Ports[0].Port.IntVal != 5432 {
		t.Fatal("DNS/PG exemptions lost")
	}
	if again, err := p.ReconcilePolicies(ctx); err != nil || len(again) != 0 {
		t.Fatalf("not idempotent %v %v", again, err)
	}
	if _, err := p.cs.NetworkingV1().NetworkPolicies(p.cfg.Namespace).Get(ctx, "operator-policy", metav1.GetOptions{}); err != nil {
		t.Fatal(err)
	}
	p.cs.NetworkingV1().NetworkPolicies(p.cfg.Namespace).Delete(ctx, "artex-test", metav1.DeleteOptions{})
	if changed, err := p.reconcilePolicy(ctx, "test"); err != nil || !changed {
		t.Fatalf("missing policy not created: %v %v", changed, err)
	}
}
func TestRefuseUnmanagedPolicy(t *testing.T) {
	p := testProvisioner()
	ctx := context.Background()
	p.cs.NetworkingV1().NetworkPolicies(p.cfg.Namespace).Create(ctx, &netv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "artex-test", Namespace: p.cfg.Namespace}}, metav1.CreateOptions{})
	if _, err := p.reconcilePolicy(ctx, "test"); err == nil {
		t.Fatal("overwrote unmanaged policy")
	}
}
func readyDeployment(p *Provisioner) *appsv1.Deployment {
	d := tenantDeploy("artex-test", "new", map[string]string{"app": "partex-tenant", "tenant": "test"})
	d.Generation = 2
	d.Spec.Replicas = int32p(1)
	d.Status = appsv1.DeploymentStatus{ObservedGeneration: 2, ReadyReplicas: 1, UpdatedReplicas: 1, AvailableReplicas: 1}
	return d
}
func TestWakeWaitsForCurrentGenerationAndService(t *testing.T) {
	p := testProvisioner()
	ctx := context.Background()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	portNum, _ := strconv.Atoi(port)
	tenant := &Tenant{Name: "test", ServiceHost: host, ServicePort: portNum}
	d := readyDeployment(p)
	d.Spec.Replicas = int32p(0)
	d.Status.ObservedGeneration = 1
	p.cs.AppsV1().Deployments(p.cfg.Namespace).Create(ctx, d, metav1.CreateOptions{})
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	if err := p.Wake(short, tenant); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("stale generation passed: %v", err)
	}
	cancel()
	d, _ = p.cs.AppsV1().Deployments(p.cfg.Namespace).Get(ctx, d.Name, metav1.GetOptions{})
	if *d.Spec.Replicas != 1 {
		t.Fatal("not scaled")
	}
	d.Status.ObservedGeneration = d.Generation
	p.cs.AppsV1().Deployments(p.cfg.Namespace).UpdateStatus(ctx, d, metav1.UpdateOptions{})
	warm, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if err := p.Wake(warm, tenant); err != nil {
		t.Fatal(err)
	}
	listener.Close()
	short, cancel = context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if err := p.Wake(short, tenant); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unreachable service passed: %v", err)
	}
}
func TestWakeWaitsForServicePropagation(t *testing.T) {
	p := testProvisioner()
	ctx := context.Background()
	d := readyDeployment(p)
	p.cs.AppsV1().Deployments(p.cfg.Namespace).Create(ctx, d, metav1.CreateOptions{})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	l.Close()
	h, port, _ := net.SplitHostPort(address)
	pn, _ := strconv.Atoi(port)
	wctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- p.Wake(wctx, &Tenant{Name: "test", ServiceHost: h, ServicePort: pn}) }()
	select {
	case err := <-done:
		t.Fatalf("returned before service ready: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	l, err = net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
