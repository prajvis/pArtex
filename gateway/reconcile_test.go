package main

import (
	"context"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func tenantDeploy(name, image string, labels map[string]string) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "partex-tenants", Labels: labels},
		Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "artex", Image: image}},
		}}},
	}
}

func TestReconcileImages(t *testing.T) {
	ctx := context.Background()
	tenant := map[string]string{"app": "partex-tenant"}
	cs := fake.NewSimpleClientset(
		tenantDeploy("artex-a", "ghcr.io/prajvis/partex-artex:old", tenant),
		tenantDeploy("artex-b", "ghcr.io/prajvis/partex-artex:new", tenant),
		tenantDeploy("other", "ghcr.io/prajvis/partex-artex:old", map[string]string{"app": "something-else"}),
	)
	p := &Provisioner{cs: cs, cfg: ProvisionerConfig{Namespace: "partex-tenants", Image: "ghcr.io/prajvis/partex-artex:new"}}

	updated, err := p.ReconcileImages(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(updated) != 1 || updated[0] != "artex-a" {
		t.Fatalf("updated = %v, want [artex-a]", updated)
	}
	img := func(name string) string {
		d, err := cs.AppsV1().Deployments("partex-tenants").Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return d.Spec.Template.Spec.Containers[0].Image
	}
	if got := img("artex-a"); got != "ghcr.io/prajvis/partex-artex:new" {
		t.Errorf("artex-a image = %s", got)
	}
	if got := img("other"); got != "ghcr.io/prajvis/partex-artex:old" {
		t.Errorf("non-tenant deployment was changed: %s", got)
	}
	if again, _ := p.ReconcileImages(ctx); len(again) != 0 {
		t.Errorf("second reconcile updated %v, want none", again)
	}
}
