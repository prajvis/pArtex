package main

import (
	"context"
	"fmt"
	"log/slog"
	"reflect"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/util/retry"
)

// ReconcileImages moves every tenant backend onto the gateway's configured artex
// image. Tenant Deployments are created once and never rewritten, so without this
// a helm upgrade (which changes PARTEX_ARTEX_IMAGE and rolls the gateway) would
// leave existing tenants on the old image. Only Deployments labelled
// app=partex-tenant are touched, and only their "artex" container. A tenant scaled
// to zero just records the new image and starts on it at its next wake. Per-tenant
// failures are logged and skipped so one bad tenant cannot block the rest.
func (p *Provisioner) ReconcileImages(ctx context.Context) ([]string, error) {
	ns := p.cfg.Namespace
	list, err := p.cs.AppsV1().Deployments(ns).List(ctx, metav1.ListOptions{LabelSelector: "app=partex-tenant"})
	if err != nil {
		return nil, err
	}
	var updated []string
	for _, d := range list.Items {
		name := d.Name
		changed := false
		err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			cur, err := p.cs.AppsV1().Deployments(ns).Get(ctx, name, metav1.GetOptions{})
			if err != nil {
				return err
			}
			changed = false
			for i := range cur.Spec.Template.Spec.Containers {
				c := &cur.Spec.Template.Spec.Containers[i]
				if c.Name == "artex" && c.Image != p.cfg.Image {
					c.Image = p.cfg.Image
					changed = true
				}
			}
			if !changed {
				return nil
			}
			_, err = p.cs.AppsV1().Deployments(ns).Update(ctx, cur, metav1.UpdateOptions{})
			return err
		})
		if err != nil {
			slog.Error("tenant image reconcile failed", "deployment", name, "err", err)
			continue
		}
		if changed {
			updated = append(updated, name)
		}
	}
	return updated, nil
}

// ReconcilePolicies upgrades only canonical policies belonging to managed tenant
// deployments. Extra policies (including operator policy) are never deleted.
func (p *Provisioner) ReconcilePolicies(ctx context.Context) ([]string, error) {
	list, err := p.cs.AppsV1().Deployments(p.cfg.Namespace).List(ctx, metav1.ListOptions{LabelSelector: "app=partex-tenant"})
	if err != nil {
		return nil, err
	}
	var updated []string
	for _, d := range list.Items {
		tenant := d.Labels["tenant"]
		if tenant == "" || d.Name != backendName(tenant) {
			continue
		}
		changed, err := p.reconcilePolicy(ctx, tenant)
		if err != nil {
			return updated, fmt.Errorf("policy %s: %w", d.Name, err)
		}
		if changed {
			updated = append(updated, d.Name)
		}
	}
	return updated, nil
}

func (p *Provisioner) reconcilePolicy(ctx context.Context, tenant string) (bool, error) {
	name := backendName(tenant)
	desired := p.networkPolicy(name, p.cfg.Namespace, map[string]string{"app": "partex-tenant", "tenant": tenant})
	changed := false
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		changed = false
		policies := p.cs.NetworkingV1().NetworkPolicies(p.cfg.Namespace)
		cur, err := policies.Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			_, err = policies.Create(ctx, desired, metav1.CreateOptions{})
			if apierrors.IsAlreadyExists(err) {
				return apierrors.NewConflict(netPolicyResource, name, err)
			}
			changed = err == nil
			return err
		}
		if err != nil {
			return err
		}
		if cur.Labels["app"] != "partex-tenant" || cur.Labels["tenant"] != tenant {
			return fmt.Errorf("refusing to overwrite unmanaged policy %s", name)
		}
		if reflect.DeepEqual(cur.Spec, desired.Spec) {
			return nil
		}
		cur.Spec = desired.Spec // retain metadata, annotations, resourceVersion
		_, err = policies.Update(ctx, cur, metav1.UpdateOptions{})
		changed = err == nil
		return err
	})
	return changed, err
}

var netPolicyResource = schema.GroupResource{Group: "networking.k8s.io", Resource: "networkpolicies"}
