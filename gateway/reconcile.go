package main

import (
	"context"
	"log/slog"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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
