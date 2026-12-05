package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func mustEnv(name string) string {
	v := os.Getenv(name)
	if v == "" {
		slog.Error("required env missing", "name", name)
		os.Exit(1)
	}
	return v
}

func atoi(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return def
}

func parseLabels(s string) map[string]string {
	out := map[string]string{}
	for _, kv := range strings.Split(s, ",") {
		kv = strings.TrimSpace(kv)
		if kv == "" {
			continue
		}
		if i := strings.IndexByte(kv, '='); i > 0 {
			out[strings.TrimSpace(kv[:i])] = strings.TrimSpace(kv[i+1:])
		}
	}
	return out
}

func main() {
	ctx := context.Background()
	reg, err := NewRegistry(ctx, mustEnv("PARTEX_CONTROL_PG"))
	if err != nil {
		slog.Error("registry init failed", "err", err)
		os.Exit(1)
	}
	defer reg.Close()

	svcPort := atoi(env("PARTEX_TENANT_PORT", "9400"), 9400)
	tenantPGTemplate := mustEnv("PARTEX_TENANT_PG_TEMPLATE")
	provCfg := ProvisionerConfig{
		Namespace:    env("PARTEX_TENANT_NS", "partex-tenants"),
		Image:        mustEnv("PARTEX_ARTEX_IMAGE"),
		ListenPort:   svcPort,
		StorageClass: env("PARTEX_STORAGE_CLASS", ""),
		PGPort:       atoi(env("PARTEX_PG_PORT", "5432"), 5432),
		PG:           selector{Namespace: mustEnv("PARTEX_PG_NS"), Labels: parseLabels(mustEnv("PARTEX_PG_SELECTOR"))},
		DNS:          selector{Namespace: env("PARTEX_DNS_NS", "kube-system"), Labels: parseLabels(env("PARTEX_DNS_SELECTOR", "k8s-app=kube-dns"))},
		Gateway:      selector{Namespace: env("PARTEX_GATEWAY_NS", "partex"), Labels: parseLabels(env("PARTEX_GATEWAY_SELECTOR", "app=partex-gateway"))},
	}
	var waker Waker
	var prov *Provisioner
	if env("PARTEX_K8S", "1") == "1" {
		prov, err = NewProvisioner(provCfg)
		if err != nil {
			slog.Error("provisioner init failed", "err", err)
			os.Exit(1)
		}
		waker = prov
		// A helm upgrade changes PARTEX_ARTEX_IMAGE and rolls the gateway; move existing
		// tenant backends onto that image so they do not stay on the old one.
		rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		if updated, err := prov.ReconcileImages(rctx); err != nil {
			slog.Error("tenant image reconcile failed", "err", err)
		} else if len(updated) > 0 {
			slog.Info("tenant backends moved to current image", "image", provCfg.Image, "deployments", updated)
		} else {
			slog.Info("tenant backends already on current image", "image", provCfg.Image)
		}
		if updated, err := prov.ReconcilePolicies(rctx); err != nil {
			slog.Error("tenant policy reconcile failed", "err", err)
		} else {
			slog.Info("tenant policies reconciled", "updated", updated)
		}
		cancel()
	}

	adminCfg := AdminConfig{
		Namespace:   provCfg.Namespace,
		UserURL:     mustEnv("PARTEX_USER_URL"),
		AdminDSN:    mustEnv("PARTEX_ADMIN_PG"),
		ServerDSN:   tenantPGTemplate,
		ServicePort: svcPort,
		ServiceDNS:  env("PARTEX_SVC_DNS", "svc.cluster.local"),
	}
	admin := NewAdminServer(reg, prov, adminCfg)

	// Idle reaper: scale tenants with no activity for the idle window down to 0.
	proxy := NewUserProxy(reg, waker)
	if prov != nil {
		idle := time.Duration(atoi(env("PARTEX_IDLE_MINUTES", "180"), 180)) * time.Minute
		go runIdleReaper(ctx, reg, prov, proxy, idle)
	}

	// Admin MCP (control plane) on its own listener, admin-token gated.
	adminAddr := env("PARTEX_ADMIN_ADDR", ":9500")
	go func() {
		srv := &http.Server{Addr: adminAddr, Handler: admin.Handler(mustEnv("PARTEX_ADMIN_TOKEN")), ReadHeaderTimeout: 10 * time.Second}
		slog.Info("partex admin MCP listening", "addr", adminAddr)
		if err := srv.ListenAndServe(); err != nil {
			slog.Error("admin server stopped", "err", err)
			os.Exit(1)
		}
	}()

	// User MCP (data plane): bearer -> tenant routing.
	userAddr := env("PARTEX_USER_ADDR", ":9400")
	userSrv := &http.Server{Addr: userAddr, Handler: proxy, ReadHeaderTimeout: 10 * time.Second}
	slog.Info("partex gateway: user MCP proxy listening", "addr", userAddr)
	if err := userSrv.ListenAndServe(); err != nil {
		slog.Error("user proxy server stopped", "err", err)
		os.Exit(1)
	}
}
