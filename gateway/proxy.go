package main

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Waker brings a scaled-to-zero tenant backend up and waits until it is ready.
// Nil in environments without k8s (the backend is assumed already running).
type Waker interface {
	Wake(ctx context.Context, t *Tenant) error
}

// UserProxy is the data-plane: it authenticates the tenant bearer, wakes the
// tenant backend if asleep, and reverse-proxies the MCP request to it.
type UserProxy struct {
	reg   *Registry
	waker Waker
	act   *activity
}

func NewUserProxy(reg *Registry, waker Waker) *UserProxy {
	return &UserProxy{reg: reg, waker: waker, act: newActivity()}
}

func bearerFrom(h http.Header) string {
	v := h.Get("Authorization")
	if v == "" {
		return ""
	}
	if len(v) > 7 && strings.EqualFold(v[:7], "Bearer ") {
		return strings.TrimSpace(v[7:])
	}
	return ""
}

func (p *UserProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token := bearerFrom(r.Header)
	if token == "" {
		http.Error(w, "missing bearer token", http.StatusUnauthorized)
		return
	}
	ctx := r.Context()
	t, err := p.reg.LookupByBearer(ctx, token)
	if err != nil {
		// Uniform 401 so a wrong/unknown bearer cannot be distinguished from a
		// disabled tenant by timing or message.
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	p.act.touch(t.Name)
	if t.Status == "disabled" {
		http.Error(w, "tenant disabled", http.StatusForbidden)
		return
	}
	if p.waker != nil {
		wctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		if err := p.waker.Wake(wctx, t); err != nil {
			slog.Error("wake tenant failed", "tenant", t.Name, "err", err)
			http.Error(w, "tenant backend unavailable", http.StatusBadGateway)
			return
		}
	}
	// Swap the user bearer for the tenant backend token: user-bearer auth is
	// terminated here; the backend trusts only its own token (defense in depth
	// with the ingress NetworkPolicy). Lets user-bearer rotation skip a restart.
	if t.BackendToken != "" {
		r.Header.Set("Authorization", "Bearer "+t.BackendToken)
	}
	target := &url.URL{Scheme: "http", Host: t.ServiceHost + ":" + strconv.Itoa(t.ServicePort)}
	rp := httputil.NewSingleHostReverseProxy(target)
	rp.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, err error) {
		slog.Error("proxy to tenant backend failed", "tenant", t.Name, "err", err)
		http.Error(w, "tenant backend unavailable", http.StatusBadGateway)
	}
	rp.ServeHTTP(w, r)
}
