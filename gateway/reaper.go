package main

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// activity tracks the last time each tenant served a request, for the idle reaper.
type activity struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func newActivity() *activity { return &activity{last: map[string]time.Time{}} }

func (a *activity) touch(name string) {
	a.mu.Lock()
	a.last[name] = time.Now()
	a.mu.Unlock()
}

func (a *activity) lastSeen(name string) (time.Time, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	t, ok := a.last[name]
	return t, ok
}

// runIdleReaper scales to zero any tenant backend that has been idle for the
// configured window. Tenants not seen since gateway start are left untouched.
func runIdleReaper(ctx context.Context, reg *Registry, prov *Provisioner, proxy *UserProxy, idle time.Duration) {
	interval := idle / 6
	if interval < time.Minute {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	slog.Info("idle reaper started", "idle_window", idle.String(), "check_every", interval.String())
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			ts, err := reg.List(ctx)
			if err != nil {
				slog.Warn("reaper: list tenants failed", "err", err)
				continue
			}
			for _, tenant := range ts {
				last, ok := proxy.act.lastSeen(tenant.Name)
				if !ok || time.Since(last) < idle {
					continue
				}
				if err := prov.ScaleToZero(ctx, tenant.Name); err != nil {
					slog.Warn("reaper: scale-to-zero failed", "tenant", tenant.Name, "err", err)
					continue
				}
				slog.Info("reaper: scaled tenant to zero", "tenant", tenant.Name, "idle", time.Since(last).String())
			}
		}
	}
}
