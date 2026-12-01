package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// AdminConfig configures the control-plane (Admin MCP).
type AdminConfig struct {
	Namespace   string
	UserURL     string // external base URL of the User MCP (returned to caller)
	AdminDSN    string // Postgres role that may CREATE DATABASE
	ServerDSN   string // template DSN for building per-tenant DSNs
	ServicePort int
	ServiceDNS  string // cluster DNS suffix, e.g. svc.cluster.local
}

type AdminServer struct {
	reg  *Registry
	prov *Provisioner
	cfg  AdminConfig
}

func NewAdminServer(reg *Registry, prov *Provisioner, cfg AdminConfig) *AdminServer {
	if cfg.ServiceDNS == "" {
		cfg.ServiceDNS = "svc.cluster.local"
	}
	return &AdminServer{reg: reg, prov: prov, cfg: cfg}
}

var tenantNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,30}$`)

func dbNameFor(name string) string { return "artex_" + strings.ReplaceAll(name, "-", "_") }

func genBearer() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return "partex_" + hex.EncodeToString(b)
}

func (a *AdminServer) MCPServer() *server.MCPServer {
	s := server.NewMCPServer("partex-admin", "0.1.0")
	s.AddTool(mcp.NewToolWithRawSchema("create_tenant",
		"Create an isolated ARTEX tenant: its own database + its own hardened backend container, and return its bearer token and User MCP URL. targets are the in-scope egress CIDRs; all other egress is denied.",
		json.RawMessage(`{"type":"object","properties":{"name":{"type":"string","description":"tenant name, [a-z][a-z0-9-]{1,30}"},"goal":{"type":"string","description":"engagement goal"},"targets":{"type":"array","items":{"type":"string"},"description":"in-scope egress CIDRs, e.g. 10.0.0.5/32"}},"required":["name"]}`)),
		a.createTenant)
	s.AddTool(mcp.NewToolWithRawSchema("delete_tenant",
		"Delete a tenant: remove its backend workloads and (optionally) drop its database.",
		json.RawMessage(`{"type":"object","properties":{"name":{"type":"string"},"drop_db":{"type":"boolean","description":"also drop the tenant database (destructive)"}},"required":["name"]}`)),
		a.deleteTenant)
	s.AddTool(mcp.NewToolWithRawSchema("list_tenants",
		"List all tenants and their status.",
		json.RawMessage(`{"type":"object","properties":{}}`)),
		a.listTenants)
	s.AddTool(mcp.NewToolWithRawSchema("rotate_bearer",
		"Rotate a tenant bearer token. Returns the new token; the old one stops working immediately.",
		json.RawMessage(`{"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}`)),
		a.rotateBearer)
	s.AddTool(mcp.NewToolWithRawSchema("tenant_status",
		"Show one tenant status (registry + backend).",
		json.RawMessage(`{"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}`)),
		a.tenantStatus)
	return s
}

func arg(req mcp.CallToolRequest, key string) string {
	if v, ok := req.GetArguments()[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func (a *AdminServer) createTenant(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name := arg(req, "name")
	if !tenantNameRe.MatchString(name) {
		return mcp.NewToolResultError("invalid name: must match [a-z][a-z0-9-]{1,30}"), nil
	}
	if existing, _ := a.reg.Get(ctx, name); existing != nil {
		return mcp.NewToolResultError("tenant already exists: " + name), nil
	}
	goal := arg(req, "goal")
	if goal == "" {
		goal = "engagement for " + name
	}
	var targets []string
	if raw, ok := req.GetArguments()["targets"].([]any); ok {
		for _, t := range raw {
			if s, ok := t.(string); ok && strings.TrimSpace(s) != "" {
				targets = append(targets, strings.TrimSpace(s))
			}
		}
	}
	dbName := dbNameFor(name)
	bearer := genBearer()
	backendToken := genBearer()
	rolePass := genBearer()
	tenantDSN, err := ProvisionTenantDB(ctx, a.cfg.AdminDSN, dbName, rolePass)
	if err != nil {
		return mcp.NewToolResultError("provision tenant db: " + err.Error()), nil
	}
	if err := a.prov.CreateBackend(ctx, name, backendToken, tenantDSN, goal, targets); err != nil {
		return mcp.NewToolResultError("provision backend: " + err.Error()), nil
	}
	t := &Tenant{
		Name: name, BearerHash: BearerHash(bearer), BackendToken: backendToken, Namespace: a.cfg.Namespace,
		Deployment:  backendName(name),
		ServiceHost: fmt.Sprintf("%s.%s.%s", backendName(name), a.cfg.Namespace, a.cfg.ServiceDNS),
		ServicePort: a.cfg.ServicePort, DBName: dbName, Status: "active",
	}
	if err := a.reg.Create(ctx, t); err != nil {
		return mcp.NewToolResultError("register tenant: " + err.Error()), nil
	}
	out, _ := json.Marshal(map[string]any{
		"name": name, "bearer": bearer, "mcp_url": a.cfg.UserURL,
		"note": "Add this as a remote MCP with header Authorization: Bearer <bearer>.",
	})
	return mcp.NewToolResultText(string(out)), nil
}

func (a *AdminServer) deleteTenant(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name := arg(req, "name")
	t, err := a.reg.Get(ctx, name)
	if err != nil {
		return mcp.NewToolResultError("no such tenant: " + name), nil
	}
	if err := a.prov.DeleteBackend(ctx, name); err != nil {
		return mcp.NewToolResultError("delete backend: " + err.Error()), nil
	}
	if dropDB, ok := req.GetArguments()["drop_db"].(bool); ok && dropDB {
		if err := DropTenantDB(ctx, a.cfg.AdminDSN, t.DBName); err != nil {
			return mcp.NewToolResultError("drop db: " + err.Error()), nil
		}
	}
	if err := a.reg.Delete(ctx, name); err != nil {
		return mcp.NewToolResultError("deregister: " + err.Error()), nil
	}
	return mcp.NewToolResultText("deleted tenant " + name), nil
}

func (a *AdminServer) listTenants(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	ts, err := a.reg.List(ctx)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	out, _ := json.Marshal(ts)
	return mcp.NewToolResultText(string(out)), nil
}

func (a *AdminServer) rotateBearer(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name := arg(req, "name")
	if _, err := a.reg.Get(ctx, name); err != nil {
		return mcp.NewToolResultError("no such tenant: " + name), nil
	}
	bearer := genBearer()
	if err := a.reg.UpdateBearer(ctx, name, BearerHash(bearer)); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	out, _ := json.Marshal(map[string]any{"name": name, "bearer": bearer})
	return mcp.NewToolResultText(string(out)), nil
}

func (a *AdminServer) tenantStatus(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name := arg(req, "name")
	t, err := a.reg.Get(ctx, name)
	if err != nil {
		return mcp.NewToolResultError("no such tenant: " + name), nil
	}
	out, _ := json.Marshal(t)
	return mcp.NewToolResultText(string(out)), nil
}

// Handler returns an HTTP handler for the Admin MCP, gated by a constant-time
// admin-token check. Control plane is never reachable with a tenant bearer.
func (a *AdminServer) Handler(adminToken string) http.Handler {
	mcpHandler := server.NewStreamableHTTPServer(a.MCPServer())
	want := []byte(adminToken)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := []byte(bearerFrom(r.Header))
		if len(want) == 0 || subtle.ConstantTimeCompare(got, want) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mcpHandler.ServeHTTP(w, r)
	})
}
