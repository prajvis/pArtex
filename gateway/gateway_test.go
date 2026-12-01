package main

import (
	"net/http"
	"strings"
	"testing"
)

func TestBearerFrom(t *testing.T) {
	h := http.Header{}
	h.Set("Authorization", "Bearer partex_abc123")
	if got := bearerFrom(h); got != "partex_abc123" {
		t.Fatalf("got %q", got)
	}
	if got := bearerFrom(http.Header{}); got != "" {
		t.Fatalf("empty header should yield empty, got %q", got)
	}
	h2 := http.Header{}
	h2.Set("Authorization", "Basic xyz")
	if got := bearerFrom(h2); got != "" {
		t.Fatalf("non-bearer should yield empty, got %q", got)
	}
}

func TestValidDBName(t *testing.T) {
	ok := []string{"artex_foo", "a", "artex_tenant_1"}
	bad := []string{"Artex", "1foo", "foo-bar", "foo;drop", "", "foo bar"}
	for _, s := range ok {
		if !ValidDBName(s) {
			t.Errorf("expected valid: %q", s)
		}
	}
	for _, s := range bad {
		if ValidDBName(s) {
			t.Errorf("expected invalid: %q", s)
		}
	}
}

func TestTenantName(t *testing.T) {
	ok := []string{"acme", "demo-org", "t1"}
	bad := []string{"A", "-x", "x", "toolongtoolongtoolongtoolongtoolong", "a_b", "a.b"}
	for _, s := range ok {
		if !tenantNameRe.MatchString(s) {
			t.Errorf("expected valid tenant: %q", s)
		}
	}
	for _, s := range bad {
		if tenantNameRe.MatchString(s) {
			t.Errorf("expected invalid tenant: %q", s)
		}
	}
}

func TestDBNameFor(t *testing.T) {
	if got := dbNameFor("demo-org"); got != "artex_demo_org" {
		t.Fatalf("got %q", got)
	}
}

func TestQuoteLit(t *testing.T) {
	if quoteLit("abc") != "'abc'" {
		t.Fatalf("got %s", quoteLit("abc"))
	}
	if quoteLit("a'b") != "'a''b'" {
		t.Fatalf("inject not escaped: %s", quoteLit("a'b"))
	}
}

func TestGenBearerUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		b := genBearer()
		if !strings.HasPrefix(b, "partex_") {
			t.Fatalf("missing prefix: %q", b)
		}
		if seen[b] {
			t.Fatalf("collision: %q", b)
		}
		seen[b] = true
	}
}

func TestBearerHashStable(t *testing.T) {
	if BearerHash("x") != BearerHash("x") {
		t.Fatal("hash not stable")
	}
	if BearerHash("x") == BearerHash("y") {
		t.Fatal("hash collision")
	}
}
