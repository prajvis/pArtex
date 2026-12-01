package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Tenant is one isolated ARTEX-CC backend: its own database + its own container.
type Tenant struct {
	Name         string    `json:"name"`
	BearerHash   string    `json:"-"`
	BackendToken string    `json:"-"`
	Namespace    string    `json:"namespace"`
	Deployment   string    `json:"deployment"`
	ServiceHost  string    `json:"service_host"`
	ServicePort  int       `json:"service_port"`
	DBName       string    `json:"db_name"`
	Status       string    `json:"status"`
	CreatedAt    time.Time `json:"created_at"`
}

// ErrNoTenant means no tenant matched the presented bearer.
var ErrNoTenant = errors.New("no tenant for bearer")

// BearerHash is the storage form of a bearer token (never stored in clear).
func BearerHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Registry is the control-plane tenant store, backed by the shared Postgres.
type Registry struct{ pool *pgxpool.Pool }

func NewRegistry(ctx context.Context, dsn string) (*Registry, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("connect control db: %w", err)
	}
	r := &Registry{pool: pool}
	if err := r.ensureSchema(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return r, nil
}

func (r *Registry) Close() { r.pool.Close() }

func (r *Registry) ensureSchema(ctx context.Context) error {
	_, err := r.pool.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS partex_tenants (
			name         text PRIMARY KEY,
			bearer_hash  text NOT NULL UNIQUE,
			backend_token text NOT NULL DEFAULT '',
			namespace    text NOT NULL,
			deployment   text NOT NULL,
			service_host text NOT NULL,
			service_port int  NOT NULL,
			db_name      text NOT NULL,
			status       text NOT NULL DEFAULT 'active',
			created_at   timestamptz NOT NULL DEFAULT now()
		)`)
	return err
}

func (r *Registry) Create(ctx context.Context, t *Tenant) error {
	_, err := r.pool.Exec(ctx, `
		INSERT INTO partex_tenants (name, bearer_hash, backend_token, namespace, deployment, service_host, service_port, db_name, status)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,COALESCE(NULLIF($9,''),'active'))`,
		t.Name, t.BearerHash, t.BackendToken, t.Namespace, t.Deployment, t.ServiceHost, t.ServicePort, t.DBName, t.Status)
	return err
}

func (r *Registry) LookupByBearer(ctx context.Context, token string) (*Tenant, error) {
	return r.scanOne(ctx, `SELECT name,bearer_hash,backend_token,namespace,deployment,service_host,service_port,db_name,status,created_at FROM partex_tenants WHERE bearer_hash=$1`, BearerHash(token))
}

func (r *Registry) Get(ctx context.Context, name string) (*Tenant, error) {
	return r.scanOne(ctx, `SELECT name,bearer_hash,backend_token,namespace,deployment,service_host,service_port,db_name,status,created_at FROM partex_tenants WHERE name=$1`, name)
}

func (r *Registry) scanOne(ctx context.Context, q string, arg string) (*Tenant, error) {
	var t Tenant
	err := r.pool.QueryRow(ctx, q, arg).Scan(&t.Name, &t.BearerHash, &t.BackendToken, &t.Namespace, &t.Deployment, &t.ServiceHost, &t.ServicePort, &t.DBName, &t.Status, &t.CreatedAt)
	if err != nil {
		return nil, ErrNoTenant
	}
	return &t, nil
}

func (r *Registry) List(ctx context.Context) ([]Tenant, error) {
	rows, err := r.pool.Query(ctx, `SELECT name,bearer_hash,backend_token,namespace,deployment,service_host,service_port,db_name,status,created_at FROM partex_tenants ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Tenant
	for rows.Next() {
		var t Tenant
		if err := rows.Scan(&t.Name, &t.BearerHash, &t.BackendToken, &t.Namespace, &t.Deployment, &t.ServiceHost, &t.ServicePort, &t.DBName, &t.Status, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (r *Registry) UpdateBearer(ctx context.Context, name, newHash string) error {
	ct, err := r.pool.Exec(ctx, `UPDATE partex_tenants SET bearer_hash=$2 WHERE name=$1`, name, newHash)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNoTenant
	}
	return nil
}

func (r *Registry) SetStatus(ctx context.Context, name, status string) error {
	_, err := r.pool.Exec(ctx, `UPDATE partex_tenants SET status=$2 WHERE name=$1`, name, status)
	return err
}

func (r *Registry) Delete(ctx context.Context, name string) error {
	_, err := r.pool.Exec(ctx, `DELETE FROM partex_tenants WHERE name=$1`, name)
	return err
}
