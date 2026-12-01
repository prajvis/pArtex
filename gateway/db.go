package main

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
)

var dbNameRe = regexp.MustCompile("^[a-z][a-z0-9_]{0,40}$")

func ValidDBName(name string) bool { return dbNameRe.MatchString(name) }

func quoteLit(s string) string { return "\x27" + strings.ReplaceAll(s, "\x27", "\x27\x27") + "\x27" }

func ProvisionTenantDB(ctx context.Context, adminDSN, dbName, rolePass string) (string, error) {
	if !ValidDBName(dbName) {
		return "", fmt.Errorf("invalid tenant db/role name %q", dbName)
	}
	role := dbName
	conn, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		return "", fmt.Errorf("connect admin pg: %w", err)
	}
	defer conn.Close(ctx)
	createRole := "DO $plpgsql$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = " + quoteLit(role) + ") THEN CREATE ROLE \"" + role + "\" LOGIN PASSWORD " + quoteLit(rolePass) + " NOSUPERUSER NOCREATEDB NOCREATEROLE; ELSE ALTER ROLE \"" + role + "\" LOGIN PASSWORD " + quoteLit(rolePass) + "; END IF; END $plpgsql$;"
	if _, err := conn.Exec(ctx, createRole); err != nil {
		return "", fmt.Errorf("create role: %w", err)
	}
	var exists bool
	if err := conn.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname=$1)", dbName).Scan(&exists); err != nil {
		return "", fmt.Errorf("check db: %w", err)
	}
	if !exists {
		if _, err := conn.Exec(ctx, "CREATE DATABASE \""+dbName+"\" OWNER \""+role+"\""); err != nil {
			return "", fmt.Errorf("create database: %w", err)
		}
	}
	if _, err := conn.Exec(ctx, "REVOKE CONNECT ON DATABASE \""+dbName+"\" FROM PUBLIC"); err != nil {
		return "", fmt.Errorf("revoke connect: %w", err)
	}
	if _, err := conn.Exec(ctx, "GRANT CONNECT ON DATABASE \""+dbName+"\" TO \""+role+"\""); err != nil {
		return "", fmt.Errorf("grant connect: %w", err)
	}
	cfg, err := pgx.ParseConfig(adminDSN)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("postgres://%s:%s@%s:%d/%s?sslmode=disable", role, rolePass, cfg.Host, cfg.Port, dbName), nil
}

func DropTenantDB(ctx context.Context, adminDSN, dbName string) error {
	if !ValidDBName(dbName) {
		return fmt.Errorf("invalid tenant db name %q", dbName)
	}
	conn, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		return fmt.Errorf("connect admin pg: %w", err)
	}
	defer conn.Close(ctx)
	_, _ = conn.Exec(ctx, "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=$1", dbName)
	if _, err := conn.Exec(ctx, "DROP DATABASE IF EXISTS \""+dbName+"\""); err != nil {
		return fmt.Errorf("drop database: %w", err)
	}
	_, _ = conn.Exec(ctx, "DROP ROLE IF EXISTS \""+dbName+"\"")
	return nil
}
