package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func main() {
	dbName := os.Getenv("SORA_TEST_DB_NAME")
	if dbName == "" {
		dbName = "sora_test_db"
	}

	host := os.Getenv("DB_HOST")
	if host == "" {
		host = "localhost"
	}
	port := os.Getenv("DB_PORT")
	if port == "" {
		port = "5432"
	}
	user := os.Getenv("DB_USER")
	if user == "" {
		user = "postgres"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	conn, err := connectCreatingDatabase(ctx, host, port, user, dbName)
	if err != nil {
		log.Fatalf("Failed to connect to %s: %v", dbName, err)
	}
	defer conn.Close(ctx)

	// Since this is natively hooked into make reset-test-db which is called before EVERY
	// test package, completely blowing away the schema ensures zero flaky behavior from
	// previous structural panics. Next step NewDatabaseFromConfig will recreate them.
	log.Printf("Resetting database %s to pristine state...", dbName)

	// Forcefully disconnect dangling test connections to prevent DROP SCHEMA locks
	_, _ = conn.Exec(ctx, `
		SELECT pg_terminate_backend(pid) 
		FROM pg_stat_activity 
		WHERE datname = $1 AND pid <> pg_backend_pid();`, dbName)

	// Drop the extensions first to allow the public schema to be dropped. btree_gin backs
	// the multicolumn GIN on messages_fts_v2 (account_id, text_body_tsv).
	queries := []string{
		"DROP EXTENSION IF EXISTS pg_trgm CASCADE;",
		"DROP EXTENSION IF EXISTS btree_gin CASCADE;",
		"DROP SCHEMA public CASCADE;",
		"CREATE SCHEMA public;",
		fmt.Sprintf("GRANT ALL ON SCHEMA public TO %s;", user),
	}

	for _, query := range queries {
		if _, err := conn.Exec(ctx, query); err != nil {
			// If it fails, fallback to truncating tables as before just in case
			log.Printf("Warning: failed to drop schema (%v). Falling back to TRUNCATE.", err)

			// Create a fresh uncancelled context for the fallback so it doesn't fail instantly!
			fallbackCtx, fallbackCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer fallbackCancel()
			fallbackToTruncate(fallbackCtx, conn)
			return
		}
	}

	log.Println("Database successfully reset!")
}

func connString(host, port, user, dbName string) string {
	return fmt.Sprintf("postgres://%s@%s:%s/%s?sslmode=disable", user, host, port, dbName)
}

// connectCreatingDatabase connects to dbName, and creates it first if it does not exist,
// so that a fresh PostgreSQL needs no createdb before the integration targets. It goes
// through the postgres maintenance database only in that case; an existing test database
// is connected to exactly as before. The tests need the role to create databases anyway
// (they make their own suffixed ones), so this asks for no new privilege.
func connectCreatingDatabase(ctx context.Context, host, port, user, dbName string) (*pgx.Conn, error) {
	const (
		invalidCatalogName = "3D000" // the database does not exist
		duplicateDatabase  = "42P04"
	)
	conn, err := pgx.Connect(ctx, connString(host, port, user, dbName))
	var pgErr *pgconn.PgError
	if err == nil || !errors.As(err, &pgErr) || pgErr.Code != invalidCatalogName {
		return conn, err
	}

	log.Printf("Database %s does not exist, creating it...", dbName)
	admin, err := pgx.Connect(ctx, connString(host, port, user, "postgres"))
	if err != nil {
		return nil, fmt.Errorf("connect to the postgres database to create %s: %w", dbName, err)
	}
	_, err = admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{dbName}.Sanitize())
	admin.Close(ctx)
	// Another make run may have created it in the meantime: that is as good.
	if err != nil && !(errors.As(err, &pgErr) && pgErr.Code == duplicateDatabase) {
		return nil, fmt.Errorf("create database %s: %w", dbName, err)
	}

	return pgx.Connect(ctx, connString(host, port, user, dbName))
}

func fallbackToTruncate(ctx context.Context, conn *pgx.Conn) {
	// Disable triggers
	_, _ = conn.Exec(ctx, "SET session_replication_role = replica;")

	// Every table in public, whatever the migrations have added since this was written:
	// a fixed list goes stale, and a table missing from it keeps its rows. Except
	// schema_migrations: the tables stay, so their version must stay too, or the next
	// run starts again at 000001 and fails on CREATE TABLE accounts.
	rows, err := conn.Query(ctx, "SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tablename <> 'schema_migrations'")
	if err != nil {
		log.Fatalf("Fatal error listing tables: %v", err)
	}
	tables, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (string, error) {
		var name string
		err := row.Scan(&name)
		return pgx.Identifier{"public", name}.Sanitize(), err
	})
	if err != nil {
		log.Fatalf("Fatal error listing tables: %v", err)
	}

	if len(tables) > 0 {
		log.Println("Truncating tables...")
		if _, err := conn.Exec(ctx, "TRUNCATE TABLE "+strings.Join(tables, ", ")+" CASCADE;"); err != nil {
			log.Fatalf("Fatal error truncating tables: %v", err)
		}
	}

	// Re-enable triggers
	_, _ = conn.Exec(ctx, "SET session_replication_role = DEFAULT;")
	log.Println("Tables truncated successfully!")
}
