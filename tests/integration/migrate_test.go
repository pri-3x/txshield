//go:build integration

package integration

import (
	"context"
	"log/slog"
	"os"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/pri-3x/txshield/internal/storage"
	"github.com/pri-3x/txshield/migrations"
)

// emptySchemaPool returns a pool bound to a new schema without tables.
func emptySchemaPool(t *testing.T, schema string) *pgxpool.Pool {
	t.Helper()
	conn := connect(t)
	ctx := context.Background()
	if _, err := conn.Exec(ctx, `DROP SCHEMA IF EXISTS `+schema+` CASCADE; CREATE SCHEMA `+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = conn.Exec(context.Background(), `DROP SCHEMA IF EXISTS `+schema+` CASCADE`) })
	cfg, err := pgxpool.ParseConfig(os.Getenv("TXSHIELD_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func schemaVersion(t *testing.T, pool *pgxpool.Pool) (version int64, dirty bool) {
	t.Helper()
	if err := pool.QueryRow(context.Background(), `SELECT version, dirty FROM schema_migrations`).Scan(&version, &dirty); err != nil {
		t.Fatal(err)
	}
	return version, dirty
}

func TestMigrateAtStartup(t *testing.T) {
	pool := emptySchemaPool(t, "txshield_migrate")
	ctx := context.Background()
	log := slog.New(slog.DiscardHandler)

	// Two servers that start together: both succeed, the schema is made once.
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Go(func() { errs[i] = storage.Migrate(ctx, pool, migrations.Up, log) })
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if v, dirty := schemaVersion(t, pool); v != 1 || dirty {
		t.Fatalf("version %d, dirty %v", v, dirty)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM analyzed_transactions`).Scan(&n); err != nil {
		t.Fatal(err)
	}

	// A failing file leaves nothing behind, and a fixed one then applies.
	next := fstest.MapFS{"000002_next.up.sql": {Data: []byte("BEGIN; CREATE TABLE added (id INT); SELECT 1/0; COMMIT;")}}
	if err := storage.Migrate(ctx, pool, next, log); err == nil {
		t.Fatal("a failing migration must be reported")
	}
	var exists bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('added') IS NOT NULL`).Scan(&exists); err != nil || exists {
		t.Fatalf("failed migration left its table: %v %v", exists, err)
	}
	next["000002_next.up.sql"] = &fstest.MapFile{Data: []byte("BEGIN; CREATE TABLE added (id INT); COMMIT;")}
	if err := storage.Migrate(ctx, pool, next, log); err != nil {
		t.Fatal(err)
	}
	if v, _ := schemaVersion(t, pool); v != 2 {
		t.Fatalf("version %d, want 2", v)
	}

	// Older software must not touch a newer schema; a dirty one needs a person.
	if err := storage.Migrate(ctx, pool, migrations.Up, log); err != nil {
		t.Fatal(err)
	}
	if v, _ := schemaVersion(t, pool); v != 2 {
		t.Fatalf("version went back to %d", v)
	}
	if _, err := pool.Exec(ctx, `UPDATE schema_migrations SET dirty = TRUE`); err != nil {
		t.Fatal(err)
	}
	if err := storage.Migrate(ctx, pool, next, log); err == nil {
		t.Fatal("a dirty schema must be refused")
	}
}
