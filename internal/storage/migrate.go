package storage

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// migrateLock keeps two servers that start together from migrating at once.
const migrateLock = 0x7478736869656c64 // "txshield"

type migration struct {
	version int64
	name    string
	sql     string
}

// loadMigrations reads files named <version>_<name>.up.sql in version order.
func loadMigrations(files fs.FS) ([]migration, error) {
	names, err := fs.Glob(files, "*.up.sql")
	if err != nil {
		return nil, err
	}
	var out []migration
	for _, name := range names {
		number, _, _ := strings.Cut(name, "_")
		version, err := strconv.ParseInt(number, 10, 64)
		if err != nil || version < 1 {
			return nil, fmt.Errorf("migration %s: the name must start with a version number", name)
		}
		raw, err := fs.ReadFile(files, name)
		if err != nil {
			return nil, err
		}
		// Every file is one transaction. Its COMMIT is taken off, so that the
		// version is recorded in the same transaction as the change.
		sql, ok := strings.CutSuffix(strings.TrimSpace(string(raw)), "COMMIT;")
		if !ok || !strings.Contains(sql, "BEGIN;") {
			return nil, fmt.Errorf("migration %s: must be one BEGIN; ... COMMIT; block", name)
		}
		out = append(out, migration{version, name, sql})
	}
	slices.SortFunc(out, func(a, b migration) int { return int(a.version - b.version) })
	for i := 1; i < len(out); i++ {
		if out[i].version == out[i-1].version {
			return nil, fmt.Errorf("migrations %s and %s have the same version", out[i-1].name, out[i].name)
		}
	}
	return out, nil
}

// Migrate applies the migrations that the database does not have yet. It
// keeps the version where golang-migrate does (schema_migrations), so either
// can continue what the other started.
func Migrate(ctx context.Context, pool *pgxpool.Pool, files fs.FS, log *slog.Logger) error {
	all, err := loadMigrations(files)
	if err != nil {
		return err
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("migrate: connect: %w", err)
	}
	// A connection inside a failed transaction is closed, not reused.
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, int64(migrateLock)); err != nil {
		return fmt.Errorf("migrate: lock: %w", err)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = conn.Exec(unlockCtx, `SELECT pg_advisory_unlock($1)`, int64(migrateLock))
	}()

	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version BIGINT NOT NULL PRIMARY KEY, dirty BOOLEAN NOT NULL)`); err != nil {
		return fmt.Errorf("migrate: create schema_migrations: %w", err)
	}
	var current int64
	var dirty bool
	err = conn.QueryRow(ctx, `SELECT version, dirty FROM schema_migrations LIMIT 1`).Scan(&current, &dirty)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("migrate: read version: %w", err)
	}
	if dirty {
		return fmt.Errorf("migrate: version %d was left half applied by another tool; repair the database first", current)
	}
	for _, m := range all {
		if m.version <= current {
			continue
		}
		record := fmt.Sprintf("DELETE FROM schema_migrations; INSERT INTO schema_migrations (version, dirty) VALUES (%d, FALSE); COMMIT;", m.version)
		// No arguments: the simple protocol, which allows several statements.
		if _, err := conn.Exec(ctx, m.sql+record); err != nil {
			return fmt.Errorf("migrate: %s: %w", m.name, err)
		}
		log.Info("database migrated", "file", m.name)
	}
	return nil
}

// WaitReady returns when the database answers, or when ctx ends. A hosted
// database can still be starting, or asleep, when the server starts.
func WaitReady(ctx context.Context, pool *pgxpool.Pool) error {
	for {
		pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := pool.Ping(pingCtx)
		cancel()
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("database not reachable: %w", err)
		case <-time.After(time.Second):
		}
	}
}
