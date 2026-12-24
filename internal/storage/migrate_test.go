package storage

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/pri-3x/txshield/migrations"
)

func TestLoadMigrations(t *testing.T) {
	file := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	got, err := loadMigrations(fstest.MapFS{
		"000010_c.up.sql":   file("BEGIN;\nSELECT 10;\nCOMMIT;\n"),
		"000002_b.up.sql":   file("-- note\nBEGIN;\nSELECT 2;\nCOMMIT;"),
		"000002_b.down.sql": file("ignored"),
	})
	if err != nil || len(got) != 2 || got[0].version != 2 || got[1].version != 10 {
		t.Fatalf("got %+v, %v", got, err)
	}
	if strings.Contains(got[0].sql, "COMMIT") {
		t.Fatal("COMMIT must be left to the caller")
	}
	for name, files := range map[string]fstest.MapFS{
		"no version":     {"init.up.sql": file("BEGIN; COMMIT;")},
		"no transaction": {"1_a.up.sql": file("SELECT 1;")},
		"same version":   {"1_a.up.sql": file("BEGIN; COMMIT;"), "01_b.up.sql": file("BEGIN; COMMIT;")},
	} {
		if _, err := loadMigrations(files); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

// The files that ship must load: a bad one would stop every server at start.
func TestShippedMigrationsLoad(t *testing.T) {
	got, err := loadMigrations(migrations.Up)
	if err != nil || len(got) == 0 {
		t.Fatalf("got %d migrations, %v", len(got), err)
	}
}
