// Package migrations holds the database schema as numbered SQL files.
package migrations

import "embed"

// Up contains the files that create and upgrade the schema.
//
//go:embed *.up.sql
var Up embed.FS
