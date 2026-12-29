package migrations

import "embed"

// FS embeds all versioned SQL schema migrations in this directory.
//
//go:embed *.sql
var FS embed.FS
