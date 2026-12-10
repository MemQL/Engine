package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/uptrace/bun/driver/pgdriver"
)

// ErrDatabaseExists is CreateInstanceDatabase's answer for a name that is
// already taken on the server. The database of that name is left as it is.
var ErrDatabaseExists = errors.New("the database already exists")

// instanceDatabaseName is what a database name may be: 1 to 63 lower-case
// letters, digits and underscores, starting with a letter. 63 bytes is the
// longest name PostgreSQL keeps whole, and a name of these characters needs no
// quoting anywhere.
var instanceDatabaseName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// CreateInstanceDatabase creates a brand-new database for an instance on the
// PostgreSQL server serverDSN reaches, and returns the DSN of the new database:
// serverDSN with the new name as its path.
//
// The database is made from template0, so it holds nothing at all, not even
// what was added to the server's template1, and it is encoded in UTF-8. The
// engine builds its tables in it on its first start (TimescaleDBDatabase:
// the extension, the migrations, the hooks). A name that is already taken is
// refused with ErrDatabaseExists: an instance never starts on a database
// with something in it.
//
// serverDSN is a postgres:// URL naming any database the server's user can
// connect to; the user needs CREATEDB.
func CreateInstanceDatabase(ctx context.Context, serverDSN, name string) (string, error) {
	if !instanceDatabaseName.MatchString(name) {
		return "", fmt.Errorf("create instance database: %q is not a database name: "+
			"use 1 to 63 lower-case letters, digits and underscores, starting with a letter", name)
	}
	u, err := url.Parse(strings.TrimSpace(serverDSN))
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" {
		return "", fmt.Errorf("create instance database %s: the server must be named by a postgres:// URL", name)
	}

	db := sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(u.String())))
	defer db.Close()
	if _, err := db.ExecContext(ensureContext(ctx),
		`CREATE DATABASE `+quoteIdentifier(name)+` TEMPLATE template0 ENCODING 'UTF8'`); err != nil {
		var pgErr pgdriver.Error
		if errors.As(err, &pgErr) && pgErr.Field('C') == "42P04" {
			return "", fmt.Errorf("create instance database %s on %s: %w", name, u.Host, ErrDatabaseExists)
		}
		return "", fmt.Errorf("create instance database %s on %s: %w", name, u.Host, err)
	}

	u.Path = "/" + name
	u.RawPath = ""
	return u.String(), nil
}
