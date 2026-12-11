package memql

// hostnames.go -- the instance's register of hostnames: which row of an app
// answers on each one.
//
// A hostname resolves to one row, whatever app keeps it. The rows that carry
// hostnames are an app's, and a writer may not see another writer's row, so a
// check made by reading rows can neither see every holder nor stop two writes
// passing it at once. The register is one table with the name as its key: a
// claim takes the name or is told who holds it, in one statement.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/frontdoor"
	"github.com/MemQL/Engine/core/id"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// ErrHostnameTaken is what a claim on a name another row holds matches with
// errors.Is. The error itself is a *HostnameTakenError.
var ErrHostnameTaken = errors.New("the hostname is held by another row")

// ErrHostnameReserved is what a claim on one of the engine's own hostnames
// matches: the host of an engine service under the instance's domain
// (MEMQL_DOMAIN), such as api.<domain> and identity.<domain>.
var ErrHostnameReserved = errors.New("the engine serves this hostname itself")

// HostnameTakenError is a claim refused because another row holds the name.
type HostnameTakenError struct {
	// Hostname is the name claimed, in its canonical form.
	Hostname string
	// Holder is the row that holds it.
	Holder string
}

func (e *HostnameTakenError) Error() string {
	return fmt.Sprintf("hostname %q is held by %s", e.Hostname, e.Holder)
}

func (e *HostnameTakenError) Unwrap() error { return ErrHostnameTaken }

// Hostnames is the instance's register of hostnames. A name is held by one
// row of an app's concept, named by its full id ("v1:<domain>:<name>:<id>").
// A claim is instance-wide and atomic: of two claims on one name, one takes
// it, whatever each writer can see of the other's row.
//
// The register does not follow the rows: the app frees a name its row no
// longer answers on. A guard's claim (GuardedWrite.ClaimHostname) stands even
// when its write then fails, held by a row that may not exist; the row's next
// write claims it again, and the app frees what a row does not carry.
type Hostnames struct {
	e *MemQLEngine
}

// Hostnames returns the instance's register of hostnames.
func (e *MemQLEngine) Hostnames() Hostnames { return Hostnames{e: e} }

// Claim takes hostname for holder. It returns nil when holder holds the name,
// already or now; a *HostnameTakenError when another row holds it;
// ErrHostnameReserved for one of the engine's own hostnames; and an error for
// a name that is not a hostname or a holder that is not a row of an app.
// Names are compared in their canonical form: lower case, with no final dot.
func (h Hostnames) Claim(ctx context.Context, hostname, holder string) error {
	host, err := CanonicalHostname(hostname)
	if err != nil {
		return err
	}
	if reservedHostname(host) {
		return fmt.Errorf("%s: %w", host, ErrHostnameReserved)
	}
	row, err := checkHostnameHolder(holder)
	if err != nil {
		return err
	}
	db, err := h.db()
	if err != nil {
		return err
	}
	// The no-op update returns the row that holds the name, inserted now or
	// held before, under the lock the conflict takes.
	var current string
	err = db.NewRaw(`INSERT INTO instance_hostnames AS h (hostname, holder) VALUES (?, ?)
ON CONFLICT (hostname) DO UPDATE SET claimed_at = h.claimed_at
RETURNING h.holder`, host, row).Scan(ctx, &current)
	if err != nil {
		return fmt.Errorf("claim hostname %q: %w", host, err)
	}
	if current != row {
		return &HostnameTakenError{Hostname: host, Holder: current}
	}
	return nil
}

// Free gives the name up, when holder holds it. Freeing a name the holder
// does not hold changes nothing.
func (h Hostnames) Free(ctx context.Context, hostname, holder string) error {
	host, err := CanonicalHostname(hostname)
	if err != nil {
		return err
	}
	db, err := h.db()
	if err != nil {
		return err
	}
	if _, err := db.NewRaw(`DELETE FROM instance_hostnames WHERE hostname = ? AND holder = ?`,
		host, strings.TrimSpace(holder)).Exec(ctx); err != nil {
		return fmt.Errorf("free hostname %q: %w", host, err)
	}
	return nil
}

// Holder returns the row that holds the name, and false when the name is
// free.
func (h Hostnames) Holder(ctx context.Context, hostname string) (string, bool, error) {
	host, err := CanonicalHostname(hostname)
	if err != nil {
		return "", false, err
	}
	db, err := h.db()
	if err != nil {
		return "", false, err
	}
	var holders []string
	if err := db.NewRaw(`SELECT holder FROM instance_hostnames WHERE hostname = ?`, host).Scan(ctx, &holders); err != nil {
		return "", false, fmt.Errorf("read hostname %q: %w", host, err)
	}
	if len(holders) == 0 {
		return "", false, nil
	}
	return holders[0], true, nil
}

// HeldBy returns the names the row holds, in order.
func (h Hostnames) HeldBy(ctx context.Context, holder string) ([]string, error) {
	db, err := h.db()
	if err != nil {
		return nil, err
	}
	var names []string
	if err := db.NewRaw(`SELECT hostname FROM instance_hostnames WHERE holder = ? ORDER BY hostname`,
		strings.TrimSpace(holder)).Scan(ctx, &names); err != nil {
		return nil, fmt.Errorf("read the hostnames of %s: %w", holder, err)
	}
	return names, nil
}

var errNoHostnameDatabase = errors.New("the hostname register is not open: this engine has no database")

func (h Hostnames) db() (*bun.DB, error) {
	if h.e == nil {
		return nil, errNoHostnameDatabase
	}
	db := h.e.database()
	if db == nil {
		return nil, errNoHostnameDatabase
	}
	return db, nil
}

// CanonicalHostname is the form the register compares names in: trimmed, in
// lower case, with no final dot. It refuses what is not a hostname: a name of
// one label, or with a port, a wildcard, an underscore or an empty label; a
// label longer than 63 characters, or one that begins or ends with a hyphen;
// a name longer than 253 characters; and an address, whose last label is all
// digits.
func CanonicalHostname(hostname string) (string, error) {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostname)), ".")
	labels := strings.Split(host, ".")
	valid := len(host) <= 253 && len(labels) >= 2
	for _, label := range labels {
		if !valid {
			break
		}
		valid = hostnameLabel(label)
	}
	if valid && strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		valid = false
	}
	if !valid {
		return "", fmt.Errorf("%q is not a hostname", hostname)
	}
	return host, nil
}

// hostnameLabel reports whether s is one label of a hostname: letters,
// digits and hyphens, at most 63, with no hyphen at either end.
func hostnameLabel(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}

// reservedHostname reports whether host is one of the engine's own: the host
// of an engine service under the instance's domain. With no domain set the
// instance has no front door, and nothing is reserved.
func reservedHostname(host string) bool {
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(os.Getenv("MEMQL_DOMAIN"))), ".")
	if domain == "" {
		return false
	}
	for _, role := range frontdoor.Roles() {
		if host == frontdoor.RoleHost(role, domain) {
			return true
		}
	}
	return false
}

// checkHostnameHolder returns the holder trimmed, or an error when it is not
// a row of an app's concept: "v1:<domain>:<name>:<id>", in a domain that is
// not the engine's own.
func checkHostnameHolder(holder string) (string, error) {
	row := strings.TrimSpace(holder)
	concept, short, err := id.ParseNodeId(row)
	domain, ok := guardedConceptDomain(concept)
	if err != nil || !ok || short == "" || !strings.HasPrefix(row, concept+":") || memqldsl.IsCoreDomain(domain) {
		return "", fmt.Errorf("%q is not a row of an app's concept: a hostname is held by a row, named v1:<domain>:<name>:<id>", holder)
	}
	return row, nil
}
