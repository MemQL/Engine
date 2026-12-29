package memql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/license"
)

// THE LICENSE OF THIS INSTANCE, in one row. One node fetches it from the licensor and keeps it
// here (KeepLicense). Every node reads the row as it reads the catalog of roles, when it changes
// and every 20 seconds, checks the signature itself and goes by what it has in memory
// (license.Held). What day it is, the database says with the row, so all nodes agree. A row that
// somebody else wrote is worth nothing without the signature.

const (
	conceptClusterLicense = "v1:cluster:license"
	licenseRowID          = "held"
)

// How a fetch went.
const (
	LicenseFetched     = "fetched"     // the licensor's answer is what is stored
	LicenseUnreachable = "unreachable" // there was no answer
	LicenseRefused     = "refused"     // there was one, without a license
	LicenseUnreadable  = "unreadable"  // what came is no license for this instance
	LicenseOlder       = "older"       // what came has a lower number than what is stored
)

// LicenseCheck is how the last fetch went.
type LicenseCheck struct {
	Outcome string
	At      time.Time
	// FetchedAt is when a fetch last worked.
	FetchedAt time.Time
	// WithoutSince is since when a license is asked for and none is stored.
	WithoutSince time.Time
}

// licenseRow is what is stored.
type licenseRow struct {
	Text         string    `json:"text"`
	Outcome      string    `json:"outcome"`
	CheckedAt    time.Time `json:"checkedAt"`
	FetchedAt    time.Time `json:"fetchedAt"`
	WithoutSince time.Time `json:"withoutSince"`
}

// SetLicensor names the licensor of this instance, before the engine starts. Until undo is
// called this process goes by the license that this engine reads. Until one was read, people
// have the core.
func (e *MemQLEngine) SetLicensor(settings license.Settings) (undo func()) {
	held := license.Hold(settings)
	before, check := e.license.Swap(held), e.licenseCheck.Swap(nil)
	forget := auth.SetInstanceLicense(held, settings.OnlyTell)
	return func() {
		forget()
		e.license.Store(before)
		e.licenseCheck.Store(check)
	}
}

// InstanceLicense is the license that this node goes by, if it has one, and how the last fetch
// went. Without a licensor it is empty.
func (e *MemQLEngine) InstanceLicense() (l license.License, check LicenseCheck, held bool) {
	if h := e.license.Load(); h != nil {
		l, held = h.License()
	}
	if c := e.licenseCheck.Load(); c != nil {
		check = *c
	}
	return l, check, held
}

// StartInstanceLicense reads the license and keeps it current. Without a licensor it does nothing.
func (e *MemQLEngine) StartInstanceLicense(ctx context.Context) {
	if e.license.Load() == nil {
		return
	}
	var last string
	read := func(ctx context.Context) {
		err := e.ReloadInstanceLicense(ctx)
		if ctx.Err() != nil {
			return
		}
		said := ""
		if err != nil {
			said = err.Error()
		}
		if said != last && err != nil {
			e.Logger.Error("the license of this instance was not read; this node goes on with what it has", "error", err)
		} else if said != last {
			e.Logger.Info("the license of this instance is read again")
		}
		last = said
	}
	reloads := newCoalescedReloader(ctx, rbacCatalogReloadSettle, read)
	read(ctx)
	subscribeCoalescedReloads(e.eventBus, []string{
		"graph.node.created." + conceptClusterLicense,
		"graph.node.updated." + conceptClusterLicense,
	}, "memql:instanceLicense", reloads)
	reloads.request() // for a change between the first read and the events
	interval := e.rbacRereadInterval
	if interval <= 0 {
		interval = rbacCatalogRereadInterval
	}
	go requestReloadsEvery(ctx, interval, reloads)
}

// ReloadInstanceLicense reads the row. What it can not read leaves the node with what it has.
func (e *MemQLEngine) ReloadInstanceLicense(ctx context.Context) error {
	held := e.license.Load()
	if held == nil {
		return nil
	}
	reading, done := context.WithTimeout(ctx, rbacCatalogReadLimit)
	defer done()
	row, now, err := e.storedLicense(reading)
	if err != nil {
		return fmt.Errorf("read the license: %w", err)
	}
	e.licenseCheck.Store(&LicenseCheck{Outcome: row.Outcome, At: row.CheckedAt, FetchedAt: row.FetchedAt, WithoutSince: row.WithoutSince})
	return held.Take(license.Reading{Now: now, Text: row.Text, CheckedAt: row.CheckedAt, Answered: row.Outcome != "" && row.Outcome != LicenseUnreachable, WithoutSince: row.WithoutSince})
}

// storedLicense is the row, empty if there is none, and what time it is in the database.
func (e *MemQLEngine) storedLicense(ctx context.Context) (row licenseRow, now time.Time, err error) {
	db := e.database()
	if db == nil {
		return row, now, errors.New("there is no database")
	}
	newest := versionsOfOneID(db.NewSelect().Model((*memorynodes.MemoryNode)(nil)).ModelTableExpr(`"MemoryNodes" AS mn`).ColumnExpr("payload::text").
		Where("concept = ?", conceptClusterLicense), conceptClusterLicense+":"+licenseRowID, false).Limit(1)
	var stored sql.NullString
	if err := db.NewSelect().ColumnExpr("clock_timestamp()").ColumnExpr("(?)", newest).Scan(ctx, &now, &stored); err != nil {
		return row, now, err
	}
	if stored.Valid {
		err = json.Unmarshal([]byte(stored.String), &row)
	}
	return row, now, err
}

// KeepLicense stores how a fetch went, and the text that came if it is a license for this
// instance with a higher number than the stored one, or if the stored one is none. This node
// goes by it at once, the others when they hear of it. The answer is how it went by what the
// text says.
func (e *MemQLEngine) KeepLicense(ctx context.Context, text, outcome string) (kept string, err error) {
	held := e.license.Load()
	if held == nil {
		return "", errors.New("this instance names no licensor")
	}
	read := func(text string) (license.License, error) {
		return license.Read(text, held.Settings().Keys, held.Settings().Instance)
	}
	for range 3 { // another node may write in between
		var version time.Time
		if version, err = e.latestRowVersion(ctx, conceptClusterLicense, licenseRowID); err != nil {
			return "", err
		}
		row, at, readErr := e.storedLicense(ctx)
		if readErr != nil {
			return "", readErr
		}
		stored, none := read(row.Text)
		since := license.AskingSince(row.WithoutSince, row.CheckedAt, at)
		row.Outcome, row.CheckedAt = outcome, at
		if text != "" {
			switch came, bad := read(text); {
			case bad != nil:
				row.Outcome = LicenseUnreadable
			case none == nil && came.Number < stored.Number:
				row.Outcome = LicenseOlder
			case none != nil || came.Number > stored.Number:
				row.Text, none = text, nil
				fallthrough
			default:
				row.FetchedAt = at
			}
		}
		if row.WithoutSince = since; none == nil {
			row.WithoutSince = time.Time{}
		} else if since.IsZero() {
			row.WithoutSince = at
		}
		kept = row.Outcome
		if err = e.writeLicense(ContextWithRowVersionFence(ctx, conceptClusterLicense, licenseRowID, version), row); !IsRowVersionChanged(err) {
			break
		}
	}
	if err != nil {
		return "", err
	}
	// Of an unreadable row the next read of this node tells.
	_ = e.ReloadInstanceLicense(ctx)
	return kept, nil
}

func (e *MemQLEngine) writeLicense(ctx context.Context, row licenseRow) error {
	args := map[string]any{"text": row.Text, "outcome": row.Outcome}
	// The new version of a row keeps what is not said, so what is absent is said to be.
	for name, at := range map[string]time.Time{"checkedAt": row.CheckedAt, "fetchedAt": row.FetchedAt, "withoutSince": row.WithoutSince} {
		if args[name] = nil; !at.IsZero() {
			args[name] = at.UTC().Format(time.RFC3339Nano)
		}
	}
	call, err := langparser.RenderCall("keepLicense", args)
	if err != nil {
		return err
	}
	_, err = e.Execute(auth.ContextWithInternalOrigin(systemActorContext(ctx)), "mutation "+call)
	return err
}
