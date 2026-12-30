package memql

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/MemQL/Engine/component/license"
	"github.com/MemQL/Engine/core/common"
	"github.com/MemQL/Engine/core/component"
)

// THE FETCH OF THE LICENSE. One node asks the licensor, the one that holds the lease: from its
// start until it worked once, and then every hour at the minute of the instance. How it went is
// stored for whoever wants to see it (KeepLicense). A licensor that is away changes nothing: the
// stored license goes on, and ends on the days that it says.

// LicenseLease is the name of the lease (automations.CronLeader).
const LicenseLease = "native:instanceLicense"

const (
	licenseFirstWait = 3 * time.Second // between two tries, then twice as long each time
	licenseMostWait  = 5 * time.Minute
	licenseKeepAgain = time.Hour // of tries that fail alike, one is stored in this time
)

// LicenseFetcher runs beside the engine.
type LicenseFetcher struct {
	*component.Component
	// Transport is nil for the usual one. Set it before the start.
	Transport http.RoundTripper
	settings  license.Settings
	leads     func() bool
	logger    *slog.Logger

	// What a test puts in the place of the network, the row and the clock.
	fetch func(context.Context) (string, error)
	keep  func(ctx context.Context, text, outcome string) (string, error)
	now   func() time.Time
	wait  func(context.Context, time.Duration)
}

// NewLicenseFetcher builds it. leads says whether this node holds the lease.
func NewLicenseFetcher(e *MemQLEngine, settings license.Settings, leads func() bool, logger *slog.Logger) *LicenseFetcher {
	comp, _ := component.New(common.ComponentName("licenseFetcher"))
	if logger == nil {
		logger = slog.Default()
	}
	f := &LicenseFetcher{Component: comp, settings: settings, leads: leads, logger: logger, keep: e.KeepLicense, now: time.Now, wait: waitFor}
	f.fetch = func(ctx context.Context) (string, error) {
		has, _, _ := e.InstanceLicense()
		return license.Fetch(ctx, f.Transport, settings, has.Number)
	}
	_ = f.ConfigureLifecycle(component.WithRunHook(f.run))
	return f
}

func waitFor(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func (f *LicenseFetcher) run(ctx context.Context, markStarted func()) error {
	markStarted()
	worked, next := false, licenseFirstWait
	var last struct { // what was stored last
		came, text, as string
		at             time.Time
	}
	for ctx.Err() == nil {
		if !f.leads() {
			f.wait(ctx, licenseFirstWait)
			continue
		}
		at := f.now()
		text, err := f.fetch(ctx)
		if ctx.Err() != nil {
			break
		}
		came := LicenseFetched
		if errors.Is(err, license.ErrRefused) {
			came = LicenseRefused
		} else if err != nil {
			came = LicenseUnreachable
		}
		if worked || came != last.came || text != last.text || at.Sub(last.at) >= licenseKeepAgain {
			stored, keepErr := f.keep(ctx, text, came)
			if keepErr != nil {
				f.logger.Error("the license of this instance was not stored", "error", keepErr)
			} else {
				if stored != last.as {
					f.logger.Info("the licensor was asked for the license", "outcome", stored, "error", err)
				}
				last.came, last.text, last.as, last.at = came, text, stored, at
				worked = worked || stored == LicenseFetched || stored == LicenseOlder
			}
		}
		if worked {
			f.wait(ctx, f.settings.UntilNext(f.now()))
			continue
		}
		f.wait(ctx, next)
		next = min(2*next, licenseMostWait)
	}
	return nil
}
