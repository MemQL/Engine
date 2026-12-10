// Package buildinfo carries what a running binary cannot rediscover about
// itself: which release it was built from, and which commit.
//
// # The contract
//
// release is set at LINK time, by the build that knows which release it is
// cutting:
//
//	go build -ldflags "-X github.com/MemQL/Engine/core/buildinfo.release=v1.2.3" .
//
// and by nothing else. There is no environment variable, no file on disk, and
// no runtime setter, because each of those is a way for a node to claim a
// release it was not built from -- and a version source that can be overridden
// at runtime is not a version source, it is a rumour.
//
// commit is stamped by the same build and follows the same rule; its own
// comment below states the one difference, which is that the Go toolchain can
// supply it for a developer build where there is no release to stamp. That
// fallback reads a table the LINKER wrote, so it is not a value a running
// process can be told either. An image build carries no .git, so it must stamp
// the commit itself.
//
// release is EMPTY in a bare `go build .` and in any build not cut from a
// release. The emptiness is the point: a binary that was not cut from a release
// must not name one. Version answers a DevVersion-prefixed string there, which
// no release-tag parser accepts, so a client gets "cannot compare" instead of a
// confident wrong answer.
package buildinfo

import (
	"runtime/debug"
	"strings"
)

// DevVersion is what a binary that was not cut from a release says about
// itself, and the prefix of what it says when it also knows its commit.
//
// It is deliberately not parseable as a release tag. Any client comparing a
// cluster's version against the newest release must land on "cannot compare"
// for this value rather than on "current".
const DevVersion = "dev"

// release is stamped at link time. See the package comment for the one command
// that is allowed to set it. Never assign to it from Go: it is a build fact,
// and a build fact with a setter is a runtime value wearing a disguise.
var release string

// Release returns the release tag this binary was built from, or "" when it was
// not built from a release. The empty return is meaningful and callers should
// branch on it rather than passing it on as if it were a version.
func Release() string {
	return strings.TrimSpace(release)
}

// IsRelease reports whether this binary was cut from a release.
func IsRelease() bool {
	return Release() != ""
}

// Version returns what this binary states about itself: the release it was cut
// from, or `dev+<short commit>` when it was not cut from one. It never returns
// empty, and it never returns a release tag the binary was not built from.
//
// This is the single answer for the whole process: every surface a client can
// ask reads it, so no two of them can disagree.
//
// # Why the commit rides the STRING here, and only for a dev build
//
// A build from a checkout answering the bare word "dev" is honest and useless:
// a developer who rebuilt an hour ago and one who installed last week read the
// same word. The commit is the answer, and this is where it reaches every
// surface at once, because they all already render this one string.
//
// `+` is SemVer build metadata, and `dev+a1b2c3d4e5f6` is still unparseable as
// a release, so "cannot compare" remains the answer and nothing downstream has
// to learn a new shape.
//
// A RELEASE build is left alone. A release's version is what the whole
// upgrade comparison rests on -- it is compared, sorted, matched against an
// image tag and rendered in many places -- and appending build metadata to it
// puts the same fact in two places and hands every one of those callers a
// string with a part they must remember to ignore. A release build states its
// commit through Commit instead.
func Version() string {
	if r := Release(); r != "" {
		return r
	}
	if c := ShortCommit(); c != "" {
		return DevVersion + "+" + c
	}
	// No release and no commit: an unstamped build outside a VCS checkout.
	// The bare word is the honest answer, not a placeholder.
	return DevVersion
}

// IsDevVersion reports whether a version string is what an uncut build states
// about itself, in either of its two forms.
//
// Exported because "is this a dev build" is a question several surfaces ask and
// a `== "dev"` comparison is now WRONG for the common case -- a stamped local
// build answers `dev+<sha>`. A predicate is what keeps that from being
// rediscovered one caller at a time.
func IsDevVersion(version string) bool {
	v := strings.TrimSpace(version)
	return v == DevVersion || strings.HasPrefix(v, DevVersion+"+")
}

// commit is the git revision this binary was built from, stamped at link time
// by the same build that stamps release:
//
//	go build -ldflags "-X github.com/MemQL/Engine/core/buildinfo.commit=<sha>" .
//
// Why a release tag is not enough: manifests and binaries can legitimately
// differ by one release, so the release tag alone cannot tell an operator which
// SOURCE is executing. The commit can, and during an incident that is the
// difference between reading the right diff and the wrong one.
var commit string

// Commit returns the git revision this binary was built from, or "" when it
// cannot be established. The empty return is meaningful -- callers must render
// it as unknown rather than passing it on as if it were a revision.
//
// Two sources, in order, and NEITHER is a runtime input:
//
//  1. the link-time stamp above, which is what an image build sets. A Docker
//     build context carries no .git, so this is the ONLY source that works for
//     a released image -- which is precisely why the stamp exists.
//  2. the toolchain's own VCS stamping (debug.ReadBuildInfo's vcs.revision),
//     which covers `go build .` on a developer machine, where there is no
//     release to stamp and the question is still worth answering.
//
// Source 2 is not a hole in the contract the package comment states. That
// contract forbids a version a RUNNING PROCESS CAN BE TOLD -- an env var, a
// file on disk, a setter. debug.ReadBuildInfo reads a table the linker wrote
// into the binary; there is no way to change what it answers without producing
// a different binary, which is the same property the -X stamp has.
//
// A build from a dirty tree reports its revision with a "-dirty" suffix. The
// suffix is load-bearing: a revision that names a commit whose contents were
// not what was built is the same class of confident-and-wrong answer the
// release half of this package exists to prevent.
func Commit() string {
	if c := strings.TrimSpace(commit); c != "" {
		return c
	}
	return vcsCommit()
}

// vcsCommit reads the revision the Go toolchain stamped at build time. It
// returns "" when the binary was not built from a VCS checkout -- which is the
// normal case inside a container image build.
func vcsCommit() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	var revision string
	var modified bool
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			revision = strings.TrimSpace(s.Value)
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if revision == "" {
		return ""
	}
	if modified {
		return revision + "-dirty"
	}
	return revision
}

// ShortCommit returns Commit() abbreviated to the 12 hex characters git itself
// uses for an unambiguous short revision, preserving any "-dirty" suffix. It
// returns "" exactly when Commit() does.
func ShortCommit() string {
	c := Commit()
	if c == "" {
		return ""
	}
	dirty := strings.HasSuffix(c, "-dirty")
	sha := strings.TrimSuffix(c, "-dirty")
	if len(sha) > 12 {
		sha = sha[:12]
	}
	if dirty {
		return sha + "-dirty"
	}
	return sha
}

// LogAttrs returns the build identity as alternating slog key/value pairs, for
// the one line every node writes at boot.
//
// commit is OMITTED rather than logged empty when it cannot be established. A
// structured field carrying "" is worse than an absent one: a log query
// filtering on commit matches it, and an operator reading the line sees a field
// that looks answered.
func LogAttrs() []any {
	attrs := []any{"version", Version(), "release", IsRelease()}
	if c := ShortCommit(); c != "" {
		attrs = append(attrs, "commit", c)
	}
	return attrs
}
