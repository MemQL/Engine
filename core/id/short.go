package id

import "github.com/google/uuid"

// NewShortId returns a fresh opaque short identifier: the {shortId} segment of
// an instance row's canonical node id ({partition}:{concept}:{shortId}), or a
// correlation id for a message in flight. Catalog rows keyed by a stable name
// use Slugify(name) instead.
//
// Every caller that needs a fresh opaque id goes through this function, so the
// format (today a 36-character UUIDv4 string) can change in one place.
func NewShortId() string {
	return uuid.NewString()
}
