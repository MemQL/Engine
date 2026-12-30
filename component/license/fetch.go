package license

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// fetchLimit is how long the licensor has for an answer.
const fetchLimit = 10 * time.Second

// NumberHeader has the number of the license that the instance goes by, if it has one. So a licensor
// that was restored from a backup sees that an instance has a higher one than it knows.
const NumberHeader = "Memql-License-Number"

// ErrRefused is an answer of the licensor without a license.
var ErrRefused = errors.New("the licensor answered without a license")

// Fetch gets the text at the licensor. It is not read here (Read). It follows no redirect. No
// error holds the address, which has the id of the instance in it. A nil transport is the usual one.
// has is the number of the license that the instance goes by now, or 0.
func Fetch(ctx context.Context, transport http.RoundTripper, s Settings, has int64) (string, error) {
	ctx, done := context.WithTimeout(ctx, fetchLimit)
	defer done()
	address := s.Address()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil || request.URL.Scheme != "https" {
		return "", errors.New("the licensor's address is none with https")
	}
	if has > 0 {
		request.Header.Set(NumberHeader, strconv.FormatInt(has, 10))
	}
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		var inner *url.Error
		if errors.As(err, &inner) {
			err = inner.Err
		}
		return "", fmt.Errorf("the licensor did not answer: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%w: status %d", ErrRefused, response.StatusCode)
	}
	text, err := io.ReadAll(io.LimitReader(response.Body, MaxText+1)) // one more, so that Read refuses it
	if err != nil {
		return "", fmt.Errorf("the licensor did not answer in full: %w", err)
	}
	return string(text), nil
}

// Minute is the minute of the hour at which this instance asks: its own, so that not all ask
// the licensor at once.
func (s Settings) Minute() int {
	sum := sha256.Sum256([]byte(s.Instance))
	return int(binary.BigEndian.Uint32(sum[:4]) % 60)
}

// UntilNext is how long it is until then.
func (s Settings) UntilNext(at time.Time) time.Duration {
	next := at.Truncate(time.Hour).Add(time.Duration(s.Minute()) * time.Minute)
	if !next.After(at) {
		next = next.Add(time.Hour)
	}
	return next.Sub(at)
}
