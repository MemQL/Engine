package license

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTheLicenseIsFetchedFromTheLicensor(t *testing.T) {
	const id = "instance-of-this-test-0001"
	var asked, said []string
	answer := func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "a license\n") }
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Method+" "+r.URL.Path)
		said = append(said, r.Header.Get(NumberHeader))
		answer(w, r)
	}))
	defer server.Close()
	has := int64(0)
	fetch := func(of string) (string, error) {
		return Fetch(context.Background(), server.Client().Transport, Settings{URL: of, Instance: id}, has)
	}

	text, err := fetch(server.URL + "/")
	if err != nil || text != "a license\n" {
		t.Fatalf("%q, %v", text, err)
	}
	if len(asked) != 1 || asked[0] != "GET /licenses/v1/"+id {
		t.Fatalf("it asked %v", asked)
	}
	has = 1799000000123
	if _, err = fetch(server.URL); err != nil || said[0] != "" || said[1] != "1799000000123" {
		t.Errorf("without a license and with one it said %q, %v", said, err)
	}

	answer = func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("x", 4*MaxText))
	}
	if text, err = fetch(server.URL); err != nil || len(text) != MaxText+1 {
		t.Errorf("of a text that is too long it read %d, %v", len(text), err)
	}

	for what, status := range map[string]int{"not there": 404, "elsewhere": 302, "broken": 500, "empty": 204} {
		asked = nil
		answer = func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", server.URL+"/elsewhere")
			w.WriteHeader(status)
		}
		if text, err = fetch(server.URL); text != "" || !errors.Is(err, ErrRefused) || strings.Contains(err.Error(), id) {
			t.Errorf("%s: %q, %v", what, text, err)
		}
		if len(asked) != 1 {
			t.Errorf("%s: it went on to %v", what, asked)
		}
	}

	closed := httptest.NewTLSServer(nil)
	closed.Close()
	if _, err = fetch(closed.URL); err == nil || errors.Is(err, ErrRefused) || strings.Contains(err.Error(), id) {
		t.Errorf("nobody there: %v", err)
	}
	if _, err = fetch(strings.Replace(server.URL, "https", "http", 1)); err == nil || strings.Contains(err.Error(), id) {
		t.Errorf("without https: %v", err)
	}
}

func TestEachInstanceAsksAtAMinuteOfItsOwn(t *testing.T) {
	minutes := map[int]bool{}
	for _, id := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		s := Settings{Instance: id}
		if s.Minute() != s.Minute() || s.Minute() < 0 || s.Minute() > 59 {
			t.Fatalf("the minute of %s is %d", id, s.Minute())
		}
		minutes[s.Minute()] = true
	}
	if len(minutes) < 4 {
		t.Errorf("eight instances ask at %v", minutes)
	}
	s := Settings{Instance: "a"}
	hour := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	mine := time.Duration(s.Minute()) * time.Minute
	for at, want := range map[time.Time]time.Duration{
		hour.Add(mine):               time.Hour,
		hour.Add(mine - time.Second): time.Second,
		hour.Add(mine + time.Second): time.Hour - time.Second,
	} {
		if got := s.UntilNext(at); got != want {
			t.Errorf("at %s it waits %s, not %s", at, got, want)
		}
	}
}
