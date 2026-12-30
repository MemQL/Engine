package http

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/identity"
)

func TestOwnershipNoAnonymousChanges(t *testing.T) {
	s := &Server{FirstOwner: &FirstOwner{Origin: "https://os.example.test", Ownership: &Ownership{}}}
	for _, origin := range []string{"https://other.example.test", s.FirstOwner.Origin} {
		r := httptest.NewRequest("POST", "https://identity.example.test/auth/ownership", strings.NewReader(`{"action":"claim"}`))
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.ownershipRequest(w, r)
		if w.Code < 400 || w.Code >= 500 {
			t.Fatal(w.Code)
		}
	}
}

// Where places decide the setting only proposes whom to hand the instance to, so whoever sets
// it up may have that address.
func TestTheProposedAddressMaySetTheInstanceUp(t *testing.T) {
	a, _, _, letters, post := setupPair(t)
	a.FirstOwner.Ownership = &Ownership{Client: "reader@example.test"}
	input := map[string]string{"first": "A", "last": "Reader", "email": "reader@example.test"}
	if got := post(a, firstPath+"send", input, sessionFor(t, a, post)); got.Code != 200 || len(letters) != 1 {
		t.Fatalf("the installer was refused with %d", got.Code)
	}
}

func TestManagedOwnershipRejectsSameEmailBeforeAttestation(t *testing.T) {
	authtest.RolesDecide(t)
	a, b, _, letters, post := setupPair(t)
	a.FirstOwner.Ownership = &Ownership{Client: "Reader@example.test"}
	cookie := sessionFor(t, b, post)
	input := map[string]string{"first": "A", "last": "Reader", "email": "reader@example.test"}
	if got := post(a, firstPath+"send", input, cookie); got.Code != 400 || len(letters) != 0 {
		t.Fatalf("expected setup to refuse a duplicate owner address before sending, got %d", got.Code)
	}
}

// Where places decide an instance is handed on without the setup of a first owner, and with that
// setup nothing else opens. Where roles decide neither is there.
func TestHandingOnNeedsNoFirstOwnerSetup(t *testing.T) {
	asks := func(path, origin, body string) int {
		s := &Server{Cfg: identity.Config{BaseURL: "https://identity.example.test"}, HandOver: &Ownership{}}
		mux := http.NewServeMux()
		s.mountFirstOwner(mux, func(next http.HandlerFunc) http.HandlerFunc { return next })
		r := httptest.NewRequest("POST", "https://identity.example.test"+path, strings.NewReader(body))
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code
	}
	const shell, read = "https://os.example.test", `{"action":"read"}`
	for _, places := range []bool{true, false} {
		t.Cleanup(auth.SetPlacesDecide(places))
		for _, op := range []string{"status", "exchange", "send", "verify", "resume"} {
			if got := asks(firstPath+op, shell, `{}`); got != 404 {
				t.Errorf("places %v: the setup of a first owner answers %s with %d", places, op, got)
			}
		}
		if !places {
			if got := asks("/auth/ownership", shell, read); got != 404 {
				t.Errorf("where roles decide handing on answers %d", got)
			}
			continue
		}
		if got := asks("/auth/ownership", shell, read); got != 401 {
			t.Errorf("whoever is not signed in gets %d", got)
		}
		if got := asks("/auth/ownership", "https://other.example.test", read); got != 403 {
			t.Errorf("another page gets %d", got)
		}
		for _, action := range []string{"settings", "home", "snooze", "disable", "enable", "defer", "claim"} {
			if got := asks("/auth/ownership", shell, `{"action":"`+action+`"}`); got != 403 {
				t.Errorf("%s answers %d", action, got)
			}
		}
	}
}

// Whoever hands an instance on is signed in as themselves. A badge and the token of a program are
// told so, whatever they ask for, and nothing is read for them.
func TestHandingOnTakesASessionOfOnesOwn(t *testing.T) {
	defer auth.SetPlacesDecide(true)()
	const shell = "https://os.example.test"
	rows := &passkeyStubEngine{}
	s := newPasskeyTestServer(t, rows)
	s.FirstOwner = &FirstOwner{Origin: shell, Ownership: &Ownership{}}
	for _, action := range []string{"read", "invite", "cancel", "settings", "home", "claim"} {
		for _, other := range otherClassTokens(t, s.Issuer, passkeyTestUserId, passkeyTestSession) {
			r := httptest.NewRequest("POST", passkeyTestBaseURL+"/auth/ownership", strings.NewReader(`{"action":"`+action+`"}`))
			r.Header.Set("Authorization", "Bearer "+other.token)
			r.Header.Set("Origin", shell)
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			s.ownershipRequest(w, r)
			var answer codedErrorResponse
			_ = json.Unmarshal(w.Body.Bytes(), &answer)
			if w.Code != 403 || answer.ErrorCode != auth.PersonSessionRequired || len(rows.queries) != 0 {
				t.Errorf("%s with %s: %d %s", action, other.name, w.Code, w.Body)
			}
		}
	}
}
