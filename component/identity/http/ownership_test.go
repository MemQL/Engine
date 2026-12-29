package http

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth/authtest"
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
