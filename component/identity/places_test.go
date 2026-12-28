package identity

import (
	"context"
	"testing"

	"google.golang.org/protobuf/types/known/structpb"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
)

func personOf(t *testing.T, row map[string]any) *UserRow {
	t.Helper()
	payload, err := structpb.NewStruct(row)
	if err != nil {
		t.Fatal(err)
	}
	return userRowFromNode(&memqlv1.MemoryNode{Id: "v1:identity:user:u1", Payload: payload})
}

func TestAPersonIsReadWithTheirStanding(t *testing.T) {
	for _, c := range []struct {
		row     map[string]any
		off, on auth.Role
	}{
		{map[string]any{"active": true, "role": "owner", "place": "member"}, auth.RoleOwner, auth.RoleOwner},
		{map[string]any{"active": true, "role": "viewer", "place": "manager"}, "viewer", auth.RoleManager},
		{map[string]any{"active": true, "role": "admin"}, auth.RoleAdmin, auth.RoleMember},
		{map[string]any{"active": false, "role": "admin"}, auth.RoleAdmin, ""},
	} {
		for _, places := range []bool{false, true} {
			undo := auth.SetPlacesDecide(places)
			person, want := personOf(t, c.row), c.off
			undo()
			if places {
				want = c.on
			}
			if person.Stands != want || person.Role != c.row["role"] {
				t.Errorf("places decide %t, %v: %q with the role %q, want %q", places, c.row, person.Stands, person.Role, want)
			}
		}
	}
}

// Whoever was made a manager since a link let them in is let in by it no more.
func TestALinkAddsNoPasskeyToAManager(t *testing.T) {
	store := &Store{Engine: &bindingEngine{}}
	for _, c := range []struct {
		place   string
		on, off bool
	}{{"member", true, true}, {"manager", false, true}} {
		row := map[string]any{"active": true, "role": "viewer", "place": c.place, "letInBy": "an-invitation"}
		for _, places := range []bool{false, true} {
			undo := auth.SetPlacesDecide(places)
			awaits, err := store.AwaitsFirstPasskey(context.Background(), personOf(t, row), "an-invitation")
			undo()
			want := c.off
			if places {
				want = c.on
			}
			if err != nil || awaits != want {
				t.Errorf("places decide %t, a %s: %t, %v; want %t", places, c.place, awaits, err, want)
			}
		}
	}
}
