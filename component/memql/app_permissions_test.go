package memql

import (
	"testing"

	"github.com/MemQL/Engine/component/auth"
)

// deskAsks is a construct of the desk that asks for a right.
func deskAsks(name, verb, resource string) string {
	return "/// Works at the desk.\n@executor(\"integration.desk.run\")\n" +
		"@requiresCapability(\"" + verb + "\", \"" + resource + "\")\nbuiltin " + name + " { }\n"
}

// deskGives is a seed row that gives the owner's role a right to execute.
func deskGives(name, resource string) string {
	return "@description(\"owner: the desk.\")\nseed capability " + name +
		" { roleSlug: \"owner\"  verb: \"execute\"  resourceType: \"" + resource + "\"  predefined: true }\n"
}

const deskSeeds = "use rbac.concepts.{ capability }\n\n"

// deskOpens declares the desk's one permission, for the length of the test.
func deskOpens(t *testing.T, resources ...string) {
	t.Helper()
	send := auth.Permission{ID: "send", Says: "Send from the desk", For: auth.ForTeam, Money: auth.NotMoney}
	for _, resource := range resources {
		send.Opens = append(send.Opens, auth.VerbResource{Verb: auth.VerbExecute, Resource: resource})
	}
	t.Cleanup(func() { auth.UnregisterPermissions("desk") })
	auth.RegisterPermissions("desk", auth.Core, send)
}

// permissionsChecked loads the tree as a start does, and checks it.
func permissionsChecked(t *testing.T) string {
	t.Helper()
	e, err, _ := startOverTree(t)
	if err != nil {
		t.Fatalf("the tree does not load: %v", err)
	}
	if err = e.CheckAppPermissions(); err != nil {
		return err.Error()
	}
	return ""
}

func TestCheckAppPermissions(t *testing.T) {
	const send, retire = "app:desk/send", "app:desk/retire"
	for _, tc := range []struct {
		name            string
		builtins, seeds string
		opens           []string
		says            string
	}{
		{name: "the engine alone"},
		{
			name:     "a construct asks, and nothing opens it",
			builtins: deskAsks("deskSend", "execute", send), seeds: deskGives("desk-send", send),
			says: "execute app:desk/send is asked for (deskSend), and no permission opens it",
		},
		{
			name:     "two constructs ask for one right",
			builtins: deskAsks("deskSend", "execute", send) + deskAsks("deskPost", "execute", send), seeds: deskGives("desk-send", send),
			says: "execute app:desk/send is asked for (deskPost, deskSend), and no permission opens it",
		},
		{
			name:  "a seed row alone names it",
			seeds: deskGives("desk-retire", retire),
			says:  "execute app:desk/retire is given to a role, and no permission opens it",
		},
		{
			name:     "a permission opens what nothing asks for, and every problem is told",
			builtins: deskAsks("deskSend", "execute", send), seeds: deskGives("desk-send", send) + deskGives("desk-retire", retire),
			opens: []string{"app:desk/sned"},
			says: "desk: permission send opens execute app:desk/sned, which nothing asks for\n" +
				"execute app:desk/retire is given to a role, and no permission opens it\n" +
				"execute app:desk/send is asked for (deskSend), and no permission opens it",
		},
		{
			name:     "everything matches, and a right of no app needs no permission",
			builtins: deskAsks("deskSend", "execute", send) + deskAsks("deskLook", "read", "data"),
			seeds:    deskGives("desk-send", send) + deskGives("desk-retire", retire) + deskGives("desk-paper", "paper"),
			opens:    []string{send, retire},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.builtins != "" || tc.seeds != "" {
				registerPack(t, "desk", map[string]string{"builtins.memql": tc.builtins, "seeds.memql": deskSeeds + tc.seeds})
			}
			if tc.opens != nil {
				deskOpens(t, tc.opens...)
			}
			if got := permissionsChecked(t); got != tc.says {
				t.Errorf("got:\n%s\nwant:\n%s", got, tc.says)
			}
		})
	}
}

// A mounted folder brings no Go, so nothing could declare a permission for what
// it asks. It stops no start, and it is no reason for a permission either.
func TestCheckAppPermissionsLeavesAMountedFolderOut(t *testing.T) {
	mountBundle(t, "desk", map[string]string{
		"builtins.memql": deskAsks("deskSend", "execute", "app:desk/send"),
		"seeds.memql":    deskSeeds + deskGives("desk-send", "app:desk/send") + deskGives("desk-retire", "app:desk/retire"),
	})
	if got := permissionsChecked(t); got != "" {
		t.Errorf("a mounted folder stops the start: %s", got)
	}
	deskOpens(t, "app:desk/send")
	const want = "desk: permission send opens execute app:desk/send, which nothing asks for"
	if got := permissionsChecked(t); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}
