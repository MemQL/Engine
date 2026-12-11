package memql

import (
	"strings"
	"testing"

	languageParser "github.com/MemQL/Engine/component/language/parser"
)

// An unknown actor member is a LOAD error on every function surface --
// otherwise it would be a runtime error on two and a silent nil on the
// other two.
func TestValidateActorMemberPaths(t *testing.T) {
	fd := func(kind languageParser.FunctionType, name string) *languageParser.FunctionDef {
		return &languageParser.FunctionDef{Name: name, Type: kind}
	}
	bad := `@actor
func (Query) items(_ any) {
  return concept==v1:catalog:item AND ownerUserId == actor.displayName, nil
}`
	err := validateActorMemberPaths(bad, fd(languageParser.FunctionTypeQuery, "items"))
	if err == nil {
		t.Fatal("unknown actor member must fail load")
	}
	if !strings.Contains(err.Error(), "displayName") || !strings.Contains(err.Error(), "valid:") {
		t.Errorf("error must name the member and the valid set: %v", err)
	}

	for _, kind := range []languageParser.FunctionType{
		languageParser.FunctionTypeMutation,
		languageParser.FunctionTypeLogic,
		languageParser.FunctionTypeAutomation,
	} {
		src := "@actor\nfunc (X) probe(_ any) {\n  v := actor.id\n  return v, nil\n}"
		if err := validateActorMemberPaths(src, fd(kind, "probe")); err == nil {
			t.Errorf("%v: unknown member must fail load (the silent-nil surfaces too)", kind)
		}
	}

	for name, ok := range map[string]string{
		"canonical": "actor.userId",
		"alias":     "actor.isOwner",
		"now":       "actor.now",
		"email":     "actor.primaryEmail",
	} {
		src := "@actor\nfunc (Query) probe(_ any) {\n  v := " + ok + "\n  return v, nil\n}"
		if err := validateActorMemberPaths(src, fd(languageParser.FunctionTypeQuery, "probe")); err != nil {
			t.Errorf("%s (%s) must load: %v", name, ok, err)
		}
	}

	// The corpus non-targets never flag.
	prose := "func (Query) probe(_ any) {\n  // governance compares actor.rank to target.rank\n  return concept==v1:catalog:item, nil\n}"
	if err := validateActorMemberPaths(prose, fd(languageParser.FunctionTypeQuery, "probe")); err != nil {
		t.Errorf("comment prose must not flag: %v", err)
	}
	stamp := "func (Logic) onThing(_ any) {\n  who := event.actor.id\n  return who, nil\n}"
	if err := validateActorMemberPaths(stamp, fd(languageParser.FunctionTypeLogic, "onThing")); err != nil {
		t.Errorf("event.actor.id is the event stamp, not the auth envelope: %v", err)
	}
}
