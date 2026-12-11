package memql

import (
	"strings"
	"testing"
)

// AN EMPTY CALL IS AN EMPTY OBJECT WHEN THE BUILTIN REQUIRES NOTHING. A client
// calls `builtin effectiveCapabilitiesForActor()` through the parser, which
// never asks for an argument; an automation step renders the same call
// without the keyword, which lands here. Were the object profile to refuse
// it, a scheduled step calling an object builtin whose every field is
// optional would fail each time it fired ("requires a JSON object argument"),
// while its declaration says the arguments may be omitted.
func TestAnObjectBuiltinThatRequiresNothingTakesAnEmptyCall(t *testing.T) {
	e := newParserTestEngine(t)
	for _, q := range []string{
		`effectiveCapabilitiesForActor()`, // @args(profile="object"), empty body
		`databaseStats()`,
		`effectiveCapabilitiesForActor( )`,
	} {
		expr, matched, err := e.tryParseMetaCommand(q)
		if !matched || err != nil || expr == nil {
			t.Errorf("%s: matched=%v err=%v, want an accepted call", q, matched, err)
			continue
		}
		if len(expr.Args) != 0 {
			t.Errorf("%s: args = %v, want none", q, expr.Args)
		}
	}
}

// The contract, not a registry entry: optional fields only, called empty and
// called with one of them.
func TestTheObjectProfileWithOnlyOptionalFields(t *testing.T) {
	contract := &BuiltinArgContract{
		Profile:    BuiltinArgProfileObject,
		Properties: map[string]string{"batchId": "string"},
	}
	args, err := parseMetaCommandArgs("probeSendDue", "", contract)
	if err != nil || len(args) != 0 {
		t.Fatalf("empty call: args=%v err=%v, want accepted with no args", args, err)
	}
	args, err = parseMetaCommandArgs("probeSendDue", `batchId: "batch-1"`, contract)
	if err != nil || args["batchId"] != "batch-1" {
		t.Fatalf("named call: args=%v err=%v", args, err)
	}
}

// THE CONTROL: a builtin that REQUIRES a field still refuses an empty call
// with the profile's own sentence.
func TestAnObjectBuiltinThatRequiresAFieldStillRefusesAnEmptyCall(t *testing.T) {
	contract := &BuiltinArgContract{
		Profile:    BuiltinArgProfileObject,
		Properties: map[string]string{"arrivalId": "string"},
		Required:   []string{"arrivalId"},
	}
	_, err := parseMetaCommandArgs("probeRecordArrival", "", contract)
	if err == nil || !strings.Contains(err.Error(), "requires a JSON object argument") {
		t.Fatalf("err = %v, want the profile's refusal", err)
	}
}
