package memql

import (
	"strings"
	"testing"
)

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
