package memql

import (
	"testing"

	memoryNodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// platform_secret_annotation_test.go pins the reach of the @secret
// annotation, which belongs on the fields that actually hold credential
// material.
//
// ANNOTATED -- the fields that hold credential material at top level:
//   - v1:platform:globalSecret.encryptedValue     (NaCl secretbox ciphertext)
//   - v1:platform:partitionSecret.encryptedValue  (same, partition-scoped)
//
// DELIBERATELY NOT ANNOTATED, with the reason:
//   - globalSecret.fingerprint / partitionSecret.fingerprint -- last 4 chars,
//     and the schema says "For UI display only; lets operators tell rotated
//     secrets apart". It exists to be shown. Redacting it would remove the
//     only thing the field is for.
//   - the v1:identity:identity credential family (keyHash for api_key,
//     worker_token, node_token, badge; the oauth variant) -- every member is
//     a SHA-256 digest whose schema states "Plaintext never stored", AND they
//     are nested under `credentials`, which SecretFields() structurally
//     cannot see (see TestSecretFieldsIsTopLevelOnly below).
//
// SCOPE, restated here because this file is where someone adding an
// annotation will land: @secret is NOT blanket protection. It redacts a
// rejected value in the function-args validator, and it matches by ARGUMENT
// NAME rather than write target, so a mutation writing
// `encryptedValue: args.blob` leaves `blob` unredacted. Concept.SecretFields'
// doc comment carries the authoritative surface list.

func hasField(list []string, name string) bool {
	for _, f := range list {
		if f == name {
			return true
		}
	}
	return false
}

// SecretFields() reads TOP-LEVEL properties only. Anyone annotating a nested
// field would otherwise get silence rather than an error, so the limitation is
// pinned rather than merely documented.
//
// v1:identity:identity is the live case: its whole credential family sits
// under the `credentials` object, so even if a nested member were annotated
// SecretFields could not report it.
func TestSecretFieldsIsTopLevelOnly(t *testing.T) {
	nested, err := memoryNodes.ParseConceptMemQL([]byte(`
concept wrapper {
  label       enum("a")!
  credentials object!  @variant(discriminator="label") {
    a {
      apiKey  string!  @secret
    }
  }
}
`), "v1/identity/wrapper")
	if err != nil {
		t.Fatalf("parse nested concept: %v", err)
	}
	if got := nested.SecretFields(); hasField(got, "apiKey") {
		t.Fatalf("SecretFields reported the NESTED apiKey (%v).\n\n"+
			"If nested support is deliberate, this test and the "+
			"'top-level only' caveat in Concept.SecretFields and in "+
			"platform_secret_annotation_test.go all need "+
			"updating together -- do not let it silently half-work.", got)
	}
}
