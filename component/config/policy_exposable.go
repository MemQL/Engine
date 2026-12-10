// Package config holds the allow-list of configured-at-startup values a DSL
// policy may read through `config.<key>`. The allow-list declares which
// ConfigSnapshot fields are visible from a policy body, and how: the raw value
// for a non-sensitive field, a presence bool for a sensitive one.
//
// Adding a key here is a deliberate act: every entry expands what product
// logic the operational config surface can shape, and the wider the surface
// the harder it is to reason about decisions after the fact. Prefer the
// smallest set that unlocks the consumer.
package config

import (
	"fmt"
	"sort"
	"strings"

	busv1 "github.com/MemQL/Engine/component/bus/gen"
)

// PolicyConfigField describes one exposed configuration entry.
type PolicyConfigField struct {
	// Key -- the name under `config.` (e.g. "authEnabled"). Camel-case;
	// matches the policy authoring convention.
	Key string
	// FieldName -- the matching field on busv1.ConfigSnapshot (e.g.
	// "AuthEnabled").
	FieldName string
	// Sensitive -- when true, a policy sees only a boolean saying whether the
	// field is set; the raw value is never reachable from a policy body. For
	// secrets, keys and signing material.
	Sensitive bool
	// Description -- operator-facing one-liner.
	Description string
}

// PolicyExposableConfig is the canonical allow-list. Treat additions as
// design changes.
var PolicyExposableConfig = []PolicyConfigField{
	{
		Key:         "authEnabled",
		FieldName:   "AuthEnabled",
		Sensitive:   false,
		Description: "True when the instance enforces sign-in.",
	},
}

// UnknownKey reports whether `config.<key>` names no entry of the
// allow-list, with the sentence a load-time refusal of the read prints:
// what the keys are and where one is added. A key is matched exactly as
// the allow-list spells it -- the config envelope is keyed by it, so
// another casing reads absent too (FieldByKey's case-insensitive match
// answers a different question).
func UnknownKey(key string) (string, bool) {
	keys := make([]string, 0, len(PolicyExposableConfig))
	for _, f := range PolicyExposableConfig {
		if f.Key == key {
			return "", false
		}
		keys = append(keys, f.Key)
	}
	sort.Strings(keys)
	return fmt.Sprintf("`config.%s` names no key of the config allow-list (%s), so it reads absent at run time: "+
		"read one of those, or add the key to component/config's PolicyExposableConfig", key, strings.Join(keys, ", ")), true
}

// FieldByKey returns the allow-list entry for the named key, or
// (zero, false) if unknown. Lookup is case-insensitive against the
// canonical key.
func FieldByKey(key string) (PolicyConfigField, bool) {
	target := strings.ToLower(strings.TrimSpace(key))
	for _, f := range PolicyExposableConfig {
		if strings.ToLower(f.Key) == target {
			return f, true
		}
	}
	return PolicyConfigField{}, false
}

// BuildPolicyConfigCtx returns the map that backs `config.` inside a policy
// body. Sensitive fields expose a bool (presence); non-sensitive fields expose
// their raw value. Fields that are empty on the snapshot still appear as keys
// -- sensitive entries resolve to false, non-sensitive entries to the empty
// value -- so every allow-listed key always exists in the policy context.
func BuildPolicyConfigCtx(snapshot *busv1.ConfigSnapshot) map[string]any {
	out := make(map[string]any, len(PolicyExposableConfig))
	if snapshot == nil {
		for _, f := range PolicyExposableConfig {
			if f.Sensitive {
				out[f.Key] = false
			} else {
				out[f.Key] = ""
			}
		}
		return out
	}
	for _, f := range PolicyExposableConfig {
		if f.Sensitive {
			out[f.Key] = readSensitivePresence(snapshot, f.FieldName)
			continue
		}
		out[f.Key] = readConfigField(snapshot, f.FieldName)
	}
	return out
}

// readSensitivePresence is the reader for Sensitive allow-list entries. It
// returns whether the field is configured -- never the value.
//
// It is a separate function returning bool so that "a sensitive field's raw
// value never reaches the policy context" is a property of the type signature,
// not of a runtime type switch: a sensitive field read through
// readConfigField's `any` return would carry its raw value into that return,
// and static analysis then reports it as flowing into every downstream logging
// call. There is no Sensitive entry yet; the first one gets a case here and
// none in readConfigField. An unknown name returns false.
func readSensitivePresence(snapshot *busv1.ConfigSnapshot, name string) bool {
	if snapshot == nil {
		return false
	}
	switch name {
	// Add a case here whenever PolicyExposableConfig gains a Sensitive entry.
	}
	return false
}

// readConfigField is the per-field reader. Keeping it as a switch (rather
// than reflection) keeps the allow-list explicit at the call site -- a typo in
// FieldName is caught here, not at runtime. Extend the switch each time
// PolicyExposableConfig gains a non-sensitive entry; a Sensitive entry is read
// through readSensitivePresence instead.
func readConfigField(snapshot *busv1.ConfigSnapshot, name string) any {
	if snapshot == nil {
		return nil
	}
	switch name {
	case "AuthEnabled":
		return snapshot.AuthEnabled
	}
	return nil
}
