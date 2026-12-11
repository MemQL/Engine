package memql

import (
	"fmt"

	"github.com/MemQL/Engine/component/auth"
	languageParser "github.com/MemQL/Engine/component/language/parser"
)

// validateActorMemberPaths rejects an unknown actor-envelope member at
// LOAD time. Without this gate, `actor.displayName` would be
// memqllint-green and fail only when the construct ran -- and on the
// logic/spec surfaces it would not even fail: the unknown key would
// resolve to silent nil, a wrong answer with no error.
//
// The accepted set is the canonical envelope (auth.ActorEnvelopeFields),
// which is UNIFORM across all four runtime surfaces, so a member valid
// at load is valid wherever the construct runs. The runtime errors stay
// as the backstop.
func validateActorMemberPaths(rawSource string, funcDef *languageParser.FunctionDef) error {
	if funcDef == nil {
		return nil
	}
	switch funcDef.Type {
	case languageParser.FunctionTypeQuery, languageParser.FunctionTypeMutation,
		languageParser.FunctionTypeLogic, languageParser.FunctionTypeAutomation:
	default:
		return nil
	}
	for _, ref := range languageParser.ActorMemberRefs(rawSource) {
		if _, ok := auth.ActorEnvelopeCanonicalName(ref.Name); !ok {
			return fmt.Errorf(
				"%s %q reads unknown actor member `actor.%s`; the auth envelope is a closed set -- valid: %s",
				funcDef.Type, funcDef.Name, ref.Name, auth.ActorEnvelopeValidNames(),
			)
		}
	}
	return nil
}
