package memql

// builtin_converter.go bridges the langparser's *ast.BuiltinDecl AST
// node to the memql package's *Function registry type.
//
//   * Annotation surface: @disabled, @sdk (a generator marker, no engine
//     effect), @description, @executor (REQUIRED), @alias (multi-valued),
//     @args(profile=..., stringKey=..., additionalProperties=...). Which
//     annotations a builtin takes is decided at parse time by the
//     annotation registry; this reads what they mean.
//   * Body fields populate BuiltinArgContract.Properties (name->type
//     map) and BuiltinArgContract.Required (slice of @required names).
//   * Profile is read from @args(profile=...) when present; otherwise
//     inferred (empty body => "none", non-empty => "object").
//   * additionalProperties defaults to false when not specified.
//   * stringKey is required for the stringOrObject / optionalString /
//     optionalStringOrObject profiles.

import (
	"fmt"
	"strings"

	"github.com/MemQL/Engine/component/language/annotations"
	languageParser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/core/logger"
)

// builtinDeclToFunction converts a langparser BuiltinDecl into the
// engine's Function registry type with Type=FunctionTypeBuiltin.
func builtinDeclToFunction(decl *languageParser.BuiltinDecl, origin string) (*Function, error) {
	if decl == nil {
		return nil, fmt.Errorf("builtin decl is nil")
	}
	if strings.TrimSpace(decl.Name) == "" {
		return nil, fmt.Errorf("%s: builtin name is required", origin)
	}

	var description, executor, argProfile, argStringKey string
	var aliases []string
	var argAdditionalProperties *bool
	enabled := true
	// @requiresCapability: read through the same helper
	// the function loader uses, so a builtin's requirement reaches
	// Function.RequiresCapability by exactly the path a mutation's does and
	// the load-time vocabulary check (validateRequiresCapabilitySlugs walks
	// the whole registry, builtins included) refuses a misspelled part on a
	// builtin the way it refuses one on a query.
	requiresCapability := capabilityAttributeValue(decl.Attributes)

	for _, attr := range decl.Attributes {
		switch attr.Name {
		// There is no @enabled arm: the parser refuses it from the
		// retirement ledger and names @disabled as what an author actually
		// wants.
		case "disabled":
			enabled = false
		case "sdk":
			// Generator marker (the SDK generator reads it from source). No
			// engine effect.
		case "description":
			val, ok := attr.Value.(string)
			if !ok {
				return nil, fmt.Errorf("%s: @description expects a string value", origin)
			}
			description = val
		case "executor":
			val, ok := attr.Value.(string)
			if !ok {
				return nil, fmt.Errorf("%s: @executor expects a string value", origin)
			}
			executor = val
		case "alias":
			val, ok := attr.Value.(string)
			if !ok {
				return nil, fmt.Errorf("%s: @alias expects a string value", origin)
			}
			aliases = append(aliases, val)
		case "args":
			if v, ok := attr.Args["profile"].(string); ok {
				argProfile = v
			}
			if v, ok := attr.Args["stringKey"].(string); ok {
				argStringKey = v
			}
			if v, ok := attr.Args["additionalProperties"]; ok {
				// Accept either a typed bool or its string form
				// ("true"/"false").
				switch b := v.(type) {
				case bool:
					argAdditionalProperties = &b
				case string:
					flag := b == "true"
					argAdditionalProperties = &flag
				}
			}
		}
	}

	if strings.TrimSpace(executor) == "" {
		return nil, fmt.Errorf("%s: @executor is required for builtin functions", origin)
	}

	// Determine profile -- inferred from fields when not declared.
	profile := BuiltinArgProfile(strings.TrimSpace(argProfile))
	if profile == "" {
		if len(decl.Fields) == 0 {
			profile = BuiltinArgProfileNone
		} else {
			profile = BuiltinArgProfileObject
		}
	}

	switch profile {
	case BuiltinArgProfileNone, BuiltinArgProfileObject, BuiltinArgProfileOptionalObject,
		BuiltinArgProfileStringOrObject, BuiltinArgProfileOptionalString, BuiltinArgProfileOptionalStringOrObject:
		// Valid.
	default:
		return nil, fmt.Errorf("%s: unsupported args profile %q", origin, profile)
	}

	contract := &BuiltinArgContract{
		Profile:   profile,
		StringKey: argStringKey,
	}

	if argAdditionalProperties != nil {
		contract.AdditionalProperties = argAdditionalProperties
	} else {
		// Default to false.
		f := false
		contract.AdditionalProperties = &f
	}

	if len(decl.Fields) > 0 {
		contract.Properties = make(map[string]string, len(decl.Fields))
		for _, field := range decl.Fields {
			// A builtin field's annotations meet the allow-list args fields
			// have: one dropped without a word would make a @description on
			// a builtin field vanish from the generated schema. One registry
			// check, on the BuiltinField receiver.
			if ref := annotations.CheckAll(annotations.BuiltinField, languageParser.AnnotationUses(field.Attributes)); ref != nil {
				return nil, fmt.Errorf("%s: builtin %q field %q: %w", origin, decl.Name, field.Name, ref)
			}
			// Diagnostic redaction is deliberately broader than credential
			// secrecy: a field redacted from logs stays usable in capability
			// discovery, while an explicit @secret input is never advertised.
			metadata := &FunctionArgsField{Name: field.Name, Type: field.Type, Optional: !field.Required, Redact: logger.ShouldRedact(field.Name)}
			for _, attr := range field.Attributes {
				switch attr.Name {
				case "secret":
					metadata.Secret = true
				case "description":
					metadata.Description, _ = attr.Value.(string)
				case "enum":
					// Both enum(...) and @enum(...) use the same attribute.
					for _, choice := range attributeValueList(attr.Value) {
						metadata.Enum = append(metadata.Enum, choice)
					}
				}
			}
			metadata.Description = languageParser.EffectiveDescription(field.DocComment, metadata.Description)
			contract.Fields = append(contract.Fields, metadata)
			contract.Properties[field.Name] = field.Type
			if field.Required {
				contract.Required = append(contract.Required, field.Name)
			}
		}
	}

	// stringKey is mandatory for the profiles that consume the string
	// branch of the union.
	switch profile {
	case BuiltinArgProfileStringOrObject, BuiltinArgProfileOptionalString, BuiltinArgProfileOptionalStringOrObject:
		if contract.StringKey == "" {
			return nil, fmt.Errorf("%s: args profile %q requires stringKey", origin, profile)
		}
	}

	return &Function{
		Name:           decl.Name,
		Description:    languageParser.EffectiveDescription(decl.DocComment, description),
		DocComment:     decl.DocComment,
		Type:           FunctionTypeBuiltin,
		FunctionKind:   FunctionTypeBuiltin,
		Executor:       executor,
		BuiltinAliases: aliases,
		BuiltinArgs:    contract,
		Origin:         origin,
		Enabled:        enabled,

		RequiresCapability: requiresCapability,
	}, nil
}
