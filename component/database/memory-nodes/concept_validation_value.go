package memoryNodes

import (
	"cmp"
	"errors"
	"fmt"

	"github.com/santhosh-tekuri/jsonschema/v5"
)

// WithoutTheValue is a refusal of Create without what the row holds, for a writer who is not
// shown the row: the field that does not fit and the rule that it does not meet. A message of
// the schema can quote the value, say how long it is or name a key within it. Any other error
// stays as it is.
func WithoutTheValue(err error) error {
	var invalid *jsonschema.ValidationError
	if !errors.As(err, &invalid) {
		return err
	}
	for len(invalid.Causes) > 0 {
		invalid = invalid.Causes[0]
	}
	field := "the row"
	if at := parseJSONPointer(invalid.InstanceLocation); len(at) > 0 {
		field = at[0]
	}
	return fmt.Errorf("concept payload validation failed: %s does not fit its kind (%s)", field, cmp.Or(keywordFromLocation(invalid.KeywordLocation), "schema"))
}
