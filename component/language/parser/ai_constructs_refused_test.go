package parser

import (
	"strings"
	"testing"
)

// TestTheAIConstructsAreRefused pins the engine's extraction: tool, prompt,
// provider, policy and rule declared AI behaviour, and the engine has none. A
// file that declares one is refused at parse, naming the keyword, and none of
// the five is offered as a construct keyword.
func TestTheAIConstructsAreRefused(t *testing.T) {
	for kw, src := range map[string]string{
		"tool":     "tool probe {\n  x string\n}\n",
		"prompt":   "prompt probe {\n  x string\n}\n",
		"provider": "provider probe {\n  params {\n    contextWindow 1\n  }\n}\n",
		"policy":   "policy probe {\n}\n",
		"rule":     "rule probe {\n}\n",
	} {
		t.Run(kw, func(t *testing.T) {
			_, err := ParseFile(src)
			if err == nil {
				t.Fatalf("a %s declaration parsed; the engine has no %s construct", kw, kw)
			}
			if !strings.Contains(err.Error(), kw+" is not a construct keyword") {
				t.Errorf("the refusal does not say %s is not a construct keyword: %v", kw, err)
			}
		})
	}
	offered := strings.Join(TopLevelDeclKeywords, " ") + " " + strings.Join(declarationKeywordNames, " ")
	for _, kw := range []string{"tool", "prompt", "provider", "policy", "rule"} {
		for _, w := range strings.Fields(offered) {
			if w == kw {
				t.Errorf("%s is still offered as a construct keyword", kw)
			}
		}
	}
}
