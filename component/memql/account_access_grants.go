package memql

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/MemQL/Engine/component/auth"
)

// account_access_grants.go -- what the groups of an account give and take, in the
// account's roster (account_access.go).
//
// A person gets what their groups are granted, and loses what those are denied. So
// whoever may put somebody into a group of this account, or take them out, is told both.
// A client's manager may read no grant (dsl/rbac), and is told names alone: neither the
// resource nor the verb as it is stored, nor any grant whose subject is not one of the
// account's own groups.

// accessNames is how many names a group's list holds. The rest are counted.
const accessNames = 20

// groupAccess is what one group's grants allow and deny, by name.
type groupAccess struct{ gives, denies []string }

// groupsAccess is that for every group that has an active grant, by its bare id.
func (s *accountAccessState) groupsAccess() map[string]groupAccess {
	found := map[string]groupAccess{}
	for _, row := range s.grants {
		p := accountRowPayload(row)
		if p["subjectKind"] != auth.SubjectKindGroup || !boolFromAny(p["active"]) {
			continue
		}
		group := BareShortId(stringFromAny(p["subjectId"]))
		name, access := accessName(stringFromAny(p["verb"]), stringFromAny(p["resourceType"])), found[group]
		switch p["effect"] {
		case auth.GrantAllow:
			access.gives = append(access.gives, name)
		case auth.GrantDeny:
			access.denies = append(access.denies, name)
		}
		found[group] = access
	}
	return found
}

// shownNames are the names in order, each once, and how many more there are.
func shownNames(names []string) (shown []string, more int) {
	names = slices.Compact(slices.Sorted(slices.Values(names)))
	if len(names) > accessNames {
		return names[:accessNames], len(names) - accessNames
	}
	return append([]string{}, names...), 0
}

var (
	accessVerbs     = map[string]string{auth.VerbRead: "see", auth.VerbCreate: "add", auth.VerbUpdate: "change", auth.VerbDelete: "remove", auth.VerbExecute: "run"}
	accessResources = map[string]string{
		auth.ResourcePrincipal: "people", auth.ResourceGroup: "groups", auth.ResourceRole: "roles", auth.ResourceData: "records",
		auth.ResourceConstruct: "definitions", auth.ResourceDeployment: "deployments", auth.ResourceAdmission: "invitations",
	}
)

// accessName is what a person calls the right to do verb on a resource: "Deployables" for
// opening that app, "People: manage" for a part of one, "Add people" for the rest. An app
// and a part of it name the verb only when it is not the usual one. The text of a resource
// is whatever was granted, so nothing of it but letters and digits is shown.
func accessName(verb, resource string) string {
	app, isApp := strings.CutPrefix(resource, "app:")
	if !isApp {
		what, known := accessResources[resource]
		if !known {
			what = accessWords(resource)
		}
		if what == "" {
			return accessTitle("")
		}
		return accessTitle(accessVerbs[verb] + " " + what)
	}
	app, part, isPart := strings.Cut(app, "/")
	name, usual := accessWords(app), auth.VerbRead
	if isPart {
		name, usual = name+": "+accessWords(part), auth.VerbExecute
	}
	if name != "" && verb != usual {
		name += " (" + accessVerbs[verb] + ")"
	}
	return accessTitle(name)
}

func accessWords(text string) string {
	return strings.Join(strings.FieldsFunc(text, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }), " ")
}

func accessTitle(name string) string {
	if name = strings.TrimSpace(name); name == "" {
		return "Something without a name"
	}
	if runes := []rune(name); len(runes) > 60 {
		name = string(runes[:59]) + "…"
	}
	first, size := utf8.DecodeRuneInString(name)
	return string(unicode.ToUpper(first)) + name[size:]
}
