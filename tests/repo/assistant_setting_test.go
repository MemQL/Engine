package repo

// assistant_setting_test.go -- an assistant is listed in the setting for assistants.
//
// A sign-in node does not start with an assistant in one of the settings for
// ordinary clients (component/identity/assistant.go), so whatever starts one finds
// out by itself: `make test-local` does, with scripts/local-instance.sh and the
// manifests in deploy/instance. `make test` starts no node from a script, a manifest
// or a page, and an older node takes such an entry for an ordinary client. So this
// check reads them all.

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	// nameOfASetting is what the name of any setting looks like.
	nameOfASetting = regexp.MustCompile(`MEMQL_[A-Z0-9_]+`)
	// ordinaryClients are the settings for ordinary clients, by name.
	ordinaryClients = regexp.MustCompile(`MEMQL_IDENTITY_(EXTRA_)?REGISTERED_CLIENTS`)
	// listOfClients is how a list of clients begins, as far as the first one's id.
	listOfClients = regexp.MustCompile(`(?i)\[\s*\{[^{}]*clientid`)
)

func TestAnAssistantIsListedInItsOwnSetting(t *testing.T) {
	lists := 0
	err := filepath.WalkDir(root, func(file string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (strings.HasPrefix(d.Name(), ".") && d.Name() != ".." || d.Name() == "testdata") {
			return filepath.SkipDir
		}
		if !d.Type().IsRegular() || strings.HasSuffix(file, ".go") {
			return nil
		}
		text, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		read, problems := ordinaryClientsIn(string(text))
		lists += read
		for _, problem := range problems {
			t.Errorf("%s: %s", filepath.ToSlash(file), problem)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if lists == 0 {
		t.Error("no list of ordinary clients was read, so ordinaryClientsIn has to find them anew")
	}
}

// ordinaryClientsIn reads the lists a text gives to a setting for ordinary clients:
// how many there are, and one line for each assistant in them and for each list it
// cannot read. A list belongs to the last setting named before it, on whichever line
// it begins.
func ordinaryClientsIn(text string) (lists int, problems []string) {
	names := nameOfASetting.FindAllStringIndex(text, -1)
	for i, name := range names {
		setting, end := text[name[0]:name[1]], len(text)
		if i+1 < len(names) {
			end = names[i+1][0]
		}
		if !ordinaryClients.MatchString(setting) {
			continue
		}
		for _, list := range listOfClients.FindAllStringIndex(text[name[1]:end], -1) {
			lists++
			var clients []struct{ ClientId, Assistant string }
			if err := json.NewDecoder(strings.NewReader(text[name[1]+list[0]:])).Decode(&clients); err != nil {
				problems = append(problems, fmt.Sprintf("the list for %s cannot be read, write it as plain JSON: %v", setting, err))
			}
			for _, client := range clients {
				if client.Assistant != "" {
					problems = append(problems, fmt.Sprintf("%s lists the assistant %s, which belongs in MEMQL_ASSISTANT_CLIENTS", setting, client.ClientId))
				}
			}
		}
	}
	return lists, problems
}

func TestTheRuleOnAssistantsCatchesWhatItIsFor(t *testing.T) {
	const board, helper = `{"clientId":"board"}`, `{"clientId":"https://assistant.example/client.json","assistant":"helper"}`
	for _, tc := range []struct {
		name, text      string
		lists, problems int
	}{
		{"an ordinary client", "MEMQL_IDENTITY_REGISTERED_CLIENTS=[" + board + "]\nNEXT=1\n", 1, 0},
		{"an assistant", "MEMQL_IDENTITY_REGISTERED_CLIENTS=[" + board + "," + helper + "]\n", 1, 1},
		{"an assistant among the extra ones", "export MEMQL_IDENTITY_EXTRA_REGISTERED_CLIENTS='[" + helper + "]'", 1, 1},
		{"one in a manifest", "- name: MEMQL_IDENTITY_REGISTERED_CLIENTS\n  value: '[" + helper + "]'\n", 1, 1},
		{"one on more lines", "MEMQL_IDENTITY_REGISTERED_CLIENTS=[\n  " + board + ",\n  " + helper + "\n]\n", 1, 1},
		{"one that begins on the third line", "- name: MEMQL_IDENTITY_REGISTERED_CLIENTS\n  value: >-\n    [" + helper + "]\n", 1, 1},
		{"one on a page, under some words", "`MEMQL_IDENTITY_REGISTERED_CLIENTS`, the list of the clients.\nAn entry:\n\n```json\n[\n  {\n    " + helper[1:] + "]\n```\n", 1, 1},
		{"one whose id does not come first", `MEMQL_IDENTITY_REGISTERED_CLIENTS=[{"redirectURIs":["https://assistant.example/callback"],"assistant":"helper","clientId":"x"}]`, 1, 1},
		{"one in each", "MEMQL_IDENTITY_REGISTERED_CLIENTS=[" + helper + "]\nMEMQL_IDENTITY_EXTRA_REGISTERED_CLIENTS=[" + helper + "]\n", 2, 2},
		{"one that is quoted", "MEMQL_IDENTITY_REGISTERED_CLIENTS=\"[" + strings.ReplaceAll(helper, `"`, `\"`) + "]\"\n", 1, 1},
		{"two lists under one name", "MEMQL_IDENTITY_REGISTERED_CLIENTS=[" + board + "]\nor, with an assistant,\n[" + helper + "]\n", 2, 1},
		{"an assistant in its own setting", "MEMQL_ASSISTANT_CLIENTS=[" + helper + "]\n", 0, 0},
		{"one in its own setting, after another", "- name: MEMQL_IDENTITY_REGISTERED_CLIENTS\n- name: MEMQL_ASSISTANT_CLIENTS\n  value: '[" + helper + "]'\n", 0, 0},
		{"a list of something else", "`MEMQL_IDENTITY_REGISTERED_CLIENTS` is not set there.\n\n[{\"id\": \"x\"}, ...]\n", 0, 0},
		{"a page that names the setting", "in `MEMQL_IDENTITY_REGISTERED_CLIENTS`, see [the page](PAGE.md).\n", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lists, problems := ordinaryClientsIn(tc.text)
			if lists != tc.lists || len(problems) != tc.problems {
				t.Errorf("read %d lists with the problems %v, want %d and %d", lists, problems, tc.lists, tc.problems)
			}
		})
	}
}
