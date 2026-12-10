package events

import "testing"

func TestMatch(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		topic   string
		want    bool
	}{
		// Exact matches
		{"exact match", "graph.node.created", "graph.node.created", true},
		{"exact no match", "graph.node.created", "graph.node.deleted", false},
		{"single segment exact", "graph", "graph", true},

		// Single wildcard (*)
		{"star matches one segment", "graph.node.*", "graph.node.created", true},
		{"star matches one segment 2", "graph.node.*", "graph.node.deleted", true},
		{"star does not match multi", "graph.node.*", "graph.node.created.Notes", false},
		{"star at start", "*.node.created", "graph.node.created", true},
		{"star in middle", "graph.*.created", "graph.node.created", true},
		{"multiple stars", "*.node.*", "graph.node.created", true},
		{"star only matches one", "*", "graph", true},
		{"star only no multi", "*", "graph.node", false},

		// Multi-segment wildcard (#)
		{"hash matches all", "#", "graph.node.created.Notes", true},
		{"hash matches single", "#", "graph", true},
		{"hash matches empty", "#", "", true},
		{"hash at end", "graph.#", "graph.node.created", true},
		{"hash at end single", "graph.#", "graph", true},
		{"hash at end deep", "graph.#", "graph.node.created.Notes.Drafts", true},
		{"hash in middle", "graph.#.created", "graph.node.created", true},
		{"hash in middle multi", "graph.#.Notes", "graph.node.created.Notes", true},

		// Edge cases
		{"empty pattern empty topic", "", "", true},
		{"empty pattern", "", "graph", false},
		{"empty topic", "graph", "", false},
		{"pattern longer than topic", "graph.node.created.extra", "graph.node.created", false},
		{"topic longer than pattern", "graph.node", "graph.node.created", false},

		// Concept suffix patterns
		{"concept suffix exact", "graph.node.created.Notes", "graph.node.created.Notes", true},
		{"concept suffix star", "graph.node.created.*", "graph.node.created.Notes", true},
		{"concept suffix hash", "graph.node.#", "graph.node.created.Notes", true},

		// Intra-segment wildcard (glob within a dot-segment)
		{"intra-segment wildcard", "graph.node.created.v1:notes:*", "graph.node.created.v1:notes:note", true},
		{"intra-segment wildcard second", "graph.node.created.v1:notes:*", "graph.node.created.v1:notes:tag", true},
		{"intra-segment wildcard nested", "graph.node.created.v1:notes:*", "graph.node.created.v1:notes:page:block", true},
		{"intra-segment no match prefix", "graph.node.created.v1:notes:*", "graph.node.created.v1:data:record", false},
		{"intra-segment no match wrong base", "graph.node.created.v1:notes:*", "graph.node.deleted.v1:notes:note", false},
		{"intra-segment wildcard data", "graph.node.created.v1:data:*", "graph.node.created.v1:data:record", true},
		{"intra-segment question mark", "graph.node.?.Notes", "graph.node.x.Notes", true},
		{"intra-segment question mark no match", "graph.node.?.Notes", "graph.node.xx.Notes", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Match(tt.pattern, tt.topic)
			if got != tt.want {
				t.Errorf("Match(%q, %q) = %v, want %v", tt.pattern, tt.topic, got, tt.want)
			}
		})
	}
}

func TestNormalizePattern(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"graph.node.created", "graph.node.created"},
		{"  graph.node.created  ", "graph.node.created"},
		{"graph..node", "graph.node"},
		{".graph.node.", "graph.node"},
		{"", "#"},
		{"   ", "#"},
		{"#", "#"},
		{"*", "*"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := NormalizePattern(tt.input)
			if got != tt.want {
				t.Errorf("NormalizePattern(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestBuildTopicWithConcept(t *testing.T) {
	tests := []struct {
		baseTopic string
		concept   string
		want      string
	}{
		{"graph.node.created", "Notes", "graph.node.created.Notes"},
		{"graph.node.created", "", "graph.node.created"},
		{"graph.node.created", "  ", "graph.node.created"},
		{"query.executed", "Users", "query.executed.Users"},
	}

	for _, tt := range tests {
		t.Run(tt.baseTopic+"+"+tt.concept, func(t *testing.T) {
			got := BuildTopicWithConcept(tt.baseTopic, tt.concept)
			if got != tt.want {
				t.Errorf("BuildTopicWithConcept(%q, %q) = %q, want %q", tt.baseTopic, tt.concept, got, tt.want)
			}
		})
	}
}

func TestConceptFromGraphNodeTopic(t *testing.T) {
	tests := []struct {
		name        string
		topic       string
		wantConcept string
		wantOK      bool
	}{
		{"created", "graph.node.created.v1:notes:note", "v1:notes:note", true},
		{"updated", "graph.node.updated.v1:test:widget", "v1:test:widget", true},
		{"deleted", "graph.node.deleted.v1:work:run", "v1:work:run", true},
		{"roundtrips with builder", TopicNodeCreated("v1:cluster:node"), "v1:cluster:node", true},
		{"no concept suffix", "graph.node.created", "", false},
		{"non graph topic", "query.executed", "", false},
		{"unrelated", "automation.fired.v1:x:y", "", false},
		{"empty", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotConcept, gotOK := ConceptFromGraphNodeTopic(tt.topic)
			if gotConcept != tt.wantConcept || gotOK != tt.wantOK {
				t.Errorf("ConceptFromGraphNodeTopic(%q) = (%q, %v), want (%q, %v)",
					tt.topic, gotConcept, gotOK, tt.wantConcept, tt.wantOK)
			}
		})
	}
}
