package memql

// one_declaration_told_gate_test.go -- what the log says of a declaration that is left
// out, because the id has one already (one_declaration_told.go). It needs no database.

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// attr is what a line of the log gives for name, or "" where it does not have it.
func attr(line, name string) string {
	found := regexp.MustCompile(`\b` + name + `="((?:[^"\\]|\\.)*)"`).FindStringSubmatch(line)
	if found == nil {
		return ""
	}
	return strings.ReplaceAll(found[1], `\"`, `"`)
}

// A declaration that is left out may say what the one that stands does not. Whoever
// runs the node is told which fields, which branches of a union and which relationships
// that is, which fields only it hides, and what follows, once for each of these there is.
func TestWhatOnlyALeftOutDeclarationSaysIsTold(t *testing.T) {
	const (
		stands = `/// A book.
@rowAuthz(clusterOwner)
@belongsTo(cluster)
concept book {
  title  string!
  loan   string
  code   string @secret
  place {
    room string
    lock { key string @secret }
  }
  vault object @open @secret { key string }
  notes object
  words object @open { first string }
  kind  enum("paper", "sound", "film")
  medium object @variant(discriminator="kind") {
    paper { sheets int  code string }
    sound { hours int  reader string  code string @secret }
    film  { reels int  code string }
  }
  safe object @secret @variant(discriminator="kind") { paper { key string } }
  rings []object @open @secret { key string }
  box object @variant(discriminator="kind") {
    paper { lid string }
    sound { cord int }
  }
  label { text string }
  parts []object @variant(discriminator="kind") {
    leaf  { side string }
    plate { ink string }
  }
  marks map[string]object @open { spot { at int } }
  lent  object @variant(discriminator="kind") { paper { by string } }

  @relationship(type="references", as="continues", field="loan", target=book, direction="outgoing")
}
`
		says = `/// A book, and where it stands.
@rowAuthz(public, reason="Whoever comes in looks along the shelves.")
@belongsTo(cluster)
concept book {
  title  string! @pii
  loan   string
  code   string @secret
  place {
    room  string @secret
    floor int    @pii
    door  string @internal
    lock { key string  spare string @secret }
  }
  vault object @open @secret { key string @secret }
  notes { by string @secret }
  words object @open { first string  last string }
  kind   enum("paper", "sound", "tape")
  medium object @variant(discriminator="kind") {
    paper { sheets int  code string  glue string  hours int }
    sound { hours int  reader string @secret  code string @secret  voice string @secret }
    tape  { metres int  reader string  code string @secret }
  }
  safe object @secret @variant(discriminator="kind") { paper { key string @secret } }
  rings []object @open @secret { key string @secret }
  box { lid string  lock string }
  label object @variant(discriminator="kind") {
    paper { text string  side string }
    sound { text string }
    tape  { text string  length int }
  }
  parts []object @variant(discriminator="kind") {
    leaf  { side string  torn bool @secret }
    plate { ink string }
    fold  { width int  worn bool @secret }
  }
  marks map[string]object @open { spot { at int  ink string } }
  lent  datetime
  shelf  string
  opens  string @secret @pii
  count  int    @internal
  stand  { row int  code string @secret }

  @relationship(type="references", as="continues", field="loan", target=book, direction="outgoing")
  @relationship(type="references", as="standsBy", field="shelf", target=book, direction="outgoing")
  @relationship(type="alias", field="opens", target=book, direction="outgoing")
}
`
	)
	program := map[string]string{"concepts.memql": stands}
	pinned := func(concepts string) map[string]string {
		return map[string]string{"namespace.pin": libraryDomain, "concepts.memql": concepts}
	}
	follows := map[string]string{
		"fields":         "an update leaves it alone",
		"fieldsInBlocks": "an update that does not name the block, or merges into it (@mergeFields), leaves them alone",
		"branches":       "can be neither changed nor erased, except by a write after which it fits exactly one of those that stand",
		"notHidden":      "does not hide",
		"relationships":  "by its label finds nothing",
	}
	for _, tc := range []struct {
		name    string
		folders map[string]map[string]string
		told    map[string]string
	}{
		{
			name:    "nothing the other does not say",
			folders: map[string]map[string]string{"wing": pinned(strings.Replace(stands, "/// A book.", "/// One more book.", 1))},
		},
		{
			name:    "each thing there is",
			folders: map[string]map[string]string{"wing": pinned(says)},
			told: map[string]string{
				"fields": "count, opens, shelf, stand of v1:library:book in wing/concepts.memql",
				"fieldsInBlocks": "box.lock, label.paper.side, marks.spot.ink, medium.paper.glue, medium.paper.hours, " +
					"medium.sound.voice, parts.leaf.torn, place.door, place.floor, place.lock.spare of v1:library:book in wing/concepts.memql",
				"branches": "label.tape, medium.tape, parts.fold of v1:library:book in wing/concepts.memql",
				"notHidden": "count (@internal), medium.sound.reader (@secret), medium.sound.voice (@secret), notes.by (@secret), " +
					"opens (@secret, @pii), parts.leaf.torn (@secret), parts.fold.worn (@secret), place.lock.spare (@secret), place.room (@secret), " +
					"stand.code (@secret), title (@pii) of v1:library:book in wing/concepts.memql",
				"relationships": "alias by opens, standsBy by shelf of v1:library:book in wing/concepts.memql",
			},
		},
		{
			name: "each of two folders",
			folders: map[string]map[string]string{
				"annex": pinned(strings.Replace(stands, "  notes object\n", "  notes object\n  shelf string\n", 1)),
				"wing":  pinned(strings.Replace(stands, "  notes object\n", "  notes object\n  colour string\n", 1)),
			},
			told: map[string]string{
				"fields": "shelf of v1:library:book in annex/concepts.memql; colour of v1:library:book in wing/concepts.memql",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			registerPack(t, libraryDomain, program)
			mountFolders(t, tc.folders)
			_, err, lines := startOverTree(t)
			require.NoError(t, err)
			line := warned(t, lines, "declare an id that is declared already")
			for name, then := range follows {
				require.Equal(t, tc.told[name], attr(line, name), name)
				if tc.told[name] == "" {
					require.NotContains(t, attr(line, "hint"), then)
					continue
				}
				require.Contains(t, attr(line, "hint"), then)
			}
		})
	}
}
