package masterkey

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/secret"
)

// status.go -- where replacing the master key stands, for the owner: the state,
// what to do next, and what stood under the old key.
//
// Whoever asks this has to be an owner, and it does not ask itself: the names
// are read as the deployment. No key is in an answer, no sealed value and no part
// of one.

// Status is where replacing the instance's master key stands.
type Status struct {
	// State is one of one_key, not_ready, ready, running, held and done, and Next
	// what a person does about it. Page is the address of the page where an owner does
	// it, and empty on a node that does not know it.
	State string `json:"state"`
	Next  string `json:"next"`
	Page  string `json:"page"`
	// From and To are the marks of the key that goes and of the one that takes its
	// place. StartedAt and Pass are the last replacement's between them, FinishedAt is
	// when one last came to its end, also while another looks again, and SealedAgain is
	// how many values all of them have sealed again. QuietSince is when the work last
	// made progress, and is told while it goes on and only once that is more than ten
	// minutes ago.
	From        string     `json:"from,omitempty"`
	To          string     `json:"to,omitempty"`
	StartedAt   *time.Time `json:"startedAt,omitempty"`
	FinishedAt  *time.Time `json:"finishedAt,omitempty"`
	QuietSince  *time.Time `json:"quietSince,omitempty"`
	Pass        int        `json:"pass"`
	SealedAgain int64      `json:"sealedAgain"`
	// HeldBy is what stands in the way: tables and views, then nodes. When it is done
	// these are the nodes that another start would wait for. Gone is those of the nodes
	// that are not in service any more, and so are not among Nodes.
	HeldBy []string `json:"heldBy,omitempty"`
	Gone   []string `json:"gone,omitempty"`
	// Nodes is every node in service, with the keys it says it holds.
	Nodes []NodeKeys `json:"nodes"`
	// Credentials and Counted are what stood under the old key, also once it is taken
	// away, and until a replacement between other keys begins. A kind of record with a
	// text that is marked @secret is a kind of credential, and each of its records is
	// named. Of every other kind, and every table, it is the number.
	Credentials []Credential `json:"credentials,omitempty"`
	Counted     []Counted    `json:"counted,omitempty"`
}

// Credential is one record that holds a secret, by the name people know it by.
type Credential struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// Counted is how many records of a kind there are, or rows of a table.
type Counted struct {
	Kind    string `json:"kind"`
	Records int64  `json:"records"`
}

// next is what a person does in each state.
var next = map[string]string{
	"one_key":   "This instance holds one key. To replace it, add a new one with the deployment's command first.",
	"not_ready": "Not every node holds both keys in the same order yet.",
	"ready":     "Every node holds both keys. An owner can start the replacement now.",
	"running":   "Stored secrets are being sealed again. Nothing has to be done.",
	"held":      "Something still needs the old key.",
	"done":      "The old key opens nothing here any more. Leave it in place for at least a day, then take it away with the deployment's command.",
}

// oneKeyEach is what a person does when no node holds two keys, and they do not all
// hold the same one. That is no step on the way: somebody has changed the setting of
// some nodes alone, and from then on these and the others store what only they open.
const oneKeyEach = "The nodes hold one key each, and not the same one. What one node seals, another cannot open. Give every node both keys, in the same order."

// keyIsBack is what a person does when no node holds any key but one that was replaced:
// somebody has deployed former settings. It is said when that was, and which key took
// its place. That one has to come first again. As the second it would seal nothing, and
// the next start would put the replaced one in its place. The replaced one stays as the
// second, for what it has sealed meanwhile.
const keyIsBack = "This key was replaced on %s. Since then the stored secrets open only with the key %s. Give every node that one again as its first key, and this one as its second."

// nothingWasSealed is what a person does when a replacement is done and none between
// these two keys has found anything to do. The second key may be the old one, on an
// instance that stores no secret. But when the two have not changed places before the
// start it is the new one, and taking it away would leave the instance with the key
// that was to go. After one that has sealed something this would be wrong, and would
// lead back to the old key: whoever looks again then mostly finds nothing.
const nothingWasSealed = "The second key has sealed nothing here. If it is the new one, let the two change places with the deployment's command and start again. If it is the old one, take it away with that command."

// quietAfter is after how long without progress a person is told of it. No rest
// between two passes is that long. They look into the log of the nodes then, because
// it can be anything that keeps them from the work. But a node that does not hold both
// keys does none, and writes no line. While there is no other, nobody is sent there.
// When something holds the end as well, a person is told both. What the last pass
// has named can be gone by now, and then only the log leads any further.
const (
	quietAfter = 10 * time.Minute
	noProgress = "The work has made no progress for more than ten minutes."
	theLogSays = "The log of the nodes says why."
)

// whileRestoring is what a person does while the database is set for a restore. Whatever
// else holds the end can wait until then.
const whileRestoring = "The database is still set for a restore, and until that is over it does not show all of its rows. So nothing is sealed again, and the old key has to stay. Whoever restored it ends that with SELECT timescaledb_post_restore() there and then restarts the nodes, because what they store over a connection from the restore is shown to nobody. After that the work goes on by itself."

// mayHideRows is what a person does about tables that can have rows that nobody is shown.
func mayHideRows(tables []string) string {
	return strings.Join(tables, ", ") + " may have rows that the server shows to nobody. Such rows were stored over a connection that was opened while the database was set for a restore. The Engine's component/masterkey/MASTER_KEY.md says how they come back."
}

// statusLimit bounds an answer, which a person waits for.
const statusLimit = 15 * time.Second

// Status answers where replacing the master key stands. It follows from the keys
// this process holds, from what every node in service says of its own, and from
// the last replacement. It only reads.
func (s *Service) Status(ctx context.Context) (Status, error) {
	held, err := secret.HeldKeys()
	if err != nil {
		return Status{}, err
	}
	if held.Seals == "" {
		return Status{}, errors.New(secret.EnvMasterKey + " is not set")
	}
	if held.Opens == held.Seals {
		held.Opens = "" // one key, twice
	}
	var is Status
	if err := s.atMain(ctx, statusLimit, func(ctx context.Context, tx *sql.Tx) (err error) {
		is, err = s.standing(ctx, tx, held)
		return err
	}); err != nil {
		return Status{}, err
	}
	if origin := s.SignInOrigin(ctx); origin != "" {
		is.Page = origin + ownersPage
	}
	return is, nil
}

// ownersPage is the path of the owner's page, on the node people sign in at.
const ownersPage = "/master-key"

// last is the last replacement that was not given up. sealedAgain is what all between
// its two keys have sealed again, and ended when one of them last came to its end.
type last struct {
	id                        int64 // 0: there was none
	from, to                  string
	heldByTables, heldByNodes string
	started, gotOn            time.Time
	finished, ended           *time.Time
	pass                      int
	sealedAgain               int64
}

func (s *Service) standing(ctx context.Context, tx *sql.Tx, held secret.Marks) (Status, error) {
	nodes, now, err := nodesInService(ctx, tx, time.Time{})
	if err != nil {
		return Status{}, err
	}
	var l last
	err = tx.QueryRowContext(ctx, `SELECT id, from_mark, to_mark, started_at, finished_at, got_on_at, pass, coalesce(held_by, ''), coalesce(held_by_nodes, ''), all_of.sealed_again, all_of.ended_at
		  FROM master_key_replacement AS last, LATERAL (
			SELECT sum(sealed_again)::bigint AS sealed_again, max(finished_at) FILTER (WHERE NOT given_up) AS ended_at
			  FROM master_key_replacement WHERE from_mark = last.from_mark AND to_mark = last.to_mark) AS all_of
		 WHERE NOT given_up ORDER BY id DESC LIMIT 1`).
		Scan(&l.id, &l.from, &l.to, &l.started, &l.finished, &l.gotOn, &l.pass, &l.heldByTables, &l.heldByNodes, &l.sealedAgain, &l.ended)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Status{}, err
	}
	is, told := judge(held, nodes, now, l)
	if !told {
		return is, nil
	}
	is.Credentials, is.Counted, err = s.underTheOldKey(ctx, tx, is.From, is.To)
	return is, err
}

// judge answers the state, and whether what is told is the last replacement: not
// when the instance holds two keys that it was not between.
func judge(held secret.Marks, nodes []NodeKeys, now time.Time, l last) (is Status, told bool) {
	is.Nodes = nodes
	say := func(state string) {
		is.State, is.Next = state, next[state]
	}
	open := l.id != 0 && l.finished == nil
	if open && held.Opens == l.to && held.Seals == l.from {
		open = false // the two keys are turned round here: a start gives it up
	}
	is.From, is.To = held.Opens, held.Seals
	if open {
		is.From, is.To = l.from, l.to
	}
	for _, n := range nodes {
		if is.From == "" && n.Says && n.Opens != "" && n.Opens != n.Seals {
			is.From, is.To = n.Opens, n.Seals // one key here, and two elsewhere
		}
	}
	if is.From == "" {
		is.From, is.To = l.from, l.to
		say("one_key")
		switch {
		case slices.ContainsFunc(nodes, func(n NodeKeys) bool { return n.Says && n.Seals != "" && n.Seals != held.Seals }):
			say("not_ready")
			is.Next = oneKeyEach
			_, is.HeldBy = waitsFor(nodes, is.From, is.To)
		case l.finished != nil && held.Seals == l.from:
			is.Next = fmt.Sprintf(keyIsBack, l.finished.UTC().Format("2 January 2006, 15:04 UTC"), l.to)
		}
		return is, tell(&is, l)
	}
	between := l.id != 0 && l.from == is.From && l.to == is.To
	waits, who := waitsFor(nodes, is.From, is.To)
	switch {
	case open:
		say("running")
		is.HeldBy = append(lines(l.heldByTables), inOrder(append(lines(l.heldByNodes), who...))...)
		is.Gone = slices.DeleteFunc(lines(l.heldByNodes), func(id string) bool {
			return slices.ContainsFunc(nodes, func(n NodeKeys) bool { return n.ID == id })
		})
		holds := waits || len(is.HeldBy) > 0
		if holds {
			say("held")
		}
		if now.Sub(l.gotOn) > quietAfter {
			is.QuietSince = utc(l.gotOn)
			said := []string{noProgress}
			if holds {
				said = []string{is.Next, noProgress}
			}
			if slices.ContainsFunc(nodes, func(n NodeKeys) bool { return n.holdsBoth(is.From, is.To) }) {
				said = append(said, theLogSays)
			}
			is.Next = strings.Join(said, " ")
		}
	case between && l.finished != nil && !slices.ContainsFunc(nodes, func(n NodeKeys) bool { return !n.holdsNone() && !(n.Says && n.Seals == is.To) }):
		// Also while the old key is taken away, one node after the other.
		say("done")
		is.HeldBy = who
		if l.sealedAgain == 0 {
			is.Next = nothingWasSealed
		}
	case waits:
		say("not_ready")
		is.HeldBy = who
	default:
		say("ready")
	}
	var hiding []string
	for n, name := range is.HeldBy {
		if table, hides := strings.CutSuffix(name, hidesRows); hides {
			is.HeldBy[n], hiding = table, append(hiding, table)
		}
	}
	if len(hiding) > 0 {
		is.Next += " " + mayHideRows(hiding)
	}
	if n := slices.Index(is.HeldBy, setForRestore); n >= 0 {
		is.HeldBy, is.Next = slices.Delete(is.HeldBy, n, n+1), whileRestoring
	}
	return is, between && tell(&is, l)
}

// waitsFor is whether a start would wait for any node, and which those are.
func waitsFor(nodes []NodeKeys, from, to string) (waits bool, who []string) {
	var notReady NotReady
	if waits = errors.As(ready(nodes, from, to), &notReady); waits {
		for _, n := range notReady.Nodes {
			who = append(who, n.ID)
		}
	}
	return waits, who
}

// tell has the answer say what a replacement has done, if there was one.
func tell(is *Status, l last) bool {
	if l.id == 0 {
		return false
	}
	is.StartedAt, is.Pass, is.SealedAgain = utc(l.started), l.pass, l.sealedAgain
	if l.ended != nil {
		is.FinishedAt = utc(*l.ended)
	}
	return true
}

func utc(t time.Time) *time.Time {
	t = t.UTC()
	return &t
}

// underTheKey is each record that a replacement of the key $1 by $2 has sealed again.
// It is there once, however many did, and also when one was given up afterwards.
const underTheKey = `(SELECT DISTINCT concept, record FROM master_key_replaced_record
	WHERE replacement IN (SELECT id FROM master_key_replacement WHERE from_mark = $1 AND to_mark = $2)) AS kept`

// underTheOldKey is what stood under the key from until the key to took its place: the
// credentials by name, and everything else by its number.
func (s *Service) underTheOldKey(ctx context.Context, tx *sql.Tx, from, to string) (named []Credential, counted []Counted, err error) {
	var all []Counted
	if err := each(ctx, tx, func(rows *sql.Rows) error {
		var c Counted
		defer func() { all = append(all, c) }()
		return rows.Scan(&c.Kind, &c.Records)
	}, `SELECT concept, count(*) FROM `+underTheKey+` GROUP BY concept ORDER BY concept COLLATE "C"`, from, to); err != nil {
		return nil, nil, err
	}
	for _, c := range all {
		names, is := s.credential(c.Kind)
		if !is {
			counted = append(counted, c)
			continue
		}
		var of []Credential
		if err := each(ctx, tx, func(rows *sql.Rows) error {
			var id, name, orElse string
			err := rows.Scan(&id, &name, &orElse)
			of = append(of, Credential{c.Kind, tellable(cmp.Or(strings.TrimSpace(name), orElse), id)})
			return err
		}, latestNames, from, to, c.Kind, names[0], names[1]); err != nil {
			return nil, nil, err
		}
		slices.SortFunc(of, func(a, b Credential) int { return strings.Compare(a.Name, b.Name) })
		named = append(named, of...)
	}
	return named, counted, nil
}

// each hands take every row of an answer.
func each(ctx context.Context, tx *sql.Tx, take func(*sql.Rows) error, question string, values ...any) error {
	rows, err := tx.QueryContext(ctx, question, values...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := take(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// latestNames is the records of the kind $3 among those, each with what stands in two
// fields of its latest version. The first is a field of its own, or one that every
// record has, and the second is one of its own. Each is looked up by its id, so that
// the answer does not take longer with every version of the kind. A record whose id is
// longer than what is kept of it is not found, and has no other name.
const latestNames = `
SELECT kept.record, coalesce(left(coalesce(latest.payload->>$4, to_jsonb(latest.*)->>$4), 1000), ''), coalesce(left(latest.payload->>$5, 1000), '')
  FROM ` + underTheKey + ` LEFT JOIN LATERAL (
	(SELECT id, "createdAt", "createdBy", concept, type, payload FROM "MemoryNodes" WHERE concept = kept.concept AND id = kept.record ORDER BY "createdAt" DESC LIMIT 1)
	UNION ALL
	(SELECT id, "createdAt", "createdBy", concept, type, payload FROM "SecretMemoryNodes" WHERE concept = kept.concept AND id = kept.record ORDER BY "createdAt" DESC LIMIT 1)
	ORDER BY "createdAt" DESC LIMIT 1) AS latest ON true
 WHERE kept.concept = $3`

// credential is whether the records of a kind are credentials, and the field that
// names one: the first slot of the kind's card. A card is for a screen, and not every
// kind has one. Without a slot that can be told it is the label, and for a record
// whose label is empty the name: each a text at the top level that is no secret
// itself. "" is a field that the kind does not have.
func (s *Service) credential(kind string) (names [2]string, is bool) {
	if s.Concepts == nil {
		return names, false
	}
	concept, err := s.Concepts.Get(kind)
	if err != nil || concept == nil {
		return names, false // a table, or a kind that no app declares any more
	}
	definition, err := concept.DefinitionSchema()
	if err != nil {
		return names, false
	}
	var schema struct {
		Properties map[string]struct {
			Type   any  `json:"type"`
			Secret bool `json:"x-secret"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(definition, &schema); err != nil {
		return names, false
	}
	for _, field := range schema.Properties {
		is = is || field.Secret && field.Type == "string"
	}
	if card := concept.DisplayCard; card != nil && !schema.Properties[card.Primary].Secret {
		return [2]string{card.Primary}, is
	}
	for i, name := range []string{"label", "name"} {
		if field := schema.Properties[name]; field.Type == "string" && !field.Secret {
			names[i] = name
		}
	}
	return names, is
}

// tellable is a record's name, or its id when it has none, or one that could hold
// a sealed value. What could be one in an id is left out of it.
func tellable(name, id string) string {
	if name = strings.TrimSpace(name); name != "" && withoutSealed(name) == name {
		return kept(name)
	}
	return withoutSealed(id)
}

var couldBeSealed = regexp.MustCompile(secret.SealedPattern + `[A-Za-z0-9+/]*={0,2}`)

// withoutSealed is a text without whatever could be a sealed value in it. What
// is nothing but hexadecimal digits is a digest, and stays.
func withoutSealed(text string) string {
	return couldBeSealed.ReplaceAllStringFunc(text, func(run string) string {
		if strings.Trim(run, "0123456789abcdef") == "" {
			return run
		}
		return "…"
	})
}
