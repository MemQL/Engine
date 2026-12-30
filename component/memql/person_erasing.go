package memql

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// person_erasing.go -- what is left of somebody RemovedDataStays after they were removed.
//
// THIS CAN'T BE UNDONE. Of their row the id and the name stay, and nothing else. Their keys,
// sign-ins, invitations and personal rows are deleted, with every earlier version. Their
// address goes from every row of the Engine's own kinds, but for settings that count now, which
// the log names (inSettings); in the log the name stays. What an app
// keeps of the organization's work is the app's (RegisterErasing). whatBecomes and
// whatBecomesOfTables say it kind by kind.
//
// WHO IS DUE carries the day of a removal, and nobody else is: whoever was taken out before
// such a day was kept has none. The day has to be past by the clock of the database and by the
// node's own, and the clocks and the log have to be believed (erasing_waits.go). It is judged again under the lock of
// all authority, and the Owner, a Manager, whoever has a place and whoever belongs to a
// client's account are left alone.
//
// IT IS DONE IN TWO STEPS. The first marks the person's row with erasedAt, which ends that they
// can be brought back. The second deletes, in one transaction that does not hold up other
// changes of authority while it reads the log. A node that stops between the two leaves a mark,
// and the next pass of any node goes on from there.

// ErasingEnv is the setting that says whether anybody's data is erased. Empty or "on" it is,
// 30 days after they were removed. With "off" everything stays, and a node does not start with
// another value.
const ErasingEnv = "MEMQL_ERASE_REMOVED_PEOPLE"

// ErasingIsOn reads the setting.
func ErasingIsOn() (bool, error) {
	switch value := strings.TrimSpace(os.Getenv(ErasingEnv)); value {
	case "", "on":
		return true, nil
	case "off":
		return false, nil
	default:
		return false, fmt.Errorf(`%s is %q: it has to be empty, "off" or "on"`, ErasingEnv, value)
	}
}

const personErased = "person_erased"

// nameOfTheErased is for whoever had no name but their address.
const nameOfTheErased = "Somebody who left"

// afterErasing is what becomes of the rows of a kind or of a table. A row that names the person
// in one of the first fields, or has their address in one of the second, is deleted whole. Of
// every other row the address goes.
type afterErasing struct {
	person, address []string
	why             string // it is as it is, for whoever reads this list
}

var ofTheirs = []string{"userId"}

// whatBecomes has every kind of the Engine.
var whatBecomes = map[string]afterErasing{
	conceptIdentityUser:          {why: "one version stays, with the id and the name"},
	conceptIdentityIdentity:      {person: ofTheirs, why: "their keys"},
	conceptIdentityAuthSession:   {person: []string{"userId", "subject"}, why: "their sign-ins and connections"},
	conceptIdentityAuthCode:      {person: ofTheirs, why: "a sign-in on its way"},
	conceptIdentityConnectTicket: {person: ofTheirs, why: "a sign-in on its way"},
	conceptIdentityDeviceCode:    {person: []string{"approvedByUserId"}, why: "a sign-in on its way"},
	conceptIdentityApproval:      {person: ofTheirs, why: "what they were asked to approve"},
	"v1:identity:approvalLink":   {why: "is sealed, names nobody and is gone after a day"},
	conceptIdentityEnrolmentToken: {person: ofTheirs,
		why: "a link for a key of theirs; one that they made for somebody else is that person's"},
	"v1:identity:magicLinkRequest": {address: []string{"email"}, why: "a letter with a sign-in link to them"},
	"v1:identity:accessRequest":    {address: []string{"email"}, why: "that they asked to be let in"},
	conceptIdentityInvitation: {person: []string{"inviteeId"}, address: []string{"inviteeEmail"},
		why: "that they were invited; one that they sent is about somebody else, and stays with their name"},
	conceptIdentityAuditEvent:      {why: "the log: who did what stays, by the id"},
	"v1:identity:authActivity":     {why: "the log of sign-ins, which has its own time to stay"},
	"v1:identity:clusterSettings":  {why: "whoever set the instance up, and who is written to; see eraseFromSettings"},
	"v1:identity:oauthClient":      {why: "a program"},
	conceptIdentityGroup:           {why: "the organization's"},
	conceptIdentityGroupMembership: {why: "that they were in the organization once, by the id"},
	conceptIdentityAccount:         {why: "their own notes: personal"},
	conceptAccount:                 {why: "the organization and its clients"},
	"v1:common:attachment":         {why: "what they uploaded: personal"},
	conceptRbacTick:                {person: ofTheirs, why: "what they might once do"},
	conceptPersonsRole:             {person: ofTheirs, why: "which roles they had once"},
	"v1:rbac:permissionSet":        {why: "a role of the team; who saved it stays, by the id"},
	"v1:rbac:role":                 {why: "names nobody"},
	"v1:rbac:capability":           {why: "names nobody"},
	"v1:rbac:grant":                {person: []string{"subjectId"}, why: "what they might once do"},
	"v1:platform:globalSecret":     {why: "the organization's; who added it stays, by the id"},
	"v1:platform:partitionSecret":  {why: "the organization's; who added it stays, by the id"},
	"v1:platform:globalVariable":   {why: "the organization's, as it is (inSettings)"},
	"v1:platform:partitionVariable": {
		why: "the organization's"},
	"v1:platform:outboundRequest": {why: "what was sent stays, without their address"},
	"v1:platform:inboundRequest":  {why: "what came in stays, without their address"},
	"v1:platform:dataOrigin":      {why: "names nobody"},
	"v1:platform:automationNode":  {why: "names nobody"},
	"v1:cluster:cluster":          {why: "names nobody"},
	"v1:cluster:database":         {why: "names nobody"},
	"v1:cluster:identityProvider": {why: "names nobody"},
	"v1:cluster:license":          {why: "names nobody"},
	"v1:cluster:node":             {why: "names nobody"},
	"v1:cluster:nodeType":         {why: "names nobody"},
	"v1:cluster:spawnEvent":       {why: "names nobody"},
}

// kindsOfBefore are kinds that an older store has rows of and no program declares any more, so
// that no app can answer for them: their names are the Engine's own. The address goes from them.
// The database notes in the last one what was done to its tables (component/database).
//
// Whoever takes over an older store asks it for more of them:
//
//	SELECT concept, count(*), max("createdAt") FROM "MemoryNodes" GROUP BY 1 ORDER BY 1;
//	SELECT concept, count(*), max("createdAt") FROM "SecretMemoryNodes" GROUP BY 1 ORDER BY 1;
//
// A kind that is not in whatBecomes and not an app's belongs here. One that a program declares
// after all, or an app answers for, is asked about like any other (undeclaredKinds).
var kindsOfBefore = []string{
	"v1:cluster:deployment", "v1:platform:accountFrontDoor", "v1:platform:siteAccess", "v1:platform:siteAccessCode",
	"v1:platform:siteAccessSession", "v1:platform:sitePreviewGrant", "system.migration",
}

// undeclaredKinds is those of kindsOfBefore that nothing on this node declares or answers for.
func undeclaredKinds() []string {
	answers := erasingAnswers()
	return slices.DeleteFunc(slices.Clone(kindsOfBefore), func(kind string) bool {
		for _, answer := range answers {
			if slices.Contains(answer.Kinds, kind) {
				return true
			}
		}
		_, err := memorynodes.DefaultRegistry().Get(kind)
		return err == nil
	})
}

// whatBecomesOfTables has every other table of the Engine.
var whatBecomesOfTables = map[string]afterErasing{
	"session_account":               {person: []string{"user_id"}, why: "the account that a sign-in of theirs was in"},
	"account_last_used":             {person: []string{"user_id"}, why: "the account that they were in last"},
	"account_required_list":         {person: []string{"user_id"}, why: "that they have to choose an account"},
	"account_notice":                {person: []string{"recipient_user_id"}, why: "a letter to them; of one to another the address goes"},
	"identity_letter":               {person: []string{"recipient_user_id"}, why: "a letter to them about a way back in"},
	"identity_way_back":             {why: "who asked for what stays, by the ids"},
	"memql_access_request_notices":  {address: []string{"recipient"}, why: "when they were last written to"},
	"account_row_moves":             {why: "who moved rows stays, by the id"},
	"account_assignment_conflict":   {why: "who left a row out stays, by the id"},
	"account_follow_tasks":          {why: "names nobody"},
	"account_assignment_progress":   {why: "names nobody"},
	"account_required_state":        {why: "names nobody"},
	"identity_bootstrap_enrollment": {why: "whoever set the instance up"},
	"identity_first_owner":          {why: "whoever set the instance up"},
	"identity_ownership":            {why: "who was asked to take the instance over"},
	"identity_webauthn_challenges":  {why: "a touch that is waited for, for some minutes"},
	"erasing_waits":                 {why: "that erasing waited; who let it go on stays, by the id"},
	"identity_email_transfers":      {why: "names nobody"},
	"instance_hostnames":            {why: "names nobody"},
	"automation_execution_claims":   {why: "names nobody"},
	"chunk_compaction_progress":     {why: "names nobody"},
	"concept_retention_progress":    {why: "names nobody"},
	"memory_node_schemas":           {why: "names nobody"},
	"bun_migrations":                {why: "names nobody"},
	"bun_migration_locks":           {why: "names nobody"},
	memorynodes.MemoryNodesTable:    {why: "whatBecomes"},
	memorynodes.SecretMemoryNodesTable: {
		why: "whatBecomes"},
}

// tablesWithText are those of which the address goes where a row stays, with their columns.
var tablesWithText = map[string][]string{
	"account_notice": {"facts"}, "account_row_moves": {"note"}, "account_assignment_conflict": {"detail"},
	"identity_bootstrap_enrollment": {"payload"}, "identity_first_owner": {"state"}, "identity_ownership": {"state"}, "identity_webauthn_challenges": {"payload"},
}

// Erases takes somebody out of what an app stores beside its personal kinds, which the Engine
// deletes itself. It is asked within the transaction that erases them, and once more where that
// was not stored. Their personal rows are still there, for an app that keeps files with them.
// What it can't do is an error, and then nothing is erased yet. So what a transaction does not
// take back, such as deleting a file, has to bear being done again: a file that is gone already
// is no error. person is the
// bare id, and addresses are those that were theirs alone.
type Erases func(ctx context.Context, tx *sql.Tx, person string, addresses []string) error

// ErasingAnswer is what an app says about erasing somebody. Nobody is erased while the store
// has rows of a kind, or in a table, that no app on the node has answered for.
type ErasingAnswer struct {
	Kinds  []string // of the app that Erases takes care of, and those that hold nothing about a person
	Tables []string // of its own beside the Engine's, each as Kinds; "schema.table" where it is not in the search path
	Files  bool     // Erases also deletes the files of what they uploaded (v1:common:attachment)
	Erases Erases   // nil where there is nothing to erase
	Names  Names    // nil for an app without settings that could have an address
}

// Names answers which settings of an app have one of these addresses in what they say now, each
// as a Manager finds it there. An address in such a name is taken out before anybody reads it. They stay as they are, like the Engine's own
// (inSettings), and whoever removes somebody is told of them, as is the log when they are erased.
// What earlier versions of them have is for Erases. The addresses are in small letters, and db is
// the database of the node that asks: it only reads there. What it can't read is an error.
type Names func(ctx context.Context, db *sql.DB, addresses []string) ([]string, error)

var erases = map[string]ErasingAnswer{} // under goesOnMu

// RegisterErasing gives an app's answer. A kind that is personal (RegisterPersonal) needs none.
// Call it before the node starts, on every kind of node.
func RegisterErasing(app string, answer ErasingAnswer) {
	for _, kind := range answer.Kinds {
		if !namesAnAppConcept(kind) && !slices.Contains(kindsOfBefore, kind) {
			panic(fmt.Sprintf("memql.RegisterErasing: %q must name an app concept", kind))
		}
	}
	goesOnMu.Lock()
	defer goesOnMu.Unlock()
	if _, twice := erases[app]; twice || app == "" || answer.Erases == nil && (answer.Files || len(answer.Kinds)+len(answer.Tables) == 0 && answer.Names == nil) {
		panic(fmt.Sprintf("memql.RegisterErasing: %q needs one answer, once", app))
	}
	erases[app] = answer
}

func erasingAnswers() map[string]ErasingAnswer {
	goesOnMu.RLock()
	defer goesOnMu.RUnlock()
	return maps.Clone(erases)
}

// UnregisterErasing removes a test's RegisterErasing.
func UnregisterErasing(app string) {
	goesOnMu.Lock()
	defer goesOnMu.Unlock()
	delete(erases, app)
}

// EraseWhoeverIsDue erases everybody whose removal is long enough ago, and answers how many. Any
// number of nodes may do it at once. What it could not do it does the next time.
func (e *MemQLEngine) EraseWhoeverIsDue(caller context.Context) (erased int, err error) {
	on, err := ErasingIsOn()
	if err != nil || !on || !auth.PlacesDecide() {
		return 0, err
	}
	clock := e.clockHolds(caller)
	err = e.removedInTheFuture(caller)
	due, unread := e.dueByTheDatabase(caller, removalDay, RemovedDataStays)
	if unread != nil || len(due) == 0 {
		return 0, errors.Join(err, unread)
	}
	if clock != nil {
		return 0, errors.Join(err, clock)
	}
	// This reads much, so it is asked once and before any lock.
	kinds, tables, unread := unanswered(caller, e.database())
	if kinds != nil || tables != nil || unread != nil {
		return 0, errors.Join(err, kinds, noAnswerFor(tables), unread)
	}
	for _, person := range due {
		did, one := e.erase(caller, person)
		if one != nil {
			err = errors.Join(err, fmt.Errorf("erase %s: %w", person, one))
		} else if did {
			erased++
		}
	}
	return erased, err
}

// removalDay is in the row until the last step is stored.
const removalDay = `coalesce(payload->>'removedAt', '')`

func (e *MemQLEngine) erase(caller context.Context, person string) (bool, error) {
	// The apps are asked first, so that nobody is marked for whom one can't answer, and none is
	// waited for under a lock.
	db := e.database()
	if db == nil {
		return false, errNoDatabaseForCatalog
	}
	addresses, err := theirAddresses(caller, db, idsOf(person))
	if err != nil {
		return false, err
	}
	ofApps, err := settingsOfApps(caller, db, addresses)
	if err != nil {
		return false, err
	}
	marked := false
	var not error // why they are not erased though they are due
	if err := e.saveAbout(caller, "", []string{person}, func(ctx context.Context, tx bun.Tx) (written []memorynodes.Node, refused, err error) {
		marked, not = false, nil
		team, err := e.readTeam(ctx)
		if err != nil {
			return nil, nil, err
		}
		s, err := loadAccountAccess(ctx, tx, primaryAccountBareId())
		if err != nil {
			return nil, nil, err
		}
		may, err := e.mayBeErased(ctx, tx, team, s, person)
		if err != nil || !may {
			return nil, nil, err
		}
		waits, err := e.ErasingWaits(ctx)
		if err != nil {
			return nil, nil, err
		}
		if waits != nil {
			not = fmt.Errorf("it waits for the Owner since %s: %s", waits.Since.UTC().Format(time.RFC3339), waits.Why)
			return nil, nil, nil
		}
		if not, err = dayHolds(ctx, tx, person, accountRowPayload(s.users[person])["removedAt"]); not != nil || err != nil {
			return nil, nil, err
		}
		if not, err = filesUnanswered(ctx, tx, person); not != nil || err != nil {
			return nil, nil, err
		}
		marked = true
		p := accountRowPayload(s.users[person])
		if stringFromAny(p["erasedAt"]) != "" {
			return nil, nil, nil // a pass that stopped has marked them
		}
		ctx, w := e.newAccountAccessWriter(ctx, tx, s, "", accountAuthorityMutation{}, "personErase")
		p["erasedAt"] = time.Now().UTC().Format(time.RFC3339Nano)
		err = w.appendRow(ctx, conceptIdentityUser, person, p)
		return w.written, nil, err
	}); err != nil || !marked {
		return false, errors.Join(err, not)
	}
	return e.eraseMarked(caller, person, ofApps)
}

// unansweredKinds says what is stored that nobody would erase, or nil.
func unansweredKinds(ctx context.Context, db bun.IDB) (not, err error) {
	answered := append(personalKinds(), undeclaredKinds()...)
	for _, answer := range erasingAnswers() {
		answered = append(answered, answer.Kinds...)
	}
	var stored []string
	if err := db.NewRaw(`SELECT DISTINCT concept FROM "MemoryNodes" UNION SELECT DISTINCT concept FROM "SecretMemoryNodes" ORDER BY 1`).Scan(ctx, &stored); err != nil {
		return nil, err
	}
	stored = slices.DeleteFunc(stored, func(concept string) bool {
		_, ours := whatBecomes[concept]
		return ours || slices.Contains(answered, concept)
	})
	if len(stored) > 0 {
		not = fmt.Errorf("no app on this node says what becomes of %s (memql.RegisterErasing)", strings.Join(stored, ", "))
	}
	return not, nil
}

// unanswered says which kinds and tables have rows that nobody would erase, or nil.
func unanswered(ctx context.Context, db bun.IDB) (kinds error, tables []string, err error) {
	if kinds, err = unansweredKinds(ctx, db); err != nil {
		return nil, nil, err
	}
	stored, err := unansweredTables(ctx, db)
	if err != nil {
		return nil, nil, err
	}
	for _, table := range stored {
		var has bool
		if err := db.NewRaw(`SELECT EXISTS (SELECT 1 FROM ?.?)`, bun.Ident(table.Schema), bun.Ident(table.Name)).Scan(ctx, &has); err != nil {
			return nil, nil, err
		}
		if has {
			tables = append(tables, table.String())
		}
	}
	return kinds, tables, nil
}

func noAnswerFor(tables []string) error {
	if len(tables) == 0 {
		return nil
	}
	return fmt.Errorf("no app on this node says what becomes of the rows of the tables %s (Tables in memql.RegisterErasing)", strings.Join(tables, ", "))
}

// TablesWithoutAnswer is an error that names the tables without an answer, also those that are
// empty, for the log of a node that starts.
func (e *MemQLEngine) TablesWithoutAnswer(ctx context.Context) error {
	db := e.database()
	if db == nil {
		return errNoDatabaseForCatalog
	}
	tables, err := unansweredTables(ctx, db)
	if err != nil {
		return err
	}
	names := make([]string, len(tables))
	for i, table := range tables {
		names[i] = table.String()
	}
	return noAnswerFor(names)
}

type storedTable struct {
	Schema string `bun:"schema"`
	Name   string `bun:"name"`
	Bare   bool   `bun:"bare"` // found by its name alone
}

func (t storedTable) String() string {
	if t.Bare {
		return t.Name
	}
	return t.Schema + "." + t.Name
}

// unansweredTables are those that neither the Engine nor an app has said anything about, in the
// schemas where the node looks for a table by its name and in those that an answer names. What
// belongs to an extension, or can't be read by the node, is not an app's.
func unansweredTables(ctx context.Context, db bun.IDB) ([]storedTable, error) {
	answered, schemas := map[string]bool{}, []string{""}
	for _, answer := range erasingAnswers() {
		for _, table := range answer.Tables {
			answered[table] = true
			if schema, _, there := strings.Cut(table, "."); there {
				schemas = append(schemas, schema)
			}
		}
	}
	var tables []storedTable
	err := db.NewRaw(`SELECT n.nspname AS schema, c.relname AS name, pg_table_is_visible(c.oid) AS bare
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE c.relkind IN ('r', 'p') AND NOT c.relispartition AND c.relpersistence <> 't'
		  AND (n.nspname = ANY (current_schemas(false)) OR n.nspname IN (?))
		  AND has_schema_privilege(n.oid, 'USAGE') AND has_table_privilege(c.oid, 'SELECT')
		  AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
		ORDER BY 1, 2`, bun.In(schemas)).Scan(ctx, &tables)
	if err != nil {
		return nil, fmt.Errorf("which tables there are: %w", err)
	}
	return slices.DeleteFunc(tables, func(table storedTable) bool {
		_, ours := whatBecomesOfTables[table.Name]
		return table.Bare && (ours || answered[table.Name]) || answered[table.Schema+"."+table.Name]
	}), nil
}

// filesUnanswered is an error where they uploaded something and no app deletes the files.
func filesUnanswered(ctx context.Context, db bun.IDB, person string) (not, err error) {
	for _, answer := range erasingAnswers() {
		if answer.Files {
			return nil, nil
		}
	}
	const uploads = "v1:common:attachment"
	decl := rowAuthzDeclFor(uploads)
	if decl == nil {
		return nil, fmt.Errorf("whose a row of %s is can't be told on this node", uploads)
	}
	var has bool
	err = db.NewRaw(`SELECT EXISTS (SELECT 1 FROM "MemoryNodes" WHERE concept = ? AND payload->>? IN (?))`,
		uploads, strings.TrimSpace(decl.Owner), bun.In([]string{person, conceptIdentityUser + ":" + person})).Scan(ctx, &has)
	if err == nil && has {
		not = errors.New("no app on this node deletes the files that they uploaded (memql.RegisterErasing)")
	}
	return not, err
}

// mayBeErased judges by what is stored now.
func (e *MemQLEngine) mayBeErased(ctx context.Context, tx bun.IDB, team *wholeTeam, s *accountAccessState, person string) (bool, error) {
	still, err := e.dueByTheDatabase(ctx, removalDay, RemovedDataStays)
	if err != nil || !slices.Contains(still, person) {
		return false, err
	}
	is, row := team.person(person), accountRowPayload(team.rows[person].user)
	at, removed := dayOf(row["removedAt"])
	if !removed || time.Since(at) < RemovedDataStays || row["active"] != false ||
		!is.Known || is.Place != auth.PlaceNone || is.Standing.Place != auth.PlaceNone || team.rows[person].belongs == auth.BelongsElsewhere {
		return false, nil
	}
	if as := auth.StoredRoleInAnyState(row); as == auth.RoleOwner || as == auth.RoleManager {
		return false, nil
	}
	for _, member := range s.members {
		if p := accountRowPayload(member); p["status"] == "active" && BareShortId(stringFromAny(p["userId"])) == person {
			return false, nil
		}
	}
	accounts, err := authorityRows(ctx, tx, conceptAccount)
	return !slices.ContainsFunc(accounts, func(account memorynodes.MemoryNode) bool {
		return BareShortId(stringFromAny(accountRowPayload(account)["ownerUserId"])) == person
	}), err
}

func idsOf(person string) []string { return []string{person, conceptIdentityUser + ":" + person} }

// eraseMarked is the second step. It answers whether this node did it. ofApps are the settings
// that the log names beside the Engine's own.
func (e *MemQLEngine) eraseMarked(caller context.Context, person string, ofApps []HoldsAddress) (did bool, err error) {
	db := e.database()
	if db == nil {
		return false, errNoDatabaseForCatalog
	}
	ctx, cancel := context.WithTimeout(caller, 10*time.Minute)
	defer cancel()
	var written []memorynodes.Node
	err = db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		did = false
		// It reads the whole log, and rows of any age.
		if _, err := tx.ExecContext(ctx, `SET LOCAL statement_timeout = 0; SET LOCAL timescaledb.max_tuples_decompressed_per_dml_transaction = 0`); err != nil {
			return err
		}
		// The lock lets one node do it. The other finds nobody marked.
		if err := lockVersionsOfRows(ctx, tx, []string{conceptIdentityUser + ":" + person}); err != nil {
			return err
		}
		row, there, err := authorityRow(ctx, tx, conceptIdentityUser, person)
		if err != nil {
			return err
		}
		is := accountRowPayload(row)
		if !there || is["active"] != false || stringFromAny(is["erasedAt"]) == "" || stringFromAny(is["removedAt"]) == "" {
			return nil
		}
		x := &erasing{tx: tx, person: person, ids: idsOf(person)}
		if x.addresses, err = theirAddresses(ctx, tx, x.ids); err != nil {
			return err
		}
		if err := errors.Join(x.askTheApps(ctx), x.deleteTheirs(ctx), x.eraseFromSettings(ctx)); err != nil {
			return err
		}
		holds, err := settingsHolding(ctx, tx, x.addresses)
		if err != nil {
			return err
		}
		if err := x.eraseTheAddress(ctx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, accountAuthorityLock); err != nil {
			return err
		}
		ctx, w := e.newAccountAccessWriter(contextWithAuthorityTx(ctx, tx), tx, &accountAccessState{users: map[string]memorynodes.MemoryNode{}}, "", accountAuthorityMutation{}, "personErase")
		epoch, _ := intWithOkFromAny(is["revocationEpoch"])
		left := map[string]any{"displayName": x.nameOf(is), "erasedAt": is["erasedAt"], "active": false, "role": auth.ArrivalRole(""), "primaryEmail": "", "revocationEpoch": epoch}
		if err := w.appendRow(ctx, conceptIdentityUser, person, left); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM "MemoryNodes" WHERE concept = ? AND id IN (?) AND "createdAt" <> ?`,
			conceptIdentityUser, bun.In(x.ids), w.s.users[person].CreatedAt); err != nil {
			return err
		}
		if err := w.record(ctx, personErased, "user", person, map[string]any{"userId": person, "removedAt": is["removedAt"], "settings": append(holds, ofApps...)}); err != nil {
			return err
		}
		var versions int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM "MemoryNodes" WHERE concept = ? AND id IN (?)`, conceptIdentityUser, bun.In(x.ids)).Scan(&versions); err != nil {
			return err
		}
		if versions != 1 {
			return fmt.Errorf("%d versions of the person are left, and it has to be one", versions)
		}
		did, written = true, w.written
		return nil
	})
	if err != nil || !did {
		return false, err
	}
	for concept := range whatBecomes {
		e.InvalidateCacheForConcept(concept)
	}
	for _, concept := range personalKinds() {
		e.InvalidateCacheForConcept(concept)
	}
	e.announceAccountAccessWrites(caller, "", written)
	return true, nil
}

// erasing is somebody who is erased, in the transaction that does it.
type erasing struct {
	tx        bun.Tx
	person    string
	ids       []string // the spellings of their id
	addresses []string // in small letters, those that are nobody else's now
}

// theirAddresses are the addresses that any version of the person's row had, but for one that
// is somebody else's by now.
func theirAddresses(ctx context.Context, db bun.IDB, ids []string) (addresses []string, err error) {
	err = db.NewRaw(`WITH theirs AS (
			SELECT DISTINCT lower(trim(payload->>'primaryEmail')) AS address FROM "MemoryNodes" WHERE concept = ? AND id IN (?)
		), others AS (
			SELECT DISTINCT ON (id) lower(trim(payload->>'primaryEmail')) AS address FROM "MemoryNodes" WHERE concept = ? AND id NOT IN (?) ORDER BY id, "createdAt" DESC
		) SELECT address FROM theirs WHERE address <> '' AND address NOT IN (SELECT address FROM others WHERE address IS NOT NULL) ORDER BY address`,
		conceptIdentityUser, bun.In(ids), conceptIdentityUser, bun.In(ids)).Scan(ctx, &addresses)
	return addresses, err
}

// inSettings are the kinds by which the instance runs, or which say whom it writes to. What such
// a row says now stays as it is: without the address it would do something else. Whoever
// removes somebody is told of it, and changes it.
var inSettings = []string{conceptAccount, "v1:identity:clusterSettings", "v1:platform:globalVariable", "v1:platform:partitionVariable"}

// HoldsAddress is a setting that has the address of somebody in it. One of an app has the app as
// its kind, and as its id what the app calls it (Names).
type HoldsAddress struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

func settingsHolding(ctx context.Context, db bun.IDB, addresses []string) ([]HoldsAddress, error) {
	holds := []HoldsAddress{}
	if len(addresses) == 0 {
		return holds, nil
	}
	patterns := make([]string, len(addresses))
	for i, address := range addresses {
		var err error
		if patterns[i], err = addressInText(address); err != nil {
			return nil, err
		}
	}
	err := db.NewRaw(`SELECT concept AS kind, id FROM (SELECT DISTINCT ON (concept, id) concept, id, payload FROM "MemoryNodes" WHERE concept IN (?) ORDER BY concept, id, "createdAt" DESC) newest
		WHERE payload::text ~* ANY(?) ORDER BY 1, 2`, bun.In(inSettings), pgdialect.Array(patterns)).Scan(ctx, &holds)
	for i := range holds {
		holds[i].ID = BareShortId(holds[i].ID)
	}
	return holds, err
}

// settingsOfApps is settingsHolding for what the apps say of theirs.
func settingsOfApps(ctx context.Context, db *bun.DB, addresses []string) ([]HoldsAddress, error) {
	holds := []HoldsAddress{}
	if len(addresses) == 0 {
		return holds, nil
	}
	asked := erasingAnswers()
	for _, app := range slices.Sorted(maps.Keys(asked)) {
		if asked[app].Names == nil {
			continue
		}
		names, err := asked[app].Names(ctx, db.DB, slices.Clone(addresses))
		if err != nil {
			return nil, fmt.Errorf("which settings of %s have the address: %w", app, err)
		}
		for i, name := range names {
			names[i] = withoutAddresses(name, addresses)
		}
		for _, name := range slices.Sorted(slices.Values(names)) {
			holds = append(holds, HoldsAddress{Kind: app, ID: name})
		}
	}
	return holds, nil
}

// withoutAddresses is the name of a setting without the addresses in it, also as a link has them.
func withoutAddresses(name string, addresses []string) string {
	longest := slices.SortedFunc(slices.Values(addresses), func(a, b string) int { return len(b) - len(a) })
	for _, address := range longest {
		if address != "" {
			name = regexp.MustCompile(`(?i)`+alsoInALink(address)).ReplaceAllLiteralString(name, "")
		}
	}
	if name = strings.TrimSpace(name); name == "" {
		return "a setting"
	}
	return name
}

func personalKinds() []string {
	organizationAppsMu.RLock()
	defer organizationAppsMu.RUnlock()
	kinds := slices.Collect(maps.Keys(onesOwnKinds))
	for concept, shown := range kindsShown {
		if shown.personal {
			kinds = append(kinds, concept)
		}
	}
	slices.Sort(kinds)
	return kinds
}

// deleteTheirs deletes every version of each row that is theirs, by what its newest one says.
func (x *erasing) deleteTheirs(ctx context.Context) error {
	theirs := maps.Clone(whatBecomes)
	for _, concept := range personalKinds() {
		decl := rowAuthzDeclFor(concept)
		if decl == nil || strings.TrimSpace(decl.Owner) == "" {
			return fmt.Errorf("whose a row of %s is can't be told on this node", concept)
		}
		theirs[concept] = afterErasing{person: []string{strings.TrimSpace(decl.Owner)}}
	}
	for _, concept := range slices.Sorted(maps.Keys(theirs)) {
		var named []string
		var args []any
		for _, field := range theirs[concept].person {
			named, args = append(named, "payload->>? IN (?)"), append(args, field, bun.In(x.ids))
		}
		for _, field := range theirs[concept].address {
			if len(x.addresses) > 0 {
				named, args = append(named, "lower(trim(payload->>?)) IN (?)"), append(args, field, bun.In(x.addresses))
			}
		}
		if len(named) == 0 {
			continue
		}
		for _, table := range []string{memorynodes.MemoryNodesTable, memorynodes.SecretMemoryNodesTable} {
			if _, err := x.tx.ExecContext(ctx, `DELETE FROM ? WHERE concept = ? AND id IN (
				SELECT id FROM (SELECT DISTINCT ON (id) id, payload FROM ? WHERE concept = ? ORDER BY id, "createdAt" DESC) newest WHERE `+strings.Join(named, " OR ")+`)`,
				append([]any{bun.Ident(table), concept, bun.Ident(table), concept}, args...)...); err != nil {
				return fmt.Errorf("the rows of %s: %w", concept, err)
			}
		}
	}
	for table, becomes := range whatBecomesOfTables {
		for _, column := range becomes.person {
			if _, err := x.tx.ExecContext(ctx, `DELETE FROM ? WHERE ? IN (?)`, bun.Ident(table), bun.Ident(column), bun.In(x.ids)); err != nil {
				return fmt.Errorf("the rows of %s: %w", table, err)
			}
		}
		for _, column := range becomes.address {
			if len(x.addresses) > 0 {
				if _, err := x.tx.ExecContext(ctx, `DELETE FROM ? WHERE lower(trim(?)) IN (?)`, bun.Ident(table), bun.Ident(column), bun.In(x.addresses)); err != nil {
					return fmt.Errorf("the rows of %s: %w", table, err)
				}
			}
		}
	}
	return nil
}

// eraseFromSettings takes out what the settings have of whoever set the instance up, but for
// the name. The address stays (inSettings).
func (x *erasing) eraseFromSettings(ctx context.Context) error {
	if len(x.addresses) == 0 {
		return nil
	}
	_, err := x.tx.ExecContext(ctx, `UPDATE "MemoryNodes" SET payload = payload || '{"bootstrapPhone": "", "bootstrapPrimaryRole": "", "bootstrapGender": "", "bootstrapBirthdate": ""}'
		WHERE concept = 'v1:identity:clusterSettings' AND lower(trim(payload->>'bootstrapEmail')) IN (?)`, bun.In(x.addresses))
	return err
}

func (x *erasing) askTheApps(ctx context.Context) error {
	asked := erasingAnswers()
	for _, app := range slices.Sorted(maps.Keys(asked)) {
		if asked[app].Erases == nil {
			continue
		}
		if err := asked[app].Erases(ctx, x.tx.Tx, x.person, slices.Clone(x.addresses)); err != nil {
			return fmt.Errorf("what %s stores: %w", app, err)
		}
	}
	return nil
}

// eraseTheAddress takes it out of every row of the Engine's kinds that stays, in each version, but
// for what a setting says now. Somebody else may have had it before them.
func (x *erasing) eraseTheAddress(ctx context.Context) error {
	kinds := append(slices.Sorted(maps.Keys(whatBecomes)), undeclaredKinds()...)
	// An entry about them has their address also where it is somebody else's by now.
	for field, id := range map[string]string{"actorEmail": "actorUserId", "targetEmail": "targetId"} {
		if _, err := x.tx.ExecContext(ctx, `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, ARRAY[?], '""') WHERE concept IN (?) AND payload->>? IN (?) AND payload->>? <> ''`,
			field, bun.In([]string{conceptIdentityAuditEvent, "v1:identity:authActivity"}), id, bun.In(x.ids), field); err != nil {
			return fmt.Errorf("the log: %w", err)
		}
	}
	for _, address := range x.addresses {
		pattern, err := addressInText(address)
		if err != nil {
			return err
		}
		// A phrase that no index helps with, so a part of it that is quick to look for goes first.
		part := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(domainOf(address)) + "%"
		without := func(column, as string) (string, []any) {
			return `? = regexp_replace(?::text, ?, '', 'gi')::` + as, []any{bun.Ident(column), bun.Ident(column), pattern}
		}
		for _, table := range []string{memorynodes.MemoryNodesTable, memorynodes.SecretMemoryNodesTable} {
			for _, column := range []string{"payload", "metadata", "provenance"} {
				set, args := without(column, "jsonb")
				args = append(append([]any{bun.Ident(table)}, args...), pgdialect.Array(kinds), conceptIdentityUser, bun.In(x.ids), bun.In(inSettings), bun.Ident(table), bun.Ident(column), part, bun.Ident(column), pattern)
				if _, err := x.tx.ExecContext(ctx, `UPDATE ? AS n SET `+set+` WHERE concept = ANY(?) AND NOT (concept = ? AND id IN (?))
					AND NOT (concept IN (?) AND "createdAt" = (SELECT max(v."createdAt") FROM ? v WHERE v.concept = n.concept AND v.id = n.id))
					AND ?::text ILIKE ? AND ?::text ~* ?`, args...); err != nil {
					return fmt.Errorf("the address in %s: %w", table, err)
				}
			}
		}
		for _, table := range slices.Sorted(maps.Keys(tablesWithText)) {
			for _, column := range tablesWithText[table] {
				as := "jsonb"
				if column == "note" || column == "detail" {
					as = "text"
				}
				set, args := without(column, as)
				args = append(append([]any{bun.Ident(table)}, args...), bun.Ident(column), pattern)
				if _, err := x.tx.ExecContext(ctx, `UPDATE ? SET `+set+` WHERE ?::text ~* ?`, args...); err != nil {
					return fmt.Errorf("the address in %s: %w", table, err)
				}
			}
		}
	}
	return nil
}

func domainOf(address string) string { return address[strings.LastIndex(address, "@")+1:] }

// addressInText is a pattern of the database for an address in the text of JSON, also as a link
// has it, and not for a longer address that it is a part of.
func addressInText(address string) (string, error) {
	var quoted bytes.Buffer
	enc := json.NewEncoder(&quoted)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(address); err != nil {
		return "", err
	}
	text := strings.TrimSpace(quoted.String())
	exact := alsoInALink(text[1 : len(text)-1])
	// Before it may be a line break or a tab, which JSON writes as a letter.
	return `(?:(?<=\\[nrtbf])|(?<![[:alnum:]._%+'-]))` + exact + `(?![[:alnum:]-]|\.[[:alnum:]])`, nil
}

// alsoInALink is a pattern for an address as it is or as a link has it.
func alsoInALink(address string) string {
	return strings.NewReplacer("@", "(?:@|%40)", `\+`, `(?:\+|%2B)`).Replace(regexp.QuoteMeta(address))
}

// nameOf is the name that stays. An address is none.
func (x *erasing) nameOf(is map[string]any) string {
	for _, name := range []string{stringFromAny(is["displayName"]), stringFromAny(is["firstName"]) + " " + stringFromAny(is["lastName"])} {
		if name = strings.TrimSpace(name); name != "" && !strings.Contains(name, "@") {
			return name
		}
	}
	return nameOfTheErased
}
