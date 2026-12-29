package memql

// builtin_rights_gate_test.go -- every builtin of this repository that asks for no right, and
// why it needs none (builtin_rights.go). It needs no database: it reads declarations.

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

var builtinsWithoutARight = map[string]string{
	// What the server alone calls. Each handler asks for that first.
	"accounts.accountNoticesSend":            "its handler: only the engine's own automation accountNotices",
	"identity.configureSelfAccount":          "its handler: only the server, when somebody claims the instance",
	"identity.groupArchiveForAccount":        "its handler: only the server, when an account is archived",
	"identity.groupEnsureForAccount":         "its handler: only the server, when an account is written",
	"identity.groupEnsureOperatorMembership": "its handler: only the server, for whoever comes to look after the instance",

	// What the owner of the instance alone calls. Each handler asks for that first.
	"common.dataOrigins":             "its handler: only the owner of the instance",
	"identity.transferRowOwnership":  "its handler: only the owner of the instance",
	"platform.closedChunkCompaction": "its handler: only the owner of the instance",
	"platform.conceptRetentionSweep": "its handler: only the owner of the instance",

	// What goes by the account, the group or the person that it is about. No one right says it.
	"accounts.accountAccess":             "its handler: whoever manages the account, by its rows, which gives no right",
	"accounts.accountAccessUpdate":       "its handler: whoever manages the account, by its rows, and anybody to leave a group",
	"accounts.accountOwnerChangePreview": "its handler: the owner of the account, and of the instance",
	"identity.groupArchive":              "its handler: whoever manages the account of the group, by its rows; for a group without one, the right to update groups",
	"identity.groupCreate":               "its handler: whoever manages the account that it names, by its rows; without an account nobody makes a group",
	"identity.groupMemberAdd":            "its handler: whoever manages the account of the group, by its rows; for a group without one, the right to update groups, for people below the caller and never themselves",
	"identity.groupMemberRemove":         "its handler: whoever manages the account of the group, by its rows; for a group without one or an archived one, the right to update groups, for people below the caller; and anybody to take themselves out",
	"identity.groupPeople":               "its handler: the right to update groups, in the organization of this one, and for the staff of the instance only where its account shows them its people",
	"identity.groupUpdate":               "its handler: whoever manages the account of the group, by its rows; for a group without one, the right to update groups",
	"identity.personInvitationCallOff":   "its handler: whoever admits people, or manages the account that the invitation is for; one for an owner, only the owner of the instance; to anybody else it is not there",
	"identity.personInvite":              "its handler: the person themselves, or their agent provider with their approval; into the instance's own account whoever admits people, into another whoever manages it, for roles below their own; a new owner, only the owner of the instance",
	"identity.personInviteCheck":         "its handler: whom personInvite lets in, without the approval; it writes nothing",
	"rbac.effectiveAccessForSubject":     "its handler: administrators and above, for nobody above themselves, and for a client's people whoever manages them, or the owner",
	"rbac.grantRevoke":                   "its handler: as grantSet, by the grant that is stored",
	"rbac.grantSet":                      "its handler: the right to update a principal, for what the caller has themselves, for whoever ranks no higher and is not the caller, and for an account's people and groups only whoever manages it",
	"rbac.roleCreate":                    "its handler: the right to create a role, below the caller's own, with nothing that the caller has not",
	"rbac.roleDeactivate":                "its handler: the right to update a role, below the caller's own, that is not predefined and that nobody has",
	"rbac.roleUpdate":                    "its handler: the right to update a role, below the caller's own, that is not predefined, with nothing that the caller has not",

	// What is about the caller, and takes nobody else's name.
	"accounts.accountSwitch":             "the caller's own session, to an account that they are in",
	"accounts.myAccounts":                "the caller's own accounts and recovery key; and to an owner that a recovery key of somebody else waits, when it opens and what that person owns, without who it is",
	"common.authCheckPermission":         "whether the caller has a role",
	"common.authResolveUser":             "who the caller is",
	"rbac.effectiveCapabilitiesForActor": "what the caller may do",
	"rbac.myPermissions":                 "what the caller may do",

	// What everybody on the team has.
	"accounts.teamPeople": "its handler: whoever has a place, who is told names and places and no address",

	// What shows rows as any read does.
	"common.conceptRowsSearch": "the rows that the caller reads anyway",
	"common.previewInsert":     "whether a row is there with exactly what the caller has written, and nothing else of it; of a kind that says who reads it, only to whoever is shown the row",

	// What reads no row.
	"common.concepts":             "what the program declares",
	"common.contentId":            "worked out of what the caller has written",
	"common.databaseHealthCheck":  "whether the database answers, and how fast; which nodes decide differently, only to whoever may change people",
	"common.databaseStats":        "how many connections to the database are open",
	"common.dateKeyInTimezone":    "a date",
	"common.functions":            "what the program declares",
	"common.help":                 "what the program declares",
	"common.memqlGrammar":         "the language",
	"common.memqlVocabulary":      "the language",
	"common.serviceVersion":       "which version this is",
	"common.shapeHelp":            "what the program declares",
	"common.shapeTemplates":       "what the program declares",
	"common.validate":             "worked out of what the caller has written",
	"rbac.rbacCanCreatePrincipal": "compares ranks that the caller names",
	"rbac.rbacGovernPrincipal":    "compares ranks that the caller names",
}

func TestEveryBuiltinWithoutARightSaysWhyItNeedsNone(t *testing.T) {
	engine := newQuietEngine(t)
	require.NoError(t, engine.Init(loadedConceptRegistry(t)))
	require.NoError(t, CheckBuiltinRights(engine.Functions().Snapshot(), builtinsWithoutARight))
}

func TestTheListOfBuiltinsWithoutARightNoticesAChange(t *testing.T) {
	list := map[string]string{"notes.noteRead": "it shows the caller's own notes"}
	builtins := func(more ...*Function) map[string]*Function {
		all := map[string]*Function{
			"notes.noteRead":  {Name: "noteRead", Origin: "unified:notes/builtins.memql", Type: FunctionTypeBuiltin, Enabled: true},
			"notes.noteShare": {Name: "noteShare", Origin: "unified:notes/builtins.memql", Type: FunctionTypeBuiltin, Enabled: true, RequiresCapability: CapabilityRequirement{Verb: auth.VerbExecute, Resource: "app:notes/share"}},
			"notes.noteEnd":   {Name: "noteEnd", Origin: "unified:notes/builtins.memql", Type: FunctionTypeBuiltin, Enabled: true, RequiresRank: "admin"},
			"notes.allNotes":  {Name: "allNotes", Origin: "unified:notes/queries.memql", FunctionKind: "query", Enabled: true},
		}
		for _, fn := range more {
			all["notes."+fn.Name] = fn
		}
		return all
	}
	require.NoError(t, CheckBuiltinRights(builtins(), list))
	for name, tc := range map[string]struct {
		functions map[string]*Function
		list      map[string]string
		says      string
	}{
		"a new one": {builtins(&Function{Name: "noteSweep", Origin: "unified:notes/builtins.memql", Type: FunctionTypeBuiltin, Enabled: true}), list,
			"notes.noteSweep asks for no right: "},
		"one that is off": {builtins(&Function{Name: "noteSweep", Origin: "unified:notes/builtins.memql", Type: FunctionTypeBuiltin}), list,
			"notes.noteSweep asks for no right: "},
		"half a right": {builtins(&Function{Name: "noteSweep", Origin: "unified:notes/builtins.memql", Type: FunctionTypeBuiltin, Enabled: true, RequiresCapability: CapabilityRequirement{Verb: "read"}}), list,
			"notes.noteSweep asks for no right: "},
		"one that asks for a right now": {builtins(&Function{Name: "noteRead", Origin: "unified:notes/builtins.memql", Type: FunctionTypeBuiltin, Enabled: true, RequiresRank: "admin"}), list,
			"notes.noteRead asks for a right now: "},
		"one that is gone":   {builtins(), map[string]string{"notes.noteRead": "x", "notes.noteOld": "x"}, "notes.noteOld is no builtin: "},
		"a query":            {builtins(), map[string]string{"notes.noteRead": "x", "notes.allNotes": "x"}, "notes.allNotes is no builtin: "},
		"no functions":       {nil, list, "there is no builtin among these functions"},
		"no builtin":         {map[string]*Function{"notes.allNotes": builtins()["notes.allNotes"]}, nil, "there is no builtin among these functions"},
		"a line without why": {builtins(), map[string]string{"notes.noteRead": " "}, "notes.noteRead has a line that does not say why"},
	} {
		t.Run(name, func(t *testing.T) {
			err := CheckBuiltinRights(tc.functions, tc.list)
			require.ErrorContains(t, err, tc.says)
			require.NotContains(t, err.Error(), "\n", "one problem")
		})
	}
}
