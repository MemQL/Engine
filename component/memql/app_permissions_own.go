package memql

import "github.com/MemQL/Engine/component/auth"

// The permissions of the rights that the engine's own constructs ask for and its
// own seeds give, under the apps whose screens show them.
func init() {
	auth.RegisterPermissions("settings", auth.Core,
		auth.Permission{
			ID: "language", Says: "See which language features this instance has",
			For: auth.ForOwnerAndManager, Money: auth.NotMoney,
			Opens: []auth.VerbResource{{Verb: auth.VerbRead, Resource: "app:settings/language"}},
		},
		auth.Permission{
			ID: "automations", Says: "See the automations",
			For: auth.ForTeam, Money: auth.NotMoney,
			Opens: []auth.VerbResource{{Verb: auth.VerbRead, Resource: "app:cluster/automations"}},
		},
	)
	auth.RegisterPermissions("accounts", auth.Core,
		auth.Permission{
			ID: "keep", Says: "Look after records without an account",
			For: auth.ForOwner, Money: auth.NotMoney,
			Opens: []auth.VerbResource{
				{Verb: auth.VerbExecute, Resource: "app:accounts/inventory"},
				{Verb: auth.VerbExecute, Resource: "app:accounts/move"},
				{Verb: auth.VerbExecute, Resource: "app:accounts/placement"},
				{Verb: auth.VerbRead, Resource: "app:accounts/placement"},
			},
		},
	)
}
