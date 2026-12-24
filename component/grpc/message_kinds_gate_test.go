package memql

// message_kinds_gate_test.go -- what each message of a client is for, written down a second
// time. It needs no database and no stream: it reads the protocol.
//
// Which of them a badge may not send, and before which of them everybody else is asked about
// their credential, goes by messageKindOf (message_kinds.go), and so do the tests that try it.
// Here each message stands by name. One that is new is a decision, and so is one that is for
// something else from now on, and each is made in two places.

import (
	"testing"
)

var whatEachMessageIsFor = map[string]string{
	"client_hello":   "control",
	"ack":            "control",
	"cancel_request": "control",
	"unsubscribe":    "control",
	"rotate_auth":    "control",

	"execute_query":      "open",
	"subscribe":          "open",
	"concepts_list":      "open",
	"concepts_subscribe": "open",
	"dsl_spec":           "open",
	"my_access":          "open",

	"create_badge":           "restricted",
	"revoke_badge":           "restricted",
	"revoke_current_session": "restricted",
	"revoke_all_sessions":    "restricted",
	"revoke_session":         "restricted",
	"set_sign_in_policy":     "restricted",
	"create_account_token":   "restricted",
	"revoke_account_token":   "restricted",
	"node_maintenance":       "restricted",
	"identity_admin":         "restricted",
}

func TestEveryMessageOfAClientSaysWhatItIsFor(t *testing.T) {
	messages := everyMessage()
	for name, message := range messages {
		is, named := map[messageKind]string{messageControl: "control", messageOpen: "open", messageRestricted: "restricted"}[messageKindOf(message)]
		switch {
		case !named:
			t.Errorf("messageKindOf (component/grpc/message_kinds.go) does not name %s, so it is restricted. "+
				"Put it under messageRestricted if something it changes is still there when the stream is over: a badge does not send it then, "+
				"and anybody else is asked whether their credential still stands. Put it under messageOpen if it reads, or runs a statement "+
				"that the engine judges, and under messageControl if it runs the stream itself. Then put it into whatEachMessageIsFor.", name)
		case is != whatEachMessageIsFor[name]:
			t.Errorf("%s is %s in messageKindOf (component/grpc/message_kinds.go) and %q in whatEachMessageIsFor: say the same in both", name, is, whatEachMessageIsFor[name])
		}
	}
	for name := range whatEachMessageIsFor {
		if messages[name] == nil {
			t.Errorf("whatEachMessageIsFor has %s, and a client can send no such message", name)
		}
	}
}

// A STREAM THAT MAY SEND FEW MESSAGES SENDS NOTHING RESTRICTED. Each of these has a list of
// what it lets through, and none of them is asked for a person's own session.
func TestNoListOfWhatAStreamMaySendHasARestrictedMessage(t *testing.T) {
	for whose, lets := range map[string]func(any) bool{
		"an app's run or a service account": isServiceAccountPayload,
		"an assistant":                      isAssistantPayload,
		"whoever has not signed in":         isAnonymousPayload,
	} {
		through := 0
		for name, message := range everyMessage() {
			if !lets(message.GetPayload()) {
				continue
			}
			through++
			if messageKindOf(message).restricted() {
				t.Errorf("%s may send %s, which is restricted", whose, name)
			}
		}
		if through == 0 {
			t.Errorf("%s may send nothing, so this looked at nothing", whose)
		}
	}
}
