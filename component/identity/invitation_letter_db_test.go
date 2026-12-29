package identity

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
)

// A LETTER IS ONE NODE'S AND THE PAGE KEEPS ITS LINK. It waits sealed, whoever reads it
// deletes it, and the link for the page of the same request is another row.
func TestAnInvitationsLetterIsTakenOnce(t *testing.T) {
	store, db, person := linkStore(t)
	if store == nil {
		return
	}
	request := takenRequest(t, store, db, person)
	forgetRow(t, db, approvalLinkConcept, strings.TrimPrefix(request.ID, "v1:identity:approvalRequest:")+letterRow)
	want := InvitationLetter{ApprovalLink: exampleLink(request), Invitation: "i-" + request.RequestHash[:12], Role: "member", Roles: []string{"First", "Second"}}
	if err := store.LeaveApprovalLink(asServer(), request, want.ApprovalLink); err != nil {
		t.Fatal(err)
	}
	if err := store.LeaveInvitationLetter(asServer(), request, want); err != nil {
		t.Fatal(err)
	}
	var rows []string
	if err := db.NewRaw(`SELECT payload::text FROM "MemoryNodes" WHERE concept = ?`, approvalLinkConcept).Scan(asServer(), &rows); err != nil {
		t.Fatal(err)
	}
	if all := strings.Join(rows, " "); strings.Contains(all, "the-secret") || strings.Contains(all, want.For) {
		t.Error("a letter waits unsealed")
	}
	got := make(chan int, 4)
	for range cap(got) {
		go func() {
			letters, err := store.TakeInvitationLetters(asServer())
			if err != nil {
				t.Error(err)
			}
			mine := 0
			for _, letter := range letters {
				if letter.Invitation == want.Invitation {
					mine++
					if !reflect.DeepEqual(letter, want) {
						t.Errorf("the letter reads as %+v, want %+v", letter, want)
					}
				}
			}
			got <- mine
		}()
	}
	times := 0
	for range cap(got) {
		times += <-got
	}
	if times != 1 {
		t.Errorf("one letter was taken %d times", times)
	}
	if link, err := store.TakeApprovalLink(asServer(), request); err != nil || link == nil || link.URL != want.URL {
		t.Errorf("the page reads %v, %v", link, err)
	}
}

// WHO WAITS FOR A LETTER LEARNS WHAT BECAME OF IT, and one that no node takes is taken back,
// so none is sent after the person was told that it was not.
func TestSomebodyWaitsForAnInvitationToBeEmailed(t *testing.T) {
	store, db, _ := linkStore(t)
	if store == nil {
		return
	}
	t.Cleanup(LettersWait(2*time.Second, 2*time.Second))
	for name, c := range map[string]struct {
		takes, says, sent bool
	}{
		"it went":              {takes: true, says: true, sent: true},
		"it did not go":        {takes: true, says: true},
		"nobody says":          {takes: true},
		"nobody sends letters": {},
	} {
		t.Run(name, func(t *testing.T) {
			id := "waits-" + strings.ReplaceAll(name, " ", "-") + "-" + time.Now().Format("150405.000000")
			forgetRow(t, db, approvalLinkConcept, id+letterRow)
			forgetRow(t, db, "v1:identity:invitation", id)
			if _, err := store.Engine.Execute(auth.ContextWithInternalOrigin(asServer()), `mutation createUserInvitation(invitationId: "`+id+`", email: "kit@example.test", tokenHash: "`+id+`", expiresAt: "`+time.Now().Add(time.Hour).UTC().Format(time.RFC3339)+`", inviterId: "somebody")`); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(asServer())
			cancel() // the caller has gone: what was begun is brought to its end
			answer := make(chan error, 1)
			go func() {
				answer <- store.MailInvitation(ctx, InvitationLetter{ApprovalLink: ApprovalLink{URL: "https://identity.example.test/invitation?code=the-secret", For: "kit@example.test", Until: time.Now().Add(time.Hour)}, Invitation: id, Role: "member"})
			}()
			for end := time.Now().Add(time.Second); c.takes && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
				letters, err := store.TakeInvitationLetters(asServer())
				if err != nil {
					t.Fatal(err)
				}
				if len(letters) == 0 {
					continue
				}
				if c.says {
					if err := store.RecordInvitationMailed(asServer(), id, c.sent); err != nil {
						t.Fatal(err)
					}
				}
				break
			}
			err := <-answer
			if (err == nil) != c.sent {
				t.Errorf("who waited is told %v", err)
			}
			if err != nil && strings.Contains(err.Error(), "the-secret") {
				t.Error("the link is in the error")
			}
			if letters, err := store.TakeInvitationLetters(asServer()); err != nil || len(letters) != 0 {
				t.Errorf("%d letters still wait, %v", len(letters), err)
			}
		})
	}
}
