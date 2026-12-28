package identity

import (
	"strings"
	"testing"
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
	want := InvitationLetter{ApprovalLink: exampleLink(request), Invitation: "i-" + request.RequestHash[:12], Role: "member"}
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
					if letter != want {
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
