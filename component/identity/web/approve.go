package web

import (
	"errors"
	"net/http"
	"regexp"
	"time"

	"github.com/MemQL/Engine/component/identity"
)

// approvePage is what the page of a request shows while it waits, and Request is
// what it hands to its script: the id from its own address. Digits is whether the
// device shows a number, which the person has to type. The page never says it: who is
// sent the page of a stranger's device could read it there, and see no such device.
type approvePage struct {
	Instance  string
	Company   string // the account its person works in, "" when it is called as the instance is
	Request   string
	Assistant string // "" when a device asks
	Says      []part
	Details   [][]part
	Digits    bool
}

// endedPage is the page of a request that nobody can answer any more. Says is what
// became of it, and Then what that means. Request is there while the change that was
// approved may still leave a link: the page's script goes on asking for it, in the tab
// that was touched in.
type endedPage struct {
	Instance string
	Says     string
	Then     string
	Request  string
}

// ended is what the page says of a request in each state but waiting. An approval
// changes nothing by itself: who asked takes it, and does then what it is for.
var ended = map[string]endedPage{
	identity.ApprovalGiven:   {Says: "Approved. Go back to the page you came from, which finishes it."},
	identity.ApprovalTaken:   {Says: "This request was approved and used.", Then: "Opening it again changes nothing."},
	identity.ApprovalRefused: {Says: "This request was declined.", Then: "Nothing was changed."},
	identity.ApprovalExpired: {Says: "This request has ended.",
		Then: "It was open for ten minutes. Nothing was changed. If you still want it, go back and ask for it again."},
}

// becameOf is what became of a request by now, or false while it waits. A device's
// person goes back to the device, and not to a page.
func becameOf(asked *identity.ApprovalRequestRow, now time.Time) (page endedPage, over bool) {
	state := asked.StateAt(now)
	switch page, over = ended[state]; {
	case asked.OutOfTries():
		page.Says = "This request has ended."
		page.Then = "A wrong number was typed five times. Nothing was changed. If you still want it, start again on your device."
	case state == identity.ApprovalGiven && !asked.OfAnAssistant():
		page.Says = "Approved. Go back to your device, which finishes it."
	}
	return page, over
}

// handleApprove answers GET /approve?request=<id> with what an app asks a person to
// approve, before they touch anything. Their answer is in component/identity/http,
// approvals.go.
//
// Whoever has the address reads the page: who is asking to see it is not known before
// a passkey is touched. The address is with who asked and with whom they gave it to,
// for ten minutes. Once a request has ended, the page says that and no longer what was
// asked.
//
// It is on every sign-in host, because a passkey belongs to one domain.
func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request) {
	// The page that opened this tab lets go of it. It could otherwise send the tab to
	// another request between the reading and the touch.
	w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
	if _, ok := s.originOf(w, r); !ok {
		return
	}
	id := r.URL.Query().Get("request")
	asked, err := s.request(r, id)
	if err != nil {
		s.failOnReading(w, r, "the request cannot be read", err)
		return
	}
	if asked == nil {
		s.render(w, r, http.StatusNotFound, "ended", endedPage{Instance: s.instanceName(), Says: "There is no such request.",
			Then: "It may be from an earlier day. Opening this page changes nothing."})
		return
	}
	now := time.Now()
	if page, over := becameOf(asked, now); over {
		page.Instance = s.instanceName()
		if asked.MayLeaveLink(now) {
			page.Request = id
		}
		s.render(w, r, http.StatusOK, "ended", page)
		return
	}
	page := approvePage{Instance: s.instanceName(), Request: id, Assistant: identity.ShownName(asked.Assistant),
		Says: isolated(identity.ShownName(asked.Says)), Digits: asked.Number != ""}
	if company := identity.ShownName(asked.AccountName); company != page.Instance {
		page.Company = company
	}
	for _, line := range asked.Details {
		page.Details = append(page.Details, isolated(identity.ShownName(line)))
	}
	s.render(w, r, http.StatusOK, "approve", page)
}

// request is the request with this id, or nil when there is none.
func (s *Server) request(r *http.Request, id string) (*identity.ApprovalRequestRow, error) {
	if s.Store == nil {
		return nil, errors.New("no store is wired")
	}
	if id == "" {
		return nil, nil
	}
	return s.Store.LookupApprovalRequest(r.Context(), identity.HashSessionToken(id))
}

// part is a stretch of a sentence. One that is written from right to left stands apart
// from the others on the page.
type part struct {
	Text        string
	RightToLeft bool
}

// rightToLeft finds the words of the scripts that run from right to left, one after the
// other. It goes by the blocks of those scripts, with the code points in them that nobody
// uses yet (Unicode Standard Annex 9, section 3.2).
var rightToLeft = regexp.MustCompile(rightToLeftWord + `(?:\s+` + rightToLeftWord + `)*`)

const rightToLeftWord = `[\x{0590}-\x{08ff}\x{fb1d}-\x{fdff}\x{fe70}-\x{fefe}\x{10800}-\x{10fff}\x{1e800}-\x{1efff}]+`

// isolated cuts a sentence into its parts. The names in one were chosen by other
// people. After a name that runs from right to left, a browser moves a number that
// follows to the name's other side, and the sentence says something else than what is
// approved. So each such name is a part of its own.
func isolated(text string) []part {
	var parts []part
	from := 0
	for _, at := range rightToLeft.FindAllStringIndex(text, -1) {
		if at[0] > from {
			parts = append(parts, part{Text: text[from:at[0]]})
		}
		parts = append(parts, part{Text: text[at[0]:at[1]], RightToLeft: true})
		from = at[1]
	}
	if from < len(text) {
		parts = append(parts, part{Text: text[from:]})
	}
	return parts
}
