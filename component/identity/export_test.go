package identity

import "time"

// LettersWait sets how long MailInvitation waits, until undo is called.
func LettersWait(taken, sent time.Duration) (undo func()) {
	before, during := letterWaits, letterIsSent
	letterWaits, letterIsSent = taken, sent
	return func() { letterWaits, letterIsSent = before, during }
}
