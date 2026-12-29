package app

import (
	"context"
	"time"
)

// sendIdentityLetters sends the letters that something waits for, once now and then every ten
// seconds. A job of every sign-in node that sends email: each letter is one node's at a time, and
// one that did not go is taken again later (component/memql, identity_letters.go).
func (a *App) sendIdentityLetters(ctx context.Context, send func(context.Context)) {
	for next := time.Tick(10 * time.Second); ; <-next {
		send(ctx)
	}
}
