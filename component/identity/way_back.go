package identity

import (
	"context"
	"errors"
	"time"

	memqlengine "github.com/MemQL/Engine/component/memql"
)

// way_back.go -- what the sign-in node does about the ways back that a Manager starts for the
// Owner. The engine says what stands (component/memql, way_back.go), http/way_back.go has the
// call, and every sign-in of the Owner ends them (CallOffRecovery).

type wayBackAuthority interface {
	WaysBack(ctx context.Context, reader string, now time.Time) ([]memqlengine.WayBack, error)
	StartWayBack(ctx context.Context, act memqlengine.WayBackAct) (memqlengine.WayBack, error)
	EndWayBack(ctx context.Context, act memqlengine.WayBackAct) error
	TakeOver(ctx context.Context, act memqlengine.WayBackAct) error
	WayBackWaits(ctx context.Context, person string) (bool, error)
	WayBackLinkFor(ctx context.Context, letter memqlengine.IdentityLetter, link memqlengine.NewLink, now time.Time) (time.Time, error)
	SpendWayBackLink(ctx context.Context, link string, by memqlengine.WayBackAct) (bool, error)
}

func (s *Store) waysBack() (wayBackAuthority, error) {
	if engine, ok := s.Engine.(wayBackAuthority); ok {
		return engine, nil
	}
	return nil, errors.New("identity.store: this node has no engine that keeps ways back")
}

// WaysBack are the ways back that stand, for the Owner and the Manager who started them.
func (s *Store) WaysBack(ctx context.Context, reader string, now time.Time) ([]memqlengine.WayBack, error) {
	engine, err := s.waysBack()
	if err != nil {
		return nil, err
	}
	return engine.WaysBack(ctx, reader, now)
}

// StartWayBack starts one. A refusal is a memqlengine.BuiltinRefusal, here and below. With any
// other error nothing was changed.
func (s *Store) StartWayBack(ctx context.Context, act memqlengine.WayBackAct) (memqlengine.WayBack, error) {
	engine, err := s.waysBack()
	if err != nil {
		return memqlengine.WayBack{}, err
	}
	return engine.StartWayBack(ctx, act)
}

// EndWayBack ends one.
func (s *Store) EndWayBack(ctx context.Context, act memqlengine.WayBackAct) error {
	engine, err := s.waysBack()
	if err != nil {
		return err
	}
	return engine.EndWayBack(ctx, act)
}

// TakeOver makes the Manager the Owner once the days have counted.
func (s *Store) TakeOver(ctx context.Context, act memqlengine.WayBackAct) error {
	engine, err := s.waysBack()
	if err != nil {
		return err
	}
	return engine.TakeOver(ctx, act)
}

// WayBackLinkFor stores the link that a letter is about to take to the Owner, by its hash.
func (s *Store) WayBackLinkFor(ctx context.Context, letter memqlengine.IdentityLetter, link memqlengine.NewLink, now time.Time) (time.Time, error) {
	engine, err := s.waysBack()
	if err != nil {
		return time.Time{}, err
	}
	return engine.WayBackLinkFor(ctx, letter, link, now)
}

// SpendWayBackLink uses a link for a passkey up, if a way back made it. An engine that keeps
// none made none.
func (s *Store) SpendWayBackLink(ctx context.Context, link string, by memqlengine.WayBackAct) (bool, error) {
	engine, err := s.waysBack()
	if err != nil {
		return false, nil
	}
	return engine.SpendWayBackLink(ctx, link, by)
}

// wayBackWaits reports whether a way back is open that a sign-in of the person ends.
func (s *Store) wayBackWaits(ctx context.Context, person string) (bool, error) {
	engine, err := s.waysBack()
	if err != nil {
		return false, nil
	}
	return engine.WayBackWaits(ctx, person)
}
