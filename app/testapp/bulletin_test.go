// Package testapp is a MemQL app that exists only for the tests: a notice
// board. It joins the engine the way an app outside the engine does, through
// the registrations its package makes from init() and nothing else: its DSL,
// the guard of its concept, the changes the mesh carries, its own node type
// and its start-up wiring. The engine names it nowhere.
//
// nodes_db_test.go starts the sign-in node, the API node and the board's own
// node on one new database, and shows each part working.
package testapp

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing/fstest"

	"github.com/MemQL/Engine/app"
	"github.com/MemQL/Engine/component/identity/verifier"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/dslfs"
	memqldsl "github.com/MemQL/Engine/dsl"
)

const (
	// boardDomain is the app's DSL domain, and boardNodeType its node's type.
	boardDomain   = "bulletin"
	boardNodeType = "bulletin"
	noticeConcept = "v1:bulletin:notice"
)

const boardConcepts = `/// A notice on the board. The board writes it and shows it to whoever asks, so its row is
/// the instance's own.
@rowAuthz(clusterOwner)
concept notice {
  title   string
  body    string
  status  string
}
`

const boardMutations = `use bulletin.concepts.{ notice }

/// Post a notice to the board.
mutation notice postNotice {
  args {
    noticeId  string!
    title     string!
    body      string!
  }
  insert {
    accept { title, body }
    stamp {
      id:     args.noticeId
      status: "posted"
    }
  }
}

/// Change a notice's status: "posted", or "takenDown" to take it off the board.
mutation notice setNoticeStatus {
  args {
    noticeId  string!
    status    string!
  }
  update {
    accept { status }
    stamp {
      id: args.noticeId
    }
  }
}
`

func init() {
	memqldsl.RegisterTree(boardDomain, fstest.MapFS{
		dslfs.ManifestFile: {Data: []byte(dslfs.Manifest{Language: langparser.LanguageVersion, Edition: langparser.Edition}.Render())},
		"concepts.memql":   {Data: []byte(boardConcepts)},
		"mutations.memql":  {Data: []byte(boardMutations)},
	})
	memql.RegisterWriteGuard(noticeConcept, guardNotice)
	app.WatchChanges(noticeConcept)
	app.RegisterNodeType(boardNodeType, "serves the board's posted notices to anyone")
	app.RegisterWiring("bulletin", wireBoard)
}

// guardNotice is the board's rule for every write to a notice, on any node
// and on any path: a notice has a title, and one of the board's statuses.
func guardNotice(_ context.Context, w *memql.GuardedWrite) error {
	row := w.Row()
	if title, _ := row["title"].(string); strings.TrimSpace(title) == "" {
		return errors.New("a notice needs a title")
	}
	switch status, _ := row["status"].(string); status {
	case "posted", "takenDown":
		return nil
	default:
		return errors.New("a notice is posted or taken down")
	}
}

// wireBoard is the board's start-up wiring. On every node it serves a
// signed-in route that answers who is asking. On its own node it keeps the
// board, current with every change to a notice on whichever node it is
// written, and serves it to anyone.
func wireBoard(w *app.Wiring) error {
	if err := w.Handle(app.Route{Pattern: "GET /bulletin/me", Surface: app.SignedIn, Handler: http.HandlerFunc(whoIsAsking)}); err != nil {
		return err
	}
	if w.NodeType() != boardNodeType {
		return nil
	}
	reader, err := w.Reader(noticeConcept)
	if err != nil {
		return err
	}
	b := &board{reader: reader, logger: w.Logger(), posted: map[string]notice{}}
	if err := w.OnChange(noticeConcept, b.changed); err != nil {
		return err
	}
	return w.Handle(app.Route{Pattern: "GET /bulletin/notices/{id}", Surface: app.Public, Handler: b})
}

func whoIsAsking(rw http.ResponseWriter, r *http.Request) {
	caller, ok := verifier.VerifiedFromContext(r.Context())
	if !ok {
		http.Error(rw, "no signed-in caller", http.StatusUnauthorized)
		return
	}
	_ = json.NewEncoder(rw).Encode(map[string]string{"userId": caller.UserId})
}

type notice struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

// board is the posted notices, as the change of each was last read.
type board struct {
	reader *app.Reader
	logger *slog.Logger
	mu     sync.RWMutex
	posted map[string]notice
}

func (b *board) changed(ctx context.Context, c app.Change) {
	row, found, err := b.reader.Get(ctx, c.Concept, c.ID)
	if err != nil {
		b.logger.Warn("the board could not read a changed notice", "id", c.ID, "error", err)
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if status, _ := row.Fields["status"].(string); !found || status != "posted" {
		delete(b.posted, c.ID)
		return
	}
	title, _ := row.Fields["title"].(string)
	body, _ := row.Fields["body"].(string)
	b.posted[c.ID] = notice{Title: title, Body: body}
}

func (b *board) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	b.mu.RLock()
	n, ok := b.posted[r.PathValue("id")]
	b.mu.RUnlock()
	if !ok {
		http.NotFound(rw, r)
		return
	}
	rw.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(rw).Encode(n)
}
