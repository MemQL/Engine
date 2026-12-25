package app

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"

	"github.com/MemQL/Engine/component/database"
	memoryNodesDatabase "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/masterkey"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/logger"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// masterKeyCommand is the program run as `master-key status|check`: where
// replacing the instance's master key stands (component/masterkey), or whether
// the second key still opens anything here. It is for whoever can run the
// installation's programs, and runs once beside the nodes, with the settings of
// one of them.
//
// It reads, and there is no argument that starts a replacement: an owner does
// that, on the instance's own page. The answer stands alone on standard output,
// and what went wrong on standard error. The exit status is 0 when it is told,
// and for check when the second key opens nothing; 1 when it opens something, or
// nobody could look; 2 for a wrong command line.
func masterKeyCommand(args []string) int {
	if len(args) != 1 || args[0] != "status" && args[0] != "check" {
		fmt.Fprintln(os.Stderr, "usage: master-key status|check")
		return 2
	}
	service, err := masterKeyFromEnv()
	left := false
	if err == nil && args[0] == "status" {
		err = printWhereItStands(service)
	} else if err == nil {
		left, err = printWhatIsLeft(service)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "master-key %s: %v\n", args[0], err)
	}
	if err != nil || left {
		return 1
	}
	return 0
}

// masterKeyFromEnv is a node's part in replacing the master key without the
// node. The database is not started: it only opens sessions of its own.
func masterKeyFromEnv() (*masterkey.Service, error) {
	var base database.Database
	db, err := memoryNodesDatabase.NewMemoryNodesDatabase(base.WithLoggerWriter(os.Stderr), base.WithLoggerLevel(slog.LevelWarn))
	if err != nil {
		return nil, err
	}
	return masterkey.New(masterkey.Options{
		DB:           db.BunDB,
		OpenSession:  db.OpenMaintenanceSession,
		OpenMain:     db.OpenMainSession,
		Concepts:     memoryNodesDatabase.DefaultRegistry(),
		SignInOrigin: (*App)(nil).signInOrigin, // the settings alone
	})
}

func printWhereItStands(service *masterkey.Service) error {
	// The kinds of record say which of them hold a credential. What else there is
	// to say about them is no answer to what was asked.
	log := logger.New(memql.ComponentName, os.Stderr, slog.LevelError)
	memqldsl.MountRuntimeDomainsFromEnv(log)
	if _, err := memql.LoadUnifiedConcepts(log); err != nil {
		return err
	}
	is, err := service.Status(context.Background())
	if err != nil {
		return err
	}
	text, err := json.MarshalIndent(is, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Println(string(text))
	return err
}

func printWhatIsLeft(service *masterkey.Service) (left bool, err error) {
	places, err := service.Look(context.Background())
	switch {
	case len(places) > 0:
		fmt.Println("The second key still opens something here:")
		for _, p := range places {
			fmt.Printf("  %s: %d\n", p.Table, p.Values)
		}
	case err == nil:
		fmt.Println("The second key opens nothing here.")
	}
	return len(places) > 0, err
}
