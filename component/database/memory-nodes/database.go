package memoryNodes

import (
	"os"
	"strings"

	"github.com/MemQL/Engine/component/database"
	"github.com/MemQL/Engine/core/common"
)

type MemoryNodesDatabase struct {
	*database.TimescaleDBDatabase
}

const (
	ComponentName                = common.ComponentName("memoryNodesDB")
	memoryNodesDatabaseEnvPrefix = "MEMORY_NODES_DATABASE_"
)

func loadMemoryNodesEnvDatabaseOptions() (database.DatabaseEnvOptions, error) {
	opts, err := database.LoadDatabaseEnvOptions(database.DatabaseEnvLoader{Prefix: memoryNodesDatabaseEnvPrefix})
	if err != nil {
		return opts, err
	}
	// MEMQL_DATABASE_DSN names the instance database. When it is set it
	// wins over the MEMORY_NODES_DATABASE_DSN the prefix reader resolves.
	if dsn := strings.TrimSpace(os.Getenv("MEMQL_DATABASE_DSN")); dsn != "" {
		opts.DSN = dsn
	}
	return opts, nil
}

func loadMemoryNodesDatabaseArgs() ([]database.DatabaseArg, error) {
	options, err := loadMemoryNodesEnvDatabaseOptions()

	if err != nil {
		return nil, err
	}

	return database.EnvOptionsToArgs(options)
}

func NewMemoryNodesDatabase(args ...database.DatabaseArg) (*MemoryNodesDatabase, error) {
	parsedArgs, err := loadMemoryNodesDatabaseArgs()

	if err != nil {
		return nil, err
	}

	combinedArgs := append(parsedArgs, args...)

	db, err := database.NewTimescaleDBDatabase(ComponentName, combinedArgs...)

	if err != nil {
		return nil, err
	}

	return &MemoryNodesDatabase{TimescaleDBDatabase: db}, nil
}
