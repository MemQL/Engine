package dbtest

import (
	"context"
	"database/sql/driver"

	"github.com/uptrace/bun/driver/pgdriver"
)

// WatchedCommits is a connector for a test of a commit that goes wrong. Whoever changed
// something then has an error, and the change may be stored all the same.
type WatchedCommits struct {
	*pgdriver.Connector
	// Before is asked before each query and each statement that is executed. Its error is theirs.
	Before func(statement string) error
	// Commit stands in for each commit. It has the last statement that the transaction executed,
	// and what commits it. After an error of it the connection is gone, and with it a transaction
	// that was not committed.
	Commit func(last string, commit func() error) error
}

func (w *WatchedCommits) Connect(ctx context.Context) (driver.Conn, error) {
	cn, err := w.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &watchedConn{Conn: cn.(*pgdriver.Conn), by: w}, nil
}

type watchedConn struct {
	*pgdriver.Conn
	by   *WatchedCommits
	last string
}

func (c *watchedConn) ExecContext(ctx context.Context, statement string, args []driver.NamedValue) (driver.Result, error) {
	if err := c.by.Before(statement); err != nil {
		return nil, err
	}
	c.last = statement
	return c.Conn.ExecContext(ctx, statement, args)
}

func (c *watchedConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if err := c.by.Before(query); err != nil {
		return nil, err
	}
	return c.Conn.QueryContext(ctx, query, args)
}

func (c *watchedConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	tx, err := c.Conn.BeginTx(ctx, opts)
	c.last = ""
	return watchedTx{tx, c}, err
}

type watchedTx struct {
	driver.Tx
	on *watchedConn
}

func (tx watchedTx) Commit() error {
	err := tx.on.by.Commit(tx.on.last, tx.Tx.Commit)
	if err != nil {
		_ = tx.on.Close()
	}
	return err
}
