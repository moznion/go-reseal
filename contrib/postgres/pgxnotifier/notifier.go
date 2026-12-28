// Package pgxnotifier tells a reseal managed.Engine that key sets changed,
// with PostgreSQL LISTEN on a connection of github.com/jackc/pgx/v5.
//
// It belongs to the key set store of the postgres package: run
// postgres.NotifySchema once after postgres.KeySetSchema, and a
// managed.Engine with a [Notifier] reads the key sets soon after a change
// was committed instead of at its next poll. Notifications only bring the
// next read forward; an Engine without them, or with a Notifier that cannot
// connect, polls as usual.
//
// The package is a module of its own because LISTEN needs a connection that
// database/sql does not offer: only a program that uses pgxnotifier
// requires pgx/v5. With another driver, implement managed.KeyNotifier on that
// driver's listener and the channel postgres.NotifyChannel.
//
// Errors of Listen wrap the driver's error, which can contain connection
// details. managed.Engine does not read them; a caller that does must treat
// them as sensitive.
package pgxnotifier

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/moznion/go-reseal/contrib/postgres"
	"github.com/moznion/go-reseal/managed"
)

// ErrInvalidArgument reports a configuration without Connect.
var ErrInvalidArgument = errors.New("reseal/pgxnotifier: invalid argument")

const (
	// listenTimeout bounds the LISTEN statement and a check of the
	// connection.
	listenTimeout = 10 * time.Second
	// defaultCheckInterval is how long the Notifier waits for a
	// notification before it checks that its connection still answers.
	defaultCheckInterval = 30 * time.Second
)

// Config configures a Notifier.
type Config struct {
	// Connect opens a connection to the primary of the database that
	// holds the key set tables. The Notifier calls it once per Listen and
	// closes the connection when Listen returns. Required.
	//
	// The connection is used for LISTEN only and stays open while the
	// Engine runs; it must not come from a pool that hands it to others,
	// and a connection pooler in transaction mode does not deliver
	// notifications.
	Connect func(ctx context.Context) (*pgx.Conn, error)
}

// Notifier tells a managed.Engine that key sets changed, with PostgreSQL
// LISTEN on the channel of postgres.NotifySchema. It implements
// managed.KeyNotifier and is safe for concurrent use.
//
// A notification only makes the Engine read the key sets through its
// KeyStore; see managed.KeyNotifier. PostgreSQL delivers a notification
// when the transaction that changed the key sets commits, so the read that
// follows sees the change.
type Notifier struct {
	connect       func(ctx context.Context) (*pgx.Conn, error)
	checkInterval time.Duration
}

var _ managed.KeyNotifier = (*Notifier)(nil)

// New returns a Notifier. It opens no connection; Listen does.
func New(cfg Config) (*Notifier, error) {
	if cfg.Connect == nil {
		return nil, fmt.Errorf("%w: connect is nil", ErrInvalidArgument)
	}
	return &Notifier{connect: cfg.Connect, checkInterval: defaultCheckInterval}, nil
}

// Listen opens a connection, subscribes, calls changed once, and then calls
// changed for every notification until ctx ends or the connection fails.
// While no notification arrives it checks every 30 seconds that the
// connection still answers. It returns the error of ctx when ctx ended and
// an error that wraps the driver's otherwise; a standby refuses LISTEN, so
// Listen fails on one.
func (n *Notifier) Listen(ctx context.Context, changed func()) error {
	conn, err := n.connect(ctx)
	if err != nil {
		return fmt.Errorf("reseal/pgxnotifier: connect to listen: %w", err)
	}
	if conn == nil {
		return errors.New("reseal/pgxnotifier: connect to listen: no connection")
	}
	defer func() {
		// ctx has usually ended here; the goodbye gets a time of its own.
		closing, cancel := context.WithTimeout(context.Background(), listenTimeout)
		defer cancel()
		_ = conn.Close(closing)
	}()

	listening, cancel := context.WithTimeout(ctx, listenTimeout)
	_, err = conn.Exec(listening, "LISTEN "+postgres.NotifyChannel)
	cancel()
	if err != nil {
		return listenError(ctx, "listen", err)
	}
	// Changes that were committed before this point were not announced
	// to this connection.
	changed()
	for {
		waiting, cancel := context.WithTimeout(ctx, n.checkInterval)
		_, err := conn.WaitForNotification(waiting)
		cancel()
		switch {
		case err == nil:
			changed()
		case errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil && !conn.IsClosed():
			// Nothing arrived. A connection that was cut without a
			// word looks the same, so ask it.
			checking, cancel := context.WithTimeout(ctx, listenTimeout)
			err := conn.Ping(checking)
			cancel()
			if err != nil {
				return listenError(ctx, "check the connection", err)
			}
		default:
			return listenError(ctx, "wait for a notification", err)
		}
	}
}

// listenError returns the error of ctx when ctx has ended, and err with the
// step that failed otherwise.
func listenError(ctx context.Context, step string, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return fmt.Errorf("reseal/pgxnotifier: %s: %w", step, err)
}
