// Package sqlite opens the SQL storage layer (sqlstore/db) on SQLite.
//
// It is the only package that links the SQLite driver (mattn/go-sqlite3,
// through gorm.io/driver/sqlite, which requires cgo): a binary that never
// imports it carries no SQLite driver. It supplies the [db.Driver] for SQLite:
// the result-code error vocabulary, the isolation levels SQLite provides, and
// read-only enforcement the driver does not.
//
// [Open] applies the production configuration of spec §3.2: WAL, foreign keys,
// immediate transactions, a busy timeout and full synchronous writes, on every
// pooled connection. There is no process lock: SQLite is always opened for
// shared access (one application plus the admin CLI writing the same file), and
// correctness between processes comes from SQLite's own locking.
package sqlite

import (
	"context"
	"database/sql"
	stderrors "errors"
	"net/url"
	"strings"

	"github.com/mattn/go-sqlite3"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/agile-crypto/citius-core/errors"
	"github.com/agile-crypto/citius-core/sqlstore/db"
)

// Settings Open applies to every pooled connection, as mattn/go-sqlite3 DSN
// parameters (each one is applied when the driver opens a connection, so a
// connection the pool opens later gets it too).
//
// The first three are what correctness depends on, so a DSN that sets them to
// anything else is refused. The last two are tunable: a DSN value is kept.
var (
	enforcedParams = []dsnParam{
		{names: []string{"_journal_mode", "_journal"}, value: "WAL"}, // readers do not block the writer
		{names: []string{"_foreign_keys", "_fk"}, value: "1"},        // off by default, per connection
		{names: []string{"_txlock"}, value: "immediate"},             // writer lock taken at BEGIN
	}
	defaultParams = []dsnParam{
		{names: []string{"_busy_timeout", "_timeout"}, value: "5000"}, // ms to wait for the writer lock
		{names: []string{"_synchronous", "_sync"}, value: "FULL"},     // a commit survives power loss
	}
)

type dsnParam struct {
	names []string // the canonical name first, then the aliases the driver accepts
	value string
}

// Open opens a SQLite database file and returns a ready [db.DB].
//
// dsn is a file path or a file: URI, optionally with mattn/go-sqlite3
// parameters. Open adds the production settings (see [enforcedParams] and
// [defaultParams]), refuses a DSN that contradicts an enforced one with
// CodeInvalidArgument, and checks after connecting that WAL and foreign keys
// are in effect. An in-memory database cannot use WAL and is refused.
//
// Available options: those of [db.New].
func Open(ctx context.Context, dsn string, opt ...db.Option) (*db.DB, error) {
	const op errors.Op = "sqlite.Open"

	configured, err := configureDSN(ctx, dsn)
	if err != nil {
		return nil, errors.Wrap(ctx, op, err)
	}
	h, err := db.New(ctx, NewDriver(sqlite.New(sqlite.Config{DSN: configured})), opt...)
	if err != nil {
		return nil, errors.Wrap(ctx, op, err)
	}
	if err := h.Execute(ctx, verifySettings); err != nil {
		_ = h.Close()
		return nil, errors.Wrap(ctx, op, err)
	}
	return h, nil
}

// configureDSN returns dsn with the production parameters added. A DSN that
// cannot be parsed, or contradicts an enforced setting, is CodeInvalidArgument.
func configureDSN(ctx context.Context, dsn string) (string, error) {
	const op errors.Op = "sqlite.configureDSN"

	path, rawQuery, _ := strings.Cut(dsn, "?")
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "", errors.Wrap(ctx, op, err, errors.WithCode(errors.CodeInvalidArgument),
			errors.WithMessage("malformed DSN parameters"))
	}
	for _, p := range enforcedParams {
		for _, name := range p.names {
			if v := query.Get(name); v != "" && !strings.EqualFold(v, p.value) {
				return "", errors.New(ctx, op, errors.CodeInvalidArgument,
					"DSN sets %s=%s; the storage layer requires %s", name, v, p.value)
			}
			query.Del(name)
		}
		query.Set(p.names[0], p.value)
	}
	for _, p := range defaultParams {
		set := false
		for _, name := range p.names {
			set = set || query.Get(name) != ""
		}
		if !set {
			query.Set(p.names[0], p.value)
		}
	}
	return path + "?" + query.Encode(), nil
}

// verifySettings checks on a live connection that the settings took effect.
// WAL is refused silently by SQLite for an in-memory database, and foreign keys
// by a build compiled without them; either would leave the layer running
// without a guarantee it relies on. A setting not in effect is
// CodeFailedPrecondition.
func verifySettings(ctx context.Context, g *gorm.DB) error {
	const op errors.Op = "sqlite.verifySettings"

	var mode string
	if err := g.WithContext(ctx).Raw("PRAGMA journal_mode").Scan(&mode).Error; err != nil { // gorm-classic: no model
		return errors.Wrap(ctx, op, err, errors.WithCode(errors.CodeUnavailable))
	}
	if !strings.EqualFold(mode, "wal") {
		return errors.New(ctx, op, errors.CodeFailedPrecondition,
			"journal_mode is %q, want wal (an in-memory database cannot use WAL)", mode)
	}
	var fk int
	if err := g.WithContext(ctx).Raw("PRAGMA foreign_keys").Scan(&fk).Error; err != nil { // gorm-classic: no model
		return errors.Wrap(ctx, op, err, errors.WithCode(errors.CodeUnavailable))
	}
	if fk != 1 {
		return errors.New(ctx, op, errors.CodeFailedPrecondition, "foreign_keys is off")
	}
	return nil
}

// NewDriver returns the SQLite [db.Driver] over dialector, for callers that build
// the dialector themselves (an existing *sql.DB, a wrapped driver name).
func NewDriver(dialector gorm.Dialector) db.Driver {
	return driver{dialector: dialector}
}

type driver struct {
	dialector gorm.Dialector
}

// driver must implement db.Driver; checked at compile time.
var _ db.Driver = driver{}

// Name is the dialect name the SQLite driver reports through Dialect.
const Name = "sqlite"

func (driver) Dialect() string { return Name }

func (d driver) Dialector() gorm.Dialector { return d.dialector }

// ClassifyError reads the result codes from mattn/go-sqlite3's sqlite3.Error,
// which exposes them as struct fields with no accessor, so the type is named
// here: the one place in the codebase that does. It returns false for an error
// that is not a sqlite3.Error, or a result code outside the vocabulary.
func (driver) ClassifyError(err error) (db.Class, bool) {
	var sqliteErr sqlite3.Error
	if !stderrors.As(err, &sqliteErr) {
		return db.Class{}, false
	}
	return classifyResultCode(sqliteErr.Code, sqliteErr.ExtendedCode)
}

// CheckTxOptions accepts only the isolation levels SQLite provides. Its driver
// accepts every sql.IsolationLevel while implementing only serializable
// behaviour, so a silently dropped level would leave a caller believing a
// guarantee was in force.
func (driver) CheckTxOptions(ctx context.Context, opts db.TxOptions) error {
	switch opts.Isolation {
	case db.IsolationDefault, db.IsolationSerializable:
		return nil
	default:
		return errors.New(ctx, "sqlite.(driver).CheckTxOptions", errors.CodeNotImplemented,
			"isolation level %d is not supported by SQLite", opts.Isolation)
	}
}

// SQLTxOptions returns empty options: the SQLite driver ignores the isolation
// level and the read-only flag, so read-only is enforced in AfterBegin instead.
func (driver) SQLTxOptions(db.TxOptions) *sql.TxOptions { return &sql.TxOptions{} }

// AfterBegin enforces read-only with PRAGMA query_only. The driver accepts a
// read-only transaction and then executes writes in it.
func (driver) AfterBegin(ctx context.Context, tx *gorm.DB, opts db.TxOptions) error {
	if !opts.ReadOnly {
		return nil
	}
	return tx.WithContext(ctx).Exec("PRAGMA query_only = ON").Error // gorm-classic: no model
}

// BeforeEnd clears query_only before COMMIT or ROLLBACK. The pragma belongs to
// the connection, not to the transaction, so leaving it set would make the
// pooled connection read-only for its next user. PRAGMA is not transactional
// in SQLite, so it runs while the transaction is still open.
func (driver) BeforeEnd(ctx context.Context, tx *gorm.DB, opts db.TxOptions) error {
	if !opts.ReadOnly {
		return nil
	}
	return tx.WithContext(ctx).Exec("PRAGMA query_only = OFF").Error // gorm-classic: no model
}

// classifyResultCode maps a SQLite result code to a [db.Class]. The extended
// code is read first, because SQLite reports different situations under the
// primary code BUSY, and they call for different responses:
//
//   - BUSY_SNAPSHOT: in WAL mode, a transaction that began as a reader tried to
//     write after another connection committed. Its snapshot is stale and SQLite
//     did not wait, because waiting cannot fix it; rerunning the unit of work
//     at once can. This is what PostgreSQL's 40001 means, so it is CodeConflict
//     with [db.ErrSerializationFailure], retried by DoTx. The layer begins every
//     transaction IMMEDIATE, so it arises only when another tool writes the file
//     with deferred transactions.
//   - BUSY_RECOVERY: another process is recovering the WAL after a crash. It
//     clears shortly, so it is retried as a conflict too.
//   - any other BUSY: another connection held the writer lock for the whole
//     busy_timeout, which SQLite already spent waiting. Retrying would wait
//     busy_timeout again per attempt, so it is CodeUnavailable, which DoTx does
//     not retry: the store is held by another writer and the caller decides.
//   - LOCKED: a conflict inside one connection (a statement still open on a
//     table being altered, or shared-cache mode), not contention between
//     processes. Rerunning does not help: CodeInternal.
//
// See spec §5.1.
func classifyResultCode(code sqlite3.ErrNo, extended sqlite3.ErrNoExtended) (db.Class, bool) {
	switch extended {
	case sqlite3.ErrBusySnapshot, sqlite3.ErrBusyRecovery:
		return db.Class{Code: errors.CodeConflict, Reason: db.ErrSerializationFailure}, true
	}
	switch code {
	case sqlite3.ErrBusy:
		return db.Class{Code: errors.CodeUnavailable}, true
	case sqlite3.ErrLocked:
		return db.Class{Code: errors.CodeInternal}, true
	case sqlite3.ErrCorrupt, sqlite3.ErrNotADB, sqlite3.ErrIoErr, sqlite3.ErrFull:
		// Corruption, an unreadable file, an I/O failure or a full disk: the same
		// family PostgreSQL reports as class 53, 58 and XX.
		return db.Class{Code: errors.CodeDataLoss}, true
	case sqlite3.ErrReadonly:
		// A write in a WithReadOnly transaction (query_only), the SQLite form of
		// PostgreSQL's 25006.
		return db.Class{Code: errors.CodeInvalidArgument}, true
	case sqlite3.ErrConstraint:
		// Reached only when TranslateError did not fold the constraint onto a GORM
		// sentinel: a CHECK or NOT NULL violation rather than a unique or foreign
		// key one.
		return db.Class{Code: errors.CodeInvalidArgument}, true
	}
	return db.Class{}, false
}
