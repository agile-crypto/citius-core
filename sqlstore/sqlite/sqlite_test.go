package sqlite

import (
	"context"
	"database/sql"
	stderrors "errors"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/agile-crypto/citius-core/errors"
	"github.com/agile-crypto/citius-core/sqlstore/db"
)

func TestClassifyError_ResultCodes(t *testing.T) {
	tests := []struct {
		name     string
		code     sqlite3.ErrNo
		extended sqlite3.ErrNoExtended
		want     errors.Code
		reason   error
	}{
		// D6: BUSY is split by extended code.
		{"BUSY_SNAPSHOT", sqlite3.ErrBusy, sqlite3.ErrBusySnapshot, errors.CodeConflict, db.ErrSerializationFailure},
		{"BUSY_RECOVERY", sqlite3.ErrBusy, sqlite3.ErrBusyRecovery, errors.CodeConflict, db.ErrSerializationFailure},
		{"BUSY (plain)", sqlite3.ErrBusy, sqlite3.ErrNoExtended(sqlite3.ErrBusy), errors.CodeUnavailable, nil},
		{"BUSY (no extended code)", sqlite3.ErrBusy, 0, errors.CodeUnavailable, nil},
		{"LOCKED", sqlite3.ErrLocked, sqlite3.ErrNoExtended(sqlite3.ErrLocked), errors.CodeInternal, nil},
		{"LOCKED_SHAREDCACHE", sqlite3.ErrLocked, sqlite3.ErrLockedSharedCache, errors.CodeInternal, nil},
		{"CORRUPT", sqlite3.ErrCorrupt, 0, errors.CodeDataLoss, nil},
		{"NOTADB", sqlite3.ErrNotADB, 0, errors.CodeDataLoss, nil},
		{"IOERR", sqlite3.ErrIoErr, 0, errors.CodeDataLoss, nil},
		{"FULL", sqlite3.ErrFull, 0, errors.CodeDataLoss, nil},
		{"READONLY", sqlite3.ErrReadonly, 0, errors.CodeInvalidArgument, nil},
		{"CONSTRAINT", sqlite3.ErrConstraint, 0, errors.CodeInvalidArgument, nil},
	}
	d := NewDriver(nil)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			class, ok := d.ClassifyError(sqlite3.Error{Code: tc.code, ExtendedCode: tc.extended})
			require.True(t, ok)
			require.Equal(t, tc.want, class.Code)
			require.Equal(t, tc.reason, class.Reason)
		})
	}

	_, ok := d.ClassifyError(sqlite3.Error{Code: sqlite3.ErrMisuse})
	require.False(t, ok, "MISUSE is not in the vocabulary")
}

// Only SQLite errors are read: a PostgreSQL serialization failure is not
// mistaken for anything here, and the message alone does not classify.
func TestClassifyError_OnlyReadsResultCodes(t *testing.T) {
	d := NewDriver(nil)
	_, ok := d.ClassifyError(&sqlStateError{code: "40001"})
	require.False(t, ok)
	_, ok = d.ClassifyError(stderrors.New("database is locked"))
	require.False(t, ok)
}

// sqlStateError stands in for another dialect's error carrying a SQLSTATE, so
// the test needs no PostgreSQL driver: citius-core never links pgx.
type sqlStateError struct{ code string }

func (e *sqlStateError) Error() string {
	return "ERROR: could not serialize access (SQLSTATE " + e.code + ")"
}
func (e *sqlStateError) SQLState() string { return e.code }

// A real BUSY reaches the classifier as a sqlite3.Error with its code intact.
// Asserting only on fabricated values would keep passing if the driver stopped
// handing back that type: this provokes one.
//
// The holder takes the write lock at BEGIN (_txlock=immediate) and the second
// writer does not wait (_busy_timeout=0). A plain BUSY means the busy_timeout
// was spent waiting, so it is CodeUnavailable and DoTx does not retry it (D6).
func TestClassifyError_RealBusy(t *testing.T) {
	ctx := context.Background()
	dsn := "file:" + filepath.Join(t.TempDir(), "busy.db") + "?_busy_timeout=0&_txlock=immediate"

	holder, err := Open(ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = holder.Close() })
	require.NoError(t, holder.Underlying().Exec("CREATE TABLE t (id TEXT PRIMARY KEY)").Error) // gorm-classic: schema arrangement

	other, err := Open(ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = other.Close() })

	tx := holder.Underlying().Begin() // gorm-classic: a transaction held open across the test
	require.NoError(t, tx.Error)
	t.Cleanup(func() { _ = tx.Rollback() })
	require.NoError(t, tx.WithContext(ctx).Exec("INSERT INTO t VALUES ('a')").Error) // gorm-classic: no model

	busy := other.Underlying().WithContext(ctx).Exec("INSERT INTO t VALUES ('b')").Error // gorm-classic: no model
	require.Error(t, busy, "the second writer must be refused while the first holds the lock")

	var sqliteErr sqlite3.Error
	require.True(t, stderrors.As(busy, &sqliteErr), "the driver's own error type must reach the layer, got %T", busy)
	require.Equal(t, sqlite3.ErrBusy, sqliteErr.Code)
	class, ok := NewDriver(nil).ClassifyError(busy)
	require.True(t, ok)
	require.Equal(t, errors.CodeUnavailable, class.Code)

	// And through the layer: Execute translates it to CodeUnavailable, with the
	// driver's own error reachable for a caller that needs to tell busy apart.
	err = other.Execute(ctx, func(ctx context.Context, g *gorm.DB) error {
		return g.WithContext(ctx).Exec("INSERT INTO t VALUES ('c')").Error // gorm-classic: no model
	})
	require.True(t, errors.IsUnavailable(err), "got %v", err)
	require.NotErrorIs(t, err, db.ErrSerializationFailure)
	require.True(t, stderrors.As(err, &sqliteErr), "the driver error stays reachable")

	// DoTx does not retry it: one attempt, not one busy_timeout per attempt.
	attempts := 0
	err = other.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
		attempts++
		return tx.Execute(ctx, func(ctx context.Context, g *gorm.DB) error {
			return g.WithContext(ctx).Exec("INSERT INTO t VALUES ('d')").Error // gorm-classic: no model
		})
	})
	require.True(t, errors.IsUnavailable(err), "got %v", err)
	require.LessOrEqual(t, attempts, 1, "a plain BUSY must not be retried")
}

// A real BUSY_SNAPSHOT: a deferred transaction reads, another connection
// commits a write, and the first then tries to write on its stale WAL snapshot.
// The layer never begins deferred transactions, so this is what another tool
// writing the file (the sqlite3 shell, say) gets; it is retryable.
func TestClassifyError_RealBusySnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot.db")
	open := func(t *testing.T) *sql.DB {
		t.Helper()
		g, err := gorm.Open(sqlite.Open(path+"?_journal_mode=WAL&_txlock=deferred&_busy_timeout=0"), &gorm.Config{})
		require.NoError(t, err)
		sqlDB, err := g.DB()
		require.NoError(t, err)
		sqlDB.SetMaxOpenConns(1)
		t.Cleanup(func() { _ = sqlDB.Close() })
		return sqlDB
	}
	reader, writer := open(t), open(t)
	_, err := writer.Exec("CREATE TABLE t (id TEXT PRIMARY KEY)")
	require.NoError(t, err)

	tx, err := reader.Begin()
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	var n int
	require.NoError(t, tx.QueryRow("SELECT count(*) FROM t").Scan(&n), "the read opens the snapshot")

	_, err = writer.Exec("INSERT INTO t VALUES ('a')")
	require.NoError(t, err, "the other connection commits a write")

	_, err = tx.Exec("INSERT INTO t VALUES ('b')")
	require.Error(t, err)

	var sqliteErr sqlite3.Error
	require.True(t, stderrors.As(err, &sqliteErr), "got %T", err)
	require.Equal(t, sqlite3.ErrBusySnapshot, sqliteErr.ExtendedCode)
	class, ok := NewDriver(nil).ClassifyError(err)
	require.True(t, ok)
	require.Equal(t, errors.CodeConflict, class.Code)
	require.Equal(t, db.ErrSerializationFailure, class.Reason)
}

// ---------------------------------------------------------------------------
// Open: production settings (spec §3.2)
// ---------------------------------------------------------------------------

func TestConfigureDSN(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name string
		dsn  string
		want map[string]string
	}{
		{"plain path gets every setting", "/var/lib/citius/keys.db", map[string]string{
			"_journal_mode": "WAL", "_foreign_keys": "1", "_txlock": "immediate",
			"_busy_timeout": "5000", "_synchronous": "FULL",
		}},
		{"tunable values are kept", "file:k.db?_busy_timeout=250&_sync=NORMAL", map[string]string{
			"_busy_timeout": "250", "_sync": "NORMAL", "_txlock": "immediate",
		}},
		{"an enforced value already right is accepted, alias included", "k.db?_journal=wal&_fk=1", map[string]string{
			"_journal_mode": "WAL", "_foreign_keys": "1",
		}},
		{"other parameters pass through", "k.db?cache=private&mode=rwc", map[string]string{
			"cache": "private", "mode": "rwc",
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := configureDSN(ctx, tc.dsn)
			require.NoError(t, err)
			_, rawQuery, _ := strings.Cut(got, "?")
			q, err := url.ParseQuery(rawQuery)
			require.NoError(t, err)
			for k, v := range tc.want {
				require.Equal(t, v, q.Get(k), "%s in %s", k, got)
			}
			require.Empty(t, q.Get("_journal"), "aliases of enforced settings are replaced")
			require.Empty(t, q.Get("_fk"))
		})
	}
}

// A DSN that contradicts what correctness depends on is refused, not overridden
// silently: its author asked for something the layer will not provide.
func TestConfigureDSN_RefusesContradiction(t *testing.T) {
	for _, dsn := range []string{
		"k.db?_journal_mode=DELETE",
		"k.db?_journal=MEMORY",
		"k.db?_foreign_keys=0",
		"k.db?_fk=false",
		"k.db?_txlock=deferred",
	} {
		t.Run(dsn, func(t *testing.T) {
			_, err := configureDSN(context.Background(), dsn)
			require.True(t, errors.IsInvalidArgument(err), "got %v", err)
		})
	}
}

// Every pooled connection gets the settings, not only the first one.
func TestOpen_AppliesSettingsOnEveryConnection(t *testing.T) {
	ctx := context.Background()
	h, err := Open(ctx, filepath.Join(t.TempDir(), "settings.db"), db.WithMaxOpenConns(4))
	require.NoError(t, err)
	t.Cleanup(func() { _ = h.Close() })

	sqlDB, err := h.Underlying().DB()
	require.NoError(t, err)
	conns := make([]*sql.Conn, 0, 4)
	for range 4 {
		c, err := sqlDB.Conn(ctx)
		require.NoError(t, err)
		conns = append(conns, c)
	}
	for i, c := range conns {
		var mode, sync string
		var fk, busy int
		require.NoError(t, c.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode))
		require.NoError(t, c.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk))
		require.NoError(t, c.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busy))
		require.NoError(t, c.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&sync))
		require.Equal(t, "wal", strings.ToLower(mode), "connection %d", i)
		require.Equal(t, 1, fk, "connection %d", i)
		require.Equal(t, 5000, busy, "connection %d", i)
		require.Equal(t, "2", sync, "connection %d: FULL", i)
	}
	for _, c := range conns {
		require.NoError(t, c.Close())
	}
}

// An in-memory database cannot use WAL; Open refuses it rather than running
// without the guarantee.
func TestOpen_InMemory_Refused(t *testing.T) {
	h, err := Open(context.Background(), ":memory:")
	require.Nil(t, h)
	require.True(t, errors.IsFailedPrecondition(err), "got %v", err)
}

// Foreign keys are enforced: a dangling reference is CodeFailedPrecondition
// with ErrForeignKeyViolated, where without the pragma it would be stored.
func TestOpen_ForeignKeysEnforced(t *testing.T) {
	ctx := context.Background()
	h, err := Open(ctx, filepath.Join(t.TempDir(), "fk.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = h.Close() })
	// gorm-classic: schema arrangement
	require.NoError(t, h.Underlying().Exec("CREATE TABLE parent (id TEXT PRIMARY KEY)").Error)
	require.NoError(t, h.Underlying().Exec("CREATE TABLE child (id TEXT PRIMARY KEY, parent_id TEXT NOT NULL REFERENCES parent(id))").Error)

	err = h.Execute(ctx, func(ctx context.Context, g *gorm.DB) error {
		return g.WithContext(ctx).Exec("INSERT INTO child VALUES (?, ?)", "c", "missing").Error // gorm-classic: no model
	})
	require.True(t, errors.IsFailedPrecondition(err), "got %v", err)
	require.ErrorIs(t, err, db.ErrForeignKeyViolated)
}

func TestDriver_TxOptions(t *testing.T) {
	d := NewDriver(nil)
	require.Equal(t, "sqlite", d.Dialect())

	for _, tc := range []struct {
		level db.IsolationLevel
		ok    bool
	}{
		{db.IsolationDefault, true},
		{db.IsolationSerializable, true},
		{db.IsolationReadCommitted, false},
		{db.IsolationRepeatableRead, false},
		{db.IsolationReadOnlyDeferrable, false},
	} {
		err := d.CheckTxOptions(context.Background(), db.TxOptions{Isolation: tc.level})
		if tc.ok {
			require.NoError(t, err)
		} else {
			require.True(t, errors.IsNotImplemented(err), "level %d: got %v", tc.level, err)
		}
	}

	require.Equal(t, &sql.TxOptions{}, d.SQLTxOptions(db.TxOptions{ReadOnly: true}),
		"the driver ignores isolation and read-only; query_only enforces it instead")
}
