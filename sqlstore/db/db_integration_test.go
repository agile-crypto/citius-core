package db_test

// Construction, Execute and DoTx.
//
// Arrangement and raw assertions go straight to GORM (the g handle returned by
// setupDB); the act step goes through the layer.

import (
	"context"
	stderrors "errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	gormsqlite "gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/agile-crypto/citius-core/errors"
	"github.com/agile-crypto/citius-core/sqlstore/db"
	"github.com/agile-crypto/citius-core/sqlstore/sqlite"
)

// retryableErr builds an error the default classifier retries, so a handler can
// simulate a lost race without provoking a real one.
func retryableErr() error {
	return errors.Wrap(context.Background(), "db.test", db.ErrSerializationFailure,
		errors.WithCode(errors.CodeConflict), errors.WithMessage("simulated serialization failure"))
}

// create inserts v through the layer.
func create[T any](ctx context.Context, h db.Handle, v *T) error {
	return h.Execute(ctx, func(ctx context.Context, tx *gorm.DB) error {
		return gorm.G[T](tx).Create(ctx, v)
	})
}

// lookupUser reads a user by id through the layer.
func lookupUser(ctx context.Context, h db.Handle, id string) (*User, error) {
	var u User
	err := h.Execute(ctx, func(ctx context.Context, tx *gorm.DB) error {
		var err error
		u, err = gorm.G[User](tx).Where("public_id = ?", id).Take(ctx)
		return err
	})
	return &u, err
}

func userExists(t *testing.T, g *gorm.DB, id string) bool {
	t.Helper()
	var n int64
	require.NoError(t, g.Model(&User{}).Where("public_id = ?", id).Count(&n).Error)
	return n > 0
}

// ---------------------------------------------------------------------------
// Construction and lifecycle
// ---------------------------------------------------------------------------

func TestNew_Success(t *testing.T) {
	h, err := db.New(context.Background(), sqlite.NewDriver(gormsqlite.Open(testDBPath(t, ""))))
	require.NoError(t, err)
	t.Cleanup(func() { _ = h.Close() })

	require.Equal(t, sqlite.Name, h.Dialect())
	require.False(t, h.IsTx())
}

func TestNew_NilDriver_InvalidArgument(t *testing.T) {
	h, err := db.New(context.Background(), nil)

	require.Error(t, err)
	require.Nil(t, h)
	require.True(t, errors.IsInvalidArgument(err), "got %v", err)
}

// unnamedDriver is a working driver that reports no dialect name.
type unnamedDriver struct{ db.Driver }

func (unnamedDriver) Dialect() string { return "" }

// A driver must name its dialect: Handle.Dialect is how repositories branch.
func TestNew_UnnamedDialect_InvalidArgument(t *testing.T) {
	d := unnamedDriver{sqlite.NewDriver(gormsqlite.Open(testDBPath(t, "unnamed")))}
	h, err := db.New(context.Background(), d)

	require.Error(t, err)
	require.Nil(t, h)
	require.True(t, errors.IsInvalidArgument(err), "got %v", err)
}

// The pool settings reach sql.DB, not merely the option struct.
func TestNew_AppliesPoolConfiguration(t *testing.T) {
	h, _ := setupDB(t, db.WithMaxOpenConns(7))

	sqlDB, err := h.Underlying().DB()
	require.NoError(t, err)
	require.Equal(t, 7, sqlDB.Stats().MaxOpenConnections)
}

// A statement issued through a db.DB built by db.New reaches the logger given
// with WithLogger: logged with WithDebug, and not without it, even on a logger
// that emits Debug.
func TestNew_InstallsLogger(t *testing.T) {
	for _, tc := range []struct {
		name   string
		opts   []db.Option
		logged bool
	}{
		{"WithDebug", []db.Option{db.WithDebug()}, true},
		{"without WithDebug", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			buf, logger := captureLogs(t, slog.LevelDebug)

			opts := append([]db.Option{db.WithLogger(logger)}, tc.opts...)
			h, err := db.New(ctx, sqlite.NewDriver(gormsqlite.Open(testDBPath(t, "logger"))), opts...)
			require.NoError(t, err)
			t.Cleanup(func() { _ = h.Close() })

			require.NoError(t, h.Execute(ctx, func(ctx context.Context, tx *gorm.DB) error {
				return tx.WithContext(ctx).Exec("SELECT 4242").Error // gorm-classic: no model
			}))

			found := false
			for _, r := range decodeRecords(t, buf) {
				if r.Msg == db.LogMsgQuery && strings.Contains(r.SQL, "SELECT 4242") {
					found = true
				}
			}
			require.Equal(t, tc.logged, found, "statement record:\n%s", buf.String())
		})
	}
}

type openTarget struct {
	name    string
	dialect string
	open    func(ctx context.Context, dsn string, opt ...db.Option) (*db.DB, error)
	dsn     func(t *testing.T) string
	bad     string
}

func openTargets() []openTarget {
	return []openTarget{
		{"SQLite", sqlite.Name, sqlite.Open,
			func(t *testing.T) string { return testDBPath(t, "open") },
			"", // set per test: a directory, which SQLite can neither open nor create
		},
	}
}

func TestOpen_Success(t *testing.T) {
	for _, tc := range openTargets() {
		t.Run(tc.name, func(t *testing.T) {
			h, err := tc.open(context.Background(), tc.dsn(t))
			require.NoError(t, err)
			t.Cleanup(func() { _ = h.Close() })

			require.Equal(t, tc.dialect, h.Dialect())
			require.NoError(t, h.Ping(context.Background()))
		})
	}
}

func TestOpen_InvalidDSN_Fails(t *testing.T) {
	for _, tc := range openTargets() {
		t.Run(tc.name, func(t *testing.T) {
			dsn := tc.bad
			if dsn == "" {
				dsn = t.TempDir()
			}
			h, err := tc.open(context.Background(), dsn)
			require.Error(t, err)
			require.Nil(t, h)
		})
	}
}

func TestDB_Close_Idempotent(t *testing.T) {
	h, _ := setupDB(t)
	require.NoError(t, h.Close())
	require.NoError(t, h.Close())
}

// A statement after Close is CodeUnavailable, not CodeInternal.
func TestDB_OperationAfterClose_Unavailable(t *testing.T) {
	ctx := context.Background()
	h, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	require.NoError(t, h.Close())

	_, err := lookupUser(ctx, h, users[0].PublicId)
	require.Error(t, err)
	require.True(t, errors.IsUnavailable(err), "want unavailable, got %v", err)
}

// ---------------------------------------------------------------------------
// Execute
// ---------------------------------------------------------------------------

func TestExecute_RunsFnOnLiveHandle(t *testing.T) {
	ctx := context.Background()
	h, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	calls := 0
	var found User
	require.NoError(t, h.Execute(ctx, func(ctx context.Context, tx *gorm.DB) error {
		calls++
		var err error
		found, err = gorm.G[User](tx).Where("public_id = ?", users[0].PublicId).Take(ctx)
		return err
	}))
	require.Equal(t, 1, calls)
	require.Equal(t, users[0].Email, found.Email)
}

func TestExecute_NilFn_InvalidArgument(t *testing.T) {
	h, _ := setupDB(t)
	err := h.Execute(context.Background(), nil)
	require.True(t, errors.IsInvalidArgument(err), "got %v", err)
}

// GORM errors returned by fn are translated; the original stays reachable.
func TestExecute_TranslatesErrors(t *testing.T) {
	ctx := context.Background()
	h, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	_, err := lookupUser(ctx, h, "usr_missing")
	require.True(t, errors.IsNotFound(err), "got %v", err)
	require.ErrorIs(t, err, gorm.ErrRecordNotFound)

	dup := newUser("Dup", "admin")
	dup.PublicId = users[0].PublicId
	err = create(ctx, h, dup)
	require.True(t, errors.IsAlreadyExists(err), "got %v", err)
}

// An error fn returns that already carries a code keeps it.
func TestExecute_PreservesDomainCode(t *testing.T) {
	ctx := context.Background()
	h, _ := setupDB(t)

	err := h.Execute(ctx, func(ctx context.Context, _ *gorm.DB) error {
		return errors.New(ctx, "db.test", errors.CodePolicyViolation, "denied")
	})
	require.True(t, errors.IsPolicyViolation(err), "got %v", err)
}

// An open breaker rejects without calling fn, as CodeUnavailable.
func TestExecute_CircuitBreakerOpen(t *testing.T) {
	ctx := context.Background()
	cb := &stubBreaker{}
	h, _ := setupDB(t, db.WithCircuitBreaker(cb))
	cb.Open = true // after db.New, whose Ping goes through the breaker too

	ran := false
	err := h.Execute(ctx, func(context.Context, *gorm.DB) error { ran = true; return nil })
	require.False(t, ran)
	require.True(t, errors.IsUnavailable(err), "got %v", err)

	// A failure of fn itself is not reported as an open circuit.
	cb.Open = false
	sentinel := stderrors.New("boom")
	err = h.Execute(ctx, func(context.Context, *gorm.DB) error { return sentinel })
	require.ErrorIs(t, err, sentinel)
	require.False(t, errors.IsUnavailable(err), "got %v", err)
}

// The query timeout reaches fn through the ctx it is handed, and tx carries the
// same context for the classic API.
func TestExecute_QueryTimeout(t *testing.T) {
	ctx := context.Background()
	h, _ := setupDB(t)

	err := h.Execute(ctx, func(ctx context.Context, tx *gorm.DB) error {
		_, hasDeadline := ctx.Deadline()
		require.True(t, hasDeadline, "fn's ctx carries the query timeout")
		require.Equal(t, ctx, tx.Statement.Context, "tx carries the same context")
		<-ctx.Done()
		return ctx.Err()
	}, db.WithQueryTimeout(10*time.Millisecond))
	require.True(t, errors.IsUnavailable(err), "got %v", err)
}

// A generic terminal call given fn's ctx is bound by the query timeout. The
// generics API replaces the context tx carries with the one its terminal call is
// given, so this is what ExecFn's ctx is for.
func TestExecute_QueryTimeout_ReachesGenerics(t *testing.T) {
	ctx := context.Background()
	h, _ := setupDB(t)

	err := h.Execute(ctx, func(ctx context.Context, tx *gorm.DB) error {
		<-ctx.Done()
		_, err := gorm.G[User](tx).Where("public_id = ?", "usr_x").Take(ctx)
		return err
	}, db.WithQueryTimeout(10*time.Millisecond))
	require.True(t, errors.IsUnavailable(err), "got %v", err)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

// ---------------------------------------------------------------------------
// DoTx — commit, rollback, retry
// ---------------------------------------------------------------------------

func TestDoTx_Commit(t *testing.T) {
	ctx := context.Background()
	h, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	u := newUser("Alice", "admin")
	require.NoError(t, h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
		require.True(t, tx.IsTx())
		return create(ctx, tx, u)
	}))
	require.True(t, userExists(t, g, u.PublicId))
}

func TestDoTx_RollbackOnHandlerError(t *testing.T) {
	ctx := context.Background()
	h, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	sentinel := stderrors.New("handler failed")
	u := newUser("Alice", "admin")
	err := h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
		if err := create(ctx, tx, u); err != nil {
			return err
		}
		return sentinel
	})

	require.ErrorIs(t, err, sentinel)
	requireUserRowGone(t, g, u.PublicId)
}

func TestDoTx_MultipleWritesRollbackTogether(t *testing.T) {
	ctx := context.Background()
	h, g := setupDB(t)

	role := newRole("auditor")
	u := newUser("Alice", "admin", role)
	err := h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
		if err := create(ctx, tx, role); err != nil {
			return err
		}
		if err := create(ctx, tx, u); err != nil {
			return err
		}
		return stderrors.New("abort")
	})
	require.Error(t, err)

	requireUserRowGone(t, g, u.PublicId)
	var roles int64
	require.NoError(t, g.Model(&Role{}).Where("public_id = ?", role.PublicId).Count(&roles).Error)
	require.Zero(t, roles, "neither write may survive")
}

func TestDoTx_HandlerSeesOwnWrites(t *testing.T) {
	ctx := context.Background()
	h, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	u := newUser("Alice", "admin")
	require.NoError(t, h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
		if err := create(ctx, tx, u); err != nil {
			return err
		}
		found, err := lookupUser(ctx, tx, u.PublicId)
		require.NoError(t, err)
		require.Equal(t, u.Email, found.Email)
		return nil
	}))
}

// A panic rolls back, propagates, and does not leak an open transaction.
func TestDoTx_HandlerPanics_RollsBack(t *testing.T) {
	ctx := context.Background()
	h, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	u := newUser("Alice", "admin")
	require.Panics(t, func() {
		_ = h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
			require.NoError(t, create(ctx, tx, u))
			panic("handler exploded")
		})
	})

	requireUserRowGone(t, g, u.PublicId)
	require.NoError(t, create(ctx, h, newUser("Bob", "admin")))
}

func TestDoTx_NilHandler_InvalidArgument(t *testing.T) {
	h, _ := setupDB(t)
	err := h.DoTx(context.Background(), nil)
	require.True(t, errors.IsInvalidArgument(err), "got %v", err)
}

func TestDoTx_RetriesRetryableError(t *testing.T) {
	ctx := context.Background()
	h, _ := setupDB(t)

	calls := 0
	require.NoError(t, h.DoTx(ctx, func(context.Context, db.Handle) error {
		calls++
		if calls == 1 {
			return retryableErr()
		}
		return nil
	}, db.WithBackoff(db.ConstBackoff{})))
	require.Equal(t, 2, calls)
}

// db.CheckRows' stale-version result is retried by the default classifier.
func TestDoTx_RetriesStaleVersion(t *testing.T) {
	ctx := context.Background()
	h, _ := setupDB(t)

	calls := 0
	require.NoError(t, h.DoTx(ctx, func(ctx context.Context, _ db.Handle) error {
		calls++
		if calls == 1 {
			return errors.New(ctx, "db.test", errors.CodeStaleVersion, "lost compare-and-swap")
		}
		return nil
	}, db.WithBackoff(db.ConstBackoff{})))
	require.Equal(t, 2, calls)
}

func TestDoTx_DoesNotRetryTerminalError(t *testing.T) {
	ctx := context.Background()
	h, _ := setupDB(t)

	calls := 0
	err := h.DoTx(ctx, func(ctx context.Context, _ db.Handle) error {
		calls++
		return errors.New(ctx, "db.test", errors.CodeNotFound, "gone")
	}, db.WithBackoff(db.ConstBackoff{}))
	require.True(t, errors.IsNotFound(err))
	require.Equal(t, 1, calls)
}

// Exhaustion is CodeUnavailable wrapping the last cause.
func TestDoTx_ExhaustsRetryLimit(t *testing.T) {
	ctx := context.Background()
	h, _ := setupDB(t)

	calls := 0
	err := h.DoTx(ctx, func(context.Context, db.Handle) error {
		calls++
		return retryableErr()
	}, db.WithRetryLimit(2), db.WithBackoff(db.ConstBackoff{}))

	require.Equal(t, 3, calls, "one attempt plus two retries")
	require.True(t, errors.IsUnavailable(err), "got %v", err)
	require.ErrorIs(t, err, db.ErrSerializationFailure, "the cause stays reachable")
}

func TestDoTx_RetryLimitZero(t *testing.T) {
	ctx := context.Background()
	h, _ := setupDB(t)

	calls := 0
	err := h.DoTx(ctx, func(context.Context, db.Handle) error {
		calls++
		return retryableErr()
	}, db.WithRetryLimit(0))
	require.Error(t, err)
	require.Equal(t, 1, calls)
}

func TestDoTx_UsesBackoffBetweenAttempts(t *testing.T) {
	ctx := context.Background()
	h, _ := setupDB(t)

	b := &stubBackoff{}
	_ = h.DoTx(ctx, func(context.Context, db.Handle) error { return retryableErr() },
		db.WithRetryLimit(3), db.WithBackoff(b))
	require.Equal(t, []int{0, 1, 2}, b.Attempts)
}

func TestDoTx_ContextCancelledDuringRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	h, _ := setupDB(t)

	calls := 0
	err := h.DoTx(ctx, func(context.Context, db.Handle) error {
		calls++
		cancel()
		return retryableErr()
	}, db.WithRetryLimit(5), db.WithBackoff(db.ConstBackoff{Wait: time.Second}))

	require.Equal(t, 1, calls)
	require.True(t, errors.IsUnavailable(err), "got %v", err)
	require.ErrorIs(t, err, context.Canceled)
}

func TestDoTx_WithRetryable_CustomClassifier(t *testing.T) {
	ctx := context.Background()
	h, _ := setupDB(t)

	domainErr := stderrors.New("domain conflict")
	calls := 0
	require.NoError(t, h.DoTx(ctx, func(context.Context, db.Handle) error {
		calls++
		if calls < 3 {
			return domainErr
		}
		return nil
	}, db.WithRetryable(func(err error) bool { return stderrors.Is(err, domainErr) }),
		db.WithBackoff(db.ConstBackoff{})))
	require.Equal(t, 3, calls)
}

// Each attempt starts from a clean state: the failed attempt's write is gone.
func TestDoTx_RollsBackBetweenRetries(t *testing.T) {
	ctx := context.Background()
	h, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	calls := 0
	require.NoError(t, h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
		calls++
		u := newUser(fmt.Sprintf("attempt%d", calls), "admin")
		if err := create(ctx, tx, u); err != nil {
			return err
		}
		if calls == 1 {
			return retryableErr()
		}
		return nil
	}, db.WithBackoff(db.ConstBackoff{})))

	require.Equal(t, int64(1), countUserRows(t, g), "only the successful attempt's row survives")
}

// An open breaker rejects the whole unit of work without running the handler.
func TestDoTx_CircuitBreakerOpen(t *testing.T) {
	ctx := context.Background()
	cb := &stubBreaker{}
	h, _ := setupDB(t, db.WithCircuitBreaker(cb))
	cb.Open = true

	ran := false
	err := h.DoTx(ctx, func(context.Context, db.Handle) error { ran = true; return nil })
	require.False(t, ran)
	require.True(t, errors.IsUnavailable(err), "got %v", err)
}

// ---------------------------------------------------------------------------
// DoTx — joining and savepoints
// ---------------------------------------------------------------------------

// The handler's handle is transaction-scoped: what it writes is not visible
// outside until commit.
func TestDoTx_HandleIsTransactionScoped(t *testing.T) {
	ctx := context.Background()
	h, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	u := newUser("Alice", "admin")
	require.NoError(t, h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
		require.NoError(t, create(ctx, tx, u))
		require.True(t, tx.IsTx())
		require.Equal(t, sqlite.Name, tx.Dialect())
		return nil
	}))
	require.True(t, userExists(t, g, u.PublicId))
}

// By default an inner DoTx joins: its failure fails the whole unit of work.
func TestDoTx_Nested_JoinsOuterByDefault(t *testing.T) {
	ctx := context.Background()
	h, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	outerUser, innerUser := newUser("Outer", "admin"), newUser("Inner", "admin")
	err := h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
		if err := create(ctx, tx, outerUser); err != nil {
			return err
		}
		return tx.DoTx(ctx, func(ctx context.Context, inner db.Handle) error {
			require.NoError(t, create(ctx, inner, innerUser))
			return stderrors.New("inner failed")
		})
	}, db.WithRetryLimit(0))

	require.Error(t, err)
	requireUserRowGone(t, g, outerUser.PublicId)
	requireUserRowGone(t, g, innerUser.PublicId)
}

// A joined DoTx runs no retry loop of its own.
func TestDoTx_Nested_JoinDoesNotRetry(t *testing.T) {
	ctx := context.Background()
	h, _ := setupDB(t)

	innerCalls := 0
	_ = h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
		return tx.DoTx(ctx, func(context.Context, db.Handle) error {
			innerCalls++
			return retryableErr()
		}, db.WithRetryLimit(5), db.WithBackoff(db.ConstBackoff{}))
	}, db.WithRetryLimit(0))
	require.Equal(t, 1, innerCalls)
}

// With db.WithNestedTransaction, an inner failure rolls back to the savepoint and
// the outer transaction carries on.
func TestDoTx_Nested_SavepointInnerFailureIsRecoverable(t *testing.T) {
	ctx := context.Background()
	h, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	outerUser, innerUser := newUser("Outer", "admin"), newUser("Inner", "admin")
	require.NoError(t, h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
		if err := create(ctx, tx, outerUser); err != nil {
			return err
		}
		err := tx.DoTx(ctx, func(ctx context.Context, inner db.Handle) error {
			require.NoError(t, create(ctx, inner, innerUser))
			return stderrors.New("inner failed")
		}, db.WithNestedTransaction(), db.WithRetryLimit(0))
		require.Error(t, err)
		return nil // absorb the inner failure
	}))

	require.True(t, userExists(t, g, outerUser.PublicId))
	requireUserRowGone(t, g, innerUser.PublicId)
}

func TestDoTx_Nested_SavepointSuccessCommitsWithOuter(t *testing.T) {
	ctx := context.Background()
	h, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	innerUser := newUser("Inner", "admin")
	require.NoError(t, h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
		return tx.DoTx(ctx, func(ctx context.Context, inner db.Handle) error {
			return create(ctx, inner, innerUser)
		}, db.WithNestedTransaction())
	}))
	require.True(t, userExists(t, g, innerUser.PublicId))
}

func TestDoTx_WithNestedTransaction_OutsideTransaction_NoEffect(t *testing.T) {
	ctx := context.Background()
	h, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	u := newUser("Alice", "admin")
	require.NoError(t, h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
		return create(ctx, tx, u)
	}, db.WithNestedTransaction()))
	require.True(t, userExists(t, g, u.PublicId))
}

// ---------------------------------------------------------------------------
// DoTx — read-only and isolation
// ---------------------------------------------------------------------------

// A write in a read-only transaction fails as CodeInvalidArgument, and the connection is not left read-only for its next user.
func TestDoTx_WithReadOnly_RejectsWrites(t *testing.T) {
	ctx := context.Background()
	for _, setup := range []struct {
		name string
		fn   func(t *testing.T, opt ...db.Option) (*db.DB, *gorm.DB)
	}{{"SQLite", setupDB}} {
		t.Run(setup.name, func(t *testing.T) {
			h, g := setup.fn(t, db.WithMaxOpenConns(1)) // one connection: the next user reuses it
			users, _ := mustCreateSampleUsersWithRoles(t, g)
			before := countUserRows(t, g)

			err := h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
				if _, err := lookupUser(ctx, tx, users[0].PublicId); err != nil {
					return err // reads still work
				}
				return create(ctx, tx, newUser("Eve", "admin"))
			}, db.WithReadOnly(), db.WithRetryLimit(0))

			require.Error(t, err)
			require.True(t, errors.IsInvalidArgument(err), "want invalid argument, got %v", err)
			require.Equal(t, before, countUserRows(t, g), "no write may reach the database")

			// The same pooled connection accepts writes again.
			require.NoError(t, create(ctx, h, newUser("Frank", "admin")))
			require.NoError(t, h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
				return create(ctx, tx, newUser("Grace", "admin"))
			}))
		})
	}
}

// A read-only savepoint inside a read-write transaction cannot be enforced (the
// review of PR #17 found its writes went through), so it is refused before the
// handler runs. The refusal does not end the outer transaction.
func TestDoTx_Nested_ReadOnlyInReadWrite_Refused(t *testing.T) {
	ctx := context.Background()
	h, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	outerUser, innerUser := newUser("Outer", "admin"), newUser("Inner", "admin")
	innerCalls := 0
	require.NoError(t, h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
		if err := create(ctx, tx, outerUser); err != nil {
			return err
		}
		err := tx.DoTx(ctx, func(ctx context.Context, inner db.Handle) error {
			innerCalls++
			return create(ctx, inner, innerUser)
		}, db.WithNestedTransaction(), db.WithReadOnly())
		require.True(t, errors.IsInvalidArgument(err), "got %v", err)
		return nil // the outer transaction carries on
	}))

	require.Zero(t, innerCalls, "the handler must not run")
	require.True(t, userExists(t, g, outerUser.PublicId))
	requireUserRowGone(t, g, innerUser.PublicId)
}

// Inside a read-only transaction, a read-only savepoint is allowed and stays
// read-only: the outer transaction's enforcement covers it.
func TestDoTx_Nested_ReadOnlyInReadOnly_RejectsWrites(t *testing.T) {
	ctx := context.Background()
	h, g := setupDB(t)
	mustCreateDefaultRoles(t, g)
	before := countUserRows(t, g)

	err := h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
		return tx.DoTx(ctx, func(ctx context.Context, inner db.Handle) error {
			return create(ctx, inner, newUser("Eve", "admin"))
		}, db.WithNestedTransaction(), db.WithReadOnly(), db.WithRetryLimit(0))
	}, db.WithReadOnly(), db.WithRetryLimit(0))

	require.True(t, errors.IsInvalidArgument(err), "got %v", err)
	require.Equal(t, before, countUserRows(t, g), "no write may reach the database")
}

// SQLite refuses isolation levels it does not provide, before opening anything.
func TestDoTx_UnsupportedIsolation_NotImplemented(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		level     db.IsolationLevel
		supported bool
	}{
		{db.IsolationDefault, true},
		{db.IsolationSerializable, true},
		{db.IsolationReadCommitted, false},
		{db.IsolationRepeatableRead, false},
		{db.IsolationReadOnlyDeferrable, false},
	}
	for _, tc := range tests {
		t.Run(fmt.Sprint(tc.level), func(t *testing.T) {
			h, _ := setupDB(t)

			ran := false
			err := h.DoTx(ctx, func(context.Context, db.Handle) error { ran = true; return nil },
				db.WithTxIsolation(tc.level), db.WithRetryLimit(0))
			if tc.supported {
				require.NoError(t, err)
				require.True(t, ran)
				return
			}
			require.True(t, errors.IsNotImplemented(err), "want not implemented, got %v", err)
			require.False(t, ran)
		})
	}
}

// ---------------------------------------------------------------------------
// DoTx — failed rollback
// ---------------------------------------------------------------------------

func TestDoTx_RollbackFailure_IsLogged(t *testing.T) {
	ctx := context.Background()
	buf, logger := captureLogs(t, slog.LevelDebug)

	fail, dialector := failRollbackDialector(t)
	h, err := db.New(ctx, sqlite.NewDriver(dialector), db.WithLogger(logger))
	require.NoError(t, err)
	t.Cleanup(func() { _ = h.Close() })
	g := h.Underlying()
	require.NoError(t, g.AutoMigrate(testModels...))
	mustCreateDefaultRoles(t, g)

	refused := &vetError{msg: "handler fails"}
	u := newUser("Alice", "admin")

	fail.Store(true)
	err = h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
		if cerr := create(ctx, tx, u); cerr != nil {
			return cerr
		}
		return errors.Wrap(ctx, "db.test", refused, errors.WithCode(errors.CodeInvalidArgument))
	}, db.WithRetryLimit(0))
	fail.Store(false)

	require.ErrorIs(t, err, refused, "the caller still receives the handler's own error")
	require.ErrorIs(t, err, errRollbackRefused, "and the rollback's own error")
	require.ErrorIs(t, err, db.ErrRollbackFailed, "got %v", err)
	require.True(t, errors.IsInvalidArgument(err), "the handler's code survives, got %v", err)

	n := 0
	for _, r := range decodeRecords(t, buf) {
		if r.Msg == db.LogMsgRollbackFailed {
			n++
			require.Equal(t, "ERROR", r.Level)
			require.Contains(t, r.Error, errRollbackRefused.Error())
		}
	}
	require.Equal(t, 1, n, "exactly one rollback-failure record:\n%s", buf.String())
	requireUserRowGone(t, g, u.PublicId)
}

func TestDoTx_RollbackFailure_StillRetriesRetryableCause(t *testing.T) {
	ctx := context.Background()

	arrange := func(t *testing.T) (*db.DB, *gorm.DB, *atomic.Bool) {
		fail, dialector := failRollbackDialector(t)
		h, err := db.New(ctx, sqlite.NewDriver(dialector))
		require.NoError(t, err)
		t.Cleanup(func() { _ = h.Close() })
		g := h.Underlying()
		require.NoError(t, g.AutoMigrate(testModels...))
		mustCreateDefaultRoles(t, g)
		return h, g, fail
	}

	t.Run("the cause decides: retried", func(t *testing.T) {
		h, g, fail := arrange(t)
		calls := 0
		u := newUser("Alice", "admin")
		require.NoError(t, h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
			calls++
			if calls == 1 {
				fail.Store(true)
				return retryableErr()
			}
			fail.Store(false)
			return create(ctx, tx, u)
		}, db.WithBackoff(db.ConstBackoff{})))
		require.Equal(t, 2, calls)
		require.True(t, userExists(t, g, u.PublicId))
	})

	t.Run("a caller classifier can refuse it", func(t *testing.T) {
		h, g, fail := arrange(t)
		calls := 0
		fail.Store(true)
		err := h.DoTx(ctx, func(context.Context, db.Handle) error {
			calls++
			return retryableErr()
		}, db.WithRetryable(func(err error) bool {
			return errors.IsConflict(err) && !stderrors.Is(err, db.ErrRollbackFailed)
		}), db.WithRetryLimit(5), db.WithBackoff(db.ConstBackoff{}))
		fail.Store(false)

		require.Equal(t, 1, calls)
		require.ErrorIs(t, err, db.ErrRollbackFailed, "got %v", err)
		require.True(t, errors.IsConflict(err), "a failed rollback carries the cause's code")
		require.Zero(t, countUserRows(t, g))
	})
}

// ---------------------------------------------------------------------------
// db.CheckRows
// ---------------------------------------------------------------------------

// A guarded update that matches no row is CodeStaleVersion; an
// unguarded one is CodeNotFound; a matching one is nil. The two zero-row
// meanings never collapse.
func TestCheckRows(t *testing.T) {
	ctx := context.Background()
	h, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)
	u := users[0]

	update := func(where string, args ...any) *gorm.DB {
		var res *gorm.DB
		_ = h.Execute(ctx, func(ctx context.Context, tx *gorm.DB) error {
			// A partial update: classic Updates with a map (AGENTS.md rule 6).
			res = tx.WithContext(ctx).Model(&User{}).Where(where, args...).
				Updates(map[string]any{"email": "x@example.com"})
			return nil
		})
		return res
	}

	require.NoError(t, db.CheckRows(ctx, update("public_id = ? AND version = ?", u.PublicId, u.Version), true))

	err := db.CheckRows(ctx, update("public_id = ? AND version = ?", u.PublicId, u.Version+10), true)
	require.True(t, errors.IsStaleVersion(err), "got %v", err)
	require.False(t, errors.IsNotFound(err))

	err = db.CheckRows(ctx, update("public_id = ?", "usr_missing"), false)
	require.True(t, errors.IsNotFound(err), "got %v", err)
	require.False(t, errors.IsStaleVersion(err))
}

// db.CheckRows returns a statement error as is; Execute, which it is called
// inside, translates it.
func TestCheckRows_StatementErrorTranslatedByExecute(t *testing.T) {
	ctx := context.Background()
	h, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	err := h.Execute(ctx, func(ctx context.Context, tx *gorm.DB) error {
		dup := newUser("Dup", "admin")
		dup.PublicId = users[0].PublicId
		res := tx.WithContext(ctx).Create(dup) // gorm-classic: CheckRows reads a *gorm.DB result
		return db.CheckRows(ctx, res, false)
	})
	require.True(t, errors.IsAlreadyExists(err), "got %v", err)
}
