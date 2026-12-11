package timestamp

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
	"gorm.io/gorm/schema"
)

var paris = time.FixedZone("CET", 3600)

// ---------------------------------------------------------------------------
// Unit
// ---------------------------------------------------------------------------

func TestNew_NormalizesToUTCMicroseconds(t *testing.T) {
	in := time.Date(2026, 1, 2, 4, 4, 5, 123456789, paris)
	got := New(in).AsTime()

	require.Equal(t, time.UTC, got.Location())
	require.Equal(t, time.Date(2026, 1, 2, 3, 4, 5, 123456000, time.UTC), got)
}

func TestNormalized(t *testing.T) {
	t.Run("truncates and converts to UTC", func(t *testing.T) {
		in := &Timestamp{Timestamp: timestamppb.New(time.Date(2026, 1, 2, 4, 4, 5, 123456789, paris))}
		got := in.Normalized()

		require.Equal(t, time.Date(2026, 1, 2, 3, 4, 5, 123456000, time.UTC), got.AsTime())
		require.Equal(t, int32(123456789), in.GetTimestamp().GetNanos(), "the receiver is not modified")
	})
	t.Run("is idempotent", func(t *testing.T) {
		n := New(time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC))
		require.True(t, proto.Equal(n, n.Normalized()))
	})
	t.Run("nil and empty return nil", func(t *testing.T) {
		require.Nil(t, (*Timestamp)(nil).Normalized())
		require.Nil(t, (&Timestamp{}).Normalized())
	})
}

func TestValue(t *testing.T) {
	var nilTS *Timestamp
	v, err := nilTS.Value()
	require.NoError(t, err)
	require.Nil(t, v, "nil is NULL")

	v, err = (&Timestamp{}).Value()
	require.NoError(t, err)
	require.Nil(t, v, "empty wrapper is NULL")

	raw := &Timestamp{Timestamp: timestamppb.New(time.Date(2026, 1, 2, 4, 4, 5, 123456789, paris))}
	v, err = raw.Value()
	require.NoError(t, err)
	require.Equal(t, time.Date(2026, 1, 2, 3, 4, 5, 123456000, time.UTC), v,
		"a value not built with New is still written in UTC at microsecond precision")

	_, err = (&Timestamp{Timestamp: &timestamppb.Timestamp{Seconds: 1, Nanos: -1}}).Value()
	require.Error(t, err, "an out-of-range protobuf timestamp is refused")
}

func TestScan(t *testing.T) {
	want := time.Date(2026, 1, 2, 3, 4, 5, 123456000, time.UTC)
	for _, in := range []any{
		time.Date(2026, 1, 2, 4, 4, 5, 123456789, paris),
		"2026-01-02 03:04:05.123456+00:00",
		"2026-01-02T03:04:05.123456+00:00",
		"2026-01-02 03:04:05.123456",
		[]byte("2026-01-02 04:04:05.123456+01:00"),
	} {
		t.Run(fmt.Sprintf("%T %v", in, in), func(t *testing.T) {
			var ts Timestamp
			require.NoError(t, ts.Scan(in))
			require.Equal(t, want, ts.AsTime())
		})
	}

	var ts Timestamp
	require.NoError(t, ts.Scan(nil))
	require.True(t, ts.IsZero())

	require.Error(t, ts.Scan("not a time"), "unknown text is an error, not a silent no-op")
	require.Error(t, ts.Scan(42), "unknown types are an error")
}

func TestAsTime_Nil(t *testing.T) {
	var ts *Timestamp
	require.True(t, ts.AsTime().IsZero())
	require.True(t, ts.IsZero())
}

// The wrapper keeps a protobuf encoding: what the Vault KV backend stores.
func TestProtoRoundTrip(t *testing.T) {
	in := New(time.Date(2026, 1, 2, 3, 4, 5, 123456000, time.UTC))
	b, err := proto.Marshal(in)
	require.NoError(t, err)

	var out Timestamp
	require.NoError(t, proto.Unmarshal(b, &out))
	require.Equal(t, in.AsTime(), out.AsTime())
}

// GormDataType is written as a string literal so the package need not import
// GORM. This pins it to GORM's own constant, and checks that the type satisfies
// GORM's interface: a GORM upgrade that renamed the constant or changed the
// interface would otherwise stop the autoCreateTime/autoUpdateTime stamping
// silently, since GORM ignores a type that does not match.
func TestGormDataType_MatchesGORMSchema(t *testing.T) {
	var dt schema.GormDataTypeInterface = (*Timestamp)(nil)
	require.Equal(t, string(schema.Time), dt.GormDataType())
}

// The package must not link GORM or database/sql: store messages embed this
// type, and the Vault plugin must not link GORM through them. Only
// database/sql/driver (interfaces) is allowed.
func TestDependencies_NoGORM(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	require.NoError(t, err)
	for _, dep := range strings.Fields(string(out)) {
		require.False(t, strings.HasPrefix(dep, "gorm.io/"), "links %s", dep)
		require.NotEqual(t, "database/sql", dep, "links database/sql")
	}
}

// ---------------------------------------------------------------------------
// GORM, on SQLite
// ---------------------------------------------------------------------------

type row struct {
	PublicID    string     `gorm:"column:public_id;primaryKey"`
	Name        string     `gorm:"not null"`
	CreateTime  *Timestamp `gorm:"not null;autoCreateTime"`
	UpdateTime  *Timestamp `gorm:"not null;autoUpdateTime"`
	DestroyTime *Timestamp
}

func (row) TableName() string { return "core_timestamp_rows" }

func openDB(t *testing.T) *gorm.DB {
	t.Helper()
	g, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "ts.db")), &gorm.Config{
		Logger:  logger.Discard,
		NowFunc: func() time.Time { return time.Now().UTC() },
	})
	require.NoError(t, err)
	require.NoError(t, g.AutoMigrate(&row{}))
	return g
}

func take(t *testing.T, g *gorm.DB, id string) row {
	t.Helper()
	r, err := gorm.G[row](g).Where("public_id = ?", id).Take(context.Background())
	require.NoError(t, err)
	return r
}

// TestGORM runs on SQLite only: the timestamptz column on PostgreSQL is
// checked in sqlstore/postgres (TestTimestamp_ColumnIsTimestamptz).
func TestGORM(t *testing.T) {
	ctx := context.Background()
	for _, dialect := range []string{"sqlite"} {
		t.Run(dialect, func(t *testing.T) {
			g := openDB(t)

			t.Run("column type", func(t *testing.T) {
				var colType string
				// gorm-classic: no model
				require.NoError(t, g.WithContext(ctx).
					Raw(`SELECT type FROM pragma_table_info(?) WHERE name = ?`, "core_timestamp_rows", "create_time").
					Scan(&colType).Error)
				require.Equal(t, "datetime", colType)
			})

			t.Run("autoCreateTime stamps both times on insert", func(t *testing.T) {
				r := &row{PublicID: "create", Name: "a"}
				require.NoError(t, gorm.G[row](g).Create(ctx, r))
				require.False(t, r.CreateTime.IsZero())
				require.Equal(t, r.CreateTime.AsTime(), r.UpdateTime.AsTime())

				got := take(t, g, "create")
				require.Equal(t, r.CreateTime.AsTime(), got.CreateTime.AsTime(),
					"the value in memory equals the value read back")
				require.Nil(t, got.DestroyTime, "NULL reads back as nil")
			})

			t.Run("an explicit value is kept", func(t *testing.T) {
				explicit := New(time.Date(2025, 6, 7, 8, 9, 10, 0, time.UTC))
				require.NoError(t, gorm.G[row](g).Create(ctx, &row{PublicID: "explicit", Name: "b", CreateTime: explicit}))
				require.Equal(t, explicit.AsTime(), take(t, g, "explicit").CreateTime.AsTime())
			})

			t.Run("setting and clearing a nullable time", func(t *testing.T) {
				require.NoError(t, gorm.G[row](g).Create(ctx, &row{PublicID: "null", Name: "e"}))
				when := New(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))

				_, err := gorm.G[row](g).Where("public_id = ?", "null").Update(ctx, "destroy_time", when)
				require.NoError(t, err)
				require.Equal(t, when.AsTime(), take(t, g, "null").DestroyTime.AsTime())

				_, err = gorm.G[row](g).Where("public_id = ?", "null").Update(ctx, "destroy_time", nil)
				require.NoError(t, err)
				require.Nil(t, take(t, g, "null").DestroyTime)
			})

			t.Run("range filters with a wrapper argument", func(t *testing.T) {
				n, err := gorm.G[row](g).Where("public_id = ? AND create_time >= ?",
					"create", New(time.Now().Add(-time.Hour))).Count(ctx, "*")
				require.NoError(t, err)
				require.Equal(t, int64(1), n)
			})
		})
	}
}

// TestGORM_UpdateStamping pins which update forms GORM stamps update_time on.
// AGENTS.md rule 6 and spec §4.4 rule 6 rest on it: a partial update uses the
// classic Updates with a map because it is stamped and writes zero values, and
// an explicit SET clause is not stamped. A GORM upgrade that changes any row of
// this table must fail here, not in a row MAC.
func TestGORM_UpdateStamping(t *testing.T) {
	ctx := context.Background()
	g := openDB(t)

	tests := []struct {
		name    string
		update  func(id string) (int, error)
		stamped bool
	}{
		{"classic Updates(map), the partial-update standard", func(id string) (int, error) {
			res := g.WithContext(ctx).Model(&row{}).Where("public_id = ?", id).
				Updates(map[string]any{"name": "updated"})
			return int(res.RowsAffected), res.Error
		}, true},
		{"generic Update(col, v)", func(id string) (int, error) {
			return gorm.G[row](g).Where("public_id = ?", id).Update(ctx, "name", "updated")
		}, true},
		{"generic Updates(T)", func(id string) (int, error) {
			return gorm.G[row](g).Where("public_id = ?", id).Updates(ctx, row{Name: "updated"})
		}, true},
		{"generic Set(...).Update: explicit SET, not stamped", func(id string) (int, error) {
			return gorm.G[row](g).Where("public_id = ?", id).
				Set(clause.Assignment{Column: clause.Column{Name: "name"}, Value: "updated"}).Update(ctx)
		}, false},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			id := fmt.Sprintf("stamp-%d", i)
			require.NoError(t, gorm.G[row](g).Create(ctx, &row{PublicID: id, Name: "orig"}))
			before := take(t, g, id)
			time.Sleep(2 * time.Millisecond)

			n, err := tc.update(id)
			require.NoError(t, err)
			require.Equal(t, 1, n)

			after := take(t, g, id)
			require.Equal(t, "updated", after.Name, "the update was applied")
			require.Equal(t, before.CreateTime.AsTime(), after.CreateTime.AsTime(), "create_time is never rewritten")
			if tc.stamped {
				require.True(t, after.UpdateTime.AsTime().After(before.UpdateTime.AsTime()), "update_time must be stamped")
			} else {
				require.Equal(t, before.UpdateTime.AsTime(), after.UpdateTime.AsTime(), "an explicit SET is not stamped")
			}
		})
	}
}

// TestGORM_ExplicitTimestampsKept pins what a row MAC that covers the
// timestamps rests on (sql-key-repository-plan §5.3 rule 10): a repository
// that sets create_time and update_time itself, before computing the MAC, gets
// exactly those values stored, because GORM stamps only fields left unset.
func TestGORM_ExplicitTimestampsKept(t *testing.T) {
	ctx := context.Background()
	g := openDB(t)
	created := New(time.Date(2025, 6, 7, 8, 9, 10, 123456000, time.UTC))

	t.Run("Create keeps both times", func(t *testing.T) {
		require.NoError(t, gorm.G[row](g).Create(ctx,
			&row{PublicID: "explicit-both", Name: "a", CreateTime: created, UpdateTime: created}))
		got := take(t, g, "explicit-both")
		require.Equal(t, created.AsTime(), got.CreateTime.AsTime())
		require.Equal(t, created.AsTime(), got.UpdateTime.AsTime())
	})

	t.Run("Updates(map) keeps an update_time in the map", func(t *testing.T) {
		updated := New(time.Date(2025, 6, 8, 0, 0, 0, 654321000, time.UTC))
		res := g.WithContext(ctx).Model(&row{}).Where("public_id = ?", "explicit-both").
			Updates(map[string]any{"name": "b", "update_time": updated})
		require.NoError(t, res.Error)
		require.Equal(t, int64(1), res.RowsAffected)

		got := take(t, g, "explicit-both")
		require.Equal(t, "b", got.Name)
		require.Equal(t, updated.AsTime(), got.UpdateTime.AsTime(), "GORM must not re-stamp a supplied update_time")
		require.Equal(t, created.AsTime(), got.CreateTime.AsTime())
	})
}

// The classic Updates(map) writes zero values; the generic Updates(T) skips
// them. This is the other half of why partial updates use the map form.
func TestGORM_UpdateZeroValues(t *testing.T) {
	ctx := context.Background()
	g := openDB(t)

	require.NoError(t, gorm.G[row](g).Create(ctx, &row{PublicID: "zero-map", Name: "a"}))
	res := g.WithContext(ctx).Model(&row{}).Where("public_id = ?", "zero-map").
		Updates(map[string]any{"name": ""})
	require.NoError(t, res.Error)
	require.Equal(t, "", take(t, g, "zero-map").Name, "the map writes the zero value")

	require.NoError(t, gorm.G[row](g).Create(ctx, &row{PublicID: "zero-generic", Name: "a"}))
	_, err := gorm.G[row](g).Where("public_id = ?", "zero-generic").Updates(ctx, row{Name: ""})
	require.NoError(t, err)
	require.Equal(t, "a", take(t, g, "zero-generic").Name, "the generic struct form skips the zero value")
}
