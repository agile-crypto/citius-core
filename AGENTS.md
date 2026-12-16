# AGENTS.md

## Database access: GORM generics API where the type matters

New or modified database code that reads or writes rows of a known model MUST use GORM's generics API (`gorm.G[T](db)`, GORM >= v1.30.0).
Reference: https://gorm.io/docs/the_generics_way.html

Generics are worth it only when the type parameter carries information: a model whose table, columns and result type GORM derives from `T`. A statement with no model (a `PRAGMA`, `SELECT 1`, DDL in a test, a raw scan into a scalar) gains nothing from `gorm.G[any]`, which only hides the classic call behind a nil model. Write it with the classic API instead: `tx.WithContext(ctx).Exec(sql, args...).Error` or `tx.WithContext(ctx).Raw(sql, args...).Scan(&v).Error`.

### Why

The generics API is not faster. We use it for correctness:

- Results are typed, so type mistakes fail at compile time.
- Every terminal call takes a `context.Context`, so deadlines and cancellation reach the database.
- Each `gorm.G[T](db)` starts a fresh statement chain. That rules out "SQL pollution", where conditions left on a reused `*gorm.DB` leak into the next query.
- `Save` and `FirstOrCreate` are not in the API, because they are ambiguous or race-prone under concurrency.

### Rules

1. **Use `gorm.G[T](db)` for CRUD and query operations on a model.** Do not call `db.First`, `db.Find`, `db.Create`, `db.Delete`, etc. on a `*gorm.DB` in new code. Partial updates (rule 6) and statements with no model (rule 10) are the exceptions. Never write `gorm.G[any]`.
2. **Always pass the caller's `ctx`.** Never use `context.Background()` or `context.TODO()` in request-path code. Propagate the ctx from the gRPC handler or caller.
3. **Never store or reuse a chained `*gorm.DB`.** Generic chains are immutable. Each method returns a copy, and the session is created at the terminal call. Reusing a generic base chain is therefore safe, e.g. `base := gorm.G[Key](db).Where("tenant_id = ?", t)` followed by `base.Where(...).Find(ctx)` and `base.Count(ctx, "*")`. Keep such bases function-local. Do not make them package-level vars.
4. **No `Save` and no `FirstOrCreate`.** Write the intent explicitly:
   - insert: `Create`
   - update: see rule 6
   - upsert: `gorm.G[T](db, clause.OnConflict{...}).Create(ctx, &v)`
5. **Check `rowsAffected` where it matters.** The generic `Update`, `Updates` and `Delete` return `(int, error)`; the classic `Updates` of rule 6 reports it in `res.RowsAffected`. If a missing row is an error for your use case (e.g. optimistic locking, update-by-ID), check that the count is `> 0`.
6. **Partial updates use the classic `Updates` with a map.** When an update does not write every column, the default and standard form is
   `tx.WithContext(ctx).Model(&T{}).Where(...).Updates(map[string]any{...})`, followed by a check of `RowsAffected` (rule 5).
   - Why not generics: the generic `Updates(ctx, T{...})` silently skips zero-value fields (`false`, `0`, `""`), and the generic `Set(...).Update(ctx)` adds an explicit SET clause, which makes GORM skip `autoUpdateTime`: `update_time` is not stamped. A map writes exactly the keys given, zero values included, and GORM still stamps `update_time`.
   - The map keys are column names that the compiler cannot check. **Every partial update must be covered by a test** that runs it against a migrated schema on each supported dialect and asserts the columns it writes, their values read back, and that `update_time` was stamped. A misspelled or removed column must fail that test.
   - Always pass `ctx` with `WithContext(ctx)`, and build the chain inline from `tx`: never reuse it (rule 3).
   - A full-row update of a struct whose every field is meant to be written may still use the generic `Updates(ctx, T{...})`, provided no field can be a zero value.
   - Do not use `Set(...)` for updates, except for expressions a map cannot carry (`gorm.Expr`); the repository then sets `update_time` itself in the same statement, with a `// gorm-classic: <reason>` comment.
7. **Not-found handling:** `First`/`Take`/`Last` return `gorm.ErrRecordNotFound`. Map it to the domain/gRPC error with `errors.Is`, and never to a generic internal error.
8. **Transactions:** repository code opens them with `handle.DoTx(ctx, func(ctx context.Context, tx db.Handle) error { ... })` and uses `tx.Execute` inside, never the outer handle. Code that holds no `Handle` (migration, tooling) may use GORM's classic `Transaction` with a `*gorm.DB` and call `gorm.G[T](tx)` inside it. Never use the outer handle or `db` inside the closure.
9. **Plugins and clauses** (dbresolver, hints, OnConflict, `gorm.WithResult()`) are passed as options to `gorm.G[T](db, opts...)`, not chained on `*gorm.DB`.
10. **Raw SQL** that returns rows of a model goes through `gorm.G[T](db).Raw(sql, args...).Find(ctx)`. Raw SQL with no model (pragmas, scalar reads, statements returning nothing) uses the classic `tx.WithContext(ctx).Exec(...)` / `Raw(...).Scan(&v)`, with a `// gorm-classic: no model` comment. Either way, always use `?` placeholders. Never build SQL by string concatenation or `fmt.Sprintf` with user input.
11. **Associations:** use the generics `Joins(clause.LeftJoin.Association(...), ...)` / `Preload(name, func(gorm.PreloadBuilder) error)` forms.

### Allowed exceptions

The classic `*gorm.DB` API may still be used only for:

- `gorm.Open`, connection/pool configuration, and GORM's classic `Transaction` in code that holds no `Handle`
- schema migration (`AutoMigrate`, `Migrator()`)
- existing legacy code you are not otherwise changing. You do not need to migrate it, but if you substantially rewrite a function, convert it.
- partial updates with `Updates(map[string]any{...})` (rule 6). No comment needed.
- statements with no model, where `gorm.G[any]` would add nothing (rule 10). Mark them `// gorm-classic: no model`.
- any operation that has no generics equivalent. Add a short `// gorm-classic: <reason>` comment on the line.

### Examples

```go
// Create
if err := gorm.G[User](db).Create(ctx, &User{Name: name}); err != nil {
    return err
}

// Read one
u, err := gorm.G[User](db).Where("id = ?", id).First(ctx)
if errors.Is(err, gorm.ErrRecordNotFound) {
    return nil, status.Error(codes.NotFound, "user not found")
}

// Read many
users, err := gorm.G[User](db).Where("tenant_id = ?", tenantID).Order("created_at").Find(ctx)

// Partial update (classic Updates with a map; columns checked by tests; check affected rows)
res := db.WithContext(ctx).Model(&User{}).Where("id = ?", id).
    Updates(map[string]any{"name": name, "active": false})
if res.Error == nil && res.RowsAffected == 0 {
    return status.Error(codes.NotFound, "user not found")
}

// Upsert instead of Save / FirstOrCreate
err = gorm.G[Key](db, clause.OnConflict{
    Columns:   []clause.Column{{Name: "id"}},
    DoUpdates: clause.AssignmentColumns([]string{"version", "updated_at"}),
}).Create(ctx, &k)

// Transaction (h is a db.Handle; DoTx retries the unit of work)
err = h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
    return tx.Execute(ctx, func(ctx context.Context, g *gorm.DB) error {
        if err := gorm.G[Key](g).Create(ctx, &k); err != nil {
            return err
        }
        _, err := gorm.G[Policy](g).Where("key_id = ?", k.ID).Delete(ctx)
        return err
    })
})
```

### Forbidden patterns (reject in review)

```go
db.First(&u, id)                         // classic API, no ctx
db.Save(&u)                              // ambiguous insert/update
db.FirstOrCreate(&u, User{Name: n})      // racy
q := db.Where("tenant_id = ?", t)        // reused chain -> SQL pollution
q.Find(&a); q.Find(&b)
gorm.G[User](db).Raw("... WHERE name = '" + n + "'")  // SQL injection
gorm.G[any](tx).Exec(ctx, "PRAGMA foreign_keys")      // no model: use tx.WithContext(ctx).Exec
```
