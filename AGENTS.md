# AGENTS.md

## About this repo

<!-- Owned by people. Agents propose changes by pull request (factory-knowledge skill). Written from main @ d6547c2 and its code graph. -->

- **Purpose:** the shared Go domain module (`github.com/agile-crypto/citius-core`, root package `core`) for Citius key, policy, template, provider and crypto-operation logic, its use-case orchestrators, and its storage adapters. `citius-server` builds on it. It is not a server and has no transport code.
- **Layout:**
  - `*.go` at the root (package `core`) - shared vocabulary: `Primitive`, `Scope`, `ScopeSpecification`, `ProviderRequirements`, IDs. A leaf package (`doc.go:19-24`).
  - `errors/` - the `*errors.Error` type with `Op` and `Code`, the `IsXxx` helpers and the gRPC code mapping.
  - `key/`, `policy/`, `template/`, `crypto/` - one bounded context each, with its repository port.
  - `provider/` - the `Backend` port, optional capability interfaces, registry, matching and transfer; `provider/software/` (Go stdlib and circl) and `provider/loopback/` (fake crypto, tests only).
  - `service/key/`, `service/crypto/` - the use-case orchestrators that work across contexts; `service/integration/` has cross-orchestrator tests.
  - `storage/` - the key/value storage port (the method set of Vault's `logical.Storage`) and an in-memory store.
  - `sqlstore/` - the SQL adapter on GORM: `sqlstore/db/` (connection, transactions, errors; no driver), `sqlstore/sqlite/` and `sqlstore/postgres/` (the dialects).
  - `proto/store/`, `proto/timestamp/` -> `store/v1/`, `timestamp/v1/` - the storage schema and its generated Go; `proto/api/` is a source-only copy for import resolution.
  - `data/standard_algorithms.json` - the catalog used by tests. `.agents/skills/citius-core-checks/` - the pull-request review checks for this repo.
- **Build and test:** `make ci` runs what `.github/workflows/ci.yml` runs, in the same order (`Makefile:1-2`, `:18`): `go build ./...`, `go vet ./...`, `go test ./... -race -count=1`, golangci-lint (CI pins v2.11.4, `.github/workflows/ci.yml:54`; config `.golangci.yml`) and `cd proto && buf lint` (CI pins buf 1.66.1, `.github/workflows/ci.yml:59`). Go version from `go.mod` (1.26.0). `-race` and the SQLite driver need cgo and a C compiler. CI runs a PostgreSQL 18 service and sets `POSTGRES=1` (`.github/workflows/ci.yml:16-18`, `:48`); locally the `[PG]` tests skip unless you start `sqlstore/postgres/postgres.sh` (Docker or Podman) and run `make test-postgres` (`Makefile:14-15`). Regenerate `store/` and `timestamp/` with `make proto` (`proto/build_proto.sh`, needs buf and `protoc-go-inject-tag`); never edit the `.pb.go` files.
- **Uses / used by:** uses `citius-api-go` v0.3.0 and `citius-provider-go` v0.1.0 (`go.mod:8-9`), with no `replace`; GORM with the SQLite and PostgreSQL drivers (`go.mod:11-20`). Used by `citius-server` and its nested `vault-storage` module, both pinned at pseudo-version `9faced2` (v0.4.2 plus 24 commits), 3 commits behind this one; the latest tag is v0.4.2.
- **Pitfalls:**
  - Use cases live in `service/key` and `service/crypto` (`service/doc.go:9-10`). Domain packages must not import each other (depguard `*-no-siblings`, `.golangci.yml:137`); only `service/` may.
  - GORM and the database drivers are confined to `sqlstore/...` (depguard `gorm-only-in-sqlstore`, `.golangci.yml:84-91`); `sqlstore/db` links no driver and the adapter picks no dialect (`.golangci.yml:55`, `:69`). The binary chooses the dialect. Database code follows the GORM rules below.
  - Return `*errors.Error`, made with `errors.New(ctx, op, code, msg)` or `errors.Wrap` and a `const op errors.Op` (`errors/errors.go:19`, `:30`, `:39`). forbidigo bans `fmt.Errorf` (`.golangci.yml:219`) except in `key/`, `policy/`, `template/` (`.golangci.yml:254`). Check codes with `errors.IsXxx` (`errors/codes.go:69`), not strings.
  - `provider.Backend` has only identity and key lifecycle (`provider/backend.go:58`). Sign, encrypt and the other primitives are optional interfaces (`Signer`, `provider/backend.go:79`); orchestrators type-assert them and return `CodeNotImplemented` (`service/crypto/crypto_orchestrator_impl.go:179-181`).
  - The depguard globs contain the folder name (`'**/citius-core/*.go'`, `.golangci.yml:33`). Clone into a folder named `citius-core`, or the boundary rules match no files.
- **Ask the graph:**
  - `graphify explain "Backend"` - the port and the files that use it.
  - `graphify query "how does sqlstore open a dialect and run a transaction" --budget 1500`
  - `graphify query "which code calls Backend.GenerateKey" --budget 800` - finds `provider/software`, but not the orchestrator call `prov.GenerateKey` (`service/key/key_orchestrator_impl.go:410`). The graph does not resolve calls made through interfaces; grep for the method name instead.
  - `graphify-out/` is not in `.gitignore`; never commit it.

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
