---
name: citius-core-conventions
description: "Use before changing, reviewing or planning citius-core, the shared Go domain core for cryptographic governance and key custody, for its DDD boundaries, provider and storage ports, proto mappings, fail-closed rules, security, tests and the exact CI checks on main."
---

# citius-core conventions

## What this repository is

`github.com/agile-crypto/citius-core` is the shared Go domain module; its root package is `core`.
It owns vocabulary, key/policy/provider/template/crypto bounded contexts, the orchestrators in `service/key` and `service/crypto`, errors and storage schemas.
It also ships a key/value storage port with an in-memory store, storage-backed repositories, a default software provider and a fake loopback provider for tests.
It is not a server, transport, Vault plugin or database adapter.
Evidence: `citius-core/go.mod`; `citius-core/service/doc.go`; `citius-core/storage/storage.go`; `citius-core/provider/software/provider.go`; `citius-core/provider/loopback/provider.go`.

Core has no Makefile, git hooks, diff-check script or buf step; its only gate is `citius-core/.github/workflows/ci.yml`.
Read the current source and config again before editing; this skill is not a certificate of remote CI success.
Use `citius-core-domain-model` when planning vocabulary, aggregate ownership, scope or custody semantics.

## Layout and dependency direction

| Path | Owns | May depend on |
|---|---|---|
| Root `*.go` | Primitive, Scope, ScopeSpecification, properties, specs, IDs | stdlib, own errors, ULID, API types, protobuf/proto only |
| `errors/` | Op/Code/Error and classification | stdlib and grpc/codes only |
| `storage/` | Storage port (Vault logical.Storage shape), InmemStorage, View | stdlib only |
| `key/` | Key root, Version, lifecycle, repository ports, StorageRepository | core/errors/storage/store/API types/protobuf; no sibling context |
| `policy/` | Governance rules, evaluators, Enforcer, ports, StorageRepository | core/errors/storage/store/protobuf; no sibling context |
| `provider/` | Backend SPI, optional capabilities, registry, Instance ports and StorageRepository | core/errors/storage/store/API/provider protos; no sibling context |
| `provider/software/`, `provider/loopback/` | Default Go stdlib+circl provider; fake provider for tests only | provider, errors, API/provider protos, circl, x/crypto |
| `template/` | Immutable algorithm reference data, matching, loader, registry port, StorageRegistry | core/errors/storage/API types/protobuf/protovalidate; no sibling context |
| `crypto/` | Operation value objects, Session and its port | API types/messages/store/protobuf; no sibling context |
| `service/key/`, `service/crypto/` | Cross-context use cases and read models; `service/integration/` tests | All contexts and published protos; never adapters |
| `proto/store/` → `store/` | Persisted schema → generated Go | Shared API types, protobuf/validation runtime |
| `proto/api/types/common.proto`; `data/standard_algorithms.json` | Import-resolution copy; standard catalog used by tests | API Go stays owned by citius-api-go |

Go imports point from server/SDK/adapters to core, and from core to shared proto modules.
Core does not import server, HashiCorp, ossl-go, Zitadel or grpc/status in production; this is verified by `go list`, not by a lint on main.
The dependency closure includes grpc/status via provider Go, CEL via protovalidate, and circl/x/crypto via the software provider.
Details and the verified dependency map are in [architecture](./references/architecture.md).

## Before you change code

1. Read `citius-plans/GOLDEN_RULES.md`. Reuse its IDs; current code wins over older design claims.
2. Query the existing core graph before broad source search, then verify graph locations in source. Protos require direct inspection.
3. Identify the owning context. Keep single-context behavior in its domain; coordinate several contexts in `service/`.
4. Read the relevant repository/capability interface, constructor/options, conversion and negative tests, not only the caller.
5. Trace shared API/provider types, storage field numbers, version scope, policy gate, lifecycle and material ownership.
6. Use the narrowest port. New remotable ports follow R1.9; do not assume the old signatures already satisfy it.
7. Record fail-closed behavior and explicit bypasses. Parsed TODO policy fields and interface declarations are not implementation evidence.
8. Check [findings](./references/findings.md) before building on key-holding providers, extractability, concurrency or storage encryption.
9. Plan positive and negative controls, exact error codes, no-side-effect rejection, historical-version behavior and interop where relevant.

Do not replicate private-key parsing, database/KMS mechanics, transport authorization or provider wire types in core.
Do not copy old docs' `internal/core`, `ScopeSpec`, mandatory Sign/Verify Backend or automatic wrapping assumptions.

## Fifteen priority rules

1. **R1.1, R1.2:** Keep adapter imports out (review) and root/errors leaf allowlists exact (lint).
2. **R1.3, R1.4:** No sibling-context imports; cross-context orchestration belongs in `service/key` or `service/crypto`.
3. **R1.5, R1.8, R1.9:** Resolve request factories, use narrow ports, and design new boundary semantics as safe explicit data.
4. **R1.6, CORE-1:** Keep domain/proto interpretation in core; edit proto sources, not generated Go.
5. **R1.7:** Backend owns identity/key lifecycle; primitive operations are optional capabilities with typed unsupported errors.
6. **R2.1, R2.2:** Return structured domain errors with const op; assign domain codes to plain entity validation failures.
7. **R2.3–R2.6:** Assert semantic codes, use one status mapping and keep inner causes off the ordinary public error channel.
8. **R2.7:** Missing properties/output and unknown rules fail closed; explicit bypass is not a safe default.
9. **R2.8:** No production panic, exit or fatal logging, including unfinished features.
10. **R3.2–R3.5:** Revalidate domain intent, reject unused fields and check provider/catalog consistency in startup composition.
11. **CORE-2, CORE-3, CORE-5:** Preserve scope/custody contracts and historical versions; digest lists and operations are version-specific.
12. **R5.1, CORE-6:** Provider bytes stay opaque; responses contain public material/metadata and cloned shared messages.
13. **R5.2, CORE-11:** Versions are non-extractable by default; kept material never regains extractable or approved lineage.
14. **R4.1, R4.4–R4.7:** Test contracts with negative controls; never weaken tests or substitute fake round-trips for crypto interop.
15. **R5.5, R6.1–R6.6:** No secrets/core logging/process-comment IDs; maintain naming/checks; no bypass, amend or unsolicited push.

The compact installable rules are [RULES.md](./RULES.md); all rules and their exact evidence are in [rules](./references/rules.md).
"Lint/test" means configured enforcement or regression coverage, not that every current path passes.

## Before you commit

Run from a clone in a folder named `citius-core` (the depguard globs contain that name), with the Go version in `citius-core/go.mod` and a C compiler for `-race`.
The first four rows mirror the CI steps; the workflow file is the authority if they differ.

| Command | What it checks |
|---|---|
| `go build ./...` | Every package compiles |
| `go vet ./...` | Standard vet analysis |
| `go test ./... -race -count=1` | All tests with the race detector; needs cgo |
| `golangci-lint run ./...` | Use the version pinned in the CI workflow, with `citius-core/.golangci.yml`; no fix |
| `go test ./policy/... -count=1` | Focused tests first; replace policy with the owning package |

Evidence: `citius-core/.github/workflows/ci.yml` (`jobs.ci.steps["Build"]`, `jobs.ci.steps["Vet"]`, `jobs.ci.steps["Test"]`, `steps["golangci-lint"].with.version`).
There is no `make ci`, `make lint-diff`, hook or diff script on main; GOLDEN_RULES §7 describes a gate main does not have.
`cd proto && buf lint` is not in CI and fails on main (PACKAGE_DIRECTORY_MATCH). Do not claim it passes.
Regenerate store Go with `cd proto && buf generate --path store`; plain `buf generate` would also emit API Go.
`gofmt -w`, `goimports -w`, `buf generate` and `-coverprofile` write files; do not run them as read-only checks.
`go mod download all` rewrites go.sum; keep `GOFLAGS=-mod=readonly` and check `git status` after checks.


## Reference files

- [Architecture](./references/architecture.md): actual layers/imports and Boundary-pattern mapping.
- [Rule catalogue](./references/rules.md): every hard/review rule with path and symbol evidence.
- [Contracts](./references/contracts.md): public Go surfaces, proto identity, errors and generated code.
- [Checks](./references/checks.md): CI steps, every enabled linter, depguard and forbidigo rule, exclusions and buf.
- [Security](./references/security.md): fail-closed behavior, key material, custody, lineage, logging and audit limits.
- [Findings](./references/findings.md): verified violations, design disagreements and gaps; do not fix them as part of unrelated work.
- [Verification](./references/verification.md): what was checked on main, the failing buf lint, and what could not run here (race, CI result).

Reference paths are workspace-relative. After source changes, recheck evidence and dependency direction instead of trusting this skill.
