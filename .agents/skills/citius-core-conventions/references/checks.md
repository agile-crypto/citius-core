# Checks and CI

Snapshot: citius-core GitHub main `ad97a58`.
Read [verification](./verification.md) before claiming that the CI gate is green.

## GitHub CI

| Stage | Exact current configuration | Evidence |
|---|---|---|
| Trigger | Push to main; pull requests targeting main | `citius-core/.github/workflows/ci.yml:3` |
| Runner | ubuntu-latest; one job named ci | `citius-core/.github/workflows/ci.yml:10` |
| Checkout | actions/checkout@v6, default shallow fetch | `citius-core/.github/workflows/ci.yml:15` |
| Go | actions/setup-go@v6, go-version-file: go.mod (1.26.0), cache: true | `citius-core/.github/workflows/ci.yml:18`; `citius-core/go.mod:3` |
| Build | `go build ./...` | `citius-core/.github/workflows/ci.yml:24` |
| Vet | `go vet ./...` | `citius-core/.github/workflows/ci.yml:27` |
| Test | `go test ./... -race -count=1` | `citius-core/.github/workflows/ci.yml:30` |
| Go lint | golangci/golangci-lint-action@v9, version v2.11.4, `.golangci.yml` | `citius-core/.github/workflows/ci.yml:33`; `citius-core/.github/workflows/ci.yml:35` |

There is no Makefile, `.githooks/`, `scripts/` or buf step on main.
No release, buf lint/breaking, generation freshness, govulncheck or exported-Go-API comparison step is in this workflow.
The `.agents/skills/citius-core-checks/` skill holds the PR review checks (contract, generated files, boundaries, tests); it is review, not CI.

## Before committing: the same commands

Run from a clone in a folder named `citius-core`, with Go 1.26.0 and a C compiler for Go's race detector.
Core has no cgo source or OpenSSL dependency. Go `-race` nevertheless needs cgo/compiler support.

| Command | Purpose / limit |
|---|---|
| `go build ./...` | CI step 1 |
| `go vet ./...` | CI step 2 |
| `go test ./... -race -count=1` | CI step 3; without a C compiler run `go test ./... -count=1`, but that is not the race gate |
| `golangci-lint run ./...` | CI step 4; use v2.11.4 to match CI. No auto-fix |
| `go test ./policy/... -count=1` | Focus tests on the owning package before the full run |
| `cd proto && buf lint` | Optional; fails on main with PACKAGE_DIRECTORY_MATCH and is not a breaking comparison |

Keep `GOFLAGS=-mod=readonly`; `go mod download all` still adds go.sum lines, so check `git status` after.

## Commands that write files

| Command | Actual effect | Evidence |
|---|---|---|
| `gofmt -w` / `goimports -w` | Rewrite files; limit them to the files you edit | `citius-core/.golangci.yml:187` |
| `cd proto && buf generate --path store` | Remote buf plugin writes store Go into store/; without `--path store` it also writes API Go | `citius-core/proto/buf.gen.yaml:3`; `citius-core/proto/buf.gen.yaml:4` |
| `go test -coverprofile=...` | Writes a coverage file | |

Do not run these as read-only checks.

## Every enabled linter

`default: none`; exactly 15 enabled linters. Source: `citius-core/.golangci.yml:5`.

| Linter | Setting / purpose |
|---|---|
| cyclop | max-complexity: 15; excluded for tests |
| depguard | Seven explicit import fences below |
| errcheck | Error-return handling; excluded for tests |
| errorlint | Error inspection/wrapping; deliberate chain walker has a local nolint |
| exhaustive | default-signifies-exhaustive: true |
| forbidigo | analyze-types: true; four forbidden call patterns below; excluded for tests |
| gocognit | min-complexity: 20; not excluded for tests |
| gosec | Security lint; excluded for tests |
| govet | enable-all: true; fieldalignment disabled |
| ineffassign | Ineffective assignments |
| misspell | Spelling |
| nilerr | Nil/error inconsistencies |
| revive | exported, var-naming, receiver-naming, deep-exit, dot-imports, import-alias-naming, filename-format |
| staticcheck | Static analysis |
| unused | Unused code |

Use the authoritative enable list rather than a historical prose tool list. Local nolint directives exist for errorlint, nilerr (software verify paths) and staticcheck (deprecated hashes).

## Every depguard rule

| Rule | File selector and mode | Complete restriction | Evidence |
|---|---|---|---|
| core-is-leaf | `**/citius-core/*.go`, `!$test`; strict | Only `$gostd`, own errors, ULID/v2, API gen/go/types, protobuf/proto | `citius-core/.golangci.yml:30` |
| errors-is-leaf | `**/errors/*.go`, `!$test`; strict | Only `$gostd`, grpc/codes | `citius-core/.golangci.yml:42` |
| policy-no-siblings | `**/citius-core/policy/*.go`; lax, tests included | Deny citius-core/key, template, provider, crypto | `citius-core/.golangci.yml:55` |
| key-no-siblings | `**/citius-core/key/*.go`; lax, tests included | Deny citius-core/policy, template, provider, crypto | `citius-core/.golangci.yml:68` |
| provider-no-siblings | `**/citius-core/provider/*.go`; lax, tests included | Deny citius-core/policy, key, template, crypto | `citius-core/.golangci.yml:81` |
| template-no-siblings | `**/citius-core/template/*.go`; lax, tests included | Deny citius-core/policy, key, provider, crypto | `citius-core/.golangci.yml:94` |
| crypto-no-siblings | `**/citius-core/crypto/*.go`; lax, tests included | Deny citius-core/policy, key, template, provider | `citius-core/.golangci.yml:109` |
| no-test-deps-in-prod | `!$test`; lax | Deny github.com/stretchr/testify | `citius-core/.golangci.yml:123` |

There is no `core-no-adapters` rule on main; adapter and grpc/status imports are review only.
No deny entry for own service/, storage/ or store/ is included in the sibling rules, and `*` does not match subpackages such as provider/software.
All selectors except errors-is-leaf contain the literal directory name citius-core; in a renamed clone they match nothing.

## Every forbidigo rule and every exclusion

| Exact pattern | Intended rule | Evidence |
|---|---|---|
| `^fmt\.Print.*$` | No direct printing | `citius-core/.golangci.yml:135` |
| `^fmt\.Errorf$` | Domain errors instead of fmt.Errorf at service boundaries | `citius-core/.golangci.yml:137` |
| `^os\.Exit$` | No exit in a library | `citius-core/.golangci.yml:139` |
| <code>^log\.(Fatal&#124;Panic).*$</code> | No fatal/panic logging | `citius-core/.golangci.yml:141` |

The actual log pattern is `^log\.(Fatal|Panic).*$`; the pipe is regex alternation, not a Markdown table delimiter.
There is no `^panic$` pattern on main; a panic is caught only by review (revive deep-exit covers exit calls, not panic). No production panic exists today.
No main-package exception exists in this core config. Tests exclude cyclop, errcheck, forbidigo and gosec; all other enabled tools still apply.
fmt.Errorf diagnostics are excluded for the whole `(key|policy|template)/` path, not only individual pure validators.
Generated lax detection and comment/common-false-positive/legacy/std-error-handling presets apply.
Global excluded paths are store, gen, vendor, third_party$, builtin$, examples$.
Evidence: `citius-core/.golangci.yml:162`; `citius-core/.golangci.yml:172`; `citius-core/.golangci.yml:179`; `citius-core/.golangci.yml:180`.

Revive aliases must match `^[a-z][a-z0-9]*$`; filenames `^[_a-z][_a-z0-9]*\.go$`.
gofmt and goimports are configured formatters with the same generated/path exclusions; `golangci-lint run` reports, it does not rewrite.
Evidence: `citius-core/.golangci.yml:158`; `citius-core/.golangci.yml:161`; `citius-core/.golangci.yml:187`.

## Buf

| Setting | Current value | Evidence |
|---|---|---|
| Schema | v1; dependency buf.build/bufbuild/protovalidate | `citius-core/proto/buf.yaml:1` |
| Lint | BASIC; except IMPORT_USED only. `buf lint` fails on all six protos with PACKAGE_DIRECTORY_MATCH | `citius-core/proto/buf.yaml:9`; `citius-core/proto/buf.yaml:14` |
| Breaking | FILE configured; no command runs it | `citius-core/proto/buf.yaml:4` |
| Build excludes | google | `citius-core/proto/buf.yaml:16` |
| Dependency lock | protovalidate commit 511051f7f4374c3ca873b53ae68a9288 and SHAKE256 digest | `citius-core/proto/buf.lock:7`; `citius-core/proto/buf.lock:8` |
| Generation | Remote protocolbuffers/go, out .., source_relative; no plugin version or tag injector | `citius-core/proto/buf.gen.yaml:3`; `citius-core/proto/buf.gen.yaml:4`; `citius-core/proto/buf.gen.yaml:6` |

## Hooks and diff checks

Main has no `.githooks/`, no `scripts/golden_rules_diff.py` and no graphify hook.
The comment-ID and assertion-removal checks of GOLDEN_RULES §7 are proposals; apply R6.1 and R4.5 by review.
Evidence: `citius-plans/GOLDEN_RULES.md:99`; `citius-plans/GOLDEN_RULES.md:100`.

## Tests to select for a change

| Change | Existing focused coverage | Evidence |
|---|---|---|
| Vocabulary/conversion | Scope enum completeness, all scope specs, bool presence, digest hash order, provider requirement rejection | `citius-core/scope_specification_test.go:40`; `citius-core/scope_specification_test.go:122`; `citius-core/provider_requirements_test.go:61` |
| Key/lifecycle | Constructors, clone independence, valid/invalid transitions and originating/receiving states | `citius-core/key/key_test.go:152`; `citius-core/key/key_test.go:208`; `citius-core/key/key_version_test.go:54` |
| Governance | Unknown rules, absent vs empty allowlist, version/time/update preconditions | `citius-core/policy/rules_test.go:83`; `citius-core/policy/allowed_test.go:21`; `citius-core/policy/allowed_test.go:36`; `citius-core/policy/enforcer_test.go:194` |
| Provider matching | Pins, registration/rank order, unreported properties, no-known-CVE contradiction, FIPS transfer clamp | `citius-core/provider/match_test.go:259`; `citius-core/provider/match_internal_test.go:79`; `citius-core/provider/transfer_test.go:24` |
| Template reference data | Loader valid/invalid constraint controls, scope filters, retained material shape | `citius-core/template/loader_test.go:49`; `citius-core/template/loader_test.go:119`; `citius-core/template/key_material_compatibility_test.go:167` |
| Cross-context use case | Servable selection, requirements merge, transform side-effect refusal, migrate preservation, pure validation, provenance, metadata clone | `citius-core/service/key/key_template_selection_test.go:51`; `citius-core/service/key/key_transform_orchestrator_test.go:96`; `citius-core/service/key/key_migrate_validate_test.go:27`; `citius-core/service/key/key_provenance_test.go:50`; `citius-core/service/key/key_metadata_test.go:37` |
| Storage and repositories | Inmem bounds, copies, SealWrap pass-through, view paths; key create/delete cascade/name mapping | `citius-core/storage/storage_test.go:226`; `citius-core/storage/storage_test.go:157`; `citius-core/key/storage_repository_test.go:229`; `citius-core/key/storage_repository_test.go:616` |
| Software provider / end to end | Per-algorithm generate/sign/verify/encrypt and request validation; retained-bytes transform with real crypto | `citius-core/provider/software/mldsa_deterministic_test.go:34`; `citius-core/provider/software/reqvalidate_test.go:18`; `citius-core/service/integration/key_transform_retain_test.go:42` |

Tests are ordinary `_test.go` files, with both same-package and external-package tests and lightweight counting/fake repositories.
Catalog tests read `data/standard_algorithms.json` and write only t.TempDir files. No smoke target, fuzz, official KAT vectors, conformance directory or concurrent repository test was found.
Core unit tests are not a substitute for server/provider interop and real storage tests.