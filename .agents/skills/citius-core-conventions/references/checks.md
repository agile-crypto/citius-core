# Checks and CI

Read [verification](./verification.md) before claiming that the CI gate is green.
Action, Go and golangci-lint versions are pinned in `citius-core/.github/workflows/ci.yml` and `citius-core/go.mod`; read them there.

## GitHub CI

| Stage | Exact current configuration | Evidence |
|---|---|---|
| Trigger | Push to main; pull requests targeting main | `citius-core/.github/workflows/ci.yml` (`on`) |
| Runner | ubuntu-latest; one job named ci | `citius-core/.github/workflows/ci.yml` (`jobs.ci`) |
| Checkout | actions/checkout, default shallow fetch | `citius-core/.github/workflows/ci.yml` (`jobs.ci.steps`) |
| Go | actions/setup-go, go-version-file: go.mod, cache: true | `citius-core/.github/workflows/ci.yml` (`ci.steps["Set up Go"]`); `citius-core/go.mod` |
| Build | `go build ./...` | `citius-core/.github/workflows/ci.yml` (`ci.steps["Build"].run`) |
| Vet | `go vet ./...` | `citius-core/.github/workflows/ci.yml` (`ci.steps["Vet"].run`) |
| Test | `go test ./... -race -count=1` | `citius-core/.github/workflows/ci.yml` (`ci.steps["Test"].run`) |
| Go lint | golangci/golangci-lint-action at the pinned golangci-lint version, `.golangci.yml` | `citius-core/.github/workflows/ci.yml` (`ci.steps["golangci-lint"].uses`, `steps["golangci-lint"].with.version`) |

Core has no Makefile, hooks directory, scripts directory or buf step.
No release, buf lint/breaking, generation freshness, govulncheck or exported-Go-API comparison step is in this workflow.
The `.agents/skills/citius-core-checks/` skill holds the PR review checks (contract, generated files, boundaries, tests); it is review, not CI.

## Before committing: the same commands

Run from a clone in a folder named `citius-core`, with the Go version in `citius-core/go.mod` and a C compiler for Go's race detector.
Core has no cgo source or OpenSSL dependency. Go `-race` nevertheless needs cgo/compiler support.

| Command | Purpose / limit |
|---|---|
| `go build ./...` | CI step 1 |
| `go vet ./...` | CI step 2 |
| `go test ./... -race -count=1` | CI step 3; without a C compiler run `go test ./... -count=1`, but that is not the race gate |
| `golangci-lint run ./...` | CI step 4; use the version pinned in the CI workflow. No auto-fix |
| `go test ./policy/... -count=1` | Focus tests on the owning package before the full run |
| `cd proto && buf lint` | Optional; fails on main with PACKAGE_DIRECTORY_MATCH and is not a breaking comparison |

Keep `GOFLAGS=-mod=readonly`; `go mod download all` still adds go.sum lines, so check `git status` after.

## Commands that write files

| Command | Actual effect | Evidence |
|---|---|---|
| `gofmt -w` / `goimports -w` | Rewrite files; limit them to the files you edit | `citius-core/.golangci.yml` (`formatters`) |
| `cd proto && buf generate --path store` | Remote buf plugin writes store Go into store/; without `--path store` it also writes API Go | `citius-core/proto/buf.gen.yaml` (`plugins["buf.build/protocolbuffers/go"]`, `plugins["buf.build/protocolbuffers/go"].out`) |
| `go test -coverprofile=...` | Writes a coverage file | |

Do not run these as read-only checks.

## Every enabled linter

`default: none`; only the linters below are enabled. The enable list and settings in `citius-core/.golangci.yml` (`linters.enable`, `linters.settings`) are authoritative.

| Linter | Setting / purpose |
|---|---|
| cyclop | max-complexity set in config; excluded for tests |
| depguard | Explicit import fences below |
| errcheck | Error-return handling; excluded for tests |
| errorlint | Error inspection/wrapping; deliberate chain walker has a local nolint |
| exhaustive | default-signifies-exhaustive: true |
| forbidigo | analyze-types: true; forbidden call patterns below; excluded for tests |
| gocognit | min-complexity set in config; not excluded for tests |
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
| core-is-leaf | `**/citius-core/*.go`, `!$test`; strict | Only `$gostd`, own errors, ULID/v2, API gen/go/types, protobuf/proto | `citius-core/.golangci.yml` (`depguard.rules.core-is-leaf`) |
| errors-is-leaf | `**/errors/*.go`, `!$test`; strict | Only `$gostd`, grpc/codes | `citius-core/.golangci.yml` (`depguard.rules.errors-is-leaf`) |
| policy-no-siblings | `**/citius-core/policy/*.go`; lax, tests included | Deny citius-core/key, template, provider, crypto | `citius-core/.golangci.yml` (`depguard.rules.policy-no-siblings`) |
| key-no-siblings | `**/citius-core/key/*.go`; lax, tests included | Deny citius-core/policy, template, provider, crypto | `citius-core/.golangci.yml` (`depguard.rules.key-no-siblings`) |
| provider-no-siblings | `**/citius-core/provider/*.go`; lax, tests included | Deny citius-core/policy, key, template, crypto | `citius-core/.golangci.yml` (`depguard.rules.provider-no-siblings`) |
| template-no-siblings | `**/citius-core/template/*.go`; lax, tests included | Deny citius-core/policy, key, provider, crypto | `citius-core/.golangci.yml` (`depguard.rules.template-no-siblings`) |
| crypto-no-siblings | `**/citius-core/crypto/*.go`; lax, tests included | Deny citius-core/policy, key, template, provider | `citius-core/.golangci.yml` (`depguard.rules.crypto-no-siblings`) |
| no-test-deps-in-prod | `!$test`; lax | Deny github.com/stretchr/testify | `citius-core/.golangci.yml` (`depguard.rules.no-test-deps-in-prod`) |

There is no `core-no-adapters` rule on main; adapter and grpc/status imports are review only.
No deny entry for own service/, storage/ or store/ is included in the sibling rules, and `*` does not match subpackages such as provider/software.
All selectors except errors-is-leaf contain the literal directory name citius-core; in a renamed clone they match nothing.

## Every forbidigo rule and every exclusion

| Exact pattern | Intended rule | Evidence |
|---|---|---|
| `^fmt\.Print.*$` | No direct printing | `citius-core/.golangci.yml` (`settings.forbidigo.forbid`) |
| `^fmt\.Errorf$` | Domain errors instead of fmt.Errorf at service boundaries | `citius-core/.golangci.yml` (`settings.forbidigo.forbid`) |
| `^os\.Exit$` | No exit in a library | `citius-core/.golangci.yml` (`settings.forbidigo.forbid`) |
| <code>^log\.(Fatal&#124;Panic).*$</code> | No fatal/panic logging | `citius-core/.golangci.yml` (`settings.forbidigo.forbid`) |

The actual log pattern is `^log\.(Fatal|Panic).*$`; the pipe is regex alternation, not a Markdown table delimiter.
There is no `^panic$` pattern on main; a panic is caught only by review (revive deep-exit covers exit calls, not panic).
No main-package exception exists in this core config. Tests exclude cyclop, errcheck, forbidigo and gosec; all other enabled tools still apply.
fmt.Errorf diagnostics are excluded for the whole `(key|policy|template)/` path, not only individual pure validators.
Generated lax detection and comment/common-false-positive/legacy/std-error-handling presets apply.
Global excluded paths are store, gen, vendor, third_party$, builtin$, examples$.
Evidence: `citius-core/.golangci.yml` (`linters.exclusions`, `exclusions.rules.path`, `linters.exclusions.paths`).

Revive aliases must match `^[a-z][a-z0-9]*$`; filenames `^[_a-z][_a-z0-9]*\.go$`.
gofmt and goimports are configured formatters with the same generated/path exclusions; `golangci-lint run` reports, it does not rewrite.
Evidence: `citius-core/.golangci.yml` (`revive.rules["import-alias-naming"].arguments`, `revive.rules["filename-format"].arguments`, `formatters`).

## Buf

| Setting | Current value | Evidence |
|---|---|---|
| Schema | v1; dependency buf.build/bufbuild/protovalidate | `citius-core/proto/buf.yaml` (`version`) |
| Lint | BASIC; except IMPORT_USED only. `buf lint` fails on the protos with PACKAGE_DIRECTORY_MATCH | `citius-core/proto/buf.yaml` (`lint.use`, `lint.except`) |
| Breaking | FILE configured; no command runs it | `citius-core/proto/buf.yaml` (`breaking`) |
| Build excludes | google | `citius-core/proto/buf.yaml` (`build.excludes`) |
| Dependency lock | protovalidate pinned by commit and digest | `citius-core/proto/buf.lock` |
| Generation | Remote protocolbuffers/go, out .., source_relative; no plugin version or tag injector | `citius-core/proto/buf.gen.yaml` (`plugins["buf.build/protocolbuffers/go"]`, `plugins["buf.build/protocolbuffers/go"].out`, `plugins["buf.build/protocolbuffers/go"].opt`) |

## Hooks and diff checks

Core has no hooks directory, no golden-rules diff script and no graphify hook.
The comment-ID and assertion-removal checks of GOLDEN_RULES §7 are proposals; apply R6.1 and R4.5 by review.
Evidence: `citius-plans/GOLDEN_RULES.md`.

## Tests to select for a change

| Change | Existing focused coverage | Evidence |
|---|---|---|
| Vocabulary/conversion | Scope enum completeness, all scope specs, bool presence, digest hash order, provider requirement rejection | `citius-core/scope_specification_test.go` (`TestScopeSpecification_Completeness`, `TestScopeSpecification_AcceptedDigestHashesRoundTrip`); `citius-core/provider_requirements_test.go` (`TestProviderRequirementsFromProto_rejectsWhatItCannotEnforce`) |
| Key/lifecycle | Constructors, clone independence, valid/invalid transitions and originating/receiving states | `citius-core/key/key_test.go` (`TestKey_Clone_independent`, `TestKey_TransitionTo_validTransitions`); `citius-core/key/key_version_test.go` (`TestKeyVersion_NewVersion_provenance`) |
| Governance | Unknown rules, absent vs empty allowlist, version/time/update preconditions | `citius-core/policy/rules_test.go` (`TestParseRules_unknownFieldsRejected`); `citius-core/policy/allowed_test.go` (`TestAllowedTemplates_noPolicy_returnsNil`, `TestAllowedTemplates_emptyRules_returnsEmptySlice`); `citius-core/policy/enforcer_test.go` (`TestEnforcer_UpdatePolicy_expectedVersion`) |
| Provider matching | Pins, registration/rank order, unreported properties, no-known-CVE contradiction, FIPS transfer clamp | `citius-core/provider/match_test.go` (`TestRegistry_Match_pinnedProvider_honoured`); `citius-core/provider/match_internal_test.go` (`TestSatisfies_noKnownCVE_rejectsListedCVEs`); `citius-core/provider/transfer_test.go` (`TestTransferOf`) |
| Template reference data | Loader valid/invalid constraint controls, scope filters, retained material shape | `citius-core/template/loader_test.go` (`TestLoadStandardCatalog_constraintViolation_returnsError`, `TestLoadStandardCatalog_validEntry_stillLoads`); `citius-core/template/key_material_compatibility_test.go` (`TestKeyMaterialProfileFor_failsClosed`) |
| Cross-context use case | Servable selection, requirements merge, transform side-effect refusal, migrate preservation, pure validation, provenance, metadata clone | `citius-core/service/key/key_template_selection_test.go` (`TestCreateKey_scopeSelectionSkipsTemplatesNoProviderImplements`); `citius-core/service/key/key_transform_orchestrator_test.go` (`TestTransformKey_retainKeyBytesRejectsBeforeSideEffects`); `citius-core/service/key/key_migrate_validate_test.go` (`TestValidateMigration_reportsEveryStrategyWithoutSideEffects`); `citius-core/service/key/key_provenance_test.go` (`TestKeptProvenance_neverRegainsExtractabilityOrLineage`); `citius-core/service/key/key_metadata_test.go` (`TestReadKey_reportsEverythingKnownAboutTheKey`) |
| Storage and repositories | Inmem bounds, copies, SealWrap pass-through, view paths; key create/delete cascade/name mapping | `citius-core/storage/storage_test.go` (`TestInmem_put_valueSizeBound`, `TestSealWrap_preservedThroughInmemAndView`); `citius-core/key/storage_repository_test.go` (`Test_StorageRepository_DeleteKey_cascadesVersions`, `Test_StorageRepository_CreateKey_duplicateName_notAllowed`) |
| Software provider / end to end | Per-algorithm generate/sign/verify/encrypt and request validation; retained-bytes transform with real crypto | `citius-core/provider/software/mldsa_deterministic_test.go` (`TestSign_MLDSA65_deterministicTrue_producesIdenticalSignatures`); `citius-core/provider/software/reqvalidate_test.go` (`TestProviderMethods_rejectRequestsViolatingCELConstraints`); `citius-core/service/integration/key_transform_retain_test.go` (`TestTransformKey_retainBytes_ECDSADigestNarrowed`) |

Tests are ordinary `_test.go` files, with both same-package and external-package tests and lightweight counting/fake repositories.
Catalog tests read `data/standard_algorithms.json` and write only t.TempDir files. No smoke target, fuzz, official KAT vectors, conformance directory or concurrent repository test was found.
Core unit tests are not a substitute for server/provider interop and real storage tests.