# citius-core

## About this repo

<!-- Owned by people. Agents propose changes by pull request (factory-knowledge skill). -->

- **Purpose:** the shared Go domain module (`github.com/agile-crypto/citius-core`, root package `core`) for Citius key, policy, template, provider and crypto-operation logic. `citius-server` builds on it. It is not a server and has no transport code.
- **Layout:**
  - `*.go` at the root (package `core`) - shared vocabulary: `Primitive`, `Scope`, `ScopeSpecification`, `ProviderRequirements`, IDs. A leaf package.
  - `errors/` - the `*errors.Error` type with `Op` and `Code`, and the `IsXxx` helpers.
  - `key/`, `policy/`, `template/`, `crypto/` - one bounded context each, with its repository port.
  - `provider/` - the `Backend` port, optional capability interfaces, registry and matching; `provider/software/` (Go stdlib and circl) and `provider/loopback/` (fake crypto, tests only).
  - `service/key/`, `service/crypto/` - the use-case orchestrators that work across contexts; `service/integration/` has cross-orchestrator tests.
  - `proto/store/` -> `store/` - the storage schema and its generated Go; `storage/` - the key/value storage port and an in-memory store.
  - `.agents/skills/citius-core-checks/` - the pull-request review checks for this repo.
- **Build and test:** `.github/workflows/ci.yml` runs `go build ./...`, `go vet ./...`, `go test ./... -race -count=1` and golangci-lint v2.11.4 (config `.golangci.yml`). Go version from `go.mod` (1.26.0). `-race` needs cgo and a C compiler. There is no Makefile, no git hooks and no buf step in CI. Regenerate `store/*.pb.go` with buf from `proto/` (`proto/buf.gen.yaml`); never edit the `.pb.go` files.
- **Uses / used by:** uses `citius-api-go` v0.3.0 and `citius-provider-go` v0.1.0 (`go.mod:8-9`), with no `replace`. Used by `citius-server` and its nested `vault-storage` module, both pinned at v0.4.2, which is 21 commits behind this commit.
- **Pitfalls:**
  - Use cases live in `service/key` and `service/crypto` (`service/doc.go:9-10`). Domain packages must not import each other (depguard `*-no-siblings`, `.golangci.yml:55`); only `service/` may.
  - Return `*errors.Error`, made with `errors.New(ctx, op, code, msg)` or `errors.Wrap` and a `const op errors.Op` (`errors/errors.go:3,19,30,39`). forbidigo bans `fmt.Errorf` (`.golangci.yml:137`) except in `key/`, `policy/`, `template/` (`.golangci.yml:172`). Check codes with `errors.IsXxx` (`errors/codes.go:62`), not strings.
  - `provider.Backend` has only identity and key lifecycle (`provider/backend.go:58`). Sign, encrypt and the other primitives are optional interfaces (`Signer`, `provider/backend.go:79`); orchestrators type-assert them and return `CodeNotImplemented` (`service/crypto/crypto_orchestrator_impl.go:179`).
  - The root `doc.go:14-23` still describes the old `internal/core` layout from citius-server. Trust `.golangci.yml` and `service/doc.go`.
  - The depguard globs contain the folder name (`'**/citius-core/*.go'`, `.golangci.yml:33`). Clone into a folder named `citius-core`, or the boundary rules match no files.
- **Ask the graph:**
  - `graphify explain "Backend"` - the port and the files that use it.
  - `graphify affected "Backend" --depth 1` - who depends on the port.
  - `graphify query "which code calls Backend.GenerateKey" --budget 800` - finds `provider/software`, but not the orchestrator call `prov.GenerateKey` (`service/key/key_orchestrator_impl.go:410`). The graph does not resolve calls made through interfaces. Grep for the method name (`grep -rn 'GenerateKey(' service/`) instead.
  - `graphify-out/` is not in `.gitignore`; never commit it.

Hard rules: see the `citius-core-conventions` skill `RULES.md`.

<!-- factory-console:skills -->
## Project knowledge

- Design goals of Citius-Agent-Project: [citius-plans/DESIGN_GOALS.md](https://github.com/agile-crypto/citius-plans/blob/HEAD/DESIGN_GOALS.md). Read them before you plan, spec or review a change.
- This repo in Citius-Agent-Project: The core library: vocabulary, domains (key, policy, provider, template, crypto) and the service orchestrators.. Uses `citius-api-go`, `citius-provider-go`. Used by `citius-server`.
- People own the "About this repo" section of this file, outside these markers: purpose, layout, build and test, pitfalls.
- Find your way with the code graph before grepping: `graphify update .`, then `graphify query "..."` (`code-graph` skill). `graphify-out/` is local: never commit it.
- Learned something that will still be true next month? Propose it by a small docs-only pull request: facts about this repo go in "About this repo" (outside these markers, which the console rewrites), goals and decisions in the design goals file. Agent memory holds only short working notes.

## Skills

People and agents working here use these skills, kept in `.agents/skills/`. The factory console
installs and updates them from the project's catalog by pull request; change them there, not in this repo.

- `add-algorithm`: Steps to add a cryptographic algorithm to Citius behind a template, with provider support, properties, tests and docs. Use when a card asks for a new algorithm or parameter set.
- `agilecrypto-contracts`: Use before planning, changing or reviewing a Citius interface that crosses repositories: public, provider or storage protobufs, generated bindings, SDK and C consumers, gRPC error mapping and golden rules R1–R6.
- `citius-boundary-pattern`: Use before planning, changing or reviewing Citius Go architecture: Boundary-inspired repositories, domain wrappers, functional options, errors, factories and thin handlers. Distinguish implemented patterns, documented differences and unexplained deviations.
- `citius-core-conventions`: Use before changing, reviewing or planning citius-core, the shared Go domain core for cryptographic governance and key custody, for its DDD boundaries, provider and storage ports, proto mappings, fail-closed rules, security, tests and the exact CI checks on main.
- `citius-core-domain-model`: Use when planning, designing or reviewing Citius features that mention Scope, Primitive, Template, Policy, Key, KeyVersion, Provider, properties, custody or transfer. Gives the core's terms, aggregate ownership and invariants with source evidence.
- `citius-go-conventions`: Use before changing or reviewing handwritten Go across citius-core, citius-server, citius-go-sdk and ossl-go: context, errors, slog, naming, tests, concurrency, generics, formatting and module boundaries. Says where each rule is enforced and which low-level exceptions are deliberate.
- `citius-proto-sync`: Synchronize Citius protobuf contracts, generated Go/Python binding releases and consumers after a public API, provider or storage proto change. Use to review generation, publishing order, import paths, compatibility and source/output drift.
- `code-graph`: Use before grepping or reading many files in a repo: build or refresh the repo's graphify knowledge graph and ask it where something is defined, who calls it, what a change affects and how a flow runs; then read only what it points to.
- `factory-knowledge`: Use at the start of every card and whenever you are unsure what a project wants: where the project's design goals, each repo's facts and rules, the card's own history and your notes live, which one wins, and how to change what agents know (by pull request, never by memory).
- `intent-api-design`: Review Citius RPC, message, domain and SDK changes against the intent-based API: scopes, typed parameters, templates, properties, policy and metadata. Use before planning or reviewing public cryptographic contracts and their consumers.

## Rules

Hard rules for this repo. Each skill's `references/` folder holds the evidence and the exceptions.

### citius-core rules

Source evidence and current exceptions: `.agents/skills/citius-core-conventions/references/rules.md` and `.agents/skills/citius-core-conventions/references/findings.md`.
Lint/test labels describe configured checks or regression coverage, not a clean current baseline.
Core's only gate is `citius-core/.github/workflows/ci.yml`; core has no hooks or diff checks.

| ID | Rule | Enforced |
|---|---|---|
| R1.1 | Production core never directly imports server, HashiCorp adapters, ossl-go or Zitadel (lint proposed in GOLDEN_RULES §7, not on main). | review |
| R1.2 | Root imports only stdlib, own errors, ULID, shared API types and protobuf/proto; errors imports stdlib and grpc/codes only. | lint |
| R1.3 | Key, policy, provider, template and crypto never import siblings, including in tests; depguard covers only their top-level files, so review subpackages such as provider/software. | lint/review |
| R1.4 | Cross-context use cases belong in service/key or service/crypto; domain services stay single-context. | review |
| R1.5 | Call factories per request; never cache results across requests. Factories may reuse concurrent-safe objects internally. | review |
| R1.6 | Domain/proto interpretation lives in core FromProto/ToProto; provider messages use shared generated type identity. | review |
| R1.7 | Backend is identity/key lifecycle; primitive behavior is optional capabilities, with CodeNotImplemented when absent. | test/review |
| R1.8 | Depend on the narrowest read/write/evaluation port needed, not full administration interfaces. | review |
| R1.9 | New remotable ports use explicit proto-representable semantics, safe zero defaults, ctx first/error last and pagination, not options/closures/sync. | review |
| R2.1 | Services return domain errors, never fmt.Errorf; wrap/code plain entity validation errors before returning. | lint/review |
| R2.2 | Use const op errors.Op with package/type/method and errors.New/Wrap(ctx, op, ...). | review |
| R2.3 | Assert exact semantic error codes or IsXxx/As; string checks are supplemental only. | lint/test/review |
| R2.4 | Use errors.GRPCCode once at transport conversion; never import grpc/status in production core or expose inner causes as ordinary status text. | review |
| R2.7 | Missing provider properties/output and unknown JSON rule fields fail closed; do not silently drop unsupported intent. | test/review |
| R2.8 | No production panic, os.Exit, log.Fatal or log.Panic; unfinished operations return CodeNotImplemented. A panic lint is proposed in GOLDEN_RULES §7, not on main. | lint/review |
| R3.2 | Reject unsupported request fields instead of silently ignoring them. | test/review |
| R3.3 | Core revalidates domain inputs, lifecycle, named governance, selected-version scope and capability before side effects. | test/review |
| R3.4 | Constructors reject nil required dependencies with CodeInvalidArgument; missing dependencies do not disable checks. | test/review |
| CORE-1 | Edit proto/store sources, not generated store Go; generate only store with buf generate --path store, never a duplicate API Go tree. | review |
| CORE-2 | Transform preserves exact scope/current provider; retain requires explicit compatible template and complete stored-payload preservation. | test |
| CORE-3 | Migration preserves template/full scope and historical provider bindings; only provider-switch and rekey/archive execute today. | test |
| CORE-4 | Merge placement requirements by OR/max; pins never fall back; rank only requested preferences then registration order. | test |
| CORE-5 | Record ordered accepted hashes on prehashed versions; check digest membership and catalog operation support. | test |
| CORE-6 | Clone mutable domain/catalog/implementation snapshots and preserve optional boolean presence. | test/review |
| CORE-7 | Create root+initial version and append current+1 under the repository lock, cleaning up on failure; deletion cascades versions and the name mapping. | test/review |
| CORE-8 | Preserve stored/protobuf identities and field numbers; reserve removals. Buf lint is not a breaking comparison. | review |
| R4.1 | Prefer table tests/t.Run/require and t.Helper; testify is test-only. | lint/review |
| R4.4 | Every new check needs a negative control proving the intended failure, including no side effects. | test/review |
| R4.5 | Never weaken tests to go green; trace changed expectations and review every removed assertion. | review |
| R4.6 | Crypto behavior changes need vectors or cross-provider interoperability, not just fake/self round-trips. | review |
| R5.1 | Provider-owned key bytes stay opaque; metadata responses expose public keys only, never stored private payloads. | test/review |
| R5.2 | Versions are non-extractable by default; kept material never regains extractable or approved lineage; plaintext channels require Extractable. | test |
| R5.5 | Never log/expose key bytes, PINs or credentials; credentials are references, not application-supplied literals. | review |
| CORE-11 | Transfer needs source emit/target accept and recorded encoding; no advertisement closes transfer; FIPS 3/4/unknown certified levels close plaintext/stored channels. | test |
| R6.1 | Comments explain why; no process/ticket IDs, Phase n or next-commit notes in code. | review |
| R6.4 | Core does not log; no fmt.Print; transport slog uses key/value pairs without secrets. | lint/review |
| R6.5 | Lowercase aliases, snake_case files, documented exports; retain standard lint and complexity limits. | lint |
| R1.10 | Never stage gen/ or graphify-out; do not hand-edit/delete tracked store generated files to interpret the proto-source-only rule. | review |
| CORE-13 | Repositories persist only through storage.Storage, clone on read, take their lock once per call and never mutate shared state under a read lock. | review |
| CORE-14 | provider/loopback is fake crypto for tests; never register it, or depend on it, outside tests. | review |
| R6.6 | One task per commit, explicit staged paths, the four CI commands green; no --no-verify/amend; push only when asked. | CI/review |

### Citius Boundary rules

Scope: handwritten Go in core/server; applicable consumer and lifetime rules in SDK/ossl-go. Do not impose server repositories or domain errors on the OpenSSL wrapper.
Evidence and exceptions: `.agents/skills/citius-boundary-pattern/references/patterns.md`; unresolved deviations: `.agents/skills/citius-boundary-pattern/references/findings.md`.

| ID | Rule | Enforced |
|---|---|---|
| R1.1–R1.3 | Core never imports server/Vault/OpenSSL/Zitadel adapters; preserve vocabulary/error leaves and sibling isolation. | lint (core depguard: leaves, siblings); adapters: review |
| R1.4 | Put cross-context use cases in core `service/`; composition in server wiring. | review |
| R1.5 | Handlers use narrow per-request factories, not storage/providers; never cache returned request objects. | review |
| R1.8 | Depend on the narrowest port. Read-only repositories can still expose key material. | review |
| R1.9 | New remotable ports use ctx, errors, explicit semantics and pagination, not functional options; raw key write repositories stay local. | review |
| R6.2 | Resolve functional-option defaults in their owning domain; pass ctx first in request APIs. | review |
| R1.6/R5.1 | Core owns proto/domain mappings; key-management responses contain metadata/public halves, and returned catalogue messages are cloned. | review |
| R2.1–R2.4 | Core/server services use domain errors with op and one gRPC mapper; entity validators may return ordinary errors for wrapping. | lint (forbidigo `fmt.Errorf`, partial); review |
| R2.5–R2.6 | A1 exposes only outer domain message; A2 logs direct unexpected errors and returns Internal `internal error`. Never expose inner causes. | review |
| R3.1–R3.4 | Authorize before protected access; reject unsupported fields; service re-validates; required dependencies and auth callbacks are nonnil. | review |
| BP-1 | Prove aggregate atomicity, shared locks, concurrent safety and compensation; local locking is not crash/remote transaction safety. | test; review |
| BP-2 | Prove actual wrapping before claiming encrypted persistence. Tag comments and ciphertext fields alone provide no encryption. | review |
| BP-3 | Deferred event/scheduler/oplog/Vault-plugin designs are not implemented capabilities; gate them before exposure. | review |
| R2.8/R4.1–R4.6 | Do not ship panic stubs; use scenario table tests, exact errors, negative controls, real wiring and independent crypto vectors. | lint (os.Exit/log.Fatal, deep-exit; bare panic: review); test; review |
| R1.10/R6.6 | Keep generation ownership: commit canonical generated repos/core store, not incidental build output or graphify; explicit staging, no bypass/amend, push only when asked. | hook (core/server); review |

More rules: `.agents/skills/add-algorithm/RULES.md`, `.agents/skills/agilecrypto-contracts/RULES.md`, `.agents/skills/citius-core-domain-model/RULES.md`, `.agents/skills/citius-go-conventions/RULES.md`.
<!-- /factory-console:skills -->
