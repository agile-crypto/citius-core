# Core architecture

Snapshot: `citius-core` GitHub main `ad97a58`.
Main has no Makefile, hooks or diff script; CI is in `.github/workflows/ci.yml`.
Evidence paths below are relative to the Citius workspace, not to the installed skill.

## Layers and package ownership

Import arrows point from the consumer to its dependency: server/SDK/adapters → core → published proto modules.
This is the dependency direction meant by R1.1; do not copy the visual order of the old topology document as Go import arrows.

| Path | Owns | Actual production dependencies / boundary | Evidence |
|---|---|---|---|
| `citius-core/*.go` (`package core`) | Shared language: primitive, scope, scope specification, properties, operation names, creation/import specs, IDs | stdlib, own errors, ULID, API `types`, protobuf `proto`; no aggregate package | `citius-core/.golangci.yml:30`; `citius-core/types.go:49` |
| `citius-core/errors/` | Structured errors, operation chain, typed codes, gRPC-code classification | stdlib and `grpc/codes`; not `grpc/status` or any aggregate | `citius-core/.golangci.yml:42`; `citius-core/errors/errors.go:22` |
| `citius-core/storage/` | Hierarchical key/value port with Vault logical.Storage semantics, bounded InmemStorage, prefixed View | stdlib only; no Vault SDK | `citius-core/storage/storage.go:5`; `citius-core/storage/inmem.go:15` |
| `citius-core/key/` | Key aggregate root, Version child entity, lifecycle, cloning, read/write repository ports, StorageRepository with name→ID LRU cache | core, errors, storage, store, API types, protobuf, stdlib; no sibling context | `citius-core/key/repository.go:14`; `citius-core/key/key.go:20`; `citius-core/key/storage_repository.go:17` |
| `citius-core/policy/` | Governance document, JSON rules strategy, Enforcer, evaluation and administration ports, StorageRepository | core, errors, storage, store, protobuf, stdlib; no key/template/provider/crypto imports | `citius-core/policy/engine.go:12`; `citius-core/policy/enforcer.go:17`; `citius-core/policy/storage_repository.go:17` |
| `citius-core/provider/` | Backend SPI, optional capabilities, runtime registry/matching, transfer advertisements, Instance ports and StorageRepository | core, errors, storage, store, API types/messages, provider protos, protobuf, stdlib; no sibling context | `citius-core/provider/backend.go:58`; `citius-core/provider/registry.go:27` |
| `citius-core/provider/software/` | Stateless default provider on Go stdlib, circl (ML-DSA) and x/crypto (ChaCha20-Poly1305) | provider, errors, API types, provider protos, protovalidate; no other context | `citius-core/provider/software/provider.go:1`; `citius-core/provider/software/mldsa.go:7` |
| `citius-core/provider/loopback/` | Deterministic fake provider: echo signatures, fixed key bytes; tests only | provider, API types, provider protos | `citius-core/provider/loopback/provider.go:1` |
| `citius-core/template/` | Algorithm reference data, matching, material compatibility, catalog parsing/validation, registry port, StorageRegistry | core, errors, storage, API types, protobuf/protojson, protovalidate, stdlib; no sibling context | `citius-core/template/template.go:12`; `citius-core/template/loader.go:15`; `citius-core/template/storage_registry.go:21` |
| `citius-core/crypto/` | Operation request/result value objects and Session/storage port | API types/messages, store, protobuf, stdlib; no key or provider import | `citius-core/crypto/types.go:15`; `citius-core/crypto/session_repository.go:6` |
| `citius-core/service/key/`, `citius-core/service/crypto/` | Cross-context use cases, metadata projections, proto/domain mappings; `service/` itself is doc only; `service/integration/` holds cross-orchestrator tests | All five contexts, core/errors/store, API/provider protos, protobuf, stdlib; still no adapter imports | `citius-core/service/doc.go:8`; `citius-core/service/key/key_orchestrator_impl.go:23`; `citius-core/service/crypto/crypto_orchestrator_impl.go:24` |
| `citius-core/proto/store/` → `citius-core/store/` | Persisted schemas and generated representations | API types, protobuf runtime, validation descriptor; not a repository implementation | `citius-core/proto/store/key.proto:3`; `citius-core/store/key.pb.go:194` |
| `citius-core/proto/api/types/common.proto`; `citius-core/data/` | Source-only import-resolution copy; standard algorithm catalog JSON for tests | Its Go types come from `citius-api-go`, not a second generated core API | `citius-core/proto/buf.yaml:11`; `citius-core/template/catalog_test.go:18` |

There is no core transport listener, composition-root `app` package or Vault plugin.
Repositories and the template registry are real, storage-backed implementations; the provider registry is mutex-protected and in memory.
Do not infer a database, Vault barrier, HSM or network deployment from a domain interface or from InmemStorage.
Evidence: `citius-core/provider/registry.go:59`; `citius-core/key/storage_repository.go:57`; `citius-core/storage/storage.go:8`.

## Real import graph

`go list` succeeded with Go 1.26.0, `GOFLAGS=-mod=readonly`, `GOWORK=off`.
Root/errors imports match the leaf allowlists. No production or test context imports a sibling; key/policy/provider/template import `storage`.
No production source directly imports server, HashiCorp, ossl-go, Zitadel or grpc/status. No lint enforces that on main.
The dependency closure does contain grpc/status through the generated provider module.
Protovalidate brings CEL/ANTLR into template and software; software also brings circl and x/crypto. "L0 + stdlib only" is not the literal current module graph.
Only tests import loopback and software. Details are in [verification](./verification.md).

## Mechanical dependency rules

| depguard name | Applies to | Allowed / denied |
|---|---|---|
| `core-is-leaf` | Non-test `**/citius-core/*.go` | Strict allowlist: `$gostd`, own errors, `github.com/oklog/ulid/v2`, API `gen/go/types`, protobuf `proto` |
| `errors-is-leaf` | Non-test `**/errors/*.go` | Strict allowlist: `$gostd`, `google.golang.org/grpc/codes` |
| `policy-no-siblings` | `**/citius-core/policy/*.go`, including tests | Denies own key, template, provider, crypto |
| `key-no-siblings` | `**/citius-core/key/*.go`, including tests | Denies own policy, template, provider, crypto |
| `provider-no-siblings` | `**/citius-core/provider/*.go`, including tests; not subpackages | Denies own policy, key, template, crypto |
| `template-no-siblings` | `**/citius-core/template/*.go`, including tests | Denies own policy, key, provider, crypto |
| `crypto-no-siblings` | `**/citius-core/crypto/*.go`, including tests | Denies own policy, key, template, provider |
| `no-test-deps-in-prod` | Non-test Go | Denies `github.com/stretchr/testify` |

Exact selectors, exclusions and source anchors are in [checks](./checks.md).
The sibling rules are not a universal upward-layer denylist. Lower-layer direction and new ports still require review.

## Boundary-pattern mapping

| Boundary pattern | What core actually does | Evidence / deviation |
|---|---|---|
| Repository owned by the domain; reader/writer split | Key has `ReadOnlyRepository`, `WriteOnlyRepository`, and their union. Writes are aggregate-level. StorageRepository serializes them with an RWMutex and best-effort cleanup, not a transaction. | `citius-core/key/repository.go:14`; `citius-core/key/repository.go:42`; `citius-core/key/storage_repository.go:354` |
| Repository struct with db.Reader/db.Writer/KMS | Core repositories sit on a key/value storage.Storage port, not Boundary's database reader/writer structs. Encryption and transactions belong to the storage adapter. | `citius-core/policy/storage_repository.go:22`; `citius-server/Boundary-Patterns/Boundary (HashiCorp)/patterns/Repository pattern.md:41` |
| Storage proto with domain behavior | Key and Version embed generated store messages. Policy, Instance and Session keep a private store pointer. All offer Clone. | `citius-core/key/key.go:20`; `citius-core/key/key_version.go:16`; `citius-core/policy/policy.go:16`; `citius-core/provider/instance.go:9`; `citius-core/crypto/session.go:9` |
| Four-field encryption wrapper | Store schema declares plaintext/ciphertext/digest/wrapping-key fields. Core Version has no encrypt/decrypt method; @gotags are comments, not installed GORM/wrapping tags in generated Go. | `citius-core/proto/store/key.proto:34`; `citius-core/proto/store/key.proto:38`; `citius-core/store/key.pb.go:213`; `citius-core/key/key_version.go:77` |
| Functional options | Option func over private options, defaults then application, WithX setters. Domain option loops generally skip nil. `GetRepoOptions`/`GetVaultOptions` expose a resolved subset to repositories. Error options do not skip nil. | `citius-core/key/options.go:11`; `citius-core/key/options.go:43`; `citius-core/key/options.go:181`; `citius-core/errors/options.go:11` |
| Per-request factories | Factories take only ctx and return interface/error. Closure captures infrastructure. Safe implementations may reuse a concurrent-safe object; callers must not cache factory results across requests. | `citius-core/policy/engine.go:86`; `citius-core/service/key/key_orchestrator.go:71`; `citius-core/provider/registry.go:42` |
| Structured error and const op | Error carries Op, Code, Message and Wrapped; Wrap inherits a domain code, otherwise Internal. Public functions return the error interface, normally containing *errors.Error. | `citius-core/errors/errors.go:22`; `citius-core/errors/errors.go:39` |
| Single-context domain service / cross-context application service | Enforcer is policy-local; provider registry is provider-local. Key/Crypto orchestrators and transfer planning live in service/key and service/crypto. | `citius-core/service/doc.go:3`; `citius-core/policy/enforcer.go:17`; `citius-core/provider/registry.go:45` |
| Thin transport with injected auth and factories | Implemented in server, not core. Cross-context provider/template startup validation is server app wiring. | `citius-server/internal/app/validate.go:12`; `citius-server/internal/grpc/status/status.go:54` |
| Proto/domain anti-corruption mapping | Root converts scopes/properties. Service converts transform/migrate specs and response read models. Provider port deliberately uses shared generated messages 1:1. | `citius-core/scope_specification.go:164`; `citius-core/service/key/key_metadata.go:68`; `citius-core/service/key/key_migrate.go:50`; `citius-core/provider/backend.go:58` |
| Immutable catalog exception | Template wraps API TemplateInfo rather than a storage proto. API types do escape through Proto/GetAlgorithm/GetScopedCapabilities; treat them as read-only and clone response snapshots. | `citius-core/template/doc.go:6`; `citius-core/template/template.go:28`; `citius-core/service/key/key_metadata.go:100` |
| Prefixed resource IDs | NewID is mutex-protected monotonic ULID. Version IDs used by orchestrators are instead `keyID:version`; that conflicts with store's ver_ validation annotation. | `citius-core/id.go:12`; `citius-core/id.go:37`; `citius-core/service/key/key_orchestrator_impl.go:385`; `citius-core/proto/store/key.proto:21` |
| Ordered audit, outbox, retries, field masks, scheduler | Not core implementations. Core has no Eventer/oplog/OperationJournal/MaskManager/KMS subsystem. Do not describe these design patterns as shipped guarantees. | `citius-server/Boundary-Patterns/CaaS Implementation Plan — Boundary-Inspired Architecture.md:197`; `citius-core/key/repository.go:42`; `citius-core/service/key/key_orchestrator_impl.go:422` |

## Planning boundaries

1. Keep algorithm intent in ScopeSpecification; provider placement in ProviderRequirements; access identity in transport auth.
2. Coordinate contexts in service/key or service/crypto, never by adding a sibling import to a domain package.
3. Depend on policy.Evaluator when only evaluation is needed. Existing orchestrators still accept policy.Engine; this is a finding, not a pattern to extend.
4. New remotable ports follow R1.9. Existing unpaginated lists, sync-bearing options and material-bearing Version reads are not evidence that the revision has landed.
5. Preserve the scope contract on transform and the whole template/scope on migration. Historical versions continue to name their original provider and template.
6. Before adding a key-holding provider, close identity, constraint, destruction, compensation and at-rest gaps recorded in [findings](./findings.md).

Source hierarchy: current Go/config → golden rules → current decisions → older explanatory designs.
The topology and domain-port documents exist both in `docs/` and `docs/design-2026/`; neither duplicate overrides current code.

## Design-document disagreements

| Document claim | Current fact | Evidence |
|---|---|---|
| Topology: store protos stay in server permanently; core/server are one repo with multiple modules | Core is its own repo/module and owns proto/store and generated store | `citius-server/docs/CODE_SHARING_MODULE_TOPOLOGY.md:151`; `citius-server/docs/CODE_SHARING_MODULE_TOPOLOGY.md:203`; `citius-core/go.mod:1`; `citius-core/proto/store/key.proto:4` |
| Domain-port revision: new storage conflict codes already exist | Current Code enum has 14 codes, Internal=0 through FailedPrecondition=13, no StaleVersion/SerializationFailure/Deadlock | `citius-server/docs/DOMAIN_PORT_INTERFACE_REVISION.md:91`; `citius-core/errors/codes.go:9` |
| Domain-port revision: Version.encrypt already wraps before write | No such core method; store fields/tags alone prove no encryption | `citius-server/docs/DOMAIN_PORT_INTERFACE_REVISION.md:466`; `citius-core/key/key_version.go:77`; `citius-core/store/key.pb.go:213` |
| Old Boundary plan forbids ToProto/FromProto copying | Current explicit mappings and catalog clone are required behavior | `citius-server/Boundary-Patterns/CaaS Implementation Plan — Boundary-Inspired Architecture.md:149`; `citius-core/service/key/key_metadata.go:68`; `citius-core/service/key/key_metadata.go:100` |
| Old static-enforcement plan says no boundary lint is active | Seven depguard rules and forbidigo are configured now | `citius-server/Boundary-Patterns/implementation-plan/11-ddd-static-enforcement-plan.md:70`; `citius-core/.golangci.yml:30`; `citius-core/.golangci.yml:133` |
| GOLDEN_RULES §7: core has `make ci`, hooks, core-no-adapters and a panic lint | None of these is on main; CI is build, vet, race tests and golangci-lint v2.11.4 | `citius-plans/GOLDEN_RULES.md:85`; `citius-core/.github/workflows/ci.yml:23` |