# Full core rule catalogue

Golden-rule IDs are reused when the meaning is shared. CORE IDs cover core-specific contracts.
"Lint" means a rule exists in `.golangci.yml` on main `ad97a58`; CI runs it with golangci-lint v2.11.4.
Main has no hooks or diff script. Checks that GOLDEN_RULES §7 lists but main lacks are marked review.
"Test" means existing regression coverage; it does not prove every call path or adapter obeys the rule.

## Layering

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| R1.1 | Never directly import server, HashiCorp adapters, ossl-go or Zitadel from production core. | `citius-plans/GOLDEN_RULES.md:16`; `citius-plans/GOLDEN_RULES.md:96` | review; core-no-adapters lint proposed in GOLDEN_RULES §7, not on main; go list clean |
| R1.2 | Root is the vocabulary leaf: stdlib, own errors, ULID, shared API types and protobuf/proto only. Errors imports stdlib and grpc/codes only. | `citius-core/.golangci.yml:30`; `citius-core/.golangci.yml:42` | lint: leaf rules |
| R1.3 | Key, policy, provider, template and crypto do not import siblings, including from their tests. Keep downward direction elsewhere; the globs match only each package's top-level files. | `citius-core/.golangci.yml:55`; `citius-core/.golangci.yml:68`; `citius-core/.golangci.yml:81`; `citius-core/.golangci.yml:94`; `citius-core/.golangci.yml:109` | lint: sibling imports; review: subpackages and full direction |
| R1.4 | Cross-context use cases belong in service/key or service/crypto. Domain services remain single-context. | `citius-core/service/doc.go:3`; `citius-core/service/doc.go:8` | review |
| R1.5 | Resolve factories per request; do not cache their result across requests. A factory may itself return a concurrent-safe shared implementation. | `citius-core/policy/engine.go:86`; `citius-core/service/key/key_orchestrator.go:71` | review |
| R1.6 | Put domain/proto interpretation in core FromProto/ToProto methods; handlers construct specs. Provider port uses shared generated messages directly. | `citius-core/scope_specification.go:164`; `citius-core/service/key/key_metadata.go:68`; `citius-core/service/key/key_migrate.go:50`; `citius-core/provider/backend.go:58` | review |
| R1.7 | Backend is identity plus key lifecycle. Add primitive behavior through optional capability interfaces; absent capability returns CodeNotImplemented. | `citius-core/provider/backend.go:58`; `citius-core/provider/backend.go:79`; `citius-core/service/crypto/crypto_orchestrator_impl.go:179` | review; tests of capability helpers |
| R1.8 | Depend on the narrowest reader/writer or policy interface needed. Never give evaluation-only consumers administration access. | `citius-core/key/repository.go:14`; `citius-core/policy/engine.go:40`; `citius-core/policy/engine.go:66` | review; existing Engine dependencies are a gap |
| R1.9 | New remotable ports use proto-representable data, safe zero defaults, ctx first/error last, explicit semantic parameters and pagination; no closures/sync/options across the port. | `citius-plans/GOLDEN_RULES.md:24`; `citius-server/docs/DOMAIN_PORT_INTERFACE_REVISION.md:34`; `citius-server/docs/DOMAIN_PORT_INTERFACE_REVISION.md:38`; `citius-server/docs/DOMAIN_PORT_INTERFACE_REVISION.md:42` | review; not retroactively implemented |

## Errors

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| R2.1 | Services/orchestrators return domain errors, not fmt.Errorf. Pure key/policy/template predicates may use plain errors; service assigns/wraps a domain code before returning. | `citius-core/errors/errors.go:3`; `citius-core/.golangci.yml:137`; `citius-core/.golangci.yml:172` | lint: fmt.Errorf fence; review: all error values |
| R2.2 | Declare const op errors.Op with package/type/method; use errors.New(ctx, op, code, msg) and Wrap(ctx, op, err, WithMessage(...)). | `citius-core/errors/errors.go:19`; `citius-core/errors/errors.go:39`; `citius-core/service/crypto/crypto_orchestrator_impl.go:108` | review |
| R2.3 | Classify with IsXxx/As or exact errors.Code/GRPCCode. Message assertions may supplement, never replace, semantic code checks. | `citius-plans/GOLDEN_RULES.md:33`; `citius-core/service/key/key_provider_requirements_test.go:47`; `citius-core/errors/codes.go:62` | lint: errorlint partial; test/review: assertions |
| R2.4 | Use errors.GRPCCode as the single classification table. Core must not import grpc/status; server ToStatusError performs transport conversion. | `citius-plans/GOLDEN_RULES.md:96`; `citius-server/internal/grpc/status/status.go:41` | review; grpc/status lint proposed in GOLDEN_RULES §7, not on main |
| R2.5 | Do not expose wrapped inner causes as ordinary gRPC status messages. Only outermost domain Message reaches callers. | `citius-server/internal/grpc/status/status.go:47`; `citius-server/docs/design-2026/RETAIN_FOLLOWUPS_PLAN.md:16` | review |
| R2.6 | Non-domain transport errors are logged server-side and sanitized to Internal / internal error. Do not add core logging to compensate. | `citius-server/internal/grpc/status/status.go:49`; `citius-server/internal/grpc/status/status.go:54` | review |
| R2.7 | Missing reported provider properties are unmet; successful provider responses need explicit algorithm_output; unknown rules JSON fields are rejected. | `citius-core/provider/match.go:99`; `citius-core/service/key/provider_output.go:20`; `citius-core/policy/rules.go:138` | test; only Simple evaluator validates JSON |
| R2.8 | No panic, os.Exit, log.Fatal or log.Panic in production core. Unimplemented operations return CodeNotImplemented, not panic. | `citius-core/.golangci.yml:139`; `citius-core/.golangci.yml:141`; `citius-core/.golangci.yml:154`; `citius-core/service/key/key_orchestrator_impl.go:518` | lint: os.Exit/log.Fatal/log.Panic and revive deep-exit; review: panic (lint proposed in GOLDEN_RULES §7, not on main); no production panic found |

## Contracts and persistence

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| CORE-1 | Edit proto/store sources, never hand-edit generated store Go. Generate only store with buf generate --path store. Shared API Go comes from citius-api-go. | `citius-core/proto/buf.yaml:12`; `citius-core/proto/buf.gen.yaml:3`; `citius-core/store/key.pb.go:1` | review; no regeneration check in CI |
| CORE-2 | Transform keeps the exact scope and current provider. Retain needs an explicit compatible template and preserves the complete stored response bytes. | `citius-core/service/key/key_orchestrator_impl.go:556`; `citius-core/service/key/key_orchestrator_impl.go:634`; `citius-core/service/key/key_orchestrator_impl.go:579`; `citius-core/service/key/key_transform_orchestrator_test.go:30` | test/review |
| CORE-3 | Migration keeps template/full scope, creates the next version on the target, and leaves historical versions on their providers. Only provider-switch and rekey/archive execute today. | `citius-core/service/key/key_migrate.go:170`; `citius-core/service/key/key_migrate.go:264`; `citius-core/service/key/key_migrate_test.go:32`; `citius-core/service/key/key_migrate_test.go:87` | test |
| CORE-4 | Provider placement merges request and policy requirements by OR/max. Pins never fall back; preferences rank only eligible providers, then registration order. | `citius-core/provider_requirements.go:49`; `citius-core/service/key/key_orchestrator_impl.go:189`; `citius-core/provider/registry.go:173`; `citius-core/provider/match.go:159` | test |
| CORE-5 | Prehashed versions record a nonempty ordered digest-hash list. Requests may narrow the template list; digest operations require membership and catalog operation support. | `citius-core/template/digest_hashes.go:34`; `citius-core/service/key/key_orchestrator_impl.go:233`; `citius-core/service/crypto/crypto_orchestrator_impl.go:996`; `citius-core/service/crypto/crypto_orchestrator_impl.go:1029`; `citius-core/scope_specification_test.go:122` | test |
| CORE-6 | Clone mutable domain objects and shared catalog/implementation messages before mutation or response exposure. Preserve optional boolean presence, not just getter values. | `citius-core/key/key_version.go:72`; `citius-core/service/key/key_metadata.go:100`; `citius-core/provider/match.go:16`; `citius-core/scope_specification_test.go:176` | test/review; not all maps/slices are cloned |
| CORE-7 | CreateKey stores root plus initial Version; AddVersion adds current+1 and advances the parent; DeleteKey cascades versions and the name mapping. StorageRepository does this under its lock with best-effort cleanup, not a transaction. | `citius-core/key/repository.go:43`; `citius-core/key/storage_repository.go:361`; `citius-core/key/storage_repository.go:513`; `citius-core/key/storage_repository_test.go:229` | test/review; other adapters must match |
| CORE-8 | Preserve stored and provider-response protobuf identities, field numbers and enum values; reserve removed fields. Do not assume buf lint runs a compatibility comparison. | `citius-core/proto/store/key.proto:63`; `citius-core/proto/store/key.proto:69`; `citius-server/proto/server/provider/key_management.proto:38`; `citius-core/proto/buf.yaml:4` | review; FILE configured, no buf step in CI |
| CORE-9 | Policy update expectedVersion=0 means last-writer-wins, positive means best-effort version precondition, negative is invalid. Do not claim atomic CAS. | `citius-core/policy/engine.go:48`; `citius-core/policy/enforcer.go:90`; `citius-core/policy/enforcer_test.go:194` | test: sequential preconditions; review: concurrency |

## Validation

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| R3.2 | Reject unsupported request fields rather than dropping intent. Migrate rejects template/scope changes and provider configuration. | `citius-core/service/key/key_migrate.go:55`; `citius-core/service/key/key_migrate.go:59`; `citius-core/provider_requirements.go:72` | test/review |
| R3.3 | Revalidate use-case inputs, lifecycle, selected version scope and provider capability in core, even when transport validated the request. | `citius-core/service/crypto/crypto_orchestrator_impl.go:107`; `citius-core/service/crypto/crypto_orchestrator_impl.go:157`; `citius-core/service/crypto/crypto_orchestrator_impl.go:179`; `citius-core/key/key.go:109` | test/review; not all paths complete |
| R3.4 | Required dependency constructors reject nil with CodeInvalidArgument; never treat missing policy or registry as disabled. | `citius-core/service/key/key_orchestrator_impl.go:32`; `citius-core/service/crypto/crypto_orchestrator_impl.go:33`; `citius-core/key/storage_repository.go:59` | test/review; typed-nil interface caveat |
| R3.5 | Validate advertised provider/template/capability consistency at startup in composition, not by a sibling-domain import. | `citius-server/internal/app/validate.go:12`; `citius-core/provider/capability.go:56` | review/server tests; Registry.Register alone does not do it |
| CORE-10 | Load catalog through LoadStandardCatalog: proto-JSON parse, protovalidate per template, accepted-hash validation, then register. ParseStandardCatalog alone is not validation. | `citius-core/template/loader.go:15`; `citius-core/template/loader.go:61`; `citius-core/template/digest_hashes.go:34`; `citius-core/template/loader_test.go:49` | test |

## Tests

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| R4.1 | Prefer table tests, t.Run and require; helpers use t.Helper. Testify is test-only. | `citius-core/service/key/key_transform_orchestrator_test.go:30`; `citius-core/.golangci.yml:123` | lint: import fence; review: shape |
| R4.4 | Every new check has a negative control; prove the rejection is due to the intended invariant. | `citius-plans/GOLDEN_RULES.md:57`; `citius-core/template/loader_test.go:49`; `citius-core/template/loader_test.go:119` | test/review |
| R4.5 | Do not weaken tests to pass. Trace changed expectations; review every removed or rewritten assertion. | `citius-plans/GOLDEN_RULES.md:58`; `citius-plans/GOLDEN_RULES.md:100` | review; assertion-diff warning proposed in GOLDEN_RULES §7, not on main |
| R4.6 | Cryptographic behavior changes need official vectors or cross-provider interop, not only self round-trips or counting fakes. | `citius-plans/GOLDEN_RULES.md:59` | review; no core KAT suite |
| R4.7 | Test a scenario/contract/invariant, not a trivial getter or the fake itself. Keep core fakes independent of server adapters. | `citius-plans/GOLDEN_RULES.md:60`; `citius-core/policy/repository_fake_test.go:13` | review |

## Security

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| R5.1 | Treat key-material field bytes as provider-owned. Core may parse the response envelope/encodings, not invent a private-key parser. Metadata responses expose public keys, never stored private payloads. | `citius-core/provider/backend.go:45`; `citius-core/service/key/key_orchestrator_impl.go:432`; `citius-core/service/key/key_metadata.go:68` | review/tests |
| R5.2 | Versions are non-extractable by default. Kept material never regains extractable or approved lineage; plaintext and stored-payload channels require Extractable. | `citius-core/key/options.go:104`; `citius-core/service/key/key_provenance.go:45`; `citius-core/service/key/transfer_plan.go:64`; `citius-core/service/key/key_provenance_test.go:50`; `citius-core/proto/store/key.proto:63` | test; wrapped/provenance gaps recorded |
| R5.3 | Cryptographic governance belongs in core use cases, separate from transport RBAC. Enforce the named policy before provider side effects; do not assume every declared policy section is implemented. | `citius-core/policy/doc.go:4`; `citius-core/service/crypto/crypto_orchestrator_impl.go:139`; `citius-core/service/key/key_orchestrator_impl.go:171` | test/review; read/delete and extra sections are gaps |
| R5.5 | Do not log or put key bytes/PINs/credentials into error text or returned configuration. Credentials are references, not application-supplied literals. | `citius-plans/GOLDEN_RULES.md:70`; `citius-server/docs/design-2026/pkcs11/04-options.md:212`; `citius-server/Boundary-Patterns/CaaS Implementation Plan — Boundary-Inspired Architecture.md:256` | review; no core credential resolver |
| CORE-11 | Transfer eligibility is source emit ∩ target accept, using the recorded encoding. Missing advertisement closes transfer; certified FIPS with level 3/4 or unknown level closes plaintext/stored channels. | `citius-core/provider/transfer.go:57`; `citius-core/provider/transfer.go:66`; `citius-core/service/key/transfer_plan.go:38`; `citius-core/provider/transfer_test.go:24` | test |

## Style and commits

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| R6.1 | Comments explain why; no process/ticket IDs, Phase n, or future-commit notes in code. Existing debt is not permission for new debt. | `citius-plans/GOLDEN_RULES.md:76`; `citius-plans/GOLDEN_RULES.md:99`; `citius-core/key/key.go:131` | review; comment-ID check proposed in GOLDEN_RULES §7, not on main |
| R6.2 | Operation methods take ctx first and propagate it. Local options use private resolved structs/defaults/WithX; new boundary semantics are data, not Option closures. | `citius-core/key/key_version.go:27`; `citius-core/key/options.go:11`; `citius-core/service/key/key_orchestrator.go:19`; `citius-plans/GOLDEN_RULES.md:77` | review; existing constructors/options have exceptions |
| R6.4 | Core does not log. Never fmt.Print; transport logging uses slog key/value pairs and excludes secrets. | `citius-plans/GOLDEN_RULES.md:79`; `citius-core/.golangci.yml:135`; `citius-server/internal/grpc/status/status.go:49` | lint: Print/Fatal/Panic; review: no other core logging |
| R6.5 | Lowercase aliases, snake_case files, documented exports; honor complexity limits and standard Go analysis. | `citius-core/.golangci.yml:24`; `citius-core/.golangci.yml:144`; `citius-core/.golangci.yml:151`; `citius-core/.golangci.yml:158`; `citius-core/.golangci.yml:161` | lint |
| R1.10 | Never stage gen/ or graphify-out/. Proto-source-only wording needs clarification for the already tracked core store/*.pb.go; never silently delete tracked generated files. | `citius-plans/GOLDEN_RULES.md:25`; `citius-core/store/key.pb.go:1`; `citius-core/proto/buf.yaml:12` | review; tracked-store disagreement |
| R6.6 | One task per commit, explicit staged paths, the CI commands green, no --no-verify/amend, push only when asked. In core, "make ci" means the four CI steps. | `citius-plans/GOLDEN_RULES.md:81`; `citius-core/.github/workflows/ci.yml:23` | CI on push/PR; review: workflow; no hooks on main |
| CORE-13 | Repositories persist only through storage.Storage, clone on read, take their lock once per call and never mutate shared state under a read lock. | `citius-core/storage/storage.go:53`; `citius-core/key/storage_repository.go:382`; `citius-core/key/storage_repository.go:394`; `citius-core/key/cache.go:40` | review; current name lookup violates; no concurrent tests |
| CORE-14 | provider/loopback is fake crypto for tests. Never register or depend on it outside tests. | `citius-core/provider/loopback/provider.go:2`; `citius-core/provider/doc.go:11` | review; only tests import it today |
| CORE-12 | Keep release dependency identity: go.mod pins published API/provider versions with no replace. Keep version/checksum pins; do not add replaces or tidy dependencies as a read-only check. | `citius-core/go.mod:8`; `citius-core/go.mod:9`; `citius-core/.golangci.yml:3`; `citius-core/proto/buf.lock:8` | review; lint module mode readonly |