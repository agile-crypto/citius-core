# Public contracts and compatibility

Snapshot: citius-core main `ad97a58`.

## Contract ownership

| Surface | Source / consumer | Rule and evidence |
|---|---|---|
| Exported Go domain API | Module `github.com/agile-crypto/citius-core`; root package name is `core` | Public packages are not under internal. Review exported signatures across all consumers. `citius-core/go.mod:1`; `citius-core/doc.go:1` |
| North-bound API messages and services | Authored in `api/proto/`, consumed through `citius-api-go/gen/go/{types,messages}` | One Go type identity. Core does not author API RPCs or generate a second API module. `citius-core/go.mod:8`; `citius-core/proto/buf.yaml:12`; `citius-core/scope_specification.go:164` |
| Provider SPI | `provider.Backend` and optional interfaces use `citius-provider-go/gen/provider` messages directly | No Go-side copy of provider request/response structs. `citius-core/provider/backend.go:58`; `citius-core/provider/backend.go:79` |
| Storage messages | `proto/store/*.proto`, package `caas.storage.v1`, Go package `citius-core/store` | Not north-bound responses. Preserve descriptor identity and stored field numbers. `citius-core/proto/store/key.proto:3`; `citius-core/proto/store/key.proto:4` |
| API import-resolution copy | `proto/api/types/common.proto` | Source-only; not the owner of the live API or provider contract. `citius-core/proto/buf.yaml:11`; `citius-core/proto/buf.yaml:14` |

Current module pins are Go 1.26.0, API Go v0.3.0 and provider Go v0.1.0.
go.mod has no `replace`; a single-repo checkout builds from the published versions.
Evidence: `citius-core/go.mod:3`; `citius-core/go.mod:8`; `citius-core/go.mod:9`.

## Exported surfaces

| Package | Important exported surface | Availability / caveat | Evidence |
|---|---|---|---|
| core | Primitive, Scope, ScopeSpecification; SecurityProperties and primitive-specific properties; ProviderRequirements; Operation/WriteOp; KeyCreationSpec/ImportKeySpec; VetForWriter; NewID | Shared vocabulary, not a service facade. Scope enum converts to different per-primitive proto enum types. | `citius-core/primitive.go:3`; `citius-core/scope.go:5`; `citius-core/scope_specification.go:11`; `citius-core/types.go:49` |
| errors | Error, Op, Code, New, Wrap, As/Is, IsXxx, GRPCCode | Ordinary API signatures return error, whose expected domain value is *Error. Wrap(nil)=nil; non-domain causes get Internal. | `citius-core/errors/errors.go:39`; `citius-core/errors/codes.go:28` |
| key | NewKey, NewVersion, Clone, VetForWrite, lifecycle predicates; read/write repositories, StorageRepository (ListKeysWithPrefix, name→ID cache) and Option helpers | Version is an entity in Key, not an independently writable aggregate. Material-bearing version getters are local trusted ports today. | `citius-core/key/key_version.go:16`; `citius-core/key/repository.go:14`; `citius-core/key/storage_repository.go:57` |
| policy | Policy, Rules, RulesEvaluator, SimpleRulesEvaluator, NoopRulesEvaluator, Enforcer, StorageRepository; Evaluator/Manager/Engine and factories | Noop validation does not parse JSON despite its comment. Manager update is best-effort, not atomic. | `citius-core/policy/engine.go:44`; `citius-core/policy/evaluator.go:72`; `citius-core/policy/storage_repository.go:22` |
| provider | Backend; Signer, Cipher, Macer, Hasher, Randomizer, KeyEstablisher; Registry; description/transfer interfaces; Instance ports and StorageRepository | Optional implementation does not mean an orchestrator has implemented the operation. | `citius-core/provider/backend.go:58`; `citius-core/provider/backend.go:116`; `citius-core/provider/storage_repository.go:22` |
| provider/software, provider/loopback | `software.New()`: stateless default provider (ECDSA, Ed25519, RSA, ML-DSA, AES, ChaCha20-Poly1305); `loopback.New()`: fake echo provider | Software returns private key bytes to core and DestroyKey is a no-op. Loopback is for tests only. | `citius-core/provider/software/provider.go:22`; `citius-core/provider/software/provider.go:56`; `citius-core/provider/loopback/provider.go:2` |
| storage | Storage (List/Get/Put/Delete), Entry with SealWrap, InmemStorage with size/count bounds, View, ListAll | Same semantics as Vault logical.Storage; Get of a missing key is (nil, nil). | `citius-core/storage/storage.go:53`; `citius-core/storage/inmem.go:29`; `citius-core/storage/view.go:18` |
| template | Template, CandidateSet, Registry/Factory, StorageRegistry, MatchesScope, SupportsOperation, catalog loader, digest/guarantee helpers, material profile compatibility | Template wraps API reference data and exposes nested API types; clone before response exposure. StorageRegistry overwrites on re-register. | `citius-core/template/template.go:28`; `citius-core/template/registry.go:34`; `citius-core/template/storage_registry.go:40` |
| crypto | Signature/encryption scope-field structs and operation DTOs; Session/SessionRepository | Scope structs are not Go oneofs: code constructing them directly must maintain one-arm intent. Invalid signature is Valid=false, not a domain error. | `citius-core/crypto/types.go:15`; `citius-core/crypto/types.go:58`; `citius-core/crypto/session_repository.go:6` |
| service/key, service/crypto | key.Orchestrator, crypto.Orchestrator, OrchestratorFactory, NewOrchestrator; key.Metadata; TransformKeySpec/MigrateKeySpec; migration result/validation | Cross-context application surface; package `service` holds only docs. Metadata projection is not a persistence record. | `citius-core/service/key/key_orchestrator.go:14`; `citius-core/service/crypto/crypto_orchestrator.go:13`; `citius-core/service/key/key_metadata.go:22` |

### Implemented application paths

| Path | Current behavior | Evidence |
|---|---|---|
| CreateKey | Requires name, policy and valid scope; selects policy-allowed/servable template; merges placement requirements; generates full provider response; stores root/version 1 | `citius-core/service/key/key_orchestrator_impl.go:136`; `citius-core/service/key/key_orchestrator_impl.go:189`; `citius-core/service/key/key_orchestrator_impl.go:432` |
| ReadKey/ListKeys | Project metadata/public key from selected/current version; ReadKey version 0 resolves current | `citius-core/service/key/key_orchestrator_impl.go:465`; `citius-core/service/key/key_metadata.go:68` |
| DeleteKey | Deletes repository records only; does not destroy provider objects or evaluate delete policy | `citius-core/service/key/key_orchestrator_impl.go:504`; `citius-core/service/key/key_orchestrator_impl.go:512` |
| TransformKey | Exact scope and provider stay fixed; regenerate by default, retain only explicit compatible material profile | `citius-core/service/key/key_orchestrator_impl.go:556`; `citius-core/service/key/key_orchestrator_impl.go:600`; `citius-core/service/key/key_orchestrator_impl.go:634` |
| MigrateKey | Only provider-switch and rekey/archive; keeps algorithm/full scope; historical versions remain on source | `citius-core/service/key/key_migrate.go:133`; `citius-core/service/key/key_migrate.go:170`; `citius-core/service/key/key_migrate.go:264` |
| ValidateMigration | Same pre-side-effect checks, per-strategy reasons, recommendation; does not generate/append | `citius-core/service/key/key_migrate_validate_test.go:27`; `citius-core/service/key/key_migrate_validate.go:180` |
| Sign/Verify, DigestSign/DigestVerify, Encrypt/Decrypt | Lifecycle, named policy, selected version, scope/capability checks and explicit ProviderOutput; no placement-requirement recheck on existing material | `citius-core/service/crypto/crypto_orchestrator_impl.go:107`; `citius-core/service/crypto/crypto_orchestrator_impl.go:453`; `citius-core/service/crypto/crypto_orchestrator_impl.go:713` |
| VerifyWithPublicKey | Stateless verify against a caller-supplied public key; requires template and policy names, checks the named policy, dispatches to a provider | `citius-core/service/crypto/crypto_orchestrator_impl.go:348`; `citius-core/service/crypto/crypto_orchestrator_impl.go:366` |
| Rotate/Suspend/Restore/Destroy/Import/UpdateKeyPolicy | Domain CodeNotImplemented | `citius-core/service/key/key_orchestrator_impl.go:518` |
| Wrap/Unwrap/Derive/MAC/Digest/GenerateRandom application methods | Domain CodeNotImplemented, even if an optional provider interface exists | `citius-core/service/crypto/crypto_orchestrator_impl.go:914`; `citius-core/service/crypto/crypto_orchestrator_impl.go:932`; `citius-core/service/crypto/crypto_orchestrator_impl.go:944` |

## Conversion and metadata contracts

| Mapping | Semantic obligation | Evidence |
|---|---|---|
| Scope/ScopeSpecification ↔ API enums/oneof; Serialize/Deserialize | Reject unknown/missing scope; preserve stated false versus absent booleans and ordered accepted hashes; nested malformed Go proto arms still need guards | `citius-core/scope_specification.go:164`; `citius-core/scope_specification_test.go:122`; `citius-core/scope_specification_test.go:176` |
| ProviderRequirementsFromProto | nil/false means no hard requirement; reject additional and levels outside 0–4; ApprovedGeneration is policy-only | `citius-core/provider_requirements.go:69`; `citius-core/provider_requirements_test.go:61` |
| TransformKeySpec.FromProto | Copy name, retain flag, optional template, converted scope. Orchestrator does semantic validation. | `citius-core/service/key/key_orchestrator.go:80`; `citius-core/service/key/key_orchestrator_impl.go:556` |
| MigrateKeySpec.FromProto | Reject scope/template alterations and unused provider configuration, then map target instance/type and strategy | `citius-core/service/key/key_migrate.go:50`; `citius-core/service/key/key_migrate.go:55` |
| key.Metadata.ToProto | Nil-safe; metadata/public key only; clone catalog/implementation messages and timestamps | `citius-core/service/key/key_metadata.go:68`; `citius-core/service/key/key_metadata.go:100`; `citius-core/service/key/key_metadata_test.go:37` |
| GenerateKeyResponse envelope → store.Version | Serialize the entire response, including public bytes, encodings and unknown fields, not just the private key_material field | `citius-core/service/key/key_orchestrator_impl.go:432`; `citius-server/proto/server/provider/key_management.proto:38` |
| Operation result metadata | Key version/algorithm/provider come from resolved core state; provider supplies only output parameters/encoding. Digest hash is recorded separately for prehashed signatures. | `citius-core/crypto/types.go:58`; `api/proto/messages/metadata.proto:308`; `api/proto/messages/metadata.proto:321` |

### Provider contract at this snapshot

Core pins provider Go v0.1.0, whose GenerateKeyRequest carries only Algorithm.
The response carries key_material, public_key_bytes, output and their encodings; core persists the whole envelope.
Core assigns IDs after generation and infers extractability from the provider's transfer advertisement, not per key.
Evidence: `citius-core/go.mod:9`; `citius-core/service/key/key_orchestrator_impl.go:410`; `citius-core/service/key/key_provenance.go:27`.

## Error code contract

Current numeric values come from the iota enum, not the older domain-port proposal.
Source: `citius-core/errors/codes.go:9`; mapper: `citius-core/errors/codes.go:28`.

| Domain code | Value | GRPCCode |
|---|---|---|
| CodeInternal | 0 | Internal |
| CodeInvalidArgument | 1 | InvalidArgument |
| CodeNotFound | 2 | NotFound |
| CodeKeyNotFound | 3 | NotFound |
| CodePolicyNotFound | 4 | NotFound |
| CodeTemplateNotFound | 5 | NotFound |
| CodeProviderNotFound | 6 | NotFound |
| CodePolicyViolation | 7 | PermissionDenied |
| CodeAlreadyExists | 8 | AlreadyExists |
| CodeNotImplemented | 9 | Unimplemented |
| CodeUnauthenticated | 10 | Unauthenticated |
| CodeUnavailable | 11 | Unavailable |
| CodeDataLoss | 12 | DataLoss |
| CodeFailedPrecondition | 13 | FailedPrecondition |

nil maps to OK. Unknown/non-domain errors map to Internal. Specific not-found codes collapse; a gRPC code alone cannot recover domain identity or Op.
No CodeStaleVersion, CodeDeadlineExceeded, CodeResourceExhausted, CodeSerializationFailure or CodeDeadlock exists in current core.
Public status conversion intentionally exposes only the outer domain Message; non-domain details are sanitized.
Evidence: `citius-core/errors/codes.go:28`; `citius-server/internal/grpc/status/status.go:47`; `citius-server/internal/grpc/status/status.go:49`.

## Storage and generation compatibility

1. `caas.storage.v1` names and `citius-core/store` identity are load-bearing. Main has no PACKAGE_DIRECTORY_MATCH exception, so `buf lint` fails on every store proto; do not "fix" it by moving files.
2. KeyVersion field 15 is `bool extractable`, 16 origin, 17 approved_lineage. No store proto has a reserved field yet; reserve any field you remove.
3. KeyVersion scope is serialized API ScopeSpecification bytes in field 14. Root Key no longer owns scope; its field 7 is unused but not reserved, a historical schema decision rather than permission to reuse it blindly.
4. Store Go is already tracked. It is generated by remote `buf.build/protocolbuffers/go`, `paths=source_relative`, output `..`; only `--path store` belongs here.
5. Plugin version is not pinned in buf.gen.yaml; generated header records protoc-gen-go v1.36.12. There is no tag-injection step in this generator.
6. Buf breaking FILE is configured but CI runs no buf step. Storage compatibility and provider stored-envelope compatibility still require explicit review.

Evidence: `citius-core/proto/buf.yaml:10`; `citius-core/proto/store/key.proto:63`; `citius-core/proto/store/key.proto:69`; `citius-core/proto/store/key.proto:59`; `citius-core/proto/buf.gen.yaml:6`; `citius-core/proto/buf.gen.yaml:3`; `citius-core/store/key.pb.go:3`; `citius-core/.github/workflows/ci.yml:23`.

The metadata proto describes additive minor and breaking major API changes, but this is a contract decision, not a core CI versioning test.
Core remains on pre-v1 tags. No automatic exported-Go-API comparison or generated-source freshness gate is present in its CI.
Evidence: `api/proto/messages/metadata.proto:333`; `citius-core/.github/workflows/ci.yml:32`.