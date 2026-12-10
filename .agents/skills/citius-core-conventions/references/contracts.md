# Public contracts and compatibility

## Contract ownership

| Surface | Source / consumer | Rule and evidence |
|---|---|---|
| Exported Go domain API | Module `github.com/agile-crypto/citius-core`; root package name is `core` | Public packages are not under internal. Review exported signatures across all consumers. `citius-core/go.mod`; `citius-core/doc.go` |
| North-bound API messages and services | Authored in `api/proto/`, consumed through `citius-api-go/gen/go/{types,messages}` | One Go type identity. Core does not author API RPCs or generate a second API module. `citius-core/go.mod`; `citius-core/proto/buf.yaml` (`lint.except`); `citius-core/scope_specification.go` (`ScopeSpecificationFromProto`) |
| Provider SPI | `provider.Backend` and optional interfaces use `citius-provider-go/gen/provider` messages directly | No Go-side copy of provider request/response structs. `citius-core/provider/backend.go` (`Backend`, `Signer`) |
| Storage messages | `proto/store/*.proto`, package `caas.storage.v1`, Go package `citius-core/store` | Not north-bound responses. Preserve descriptor identity and stored field numbers. `citius-core/proto/store/key.proto` |
| API import-resolution copy | `proto/api/types/common.proto` | Source-only; not the owner of the live API or provider contract. `citius-core/proto/buf.yaml` (`lint.except`) |

The Go, API Go and provider Go versions are pinned in `citius-core/go.mod`.
go.mod has no `replace`; a single-repo checkout builds from the published versions.
Evidence: `citius-core/go.mod`.

## Exported surfaces

| Package | Important exported surface | Availability / caveat | Evidence |
|---|---|---|---|
| core | Primitive, Scope, ScopeSpecification; SecurityProperties and primitive-specific properties; ProviderRequirements; Operation/WriteOp; KeyCreationSpec/ImportKeySpec; VetForWriter; NewID | Shared vocabulary, not a service facade. Scope enum converts to different per-primitive proto enum types. | `citius-core/primitive.go`; `citius-core/scope.go`; `citius-core/scope_specification.go` (`ScopeSpecification`); `citius-core/types.go` (`KeyCreationSpec`) |
| errors | Error, Op, Code, New, Wrap, As/Is, IsXxx, GRPCCode | Ordinary API signatures return error, whose expected domain value is *Error. Wrap(nil)=nil; non-domain causes get Internal. | `citius-core/errors/errors.go` (`Wrap`); `citius-core/errors/codes.go` (`GRPCCode`) |
| key | NewKey, NewVersion, Clone, VetForWrite, lifecycle predicates; read/write repositories, StorageRepository (ListKeysWithPrefix, name→ID cache) and Option helpers | Version is an entity in Key, not an independently writable aggregate. Material-bearing version getters are local trusted ports today. | `citius-core/key/key_version.go` (`Version`); `citius-core/key/repository.go` (`ReadOnlyRepository`); `citius-core/key/storage_repository.go` (`NewStorageRepository`) |
| policy | Policy, Rules, RulesEvaluator, SimpleRulesEvaluator, NoopRulesEvaluator, Enforcer, StorageRepository; Evaluator/Manager/Engine and factories | Noop validation does not parse JSON despite its comment. Manager update is best-effort, not atomic. | `citius-core/policy/engine.go` (`Manager`); `citius-core/policy/evaluator.go` (`NoopRulesEvaluator.Validate`); `citius-core/policy/storage_repository.go` (`NewStorageRepository`) |
| provider | Backend; Signer, Cipher, Macer, Hasher, Randomizer, KeyEstablisher; Registry; description/transfer interfaces; Instance ports and StorageRepository | Optional implementation does not mean an orchestrator has implemented the operation. | `citius-core/provider/backend.go` (`Backend`, `KeyEstablisher`); `citius-core/provider/storage_repository.go` (`NewStorageRepository`) |
| provider/software, provider/loopback | `software.New()`: stateless default provider (ECDSA, Ed25519, RSA, ML-DSA, AES, ChaCha20-Poly1305); `loopback.New()`: fake echo provider | Software returns private key bytes to core and DestroyKey is a no-op. Loopback is for tests only. | `citius-core/provider/software/provider.go` (`New`, `Provider.DestroyKey`); `citius-core/provider/loopback/provider.go` |
| storage | Storage (List/Get/Put/Delete), Entry with SealWrap, InmemStorage with size/count bounds, View, ListAll | Same semantics as Vault logical.Storage; Get of a missing key is (nil, nil). | `citius-core/storage/storage.go` (`Storage`); `citius-core/storage/inmem.go` (`NewInmemStorage`); `citius-core/storage/view.go` (`NewView`) |
| template | Template, CandidateSet, Registry/Factory, StorageRegistry, MatchesScope, SupportsOperation, catalog loader, digest/guarantee helpers, material profile compatibility | Template wraps API reference data and exposes nested API types; clone before response exposure. StorageRegistry overwrites on re-register. | `citius-core/template/template.go` (`Template.Proto`); `citius-core/template/registry.go` (`Registry`); `citius-core/template/storage_registry.go` |
| crypto | Signature/encryption scope-field structs and operation DTOs; Session/SessionRepository | Scope structs are not Go oneofs: code constructing them directly must maintain one-arm intent. Invalid signature is Valid=false, not a domain error. | `citius-core/crypto/types.go` (`SignatureScopeFields`); `citius-core/crypto/session_repository.go` (`SessionRepository`) |
| service/key, service/crypto | key.Orchestrator, crypto.Orchestrator, OrchestratorFactory, NewOrchestrator; key.Metadata; TransformKeySpec/MigrateKeySpec; migration result/validation | Cross-context application surface; package `service` holds only docs. Metadata projection is not a persistence record. | `citius-core/service/key/key_orchestrator.go` (`Orchestrator`); `citius-core/service/crypto/crypto_orchestrator.go` (`Orchestrator`); `citius-core/service/key/key_metadata.go` (`Metadata`) |

### Implemented application paths

| Path | Current behavior | Evidence |
|---|---|---|
| CreateKey | Requires name, policy and valid scope; selects policy-allowed/servable template; merges placement requirements; generates full provider response; stores root/version 1 | `citius-core/service/key/key_orchestrator_impl.go` (`keyOrchestrator.CreateKey`, `keyOrchestrator.custody`, `keyOrchestrator.generateAndPersistKey`) |
| ReadKey/ListKeys | Project metadata/public key from selected/current version; ReadKey version 0 resolves current | `citius-core/service/key/key_orchestrator_impl.go` (`keyOrchestrator.ReadKey`); `citius-core/service/key/key_metadata.go` (`Metadata.ToProto`) |
| DeleteKey | Deletes repository records only; does not destroy provider objects or evaluate delete policy | `citius-core/service/key/key_orchestrator_impl.go` (`keyOrchestrator.DeleteKey`) |
| TransformKey | Exact scope and provider stay fixed; regenerate by default, retain only explicit compatible material profile | `citius-core/service/key/key_orchestrator_impl.go` (`validateTransformScope`, `keyOrchestrator.TransformKey`) |
| MigrateKey | Only provider-switch and rekey/archive; keeps algorithm/full scope; historical versions remain on source | `citius-core/service/key/key_migrate.go` (`keyOrchestrator.MigrateKey`, `migrationImplemented`) |
| ValidateMigration | Same pre-side-effect checks, per-strategy reasons, recommendation; does not generate/append | `citius-core/service/key/key_migrate_validate_test.go` (`TestValidateMigration_reportsEveryStrategyWithoutSideEffects`); `citius-core/service/key/key_migrate_validate.go` (`keyOrchestrator.ValidateMigration`) |
| Sign/Verify, DigestSign/DigestVerify, Encrypt/Decrypt | Lifecycle, named policy, selected version, scope/capability checks and explicit ProviderOutput; no placement-requirement recheck on existing material | `citius-core/service/crypto/crypto_orchestrator_impl.go` (`cryptoOrchestrator.Sign`, `cryptoOrchestrator.DigestSign`, `cryptoOrchestrator.Encrypt`) |
| VerifyWithPublicKey | Stateless verify against a caller-supplied public key; requires template and policy names, checks the named policy, dispatches to a provider | `citius-core/service/crypto/crypto_orchestrator_impl.go` (`cryptoOrchestrator.VerifyWithPublicKey`) |
| Rotate/Suspend/Restore/Destroy/Import/UpdateKeyPolicy | Domain CodeNotImplemented | `citius-core/service/key/key_orchestrator_impl.go` (`keyOrchestrator.RotateKey`) |
| Wrap/Unwrap/Derive/MAC/Digest/GenerateRandom application methods | Domain CodeNotImplemented, even if an optional provider interface exists | `citius-core/service/crypto/crypto_orchestrator_impl.go` (`cryptoOrchestrator.WrapKey`, `cryptoOrchestrator.GenerateMAC`, `cryptoOrchestrator.Digest`) |

## Conversion and metadata contracts

| Mapping | Semantic obligation | Evidence |
|---|---|---|
| Scope/ScopeSpecification ↔ API enums/oneof; Serialize/Deserialize | Reject unknown/missing scope; preserve stated false versus absent booleans and ordered accepted hashes; nested malformed Go proto arms still need guards | `citius-core/scope_specification.go` (`ScopeSpecificationFromProto`); `citius-core/scope_specification_test.go` (`TestScopeSpecification_AcceptedDigestHashesRoundTrip`, `TestScopeSpecification_SecurityPropertiesKeepPresence`) |
| ProviderRequirementsFromProto | nil/false means no hard requirement; reject additional and levels outside 0–4; ApprovedGeneration is policy-only | `citius-core/provider_requirements.go`; `citius-core/provider_requirements_test.go` (`TestProviderRequirementsFromProto_rejectsWhatItCannotEnforce`) |
| TransformKeySpec.FromProto | Copy name, retain flag, optional template, converted scope. Orchestrator does semantic validation. | `citius-core/service/key/key_orchestrator.go` (`TransformKeySpec.FromProto`); `citius-core/service/key/key_orchestrator_impl.go` (`validateTransformScope`) |
| MigrateKeySpec.FromProto | Reject scope/template alterations and unused provider configuration, then map target instance/type and strategy | `citius-core/service/key/key_migrate.go` (`MigrateKeySpec.FromProto`) |
| key.Metadata.ToProto | Nil-safe; metadata/public key only; clone catalog/implementation messages and timestamps | `citius-core/service/key/key_metadata.go` (`Metadata.ToProto`); `citius-core/service/key/key_metadata_test.go` (`TestReadKey_reportsEverythingKnownAboutTheKey`) |
| GenerateKeyResponse envelope → store.Version | Serialize the entire response, including public bytes, encodings and unknown fields, not just the private key_material field | `citius-core/service/key/key_orchestrator_impl.go` (`keyOrchestrator.generateAndPersistKey`); `citius-server/proto/server/provider/key_management.proto` (`GenerateKeyRequest`) |
| Operation result metadata | Key version/algorithm/provider come from resolved core state; provider supplies only output parameters/encoding. Digest hash is recorded separately for prehashed signatures. | `citius-core/crypto/types.go`; `api/proto/messages/metadata.proto` (`OperationMetadata`, `OperationMetadata.provider_output`) |

### Provider contract

At the provider Go version pinned in `citius-core/go.mod`, GenerateKeyRequest carries only Algorithm.
The response carries key_material, public_key_bytes, output and their encodings; core persists the whole envelope.
Core assigns IDs after generation and infers extractability from the provider's transfer advertisement, not per key.
Evidence: `citius-core/go.mod`; `citius-core/service/key/key_orchestrator_impl.go` (`keyOrchestrator.generateAndPersistKey`); `citius-core/service/key/key_provenance.go`.

## Error code contract

Current numeric values come from the iota enum, not the older domain-port proposal.
Source: `citius-core/errors/codes.go`; mapper: `citius-core/errors/codes.go` (`GRPCCode`).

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
Evidence: `citius-core/errors/codes.go` (`GRPCCode`); `citius-server/internal/grpc/status/status.go` (`ToStatusError`).

## Storage and generation compatibility

1. `caas.storage.v1` names and `citius-core/store` identity are load-bearing. Main has no PACKAGE_DIRECTORY_MATCH exception, so `buf lint` fails on every store proto; do not "fix" it by moving files.
2. KeyVersion field 15 is `bool extractable`, 16 origin, 17 approved_lineage. No store proto has a reserved field yet; reserve any field you remove.
3. KeyVersion scope is serialized API ScopeSpecification bytes in field 14. Root Key no longer owns scope; its field 7 is unused but not reserved, a historical schema decision rather than permission to reuse it blindly.
4. Store Go is already tracked. It is generated by remote `buf.build/protocolbuffers/go`, `paths=source_relative`, output `..`; only `--path store` belongs here.
5. Plugin version is not pinned in buf.gen.yaml; the generated file header records which protoc-gen-go produced the tracked files. There is no tag-injection step in this generator.
6. Buf breaking FILE is configured but CI runs no buf step. Storage compatibility and provider stored-envelope compatibility still require explicit review.

Evidence: `citius-core/proto/buf.yaml` (`lint.except`); `citius-core/proto/store/key.proto` (`KeyVersion.extractable`, `KeyVersion.approved_lineage`, `KeyVersion.scope_specification`); `citius-core/proto/buf.gen.yaml` (`plugins["buf.build/protocolbuffers/go"].opt`, `plugins["buf.build/protocolbuffers/go"]`); `citius-core/store/key.pb.go`; `citius-core/.github/workflows/ci.yml` (`jobs.ci.steps["Build"]`).

The metadata proto describes additive minor and breaking major API changes, but this is a contract decision, not a core CI versioning test.
Core remains on pre-v1 tags. No automatic exported-Go-API comparison or generated-source freshness gate is present in its CI.
Evidence: `api/proto/messages/metadata.proto` (`OperationMetadata`); `citius-core/.github/workflows/ci.yml` (`jobs.ci.steps["golangci-lint"]`).