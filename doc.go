// Package core is the shared vocabulary leaf of citius-core, at the module
// root (github.com/agile-crypto/citius-core).
//
// This package defines value types shared across all domain aggregates:
//   - Operation, WriteOp       - typed enums for crypto and storage operations
//   - KeyCreationSpec          - cross-aggregate DTO for CreateKey
//   - ImportKeySpec            - cross-aggregate DTO for ImportKey
//   - Primitive, Scope         - typed enums for cryptographic primitives and scope variants
//   - ScopeSpecification       - (Primitive, Scope) pair for template selection
//   - SecurityProperties       - security strength and claims: minimums on a request,
//     what a template provides
//   - PrimitiveSpecificProperties - properties of one primitive's scopes
//     (SignatureProperties, AEADProperties, KeyAgreementProperties, KDFProperties)
//   - ProviderRequirements     - provider properties a key requires, for provider selection
//   - KeyMaterial              - raw key bytes container
//   - VetForWriter             - pre-write validation interface
//   - NewID(prefix)            - prefixed ULID generator
//
// Import policy (the core-is-leaf rule of .golangci.yml):
//   - core MUST NOT import any other package of this module except errors:
//     no domain package (key, policy, provider, template, crypto, service), no
//     storage package (storage, store/v1, sqlstore/...).
//   - Outside the standard library, it imports only errors, oklog/ulid, the
//     citius-api-go types and google.golang.org/protobuf/proto.
//   - Every domain package imports core as its shared vocabulary.
//
// Application service interfaces live in service/key (key.Orchestrator) and
// service/crypto (crypto.Orchestrator).
package core
