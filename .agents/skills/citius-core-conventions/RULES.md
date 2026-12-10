# citius-core rules
Source evidence and current exceptions: `.agents/skills/citius-core-conventions/references/rules.md` and `.agents/skills/citius-core-conventions/references/findings.md`.
Lint/test labels describe configured checks or regression coverage, not a clean current baseline.
Snapshot: citius-core main `ad97a58`. CI there runs build, vet, race tests and golangci-lint; there are no hooks or diff checks.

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