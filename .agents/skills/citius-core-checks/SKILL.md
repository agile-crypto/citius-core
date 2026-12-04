---
name: citius-core-checks
description: >
  Review checks for agile-crypto/citius-core: contract, generated files,
  package boundaries, dependencies, tests, invariants and comments. Each check
  is a rule the repository states or its maintainers chose. Use when reviewing
  a pull request of citius-core — "citius-core checks", "repository rules" —
  or as a configured review skill of an automated review agent.
---
<!-- code-guardian-row: | citius-core-checks | agile-crypto/citius-core | .go,.proto,.mod,.yml | Citius Core Checks | -->

# Citius Core checks

Checks a pull request against the rules below. Read the diff
(`git diff origin/<base>...HEAD`) and only the files a rule names. Report
only a rule that the diff breaks; the general review covers the rest.

## Rules

### Contract
- A change to `proto/store/*.proto` or `proto/api/types/common.proto` that breaks a public surface (removed or renumbered field, changed type, changed validation constraint) must be declared in the PR title or body (source: `proto/store/*.proto`, `proto/api/types/common.proto` | operator 2026-12-04)
- A change to an exported Go API in the module packages (root package, `errors`, `crypto`, `key`, `policy`, `provider`, `service`, `storage`, `store`, `template`) that breaks a caller (removed or renamed exported symbol, changed signature) must be declared in the PR title or body (source: `go.mod` module `github.com/agile-crypto/citius-core` | operator 2026-12-04)

### Generated
- A change to `store/*.pb.go` must come with the matching change to its `proto/store/*.proto` source, and a change to a `.proto` file must come with its regenerated `store/*.pb.go` (source: `proto/store/*.proto`, `store/*.pb.go` | operator 2026-12-04)

### Boundaries
- An import that creates a package edge absent from the default branch is a finding, except `service/`, which may depend on every domain package (source: `doc.go` import policy | operator 2026-12-04)
- An import forbidden by `doc.go` or the `.golangci.yml` `depguard` rules is a finding: the root package and `errors/` are leaves, and a domain package must not import its siblings (source: `doc.go`, `.golangci.yml` | operator 2026-12-04)

### Dependencies
- A new or changed module in `go.mod` must be named and explained in the PR body (source: `go.mod` | operator 2026-12-04)
- A new dependency that duplicates an existing one is a finding (source: `go.mod` | operator 2026-12-04)
- A change to `go.mod` must come with the matching change to `go.sum` (source: `go.mod`, `go.sum` | operator 2026-12-04)

### Tests
- A changed `.go` file must have a test of the kind its package already uses: a table case in the package's `*_test.go` (source: `*_test.go` in every package | operator 2026-12-04)
- A committed `t.Skip`, `t.Skipf` or focus marker must state a reason (source: `*_test.go` | operator 2026-12-04)
- A test with no assertion is a finding (source: `*_test.go` | operator 2026-12-04)

### Invariants
- An orchestrator or service must return `*Error` or nil, never `fmt.Errorf` (source: `errors/errors.go:3` | operator 2026-12-04)
- A `Key` must not exist without at least one version (source: `key/repository.go:53` | operator 2026-12-04)
- Exactly one scope context must be non-nil, and it must match the scope of the operation (source: `crypto/types.go:27,54` | operator 2026-12-04)

### Comments
- A comment next to changed code must still match it (source: operator 2026-12-04)
- A new public symbol must have a doc comment where its neighbors have one (source: operator 2026-12-04)

## Report

One bullet per broken rule: what is wrong, where (`path:line`), the fix.
No broken rule → `✅ No findings.`

## Cost bounds

The diff and the files a rule names; no walk of the tree.
