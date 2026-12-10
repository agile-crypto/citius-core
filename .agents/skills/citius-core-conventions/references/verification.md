# Verification record

Target repository: a clean clone of GitHub main, in a folder named `citius-core`.
HEAD: `ad97a58` (ad97a58260baee31323a4e0bf866a4b4eb3b8c6e). The clone had no local changes before or after the checks.

## Confirmed

| Check | Result |
|---|---|
| Graph | Core graph queried read-only to orient; it does not resolve interface calls, so locations were verified in files |
| Go version | go1.26.0 linux/amd64 |
| Go lint version | golangci-lint 2.14.0 locally; CI pins v2.11.4, which was not run here |
| Buf version | 1.73.0 |
| Package imports | `go list` with -mod=readonly, GOWORK=off succeeded for all 15 packages |
| Dependency closure | No server/HashiCorp/ossl-go/Zitadel imports; no cgo inputs. Provider messages pull grpc status transitively; template and software pull protovalidate/CEL/ANTLR; software pulls circl and x/crypto |
| Leaf and sibling directions | Root/errors imports match their allowed sets; no domain imports a sibling, in production or tests; service/key and service/crypto import all five contexts; only tests import software and loopback |
| go.mod / go.sum | No replace. `go mod download all` added go.sum lines; they were reverted and later checks ran on the committed files |
| go build ./... | Passed |
| go vet ./... | Passed |
| go test ./... -count=1 | 12 packages ok, 1132 test and subtest passes, 0 failures, across 95 tracked test files |
| golangci-lint config verify / run ./... | Both clean: 0 issues |
| Production panic search | No panic, os.Exit, log.Fatal or fmt.Print call outside tests |
| cd proto && buf lint | Failed: PACKAGE_DIRECTORY_MATCH on api/types/common.proto and all five store protos |
| Gate files | No Makefile, .githooks/ or scripts/ in the tree |
| Generated store tracking | Five store/*.pb.go files are tracked; no api/ generated Go tracked |

## Unconfirmed

- `go test ./... -race -count=1` could not run: no C compiler on this host. The race step and finding 1 are unverified at runtime.
- golangci-lint v2.11.4 (the CI pin) was not run; v2.14.0 was.
- No GitHub Actions result for `ad97a58` was checked. No buf breaking comparison or remote-plugin generation was run.
- No certification evidence, HSM attributes, constant-time implementation behavior, secure erasure, storage encryption, audit ordering, transaction backend or provider interop was independently validated.

## Citation validation

Every backtick-wrapped workspace-relative path:line was checked by script: file exists in the main clone (or citius-plans), line is in range and non-blank, and the line text was read for each anchor.
Rerun that check after any edit; reject absent paths, missing lines and blank anchors.
This validates locations, not meaning; inspect each cited context independently.