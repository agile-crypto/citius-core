# Verification record

Target repository: a clean clone of GitHub main, in a folder named `citius-core`. The clone had no local changes before or after the checks.
Recheck on the current main before relying on any row; this records what was checked, not a certificate.

## Confirmed

| Check | Result |
|---|---|
| Graph | Core graph queried read-only to orient; it does not resolve interface calls, so locations were verified in files |
| Go version | The one in `citius-core/go.mod` |
| Go lint version | A local golangci-lint, not the version pinned in `citius-core/.github/workflows/ci.yml` |
| Package imports | `go list` with -mod=readonly, GOWORK=off succeeded for all packages |
| Dependency closure | No server/HashiCorp/ossl-go/Zitadel imports; no cgo inputs. Provider messages pull grpc status transitively; template and software pull protovalidate/CEL/ANTLR; software pulls circl and x/crypto |
| Leaf and sibling directions | Root/errors imports match their allowed sets; no domain imports a sibling, in production or tests; service/key and service/crypto import all five contexts; only tests import software and loopback |
| go.mod / go.sum | No replace. `go mod download all` added go.sum lines; they were reverted and later checks ran on the committed files |
| go build ./... | Passed |
| go vet ./... | Passed |
| go test ./... -count=1 | All packages ok, no failures |
| golangci-lint config verify / run ./... | Both clean with the local version |
| Production panic search | No panic, os.Exit, log.Fatal or fmt.Print call outside tests |
| cd proto && buf lint | Failed: PACKAGE_DIRECTORY_MATCH on api/types/common.proto and every store proto |
| Gate files | No Makefile, hooks directory or scripts directory in the tree |
| Generated store tracking | store/*.pb.go files are tracked; no api/ generated Go is tracked |

## Unconfirmed

- `go test ./... -race -count=1` could not run: no C compiler on this host. The race step and finding 1 are unverified at runtime.
- golangci-lint at CI's pinned version was not run.
- No GitHub Actions result was checked. No buf breaking comparison or remote-plugin generation was run.
- No certification evidence, HSM attributes, constant-time implementation behavior, secure erasure, storage encryption, audit ordering, transaction backend or provider interop was independently validated.

## Citation validation

Every backtick-wrapped workspace-relative path was checked to exist on main (or in citius-plans), and each named symbol was checked to be what the sentence describes.
Rerun that check after any edit; reject absent paths and symbols that do not match the claim.
This validates locations, not meaning; inspect each cited context independently.