# Local targets for citius-core. `make ci` runs what .github/workflows/ci.yml
# runs, in the same order; keep the two in step.

GOLANGCI_LINT ?= golangci-lint
BUF ?= buf

.PHONY: test test-postgres ci build vet lint buf-lint proto

## test: run the tests only
test:
	go test ./... -race -count=1

## test-postgres: run the tests with the [PG] tests on (needs sqlstore/postgres/postgres.sh running)
test-postgres:
	POSTGRES=1 go test ./... -race -count=1

## ci: everything the CI runs
ci: build vet test lint buf-lint

build:
	go build ./...

vet:
	go vet ./...

lint:
	$(GOLANGCI_LINT) run ./...

buf-lint:
	cd proto && $(BUF) lint

## proto: regenerate the Go code of the protos (not part of ci)
proto:
	./proto/build_proto.sh
