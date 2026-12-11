#!/bin/sh
# Starts the PostgreSQL 18 instance the [PG] tests use (make test-postgres), and
# returns once it accepts connections. Safe to run again: an existing container
# is started (or left running) instead of created. Its defaults match
# postgresDSN in the tests.
#
# ENGINE selects the container engine: docker (the default) or podman. When
# ENGINE is unset and docker is not installed but podman is, podman is used.
#
## DSN: postgres://citius:citius@localhost:5433/citius_test?sslmode=disable
set -eu

NAME=citius-test-pg18
VOLUME=citius-test-data-pg18

fail() {
  echo "postgres.sh: $*" >&2
  exit 1
}

if [ -z "${ENGINE:-}" ]; then
  if command -v docker >/dev/null 2>&1; then
    ENGINE=docker
  elif command -v podman >/dev/null 2>&1; then
    ENGINE=podman
  else
    fail "neither docker nor podman is installed"
  fi
fi

case "$ENGINE" in
docker | podman) ;;
*) fail "ENGINE must be docker or podman, not '$ENGINE'" ;;
esac
command -v "$ENGINE" >/dev/null 2>&1 || fail "ENGINE is $ENGINE, but $ENGINE is not installed"

# On macOS and Windows, podman runs containers in a VM, which this script does
# not start; Linux has no machine, and inspect fails there.
if [ "$ENGINE" = podman ] && podman machine inspect >/dev/null 2>&1; then
  if [ "$(podman machine inspect --format '{{.State}}')" != running ]; then
    fail "the podman machine is not running; start it with 'podman machine start' and run this script again"
  fi
fi

"$ENGINE" info >/dev/null 2>&1 || fail "$ENGINE cannot reach its daemon; is it running?"

if "$ENGINE" container inspect "$NAME" >/dev/null 2>&1; then
  "$ENGINE" start "$NAME" >/dev/null
else
  # The named volume is created on first use.
  "$ENGINE" run -d \
    --name "$NAME" \
    -e POSTGRES_USER=citius \
    -e POSTGRES_PASSWORD=citius \
    -e POSTGRES_DB=citius_test \
    -p 127.0.0.1:5433:5432 \
    -v "$VOLUME":/var/lib/postgresql \
    --health-cmd 'pg_isready -h 127.0.0.1 -U citius -d citius_test' \
    --health-interval 2s \
    --health-retries 15 \
    docker.io/library/postgres:18 >/dev/null
fi

# Wait until the server accepts TCP connections. pg_isready runs in the
# container over TCP: during first-start initialisation the image runs a
# temporary server on the Unix socket only, which must not count as ready.
i=0
until "$ENGINE" exec "$NAME" pg_isready -q -h 127.0.0.1 -U citius -d citius_test >/dev/null 2>&1; do
  i=$((i + 1))
  if [ "$i" -ge 30 ]; then
    echo "postgres.sh: $NAME is not ready after 30s" >&2
    "$ENGINE" logs --tail 20 "$NAME" >&2
    exit 1
  fi
  sleep 1
done
echo "postgres.sh: $NAME is ready on 127.0.0.1:5433 ($ENGINE)"
