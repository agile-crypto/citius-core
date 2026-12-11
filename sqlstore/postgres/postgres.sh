#!/bin/sh
# Starts the PostgreSQL 18 instance the [PG] tests use (make test-postgres), and
# returns once it accepts connections. Safe to run again: an existing container
# is started (or left running) instead of created. Its defaults match
# postgresDSN in the tests.
#
## DSN: postgres://citius:citius@localhost:5433/citius_test?sslmode=disable
set -eu

NAME=citius-test-pg18
VOLUME=citius-test-data-pg18

# On macOS and Windows, podman runs containers in a VM; Linux has none.
if podman machine inspect >/dev/null 2>&1; then
  if [ "$(podman machine inspect --format '{{.State}}')" != running ]; then
    podman machine start
  fi
fi

if podman container exists "$NAME"; then
  podman start "$NAME" >/dev/null
else
  podman volume exists "$VOLUME" || podman volume create "$VOLUME" >/dev/null
  podman run -d \
    --name "$NAME" \
    -e POSTGRES_USER=citius \
    -e POSTGRES_PASSWORD=citius \
    -e POSTGRES_DB=citius_test \
    -p 127.0.0.1:5433:5432 \
    -v "$VOLUME":/var/lib/postgresql \
    --health-cmd 'pg_isready -U citius -d citius_test' \
    --health-interval 2s \
    --health-retries 15 \
    docker.io/library/postgres:18 >/dev/null
fi

# Wait for the health check, which runs pg_isready inside the container.
i=0
until podman healthcheck run "$NAME" >/dev/null 2>&1; do
  i=$((i + 1))
  if [ "$i" -ge 30 ]; then
    echo "postgres.sh: $NAME is not ready after 30s" >&2
    podman logs --tail 20 "$NAME" >&2
    exit 1
  fi
  sleep 1
done
echo "postgres.sh: $NAME is ready on 127.0.0.1:5433"
