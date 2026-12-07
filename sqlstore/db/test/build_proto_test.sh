#!/bin/bash
# Generates testhelper.pb.go from testhelper.proto. The proto imports
# timestamp/v1/timestamp.proto from the module's proto/ directory.
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
PROTO_INCLUDES="${PROJECT_ROOT}/proto"
OUT_DIR="$SCRIPT_DIR"

for tool in protoc protoc-gen-go protoc-go-inject-tag; do
    if ! command -v "$tool" &> /dev/null; then
        echo "Error: $tool not found." >&2
        echo "  protoc:               https://grpc.io/docs/protoc-installation/" >&2
        echo "  protoc-gen-go:        go install google.golang.org/protobuf/cmd/protoc-gen-go@latest" >&2
        echo "  protoc-go-inject-tag: go install github.com/favadi/protoc-go-inject-tag@latest" >&2
        exit 1
    fi
done

for proto_file in "$SCRIPT_DIR"/*.proto; do
    echo "Generating: $(basename "$proto_file")"
    protoc \
        -I "$PROTO_INCLUDES" \
        -I "$SCRIPT_DIR" \
        --go_out="$OUT_DIR" \
        --go_opt=paths=source_relative \
        "$proto_file"
done

echo "Injecting go tags into $OUT_DIR..."
protoc-go-inject-tag -input "$OUT_DIR/*.pb.go"

echo "Done. Generated files in $OUT_DIR"
