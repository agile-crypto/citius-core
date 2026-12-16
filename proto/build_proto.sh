#!/bin/bash
# Generates the Go code of citius-core's protos (store/ and timestamp/, as
# listed in buf.gen.yaml), then injects the @gotags GORM tags into the store
# messages.
#
# The Go plugin runs remotely on buf.build, so only buf and
# protoc-go-inject-tag need to be installed. `buf dep update` runs first, so
# buf.lock may change: commit it with the generated code.

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

PROTO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$PROTO_DIR")"
STORE_OUT="${PROJECT_ROOT}/store/v1"

echo -e "${YELLOW}Checking required tools...${NC}"
MISSING_TOOLS=0
if ! command -v buf &> /dev/null; then
    echo -e "${RED}Missing: buf${NC}"
    echo "Visit: https://buf.build/docs/installation"
    MISSING_TOOLS=1
fi
if ! command -v protoc-go-inject-tag &> /dev/null; then
    echo -e "${RED}Missing: protoc-go-inject-tag (injects the GORM tags of the store messages)${NC}"
    echo "Install with: go install github.com/favadi/protoc-go-inject-tag@latest"
    MISSING_TOOLS=1
fi
if [ $MISSING_TOOLS -eq 1 ]; then
    echo -e "${RED}Please install missing required tools before continuing.${NC}"
    exit 1
fi

cd "$PROTO_DIR"

echo -e "${YELLOW}Updating buf dependencies...${NC}"
buf dep update

echo -e "${YELLOW}Running buf generate...${NC}"
buf generate

echo -e "${YELLOW}Injecting go tags into $STORE_OUT...${NC}"
protoc-go-inject-tag -input "$STORE_OUT/*.pb.go"

echo -e "\n${GREEN}Done.${NC} Generated:"
echo "  $STORE_OUT/*.pb.go"
echo "  $PROJECT_ROOT/timestamp/v1/timestamp.pb.go"
