#!/bin/sh
# Build-time downloads are allowed; execution has no networking.
set -eu
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
docker build -f "$repo/scripts/Dockerfile.blood" -t x11-bridge-blood-test "$repo"
docker run --rm --network none x11-bridge-blood-test