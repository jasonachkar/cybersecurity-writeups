#!/usr/bin/env bash
# Build and run the lab in a disposable container with no external network.
# --privileged is required to create namespaces and filters inside the container only.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
docker build -q -t research-network-lab "$here" >/dev/null
docker run --rm --privileged --network none research-network-lab
