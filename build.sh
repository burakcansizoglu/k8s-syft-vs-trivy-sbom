#!/usr/bin/env bash
set -euo pipefail
mkdir -p out
if [[ -e out/orders.tar ]]; then
    echo "Use a fresh output directory to avoid mixing builds." >&2
    exit 1
fi
docker buildx build --platform linux/amd64 --provenance=false --progress=plain \
    --metadata-file out/build.json --output type=docker,dest=out/orders.tar \
    -t nx-sbom-orders:lab .
cd out
jq -er '."containerimage.digest"' build.json | tee manifest.txt
sha256sum orders.tar | tee archive.sha256
