#!/usr/bin/env bash
set -euo pipefail
cd out
export SYFT_CHECK_FOR_APP_UPDATE=false TRIVY_DISABLE_TELEMETRY=true TRIVY_SKIP_VERSION_CHECK=true
export TRIVY_CACHE_DIR="$PWD/cache"
sha256sum -c archive.sha256
syft scan docker-archive:orders.tar -o cyclonedx-json=syft.json
trivy image --input orders.tar --format cyclonedx --offline-scan --output trivy.json
sha256sum -c archive.sha256
for f in syft.json trivy.json; do
    jq -r '[.metadata.tools.components[0].name, .specVersion, (.components | length)] | @tsv' "$f"
done
