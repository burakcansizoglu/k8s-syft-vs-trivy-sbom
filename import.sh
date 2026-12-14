#!/usr/bin/env bash
# Test one real consumer. Validate each original and each re-export.
set -euo pipefail
cd out
for tool in syft trivy; do
    version=$(jq -er '.specVersion' "$tool.json")
    schema="v${version/./_}"
    echo "$tool | CycloneDX $version | source JSON"
    cyclonedx validate --input-file "$tool.json" --input-version "$schema" --fail-on-errors
    cyclonedx convert --input-file "$tool.json" --output-file "$tool.xml" --output-version "$schema"
    echo "$tool | XML import and JSON export"
    cyclonedx convert --input-file "$tool.xml" --output-file "$tool.return.json" --output-version "$schema"
    cyclonedx validate --input-file "$tool.return.json" --input-version "$schema" --fail-on-errors
done
