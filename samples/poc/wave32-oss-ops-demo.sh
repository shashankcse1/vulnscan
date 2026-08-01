#!/usr/bin/env bash
# Wave 32 — OSS ops leadership: Prometheus, DT BOM upload, project list
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 32 OSS ops → ${BASE} =="

echo "-- Prometheus scrape (auth required)"
curl -sS "${BASE}/actuator/prometheus" "${HDR[@]}" | grep -E '^vulnscan_' | head -n 20 || true

echo "-- Dependency-Track BOM upload"
BOM_JSON='{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"lodash","version":"4.17.20"}]}'
BOM_B64=$(printf '%s' "$BOM_JSON" | base64 | tr -d '\n')
curl -sS -X PUT "${BASE}/api/v1/bom" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"projectName\":\"wave32-demo\",\"projectVersion\":\"0.1.0\",\"autoCreate\":true,\"reeval\":true,\"bom\":\"${BOM_B64}\"}" \
  | jq '{token,sbomId,projectName,projectVersion,osvFindings,cue}' 2>/dev/null || true

echo "-- DT project list"
curl -sS "${BASE}/api/v1/project" "${HDR[@]}" \
  | jq '{count,cue,sample:(.projects[0]//{})}' 2>/dev/null || true

echo "GH Action: .github/actions/vulnscan-scan (upload-code-scanning=true for Code Scanning)"
echo "OK — Wave 32 OSS ops leadership"
