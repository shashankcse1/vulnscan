#!/usr/bin/env bash
# Wave 31 — OSS program: quality gates, OpenVEX, findings CSV/bulk/merge
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 31 OSS program → ${BASE} =="

echo "-- Quality gate policies"
curl -sS "${BASE}/api/v1/policies/quality-gates" "${HDR[@]}" | jq '{policies:[.policies[]|{name,failAtOrAbove,blockUnsignedImages}],cue}' 2>/dev/null || true

echo "-- CODE scan + release gate"
SCAN=$(curl -sS -X POST "${BASE}/api/v1/scans" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"targetType\":\"CODE\",\"target\":\"${ROOT}/samples/vulnerable-app\",\"wait\":true}")
ID=$(echo "$SCAN" | jq -r '.id // empty' 2>/dev/null || true)
echo "$SCAN" | jq '{id,status,targetType}' 2>/dev/null || echo "$SCAN"
if [[ -n "${ID}" && "${ID}" != "null" ]]; then
  curl -sS "${BASE}/api/v1/scans/${ID}/gate?policy=release" "${HDR[@]}" \
    | jq '{passed,policy,failAtOrAbove,violations:(.violations|length)}' 2>/dev/null || true
  echo "-- OpenVEX for scan"
  curl -sS "${BASE}/api/v1/scans/${ID}/report?format=openvex" "${HDR[@]}" \
    | jq '{context:."@context",statements:(.statements|length)}' 2>/dev/null || true
fi

echo "-- Findings CSV (first lines)"
curl -sS "${BASE}/api/v1/findings/export.csv?limit=5" "${HDR[@]}" | head -n 6 || true

echo "-- Duplicates"
curl -sS "${BASE}/api/v1/findings/duplicates?limit=5" "${HDR[@]}" | jq '{count,cue}' 2>/dev/null || true

echo "-- Global OpenVEX export"
curl -sS "${BASE}/api/v1/vex" "${HDR[@]}" | jq '{context:."@context",statements:(.statements|length)}' 2>/dev/null || true

echo "CI templates: samples/ci/github-actions/vulnscan-gate.yml · samples/ci/gitlab-ci/vulnscan-gate.yml"
echo "UI: Findings (CSV/bulk/merge) · Scan detail gate policy · Settings OpenVEX"
echo "OK — Wave 31 OSS program pack"
