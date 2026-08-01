#!/usr/bin/env bash
# Wave 45 — Export & sync lite: DT BOM pull, Faraday export, OpenVEX push, CSV cols
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 45 export & sync → ${BASE} =="

echo "-- Local BOM pull export (DT-style)"
curl -sS "${BASE}/api/v1/bom/pull?limit=5" "${HDR[@]}" \
  | jq '{count,source,cue,first:(.boms[0]|{projectName,format,createdAt})}' 2>/dev/null || true

echo "-- BOM pull dry-run (local fallback without VULNSCAN_DT_*)"
curl -sS -X POST "${BASE}/api/v1/bom/pull" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"dryRun":true}' \
  | jq '{dryRun,source,exported,pulled,cue}' 2>/dev/null || true

echo "-- Faraday export"
curl -sS -X POST "${BASE}/api/v1/integrations/faraday/export" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{}' \
  | jq '{count,format,first:(.vulns[0].value|{name,severity,status}),cue}' 2>/dev/null || true

echo "-- OpenVEX push dry-run"
curl -sS -X POST "${BASE}/api/v1/vex/push" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"dryRun":true}' \
  | jq '{dryRun,pushed,bytes,cue}' 2>/dev/null || true

echo "-- Findings CSV (license/epss/kev columns)"
curl -sS "${BASE}/api/v1/findings/export.csv?limit=3" "${HDR[@]}" | head -n 4 || true

echo "Env for live: VULNSCAN_DT_URL + VULNSCAN_DT_API_KEY ; VULNSCAN_VEX_PUSH_URL (+ TOKEN) + confirmAction"
echo "OK — Wave 45 export & sync"
