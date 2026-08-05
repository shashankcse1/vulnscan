#!/usr/bin/env bash
# Wave 183 — EU counsel-ready language pack lite (DISCLAIMER: not legal advice)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 183 EU counsel pack → ${BASE} =="

echo "-- Pack"
curl -sS "${BASE}/api/v1/compliance/eu/counsel-pack" "${HDR[@]}" \
  | jq '(.euCounselPack//.)|{version,disclaimer,articleCount,codes:[.articles[].code]}' 2>/dev/null || true

echo "-- Export"
curl -sS "${BASE}/api/v1/compliance/eu/counsel-pack/export" "${HDR[@]}" \
  | jq '(.euCounselPack//.).export|{format,disclaimer}' 2>/dev/null || true

echo "OK — Wave 183 EU counsel pack (not legal advice)"
