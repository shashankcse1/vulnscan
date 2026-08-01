#!/usr/bin/env bash
# Wave 27 — Leadership Scorecard smoke
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 27 Leadership Scorecard → ${BASE} =="
curl -sS "${BASE}/api/v1/cnapp/leadership/brief" "${HDR[@]}" \
  | jq '{capabilityCount,compositeScore,grade,recommendations:(.recommendations|length)}'
for p in /scorecard /board-pack /honest-gaps /coverage-completeness; do
  echo "GET /api/v1/cnapp/leadership${p}"
  curl -sS "${BASE}/api/v1/cnapp/leadership${p}" "${HDR[@]}" | jq '{cue,compositeScore,grade,count,gaps:(.gaps|length?)}'
done
echo "OK — open UI /leadership"
