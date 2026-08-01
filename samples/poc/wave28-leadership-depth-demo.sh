#!/usr/bin/env bash
# Wave 28 — Leaders Depth smoke
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 28 Leaders Depth → ${BASE} =="
curl -sS "${BASE}/api/v1/cnapp/leadership/depth-brief" "${HDR[@]}" \
  | jq '{capabilityCount,compositeScore,grade,completenessPercent}'
curl -sS -X POST "${BASE}/api/v1/cnapp/leadership/scorecard/snapshot" "${HDR[@]}" \
  | jq '{snapshotId,compositeScore,grade,pruned}'
for p in /scorecard/trends /business-context-risk /code-cloud-runtime /platform-completeness /evidence-pack; do
  echo "GET /api/v1/cnapp/leadership${p}"
  curl -sS "${BASE}/api/v1/cnapp/leadership${p}" "${HDR[@]}" \
    | jq '{cue,count,storyCount,completenessPercent,sectionCount,direction}'
done
echo "OK — open UI /leadership/depth"
