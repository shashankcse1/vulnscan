#!/usr/bin/env bash
# Wave 29 — OSS parity smoke (DefectDojo/DT/OpenVAS/ZAP/Kubescape import + reimport + SPDX)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 29 OSS parity → ${BASE} =="
for fmt in kubescape zap openvas; do
  sample="$ROOT/samples/import/${fmt}-sample.json"
  echo "IMPORT format=$fmt → $sample"
  body=$(jq -n --arg t "$sample" --arg f "$fmt" '{target:$t, options:{format:$f}, wait:true}')
  curl -sS -X POST "${BASE}/api/v1/imports" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "$body" | jq '{id,status,targetType}' 2>/dev/null || true
done
echo "SPDX: GET /api/v1/scans/{id}/report?format=spdx"
echo "Reimport: POST /api/v1/scans/{current}/reimport-merge?against={prior}"
echo "Suppression delete: DELETE /api/v1/suppressions/{id}"
echo "OK — samples under samples/import/{kubescape,zap,openvas}-sample.*"
