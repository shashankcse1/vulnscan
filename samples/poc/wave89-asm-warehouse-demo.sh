#!/usr/bin/env bash
# Wave 89 — ASM warehouse deepen lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 89 ASM warehouse → ${BASE} =="

echo "-- Sync warehouse catalog (forceSeed lab / derive from snapshots when present)"
curl -sS -X POST "${BASE}/api/v1/cnapp/asm/warehouse/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false,"days":90}' \
  | jq '{mode,upserted,checked,cue}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/cnapp/asm/warehouse/summary" "${HDR[@]}" \
  | jq '{assets,public,highRiskPublic,retentionDays,seedSource,derivedSource,cue}' 2>/dev/null || true

echo "-- Assets (public + search)"
curl -sS "${BASE}/api/v1/cnapp/asm/warehouse/assets?publicOnly=true&limit=10" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({name,provider,riskScore,public})}' 2>/dev/null || true

echo "-- Rollups by provider / tag"
curl -sS "${BASE}/api/v1/cnapp/asm/warehouse/rollups?by=provider&days=90" "${HDR[@]}" \
  | jq '{by,count,items}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/cnapp/asm/warehouse/rollups?by=tag&days=90" "${HDR[@]}" \
  | jq '{by,count,items:(.items//[])[0:5]}' 2>/dev/null || true

echo "-- Export CSV"
curl -sS "${BASE}/api/v1/cnapp/asm/warehouse/export?format=csv&limit=20" "${HDR[@]}" \
  | jq '{format,count,csv:(.csv//""|split("\n")|.[0:3])}' 2>/dev/null || true

echo "-- Retention policy"
curl -sS -X PUT "${BASE}/api/v1/cnapp/asm/warehouse/retention-policy" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"retentionDays":180,"enabled":true}' \
  | jq '{retentionDays,enabled,cue}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/cnapp/asm/warehouse/retention-policy/execute" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":true}' \
  | jq '{dryRun,retentionDays,wouldDelete,cue}' 2>/dev/null || true

echo "OK — Wave 89 ASM warehouse deepen lite (not commercial ASM SaaS / crawler)"
echo "UI: /asm"
