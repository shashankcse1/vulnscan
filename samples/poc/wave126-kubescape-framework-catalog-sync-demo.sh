#!/usr/bin/env bash
# Wave 126 — Kubescape framework / control catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 126 Kubescape catalog sync → ${BASE} =="

echo "-- Sync frameworks + controls (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/kubescape/frameworks/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/kubescape/controls/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Frameworks"
curl -sS "${BASE}/api/v1/integrations/kubescape/frameworks?q=nsa" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,frameworkType,frameworkVersion,controlCount})}' 2>/dev/null || true

FW_ID=$(curl -sS "${BASE}/api/v1/integrations/kubescape/frameworks?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${FW_ID:-}" ]]; then
  echo "-- Bind first framework"
  curl -sS -X POST "${BASE}/api/v1/integrations/kubescape/frameworks/${FW_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Controls + pull-mapped into kubescape_control_cache"
curl -sS "${BASE}/api/v1/integrations/kubescape/controls?severity=CRITICAL&limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({controlId,category,tags,severity,version})}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/kubescape/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":10,"bindApps":true}' \
  | jq '{pulled,bound,cue}' 2>/dev/null || true

echo "-- Cache lookup"
curl -sS "${BASE}/api/v1/integrations/kubescape/cache/lookup?controlId=C-0001" "${HDR[@]}" \
  | jq '{found,count,items:(.items//[])|map({controlId,category,severity,frameworkVersion})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/kubescape/frameworks/summary" "${HDR[@]}" \
  | jq '{frameworks,controls,bound,pulled,localCache,cue}' 2>/dev/null || true

echo "OK — Wave 126 Kubescape framework catalog lite (not ARMO Platform / Kubescape Cloud SaaS)"
echo "UI: Settings → Sync Kubescape / Kubescape pull-mapped"
