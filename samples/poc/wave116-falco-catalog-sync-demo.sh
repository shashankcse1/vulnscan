#!/usr/bin/env bash
# Wave 116 — Falco rule-pack / rule catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 116 Falco catalog sync → ${BASE} =="

echo "-- Sync packs + rules (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/falco/packs/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/falco/rules/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Packs"
curl -sS "${BASE}/api/v1/integrations/falco/packs?q=falco" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,packType,packVersion,ruleCount})}' 2>/dev/null || true

PACK_ID=$(curl -sS "${BASE}/api/v1/integrations/falco/packs?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${PACK_ID:-}" ]]; then
  echo "-- Bind first pack"
  curl -sS -X POST "${BASE}/api/v1/integrations/falco/packs/${PACK_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Rules + pull-mapped into falco_rule_cache"
curl -sS "${BASE}/api/v1/integrations/falco/rules?severity=CRITICAL&limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({ruleId,mitre,tags,severity,version})}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/falco/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":10,"bindApps":true}' \
  | jq '{pulled,bound,cue}' 2>/dev/null || true

echo "-- Cache lookup"
curl -sS --get "${BASE}/api/v1/integrations/falco/cache/lookup" "${HDR[@]}" \
  --data-urlencode "ruleId=Terminal shell in container" \
  | jq '{found,count,items:(.items//[])|map({ruleId,mitre,severity,packVersion})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/falco/packs/summary" "${HDR[@]}" \
  | jq '{packs,rules,bound,pulled,localCache,cue}' 2>/dev/null || true

echo "OK — Wave 116 Falco rules catalog lite (not Falco Cloud / Sysdig Secure SaaS)"
echo "UI: Settings → Sync Falco / Falco pull-mapped"
