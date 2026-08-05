#!/usr/bin/env bash
# Wave 110 — Gitleaks config / rules catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 110 Gitleaks catalog sync → ${BASE} =="

echo "-- Sync configs + rules (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/gitleaks/configs/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/gitleaks/rules/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Configs"
curl -sS "${BASE}/api/v1/integrations/gitleaks/configs?q=gitleaks" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,configType,configVersion,ruleCount})}' 2>/dev/null || true

CFG_ID=$(curl -sS "${BASE}/api/v1/integrations/gitleaks/configs?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${CFG_ID:-}" ]]; then
  echo "-- Bind first config"
  curl -sS -X POST "${BASE}/api/v1/integrations/gitleaks/configs/${CFG_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Rules + pull-mapped into gitleaks_rule_cache"
curl -sS "${BASE}/api/v1/integrations/gitleaks/rules?severity=CRITICAL&limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({ruleId,pathFilter,tags,severity})}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/gitleaks/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":10,"bindApps":true}' \
  | jq '{pulled,bound,cue}' 2>/dev/null || true

echo "-- Cache lookup"
curl -sS "${BASE}/api/v1/integrations/gitleaks/cache/lookup?ruleId=github-pat" "${HDR[@]}" \
  | jq '{found,count,items:(.items//[])|map({ruleId,pathFilter,severity,configVersion})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/gitleaks/configs/summary" "${HDR[@]}" \
  | jq '{configs,rules,bound,pulled,localCache,cue}' 2>/dev/null || true

echo "OK — Wave 110 Gitleaks catalog lite (not GitGuardian SaaS)"
echo "UI: Settings → Sync Gitleaks / Gitleaks pull-mapped"
