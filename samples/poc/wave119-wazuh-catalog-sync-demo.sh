#!/usr/bin/env bash
# Wave 119 — Wazuh rule-pack / rule catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 119 Wazuh catalog sync → ${BASE} =="

echo "-- Sync packs + rules (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/wazuh/packs/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/wazuh/rules/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Packs"
curl -sS "${BASE}/api/v1/integrations/wazuh/packs?q=wazuh" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,packType,packVersion,ruleCount})}' 2>/dev/null || true

PACK_ID=$(curl -sS "${BASE}/api/v1/integrations/wazuh/packs?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${PACK_ID:-}" ]]; then
  echo "-- Bind first pack"
  curl -sS -X POST "${BASE}/api/v1/integrations/wazuh/packs/${PACK_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Rules + pull-mapped into wazuh_rule_cache"
curl -sS "${BASE}/api/v1/integrations/wazuh/rules?severity=CRITICAL&limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({ruleId,mitre,tags,severity,version})}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/wazuh/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":10,"bindApps":true}' \
  | jq '{pulled,bound,cue}' 2>/dev/null || true

echo "-- Cache lookup"
curl -sS "${BASE}/api/v1/integrations/wazuh/cache/lookup?ruleId=5710" "${HDR[@]}" \
  | jq '{found,count,items:(.items//[])|map({ruleId,mitre,severity,packVersion})}' 2>/dev/null || true

echo "-- Sample Wazuh ingest (catalog-enriched)"
curl -sS -X POST "${BASE}/api/v1/runtime/wazuh/ingest" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"alerts":[{"id":"demo-1","agent":{"name":"edge-1"},"rule":{"id":"5710","description":"sshd fail","level":"5"},"full_log":"Failed password for root"}]}' \
  | jq '{ingested,criticalOrHigh,catalogHits,cue}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/wazuh/packs/summary" "${HDR[@]}" \
  | jq '{packs,rules,bound,pulled,localCache,cue}' 2>/dev/null || true

echo "OK — Wave 119 Wazuh rules catalog lite (not Wazuh Cloud / commercial SIEM SaaS)"
echo "UI: Settings → Sync Wazuh / Wazuh pull-mapped"
