#!/usr/bin/env bash
# Wave 118 — kube-hunter attack-surface suite / vuln catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 118 kube-hunter catalog sync → ${BASE} =="

echo "-- Sync suites + vulns (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/kube-hunter/suites/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/kube-hunter/vulns/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Suites"
curl -sS "${BASE}/api/v1/integrations/kube-hunter/suites?q=kube-hunter" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,suiteType,suiteVersion,vulnCount})}' 2>/dev/null || true

SUITE_ID=$(curl -sS "${BASE}/api/v1/integrations/kube-hunter/suites?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${SUITE_ID:-}" ]]; then
  echo "-- Bind first suite"
  curl -sS -X POST "${BASE}/api/v1/integrations/kube-hunter/suites/${SUITE_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Vulns + pull-mapped into kube_hunter_vuln_cache"
curl -sS "${BASE}/api/v1/integrations/kube-hunter/vulns?severity=CRITICAL&limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({vid,category,tags,severity,version})}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/kube-hunter/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":10,"bindApps":true}' \
  | jq '{pulled,bound,cue}' 2>/dev/null || true

echo "-- Cache lookup"
curl -sS "${BASE}/api/v1/integrations/kube-hunter/cache/lookup?vid=KHV005" "${HDR[@]}" \
  | jq '{found,count,items:(.items//[])|map({vid,category,severity,suiteVersion})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/kube-hunter/suites/summary" "${HDR[@]}" \
  | jq '{suites,vulns,bound,pulled,localCache,cue}' 2>/dev/null || true

echo "OK — Wave 118 kube-hunter catalog lite (not Aqua / commercial K8s attack-surface SaaS)"
echo "UI: Settings → Sync kube-hunter / kube-hunter pull-mapped"
echo "Scan: options.kubeHunter=true · options.kubeHunterActive=true → --active"
