#!/usr/bin/env bash
# Wave 179 — EU auditor bundle SLA/trend enrichment deepen lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 179 EU auditor bundle enrichment → ${BASE} =="

echo "-- Readiness"
curl -sS "${BASE}/api/v1/compliance/eu/bundles/enrichment/readiness" "${HDR[@]}" \
  | jq '(.euBundleEnrichment//.)|{canEnrich,enrichmentsTotal,wave,cue}' 2>/dev/null || true

echo "-- Sync (forceSeed — evaluates SLA + trend alerts then enriches latest bundle)"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/bundles/enrichment/sync" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.euBundleEnrichment//.)|{enrichmentsCreated,wave,cue}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/compliance/eu/bundles/enrichment/summary" "${HDR[@]}" \
  | jq '(.euBundleEnrichment//.)|{total,latestBundleId,latestStatus,wave,cue}' 2>/dev/null || true

echo "-- List"
curl -sS "${BASE}/api/v1/compliance/eu/bundles/enrichment?limit=5" "${HDR[@]}" \
  | jq '(.euBundleEnrichment//.)|{count}' 2>/dev/null || true

echo "OK — Wave 179 EU auditor bundle enrichment (not GRC export SaaS / not eDelivery)"
