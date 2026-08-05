#!/usr/bin/env bash
# Wave 153 — EUVD ↔ finding enrichment bridge lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 153 EUVD finding enrichment → ${BASE} =="

echo "-- Sync (forceSeed: cache + lab finding + enrich)"
curl -sS -X POST "${BASE}/api/v1/integrations/euvd/enrichments/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,labFindingSeeded,enrich:(.euvdEnrichment.enrich//.enrich)|{matched,scanned},cue:(.euvdEnrichment.cue//.cue)}' 2>/dev/null || true

echo "-- Enrich OPEN findings with CVE"
curl -sS -X POST "${BASE}/api/v1/integrations/euvd/enrichments/enrich" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"limit":20}' \
  | jq '{matched,scanned,missed,items:(.euvdEnrichment.items//.items//[])|map({findingId,cve,status,euvdId})}' 2>/dev/null || true

echo "-- List MATCHED enrichments"
curl -sS "${BASE}/api/v1/integrations/euvd/enrichments?status=MATCHED&limit=5" "${HDR[@]}" \
  | jq '{count:(.euvdEnrichment.count//.count),items:(.euvdEnrichment.items//.items//[])|map({cve,euvdId,advisoryTitle,status})}' 2>/dev/null || true

echo "-- Summary + readiness"
curl -sS "${BASE}/api/v1/integrations/euvd/enrichments/summary" "${HDR[@]}" \
  | jq '{matched:(.euvdEnrichment.matched//.matched),localCache:(.euvdEnrichment.localCache//.localCache),wave:(.euvdEnrichment.wave//.wave)}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/integrations/euvd/enrichments/readiness" "${HDR[@]}" \
  | jq '{ready:(.euvdEnrichment.ready//.ready),matched:(.euvdEnrichment.matched//.matched),gaps:(.euvdEnrichment.gaps//.gaps)}' 2>/dev/null || true

echo "-- Pull-mapped (cache refresh + enrich)"
curl -sS -X POST "${BASE}/api/v1/integrations/euvd/enrichments/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true}' \
  | jq '{enrich:(.euvdEnrichment.enrich//.enrich)|{matched,scanned}}' 2>/dev/null || true

echo "OK — Wave 153 EUVD finding enrichment lite (not ENISA EUVD SaaS / not full TIP / not NVD replacement)"
echo "UI: Settings → Sync EUVD enrichments / Enrich findings with EUVD"
