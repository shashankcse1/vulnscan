#!/usr/bin/env bash
# Wave 160 — EU Compliance Control Center deepen II (Waves 151–159 surfaces)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 160 EU Compliance Control Center deepen II → ${BASE} =="

echo "-- EU readiness (DOC + PUBLIC_TRANSPARENCY scores)"
curl -sS "${BASE}/api/v1/compliance/eu/readiness" "${HDR[@]}" \
  | jq '(.euCompliance//.)|{scorePercent,grade,docScore,publicTransparencyScore,modulesCounted}' 2>/dev/null || true

echo "-- Public DoC summary (Wave 151)"
curl -sS "${BASE}/api/v1/compliance/cra/public-docs/summary" "${HDR[@]}" \
  | jq '(.publicDoc//.)|{published,total,wave,cue}' 2>/dev/null || true

echo "-- Public transparency index summary (Wave 156)"
curl -sS "${BASE}/api/v1/compliance/cra/public-index/summary" "${HDR[@]}" \
  | jq '(.publicIndex//.)|{activeProducts,sbomPublished,docPublished,wave,cue}' 2>/dev/null || true

echo "-- Support-watch digest deepen summary (Wave 157)"
curl -sS "${BASE}/api/v1/compliance/cra/support-watches/digest-deepen/summary" "${HDR[@]}" \
  | jq '(.supportWatchDigest//.)|{digestRuns,scheduleEvent,wave,cue}' 2>/dev/null || true

echo "-- NIS2 authority-capsule summary (Wave 159)"
curl -sS "${BASE}/api/v1/compliance/nis2/authority-capsules/summary" "${HDR[@]}" \
  | jq '(.authorityCapsule//.)|{linked,total,wave,cue}' 2>/dev/null || true

echo "OK — Wave 160 EU Compliance Control Center deepen II (UI-only — no Flyway)"
echo "UI: /eu-compliance — Waves 151–159 actions + summary panels"
