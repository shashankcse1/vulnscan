#!/usr/bin/env bash
# Wave 155 — EU Compliance Control Center deepen (Waves 146–150 surfaces)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 155 EU Compliance Control Center deepen → ${BASE} =="

echo "-- Readiness (hero grade/score)"
curl -sS "${BASE}/api/v1/compliance/eu/readiness" "${HDR[@]}" \
  | jq '(.euCompliance//.)|{scorePercent,grade,modulesCounted,gapCount,cue}' 2>/dev/null || true

echo "-- CRA DoC summary (Wave 146)"
curl -sS "${BASE}/api/v1/compliance/cra/docs/summary" "${HDR[@]}" \
  | jq '(.doc//.)|{docs,ready,signed,wave,cue}' 2>/dev/null || true

echo "-- CRA support watches summary (Wave 147)"
curl -sS "${BASE}/api/v1/compliance/cra/support-watches/summary" "${HDR[@]}" \
  | jq '(.supportWatch//.)|{total,open,acknowledged,wave,cue}' 2>/dev/null || true

echo "-- EU alert-capsule bridge summary (Wave 148)"
curl -sS "${BASE}/api/v1/compliance/eu/alert-capsules/summary" "${HDR[@]}" \
  | jq '(.alertCapsule//.)|{linked,sealed,wave,cue}' 2>/dev/null || true

echo "-- Public dossier excerpts summary (Wave 149)"
curl -sS "${BASE}/api/v1/compliance/cra/public-dossiers/summary" "${HDR[@]}" \
  | jq '(.publicDossierExcerpt//.)|{published,productsWithExcerpts,wave,cue}' 2>/dev/null || true

echo "-- NIS2 authority packs summary (Wave 150)"
curl -sS "${BASE}/api/v1/compliance/nis2/authority-packs/summary" "${HDR[@]}" \
  | jq '(.authorityPack//.)|{packs,ready,exported,wave,cue}' 2>/dev/null || true

echo "OK — Wave 155 EU Compliance Control Center deepen (UI-only wave — no Flyway; not full GRC / not ENISA filing SaaS)"
echo "UI: /eu-compliance (sidebar → EU Compliance) — Waves 146–150 actions + summary panels"
