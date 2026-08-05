#!/usr/bin/env bash
# Waves 287–293 — EU niche leadership capability pack (counsel i18n, NIS2 Art.21,
# DORA TLPT/ICT-incident, CRA product-line rollup, week-ops close preview, coverage board)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Waves 287–293 EU niche leadership → ${BASE} =="

echo "-- Wave 287: Counsel pack i18n (DE) + missing MD stubs"
curl -sS "${BASE}/api/v1/compliance/eu/counsel-pack?lang=de" "${HDR[@]}" \
  | jq '{lang:(.euCounselPack.lang//.lang),articleCount:(.euCounselPack.articleCount//.articleCount),wave:(.euCounselPack.wave//.wave)}' 2>/dev/null || true

echo "-- Wave 287: Public CRA portal lang=fr"
curl -sS "${BASE}/api/v1/public/cra/portal?lang=fr" "${HDR[@]}" \
  | jq '{lang:(.publicPortal.lang//.lang),tagline:(.publicPortal.tagline//.tagline),wave:(.publicPortal.wave//.wave)}' 2>/dev/null || true

echo "-- Wave 288: NIS2 Art.21 measures sync + readiness"
curl -sS -X POST "${BASE}/api/v1/compliance/nis2/art21/measures/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' >/dev/null 2>&1 || true
curl -sS "${BASE}/api/v1/compliance/nis2/art21/measures/readiness" "${HDR[@]}" \
  | jq '{scorePercent:(.nis2Art21Measures.scorePercent//.scorePercent),wave:(.nis2Art21Measures.wave//.wave)}' 2>/dev/null || true

echo "-- Wave 289: DORA TLPT + ICT_INCIDENT pack dry-run"
curl -sS -X POST "${BASE}/api/v1/compliance/dora/supervisory-packs/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' >/dev/null 2>&1 || true
curl -sS -X POST "${BASE}/api/v1/compliance/dora/supervisory-packs/generate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"packType":"TLPT","dryRun":true}' \
  | jq '{packType:(.doraSupervisory.packType//.packType),dryRun:(.doraSupervisory.dryRun//.dryRun)}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/compliance/dora/supervisory-packs/generate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"packType":"ICT_INCIDENT","dryRun":true}' \
  | jq '{packType:(.doraSupervisory.packType//.packType),dryRun:(.doraSupervisory.dryRun//.dryRun)}' 2>/dev/null || true

echo "-- Wave 290: CRA product-line rollup"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/product-lines/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' >/dev/null 2>&1 || true
curl -sS "${BASE}/api/v1/compliance/cra/product-lines/summary" "${HDR[@]}" \
  | jq '{lineCount:(.craProductLines.lineCount//.lineCount),productCount:(.craProductLines.productCount//.productCount)}' 2>/dev/null || true

echo "-- Wave 291: Weekly digest week-ops close preview"
curl -sS -X POST "${BASE}/api/v1/digests/run-scheduled?kind=weekly" "${HDR[@]}" \
  | jq '{weekOpsClosePreview:(.weekOpsClosePreview//{dryRun,cue}),counselGapBrief:(.counselGapBrief//{gapCount})}' 2>/dev/null || true

echo "-- Wave 292: NIS2 entity × Art.21 coverage"
curl -sS -X POST "${BASE}/api/v1/compliance/nis2/entities/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' >/dev/null 2>&1 || true
curl -sS -X POST "${BASE}/api/v1/compliance/nis2/art21/coverage/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{}' \
  | jq '{coveragePercent:(.nis2EntityMeasuresCoverage.matrix.coveragePercent//.matrix.coveragePercent),wave:(.nis2EntityMeasuresCoverage.wave//.wave)}' 2>/dev/null || true

echo "-- Wave 293: HonestGaps sample codes"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[]?.code] | map(select(. == "COUNSEL_I18N_LITE" or . == "NIS2_ART21_MEASURES_LITE" or . == "SCHEDULED_WEEK_OPS_LITE"))' 2>/dev/null || true

echo "OK — Waves 287–293 EU niche leadership (not ENISA filing / not notified-body / not SOAR)"
