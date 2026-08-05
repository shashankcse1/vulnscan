#!/usr/bin/env bash
# Waves 329–335 — EU OSS evidence deepen IV (Terrascan/tfsec/Gitleaks Art.13, Art.20 gate, Nuclei early-warning, TruffleHog)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 329–335 EU OSS evidence deepen IV @ ${BASE} =="

echo "-- 329 Terrascan → Art.13 --"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/design-tags/from-terrascan" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '.craDesignTags|{wave,count}' 2>/dev/null || true

echo "-- 330 tfsec → Art.13 --"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/design-tags/from-tfsec" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '.craDesignTags|{wave,count}' 2>/dev/null || true

echo "-- 331 Gitleaks → Art.13 --"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/design-tags/from-gitleaks" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '.craDesignTags|{wave,count}' 2>/dev/null || true

echo "-- 332 Evidence-gate Art.20/SCA --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["ART20"],"minArt20Evidence":1,"maxGaps":999,"dryRun":true}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "-- 333 Nuclei → NIS2 Art.23 early-warning --"
curl -sS -X POST "${BASE}/api/v1/compliance/nis2/incidents/from-nuclei" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '.nis2EarlyWarning|{wave,earlyWarningCount}' 2>/dev/null || true

echo "-- 334 TruffleHog → Art.13 --"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/design-tags/from-trufflehog" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '.craDesignTags|{wave,count}' 2>/dev/null || true

echo "-- 335 honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[]?.code] | map(select(. == "TERRASCAN_EVAL_ART13_LITE" or . == "TFSEC_EVAL_ART13_LITE" or . == "GITLEAKS_EVAL_ART13_LITE" or . == "EU_GATE_ART20_SCA_LITE" or . == "NUCLEI_NIS2_EARLY_WARNING_LITE" or . == "TRUFFLEHOG_EVAL_ART13_LITE"))' 2>/dev/null || true

echo "== Wave 329–335 demo done =="
