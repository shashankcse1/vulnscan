#!/usr/bin/env bash
# Waves 504–517 — CRA Manufacturer Continuity Phase 12 (E0001–E0015)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 504–517 CRA Manufacturer Continuity Phase 12 @ ${BASE} =="

for path_jq in \
  "compliance/cra/art13/checklist|craArt13Checklist" \
  "compliance/cra/art11/obligation-calendar|craArt11Calendar" \
  "compliance/cra/support-period/countdown|craSupportCountdown" \
  "compliance/cra/product-class/taxonomy|craProductClassTaxonomy" \
  "compliance/cra/doc/locale-shell|craDocLocaleShell" \
  "compliance/cra/doc/revision-diff|craDocRevisionDiff" \
  "compliance/cra/cvd/intake-sla|craCvdIntakeSla" \
  "compliance/cra/cvd/embargo-timer|craCvdEmbargoTimer" \
  "compliance/cra/art14/update-publish|craArt14UpdatePublish" \
  "compliance/cra/art21/policy-templates|craArt21PolicyTemplates" \
  "compliance/cra/manufacturer/raci|craManufacturerRaci" \
  "ops/cra-manufacturer/board|craManufacturerBoard"
do
  path="${path_jq%%|*}"
  key="${path_jq##*|}"
  echo "-- ${key} --"
  curl -sS -X POST "${BASE}/api/v1/${path}" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{"dryRun":true}' \
    | jq ".${key}|{wave,passed}" 2>/dev/null || true
done

echo "-- 516 gate --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["ART13","CVD","DOCSHELL","SUPPORT"],"maxGaps":999,"dryRun":true,"maxCraMfgFails":999,"minCraMfgSensors":1}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "-- honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[].code] | map(select(startswith("CRA_ART") or startswith("CRA_SUPPORT") or startswith("CRA_PRODUCT") or startswith("CRA_DOC") or startswith("CRA_CVD") or startswith("CRA_MANUFACTURER") or startswith("EU_GATE_ART13")))' 2>/dev/null || true

echo "== done =="
