#!/usr/bin/env bash
# Wave 130 — Firmware / supplier SBOM merge + CRA evidence lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 130 firmware/supplier SBOM merge → ${BASE} =="

echo "-- Sync device + supplier SBOMs (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/supply-chain/firmware-sbom/devices/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{upserted: .firmwareSbom.upserted, cue: .firmwareSbom.cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/supply-chain/firmware-sbom/suppliers/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{upserted: .firmwareSbom.upserted, cue: .firmwareSbom.cue}' 2>/dev/null || true

echo "-- List devices"
curl -sS "${BASE}/api/v1/supply-chain/firmware-sbom/devices?q=router" "${HDR[@]}" \
  | jq '{count: .firmwareSbom.count, items: (.firmwareSbom.items//[])|map({remoteId,name,deviceModel,componentCount,format})}' 2>/dev/null || true

DEVICE_ID=$(curl -sS "${BASE}/api/v1/supply-chain/firmware-sbom/devices?q=router-fw" "${HDR[@]}" \
  | jq -r '.firmwareSbom.items[0].id // empty' 2>/dev/null || true)
SUPPLIER_ID=$(curl -sS "${BASE}/api/v1/supply-chain/firmware-sbom/suppliers?q=openssl" "${HDR[@]}" \
  | jq -r '.firmwareSbom.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${DEVICE_ID:-}" ]]; then
  echo "-- Bind device + merge with supplier"
  curl -sS -X POST "${BASE}/api/v1/supply-chain/firmware-sbom/devices/${DEVICE_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name: .firmwareSbom.name, applicationId: .firmwareSbom.applicationId, bound: .firmwareSbom.bound, cue: .firmwareSbom.cue}' 2>/dev/null || true
fi

if [[ -n "${DEVICE_ID:-}" && -n "${SUPPLIER_ID:-}" ]]; then
  curl -sS -X POST "${BASE}/api/v1/supply-chain/firmware-sbom/merge" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"firmwareSbomId\":\"${DEVICE_ID}\",\"supplierSbomId\":\"${SUPPLIER_ID}\",\"dryRun\":false}" \
    | jq '{mergeId: .firmwareSbom.mergeId, overlapCount: .firmwareSbom.overlapCount, addedCount: .firmwareSbom.addedCount, conflictCount: .firmwareSbom.conflictCount, mergeStatus: .firmwareSbom.mergeStatus}' 2>/dev/null || true
fi

echo "-- Pull-mapped (seed+merge+bind)"
curl -sS -X POST "${BASE}/api/v1/supply-chain/firmware-sbom/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false,"bindApps":true}' \
  | jq '{merged: .firmwareSbom.merged, bound: .firmwareSbom.bound, cue: .firmwareSbom.cue}' 2>/dev/null || true

MERGE_ID=$(curl -sS "${BASE}/api/v1/supply-chain/firmware-sbom/merges?limit=1" "${HDR[@]}" \
  | jq -r '.firmwareSbom.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${MERGE_ID:-}" ]]; then
  echo "-- Merge detail"
  curl -sS "${BASE}/api/v1/supply-chain/firmware-sbom/merges/${MERGE_ID}" "${HDR[@]}" \
    | jq '{mergeStatus: .firmwareSbom.mergeStatus, overlapCount: .firmwareSbom.overlapCount, conflictCount: .firmwareSbom.conflictCount}' 2>/dev/null || true
fi

echo "-- Cache lookup + evidence + summary"
curl -sS "${BASE}/api/v1/supply-chain/firmware-sbom/cache/lookup?deviceModel=ACME" "${HDR[@]}" \
  | jq '{found: .firmwareSbom.found, count: .firmwareSbom.count}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/supply-chain/firmware-sbom/evidence" "${HDR[@]}" \
  | jq '{wave: .firmwareSbom.wave, deviceCount: .firmwareSbom.deviceCount, sbomPresent: .firmwareSbom.sbomPresent, mergeCount: .firmwareSbom.mergeCount, cra: .firmwareSbom.cra, cue: .firmwareSbom.cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/supply-chain/firmware-sbom/devices/summary" "${HDR[@]}" \
  | jq '{devices: .firmwareSbom.devices, suppliers: .firmwareSbom.suppliers, merges: .firmwareSbom.merges, conflicts: .firmwareSbom.conflicts, cue: .firmwareSbom.cue}' 2>/dev/null || true

echo "OK — Wave 130 firmware/supplier SBOM merge lite (not Finite State / Binarly binary analysis SaaS / not full FDA 524B product)"
echo "UI: Settings → Sync firmware SBOMs / Merge supplier SBOMs"
