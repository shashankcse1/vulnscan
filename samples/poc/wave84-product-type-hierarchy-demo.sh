#!/usr/bin/env bash
# Wave 84 — DefectDojo Product Type → Product → Engagement hierarchy lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 84 Product Type hierarchy → ${BASE} =="

echo "-- Seed product types (and bind unbound apps)"
curl -sS -X POST "${BASE}/api/v1/product-types/seed" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"bindExisting":true}' \
  | jq '{created,boundProducts,cue}' 2>/dev/null || true

echo "-- List product types"
curl -sS "${BASE}/api/v1/product-types?limit=20" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({name,criticality,productCount,active})}' 2>/dev/null || true

TYPE=$(curl -sS "${BASE}/api/v1/product-types?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty')

# Ensure at least one application exists to bind
APP=$(curl -sS "${BASE}/api/v1/portfolio" "${HDR[@]}" \
  | jq -r '.projects[0].id // .items[0].id // empty' 2>/dev/null || true)
if [[ -z "${APP:-}" ]]; then
  APP=$(curl -sS -X POST "${BASE}/api/v1/applications" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"name":"wave84-demo-app","version":"1.0.0","criticality":2}' \
    | jq -r '.id // empty' 2>/dev/null || true)
fi

if [[ -n "$TYPE" && -n "${APP:-}" ]]; then
  echo "-- Bind product to type"
  curl -sS -X POST "${BASE}/api/v1/product-types/${TYPE}/bind-products" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"applicationIds\":[\"${APP}\"]}" \
    | jq '{name,bound,cue}' 2>/dev/null || true

  echo "-- Tree (Product Type → Products → Engagements)"
  curl -sS "${BASE}/api/v1/product-types/${TYPE}/tree" "${HDR[@]}" \
    | jq '{name,productCount,engagementCount,products:(.products//[])|map({name,engagementCount})}' 2>/dev/null || true
fi

echo "-- Full hierarchy"
curl -sS "${BASE}/api/v1/product-types/hierarchy?limit=10" "${HDR[@]}" \
  | jq '{count,unboundCount,items:(.items//[])|map({name,productCount,engagementCount})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/product-types/summary" "${HDR[@]}" \
  | jq '{productTypes,active,productsBound,productsUnbound,engagementsUnderTypes,cue}' 2>/dev/null || true

echo "OK — Wave 84 Product Type hierarchy lite (not full DefectDojo Product/Engagement SaaS)"
