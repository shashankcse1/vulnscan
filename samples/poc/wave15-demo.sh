#!/usr/bin/env bash
# Wave 15 — end-to-end product demo (chains CNAPP + Waves 7–13).
# Prereq: server on VULNSCAN_URL with VULNSCAN_API_KEY.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VULNSCAN_URL="${VULNSCAN_URL:-http://localhost:8080}"
VULNSCAN_API_KEY="${VULNSCAN_API_KEY:-change-me}"
HDR=(-H "X-API-Key: $VULNSCAN_API_KEY" -H "Content-Type: application/json")

echo "== 1) Base CNAPP fixture path =="
if [[ -x "$ROOT/samples/poc/cnapp-demo.sh" ]]; then
  VULNSCAN_URL="$VULNSCAN_URL" VULNSCAN_API_KEY="$VULNSCAN_API_KEY" bash "$ROOT/samples/poc/cnapp-demo.sh" || true
else
  echo "(cnapp-demo.sh missing — continuing with curls)"
fi

echo
echo "== 2) Wave 7 Detect =="
VULNSCAN_URL="$VULNSCAN_URL" VULNSCAN_API_KEY="$VULNSCAN_API_KEY" bash "$ROOT/samples/poc/wave7-demo.sh" || true

echo
echo "== 3) Waves 8–13 APIs =="
for path in \
  "/api/v1/cnapp/detect/continuous/status" \
  "/api/v1/cnapp/identity/sod-conflicts?limit=10" \
  "/api/v1/cnapp/identity/standing-vs-jit?limit=10" \
  "/api/v1/cnapp/identity/trust-paths?limit=10" \
  "/api/v1/cnapp/asm/ranked?limit=10" \
  "/api/v1/cnapp/asm/port-taxonomy" \
  "/api/v1/cnapp/asm/exposure-feed?days=14&limit=10" \
  "/api/v1/cnapp/runtime/path-joins?limit=10" \
  "/api/v1/cnapp/runtime/mitre?limit=20" \
  "/api/v1/cnapp/board/digest" \
  "/api/v1/cnapp/sla/burndown?days=14"
do
  echo "-- GET $path --"
  curl -sS "$VULNSCAN_URL$path" -H "X-API-Key: $VULNSCAN_API_KEY" | head -c 1200
  echo
  echo
done

echo "== 4) Compliance drift capture =="
curl -sS -X POST "$VULNSCAN_URL/api/v1/cnapp/compliance/drift-deltas" "${HDR[@]}" -d '{}' | head -c 1200
echo
echo

echo "== 5) Campaign ticket (local / DefectDojo-style) if active campaign exists =="
CID=$(curl -sS "$VULNSCAN_URL/api/v1/cnapp/detect/campaigns?limit=5" -H "X-API-Key: $VULNSCAN_API_KEY" \
  | python3 -c "import sys,json; d=json.load(sys.stdin); a=d.get('active') or []; print(a[0]['id'] if a else '')" 2>/dev/null || true)
if [[ -n "${CID}" ]]; then
  curl -sS -X POST "$VULNSCAN_URL/api/v1/cnapp/detect/campaigns/$CID/ticket" "${HDR[@]}" \
    -d '{"provider":"local","maxFindings":2}'
  echo
else
  echo "(no active campaign — start one from Detect UI or wave7-demo)"
fi

echo
echo "UI: $VULNSCAN_URL/  Detect / Access / ASM / Runtime / Risk"
echo "Board HTML: $VULNSCAN_URL/api/v1/cnapp/board/digest.html"
echo "Done. Sell as self-hosted VPC control plane — not Wiz/Falcon SaaS parity."
