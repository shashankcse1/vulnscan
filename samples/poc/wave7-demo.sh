#!/usr/bin/env bash
# Wave 7 — Detection → Path → Fix demo (30-day roadmap days 1–3).
# Prereq: server running; preferably after samples/poc/cnapp-demo.sh
set -euo pipefail

VULNSCAN_URL="${VULNSCAN_URL:-http://localhost:8080}"
VULNSCAN_API_KEY="${VULNSCAN_API_KEY:-change-me}"
HDR=(-H "X-API-Key: $VULNSCAN_API_KEY" -H "Content-Type: application/json")

echo "== Wave 7 Detect APIs =="
for path in \
  "/api/v1/cnapp/detect/timeline?limit=10" \
  "/api/v1/cnapp/detect/mitre?limit=10" \
  "/api/v1/cnapp/detect/path-evidence?limit=5" \
  "/api/v1/cnapp/detect/owner-coverage" \
  "/api/v1/cnapp/detect/toxic-scoreboard?limit=10" \
  "/api/v1/cnapp/detect/sensor-drift?limit=10" \
  "/api/v1/cnapp/detect/campaigns?limit=10" \
  "/api/v1/cnapp/detect/unused-entitlements?limit=10" \
  "/api/v1/cnapp/detect/image-fanout?limit=10" \
  "/api/v1/cnapp/digest/daily"
do
  echo "-- $path --"
  curl -sS "$VULNSCAN_URL$path" -H "X-API-Key: $VULNSCAN_API_KEY" | head -c 1800
  echo
  echo
done

echo "== Start a suggested campaign (if any) =="
KEY=$(curl -sS "$VULNSCAN_URL/api/v1/cnapp/detect/campaigns?limit=1" -H "X-API-Key: $VULNSCAN_API_KEY" \
  | python3 -c "import sys,json; d=json.load(sys.stdin); s=d.get('suggested') or []; print(s[0]['key'] if s else '')" 2>/dev/null || true)
if [[ -n "${KEY}" ]]; then
  curl -sS -X POST "$VULNSCAN_URL/api/v1/cnapp/detect/campaigns" "${HDR[@]}" \
    -d "{\"key\":\"$KEY\",\"assignee\":\"security-oncall\"}"
  echo
else
  echo "(no suggested campaigns yet — run findings scans first)"
fi

echo
echo "Open UI: $VULNSCAN_URL/detect"
echo "Done. Sell as VPC control-plane cues — not Wiz/Falcon SaaS parity."
