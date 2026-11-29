#!/usr/bin/env bash
# Passive ZAP scan against the local Juice Shop only. Never point this at a site you don't own.
set -euo pipefail
mkdir -p reports
docker run --rm --network host -v "$(pwd)/reports:/zap/wrk:rw" \
  zaproxy/zap-stable zap-baseline.py \
  -t http://localhost:3000 -r "zap-baseline-$(date +%Y-%m-%d).html" || true
echo "report saved in reports/"
