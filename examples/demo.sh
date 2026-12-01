#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="/tmp/blue-kql-hunt-demo"
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

.venv/bin/blue-kql-hunt init-sample --out-dir "$OUT_DIR/sample"
.venv/bin/blue-kql-hunt hunt \
  --logs "$OUT_DIR/sample/logs.json" \
  --md "$OUT_DIR/sample-hunt-report.md" \
  --json "$OUT_DIR/sample-hunt-report.json"

echo ""
echo "Demo outputs written to: $OUT_DIR"
