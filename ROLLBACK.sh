#!/usr/bin/env bash
# Restore the pre-change (baseline) exploit driver from the preserved copy.
# Usage: ./ROLLBACK.sh [target]   (default target: poc/s3g.ps1)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
src="$here/poc/s3g.pre.ps1"
dst="${1:-$here/poc/s3g.ps1}"
test -f "$src"
cp -f "$src" "$dst"
sha256sum "$dst"
echo "ROLLBACK OK: $(basename "$dst") restored from s3g.pre.ps1"
