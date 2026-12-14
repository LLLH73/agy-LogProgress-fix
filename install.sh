#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PATCHER="$SCRIPT_DIR/agy_logprogress_fix.py"

ACTION="${1:-patch}"
shift || true

PYTHON_BIN="$(command -v python3 || command -v python || true)"
if [[ -z "$PYTHON_BIN" ]]; then
  echo "ERROR: python3 is required." >&2
  exit 1
fi

case "$ACTION" in
  patch|restore|status|inspect|verify)
    "$PYTHON_BIN" "$PATCHER" "$ACTION" "$@"
    ;;
  *)
    echo "Usage: $0 {patch|restore|status|verify} [binary_path] [--dry-run]" >&2
    exit 2
    ;;
esac

if [[ "$(uname -s)" == "Darwin" && "$ACTION" == "patch" ]]; then
  TARGET="${1:-/Applications/Antigravity.app/Contents/Resources/bin/language_server}"
  if [[ "$TARGET" != "--dry-run" && -f "$TARGET" ]] && command -v codesign >/dev/null 2>&1; then
    echo "Re-signing macOS binary with ad-hoc signature..."
    codesign -f -s - "$TARGET"
  fi
fi
