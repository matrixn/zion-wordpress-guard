#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
docker compose run --rm -e ZEG_TEST_OPERATION="$1" -e ZEG_TEST_FLOW="${2:-}" cli eval-file wp-content/plugins/zion-email-guard/tests/Browser/fixtures/control.php --use-include
