#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
docker compose run --rm cli language core install ro_RO
docker compose run --rm cli eval-file wp-content/plugins/zion-email-guard/tests/Browser/fixtures/setup.php --use-include
docker compose run --rm cli config set ZEG_BROWSER_TESTS true --raw
docker compose --profile browser up -d web tls
