#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
docker compose up -d db
wp() { docker compose run --rm cli "$@"; }
wp core download --version="${ZEG_WP_VERSION:-7.1.5}" --force
wp config create --dbname=wordpress --dbuser=wordpress --dbpass=local-tests-only --dbhost=db --force
wp core install --url=https://zeg.test --title='ZEG isolated tests' --admin_user=zeg-admin --admin_password=local-test-password-only --admin_email=admin@example.test --skip-email
wp plugin activate zion-email-guard
wp eval 'echo "PHP ".PHP_VERSION.PHP_EOL; global $wpdb; echo "Database ".$wpdb->db_version().PHP_EOL;'
wp core version
wp eval-file wp-content/plugins/zion-email-guard/tests/Integration/wordpress.php --use-include
wp eval-file wp-content/plugins/zion-email-guard/tests/Integration/migrations.php --use-include
wp eval-file wp-content/plugins/zion-email-guard/tests/Integration/public-api.php --use-include
wp eval-file wp-content/plugins/zion-email-guard/tests/Integration/mail-audit.php --use-include
wp eval-file wp-content/plugins/zion-email-guard/tests/Integration/control-center.php --use-include
wp plugin install woocommerce --version="${ZEG_WC_VERSION:-11.3.1}" --activate
wp plugin get woocommerce --field=version
wp option update woocommerce_custom_orders_table_enabled "${ZEG_HPOS:-yes}"
wp eval-file wp-content/plugins/zion-email-guard/tests/Integration/woocommerce.php --use-include
wp eval-file wp-content/plugins/zion-email-guard/tests/Integration/checkout-payments.php --use-include
wp --require=/var/www/html/wp-content/plugins/zion-email-guard/tests/Integration/fixtures/payment-gateways.php eval-file wp-content/plugins/zion-email-guard/tests/Integration/checkout-payment-sandbox.php --use-include
wp --context=frontend eval-file wp-content/plugins/zion-email-guard/tests/Integration/blocks.php --use-include
wp --context=frontend eval-file wp-content/plugins/zion-email-guard/tests/Integration/journeys.php --use-include
# Leaves the isolated environment available for diagnosis. Remove only this project via docker compose down -v.
