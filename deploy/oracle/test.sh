#!/usr/bin/env bash
# Builds and starts the whole stack with throwaway secrets, checks it from the
# outside through Caddy, and removes it again. Needs Docker and free ports 80
# and 443. CI runs it on ARM, like the Oracle server.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export COMPOSE_FILE="${COMPOSE_FILE:-$HERE/docker-compose.yml}" COMPOSE_PROJECT_NAME=txshield-test

# Caddy signs *.localhost itself, so no real certificate is needed.
export API_HOST=api.localhost APP_HOST=app.localhost
export POSTGRES_PASSWORD=test-only-password
export TXSHIELD_DASHBOARD_API_KEY=dash-test-only-0123456789abcdef TXSHIELD_CLIENT_API_KEY=client-test-only-0123456789abcdef
export TXSHIELD_API_KEYS="$TXSHIELD_DASHBOARD_API_KEY,$TXSHIELD_CLIENT_API_KEY"
export TXSHIELD_DASHBOARD_BASIC_AUTH=admin:test-only-password-0123
export TXSHIELD_RPC_URLS=1=https://ethereum-rpc.publicnode.com

finish() {
  code=$?
  [ "$code" = 0 ] || docker compose logs --tail 40 || true
  docker compose down -v --remove-orphans >/dev/null 2>&1 || true
  exit "$code"
}
trap finish EXIT

docker compose up -d --build

# -k: the certificate is Caddy's own. Everything else is as on the internet.
get() { curl -ksS --max-time 10 --resolve "$API_HOST:443:127.0.0.1" --resolve "$APP_HOST:443:127.0.0.1" "$@"; }
status() { get -o /dev/null -w '%{http_code}' "$@" || true; }
check() {
  if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected $2, got $3"; failed=1; fi
}

for _ in $(seq 1 60); do
  [ "$(status "https://$API_HOST/livez")" = 200 ] && [ "$(status "https://$APP_HOST/")" = 401 ] && break
  sleep 2
done

failed=0
check "the API answers over HTTPS" 200 "$(status "https://$API_HOST/livez")"
check "the API needs a key" 401 "$(status "https://$API_HOST/api/v1/info")"
check "the API takes the extension's key" 200 "$(status -H "Authorization: Bearer $TXSHIELD_CLIENT_API_KEY" "https://$API_HOST/api/v1/info")"
check "it uses the fast simulator" 1 "$(get -H "Authorization: Bearer $TXSHIELD_CLIENT_API_KEY" "https://$API_HOST/api/v1/info" | grep -c '"simulator":"rpc-simulate"')"
check "metrics are not public" 404 "$(status "https://$API_HOST/metrics")"
check "the dashboard needs the password" 401 "$(status "https://$APP_HOST/")"
check "the dashboard opens and reaches the API and the database" yes \
  "$(get -u "$TXSHIELD_DASHBOARD_BASIC_AUTH" "https://$APP_HOST/analyses" | grep -q "Nothing has been checked yet" && echo yes || echo no)"
[ "$failed" = 0 ]
