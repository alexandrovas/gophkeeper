#!/bin/sh
set -eu

# Отдельный проект Compose и свободный порт позволяют запускать тесты параллельно.
export COMPOSE_PROJECT_NAME="gk-test-$(openssl rand -hex 8)"
export POSTGRES_PORT=0 NGINX_PORT=0 SESSION_TTL=24h
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
tmp=$(mktemp -d)
export CERTS_DIR="$tmp/certs"
trap 'docker compose down -v --rmi local; rm -rf "$tmp"' EXIT
trap 'exit 1' INT TERM
mkdir "$CERTS_DIR"
export TEST_CERT="$CERTS_DIR/server.crt"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -days 1 -subj /CN=localhost -addext 'subjectAltName=IP:127.0.0.1' \
    -keyout "$CERTS_DIR/server.key" -out "$TEST_CERT"
docker compose up --build -d --wait nginx
address=$(docker compose port postgres 5432)
export TEST_DATABASE_URL="postgres://gophkeeper:$POSTGRES_PASSWORD@$address/gophkeeper?sslmode=disable"
TEST_ADDRESS=$(docker compose port nginx 8443)
export TEST_ADDRESS
for protocol in -tls1_2 -tls1_3; do
    openssl s_client "$protocol" -connect "$TEST_ADDRESS" -alpn h2 -CAfile "$TEST_CERT" \
        -verify_ip 127.0.0.1 -verify_return_error -brief </dev/null >/dev/null
done
if [ "${TEST_SYSTEM_KEYRING:-}" = 1 ]; then
    export TEST_CLIENT="$tmp/gophkeeper"
    go build -o "$TEST_CLIENT" ./cmd/client
else
    unset TEST_CLIENT
fi
go test -race -tags=integration -count=1 -timeout=2m -run '^TestIntegration' ./internal/repository ./integration
