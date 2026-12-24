#!/usr/bin/env bash
# Prints the two blocks of settings to paste into Railway, with new secrets.
# Nothing is saved or sent anywhere: Railway keeps the values. See README.md.
set -euo pipefail

rand() { openssl rand -hex "$1"; }

cat <<BLOCK

===== 1. Paste into the service "api" =====

PORT=8080
TXSHIELD_RPC_URLS=1=https://ethereum-rpc.publicnode.com,11155111=https://ethereum-sepolia-rpc.publicnode.com
TXSHIELD_SIMULATOR=rpc-simulate
TXSHIELD_REPUTATION_FEEDS=scamsniffer=https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/address.json
TXSHIELD_DATABASE_URL=\${{Postgres.DATABASE_URL}}?pool_min_conns=1
TXSHIELD_DB_MIGRATE=true
TXSHIELD_RETENTION_DAYS=14
TXSHIELD_CLIENT_IP_HEADER=X-Real-IP
TXSHIELD_METRICS_PATH=off
TXSHIELD_DASHBOARD_API_KEY=dash-$(rand 20)
TXSHIELD_CLIENT_API_KEY=client-$(rand 20)
TXSHIELD_API_KEYS=\${{TXSHIELD_DASHBOARD_API_KEY}},\${{TXSHIELD_CLIENT_API_KEY}}
TXSHIELD_INSTALL_TOKENS=false
TXSHIELD_INSTALL_TOKEN_SECRET=$(rand 32)

===== 2. Paste into the service "dashboard" =====

RAILWAY_DOCKERFILE_PATH=frontend/Dockerfile
PORT=3000
HOSTNAME=0.0.0.0
TXSHIELD_API_URL=http://\${{api.RAILWAY_PRIVATE_DOMAIN}}:8080
TXSHIELD_API_KEY=\${{api.TXSHIELD_DASHBOARD_API_KEY}}
TXSHIELD_DASHBOARD_BASIC_AUTH=admin:$(rand 16)

BLOCK
