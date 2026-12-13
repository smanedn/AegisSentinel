#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
COMPOSE="docker compose -f docker-compose.lab.yml"

cleanup() {
  $COMPOSE down -v >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "[1/5] Starting multi-VLAN Docker lab..."
$COMPOSE up -d --build

echo "[2/5] Setting up per-VLAN network namespaces inside sensor..."
$COMPOSE exec -T sensor aegis seg setup

echo "[3/5] Running discovery scan + classification..."
$COMPOSE exec -T sensor aegis scan
$COMPOSE exec -T sensor aegis devices list

echo "[4/5] Verifying compliant VLAN segmentation (expect exit 0)..."
$COMPOSE exec -T sensor aegis seg check

echo "[5/5] Breaking IoT isolation rule on router and verifying violation detection..."
$COMPOSE exec -T router iptables -D FORWARD -s 172.30.30.0/24 -d 172.30.20.0/24 -j DROP
$COMPOSE exec -T router iptables -A FORWARD -s 172.30.30.0/24 -d 172.30.20.0/24 -j ACCEPT

set +e
$COMPOSE exec -T sensor aegis seg check
RC=$?
set -e

if [ "$RC" -eq 0 ]; then
  echo "ERROR: expected segmentation violation after opening IoT -> NAS!" >&2
  exit 1
fi

echo "SUCCESS: segmentation violation detected as expected."
