#!/usr/bin/env bash
set -euo pipefail

TARGET_URL="https://localhost:8443/"
EVE_FILE="/var/log/suricata/eve.json"
PYTHON_BIN="/home/za/skripsi/skipsi-venv/bin/python3"

PROFILE_DIR=$(mktemp -d)
trap 'rm -rf "$PROFILE_DIR"' EXIT

START_EPOCH=$(date -u +%s)
START_ISO=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
echo "[*] Smoke test Chrome -> $TARGET_URL (start_utc=$START_ISO, epoch=$START_EPOCH)"

timeout 8 google-chrome \
  --headless=new \
  --user-data-dir="$PROFILE_DIR" \
  --ignore-certificate-errors \
  --no-first-run \
  "$TARGET_URL" > /dev/null 2>&1 || true

END_EPOCH=$(date -u +%s)
sleep 3

WIN_START=$((START_EPOCH - 3))
WIN_END=$((END_EPOCH + 8))
echo "[*] Mencari event_type=tls (dest_port=8443) pada epoch [$WIN_START .. $WIN_END]..."

sudo "$PYTHON_BIN" - "$EVE_FILE" "$WIN_START" "$WIN_END" << 'PY'
import json, sys
from datetime import datetime

eve_path, start_s, end_s = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
rows = []

with open(eve_path, encoding="utf-8") as f:
    for line in f:
        try:
            d = json.loads(line)
        except Exception:
            continue
        if d.get("event_type") != "tls" or d.get("dest_port") != 8443:
            continue
        ts_raw = d.get("timestamp", "")
        try:
            ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00")).timestamp()
        except ValueError:
            continue
        if start_s <= ts <= end_s:
            tls = d.get("tls", {})
            ja3_obj = tls.get("ja3")
            ja3_hash = ja3_obj.get("hash") if isinstance(ja3_obj, dict) else ja3_obj
            rows.append((
                ts_raw,
                f"{d.get('src_port')}->{d.get('dest_port')}",
                ja3_hash,
                tls.get("ja4"),
                tls.get("version"),
                ",".join(tls.get("client_alpns") or []),
            ))

print(f"Total entri TLS: {len(rows)}")
print(f"{'TIMESTAMP':<32} {'PORT':<14} {'JA3':<34} {'JA4'}")
print("-" * 120)
for ts_raw, ports, ja3_hash, ja4, ver, alpn in rows:
    print(f"{ts_raw:<32} {ports:<14} {str(ja3_hash):<34} {ja4}  ({ver}, alpn={alpn})")
PY
