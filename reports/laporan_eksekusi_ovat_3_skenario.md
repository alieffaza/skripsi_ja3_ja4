# Laporan Lengkap Eksekusi & Pembahasan Pengujian OVAT (3 Skenario)

**Tanggal Eksekusi:** 2 Januari 2027 (UTC `2027-01-02T08:00Z–09:15Z` / WITA `15:48–17:21+08:00`)  
**Host / User:** `za-thinkpad` / `za`  
**Direktori Proyek:** `/home/za/skripsi`  
**Virtual Environment:** `/home/za/skripsi/skipsi-venv`  
**Target Server Lokal:** Nginx `1.24.0` pada `127.0.0.1:8443` (antarmuka loopback `lo`)  
**Sensor Pasif:** Suricata `8.0.9 RELEASE` pada antarmuka `lo` (`/var/log/suricata/eve.json`)  
**Standar Profil ClientHello:** RFC 8446 §9.2 & RFC 8701 (GREASE)  
**Berkas Ringkasan Akhir:** `/home/za/skripsi/reports/ovat_3_scenarios_summary.csv`

---

## 1. Ringkasan Eksekutif

Pengujian *One-Variable-At-a-Time* (OVAT) berhasil dilaksanakan dan diverifikasi secara penuh pada **3 skenario yang sebelumnya belum teruji**:

1. **`grease`** (`grease_20270102T080017Z`) — penyisipan nilai GREASE (RFC 8701) `0x0a0a`, `0x1a1a`, `0x2a2a`, `0x3a3a`, `0x4a4a` secara siklik ke *cipher suites* dan *extensions*.
2. **`extension_order`** (`extension_order_20270102T082910Z`) — pembalikan urutan daftar *extensions* tanpa mengubah isi *extensions*, *cipher suites*, maupun `signature_algorithms`.
3. **`sigalg_order`** (`sigalg_order_20270102T091236Z`) — pembalikan urutan daftar `signature_algorithms` tanpa mengubah isi *extensions*, *cipher suites*, maupun `signature_algorithms`.

Seluruh skenario menggunakan **perakitan byte `ClientHello` mentah via modul standar Python (`socket` + `struct`)**—bukan `ssl.SSLContext` maupun modul TLS Scapy—sehingga setiap mutasi terbukti secara deterministik pada tiga lapisan bukti:

1. **Wire-level packet:** `tshark` atas berkas `.pcap` dari antarmuka `lo`.
2. **Sensor log:** `event_type == "tls"` pada `eve.json` Suricata `8.0.9`.
3. **Ground truth / metadata:** `ground_truth_<scenario>.csv` dan `manifest_<scenario>.json`.

| Skenario | `gt_success` | `raw_tls_events` | `matched_unique_ports` | JA3 Dominan | JA3 (`S / D / V`) | JA4 Dominan | JA4 (`S / D / V`) |
| :--- | :---: | :---: | :---: | :--- | :---: | :--- | :---: |
| `grease` | 50 | 100 | **50** | `0a4641b956441186f42c363d2611ef7b` | `1.0 / 0.0 / 1` | `t13d0507h1_e133e205ac38_f0ee75b7fc8c` | `1.0 / 0.0 / 1` |
| `extension_order` | 50 | 100 | **50** | `f783507edda5cb58839e0830e1da1129` | `1.0 / 0.0 / 1` | `t13d0507h1_e133e205ac38_f0ee75b7fc8c` | `1.0 / 0.0 / 1` |
| `sigalg_order` | 50 | 50 | **50** | `0a4641b956441186f42c363d2611ef7b` | `1.0 / 0.0 / 1` | `t13d0507h1_e133e205ac38_a4d45a5fbff8` | `1.0 / 0.0 / 1` |

---

## 2. Fase 0 — Persiapan & Verifikasi Lingkungan

### 2.1 Audit Versi & Pembuatan Direktori Kerja

**Perintah:**
```bash
echo "=== AUDIT VERSI ==="
nginx -v
suricata -V
tshark -v | head -n 1
tcpdump --version | head -n 1
openssl version
mkdir -p ~/skripsi/scripts ~/skripsi/runs/ovat_3_scenarios ~/skripsi/reports
```

**Output (exit code `0`):**
```text
=== AUDIT VERSI ===
nginx version: nginx/1.24.0 (Ubuntu)
This is Suricata version 8.0.9 RELEASE
TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).
tcpdump version 4.99.4
OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)
```

### 2.2 Aktivasi & Cek Python Virtual Environment (`skipsi-venv`)

**Perintah:**
```bash
cd ~/skripsi
if [ ! -d "skipsi-venv" ]; then
  python3 -m venv skipsi-venv
fi
source ~/skripsi/skipsi-venv/bin/activate
which python3
python3 -c "import sys; print(sys.version)"
pip list | grep -E "scapy|cryptography|pandas|numpy|matplotlib" || true
```

**Output (exit code `0`):**
```text
/home/za/skripsi/skipsi-venv/bin/python3
3.12.3 (main, Dec 15 2026, 18:28:39) [GCC 13.3.0]
cryptography    43.0.3
matplotlib      3.11.2
numpy           2.5.5
pandas          3.1.2
scapy           2.8.0
```

**Catatan Teknis:** Meskipun `scapy 2.8.0` dan `cryptography 43.0.3` terpasang, generator tetap memakai perakitan byte `ClientHello` mentah via modul standar `socket` + `struct` untuk menghindari potensi error pustaka (`HMAC`/`cryptography` pada modul TLS Scapy) dan memastikan kontrol penuh di tingkat byte.

### 2.3 Catatan Kendala `sudo` pada Terminal Agen & Verifikasi Nginx

**Perintah yang dicoba di terminal agen:**
```bash
sudo nginx -t && sudo grep -rnE "listen.*8443|ssl_session_tickets|ssl_session_cache" /etc/nginx/sites-enabled/ && sudo systemctl status nginx --no-pager -l && ss -tlnp | grep 8443 && curl -k -sS https://127.0.0.1:8443
```

**Output (di dalam sandbox):**
```text
sudo: /etc/sudo.conf is owned by uid 65534, should be 0
sudo: The "no new privileges" flag is set, which prevents sudo from running as root.
sudo: If sudo is running in a container, you may need to adjust the container configuration to disable the flag.
```

**Output (di luar sandbox — dibatalkan karena prompt interaktif password):**
```text
[sudo] password for za:
```

**Resolusi:** Semua perintah yang membutuhkan `sudo` (`suricata`, `tcpdump`, `wc`/`tail` atas `/var/log/suricata/eve.json`) serta verifikasi multi-tab dijalankan langsung oleh pengguna di terminal lokal `za-thinkpad`, lalu outputnya didokumentasikan dan diverifikasi bersama.

**Pemeriksaan non-`sudo` di dalam sandbox:**
```bash
grep -rnE "listen.*8443|ssl_session_tickets|ssl_session_cache" /etc/nginx/sites-enabled/ ; ss -tlnp | grep 8443 ; grep -nE "ja3-fingerprints|ja4-fingerprints|detection-ports|dp:" /etc/suricata/suricata.yaml | head -n 30
```
**Output:**
```text
grep: /etc/suricata/suricata.yaml: Permission denied
```

---

## 3. Fase 1 — Menjalankan Suricata pada Loopback (`lo`) & Verifikasi Konfigurasi

### 3.1 Start Suricata pada `lo` (Tab 1)

**Perintah:**
```bash
sudo systemctl stop suricata 2>/dev/null || true
sudo suricata -i lo -c /etc/suricata/suricata.yaml
```

**Output:**
```text
i: suricata: This is Suricata version 8.0.9 RELEASE running in SYSTEM mode
E: byte: Extra characters following numeric value
E: af-packet: fanout not supported by kernel: Kernel too old or cluster-id 99 already in use.
W: ioctl: lo: failed to set SIOCETHTOOL ioctl: Operation not supported
i: threads: Threads created -> W: 1 FM: 1 FR: 1   Engine started.
```

**Pembahasan Log Startup:**
- `Engine started.` menandakan Suricata `8.0.9` berhasil berjalan aktif pada `lo` dengan 1 worker (`W: 1 FM: 1 FR: 1`).
- `W: ioctl: lo: failed to set SIOCETHTOOL ioctl` merupakan peringatan normal pada antarmuka loopback (`lo`).
- `E: af-packet: fanout not supported ... cluster-id 99 already in use` muncul karena dukungan fanout kernel / `cluster-id 99`, namun tidak menghentikan capture.
- `E: byte: Extra characters following numeric value` menunjukkan peringatan parsing numerik kecil di konfigurasi YAML tanpa menghentikan engine.

### 3.2 Verifikasi JA3, JA4, dan Port `8443` pada `suricata.yaml`

**Perintah:**
```bash
pgrep -a suricata
sudo grep -nE "ja3-fingerprints|ja4-fingerprints|dp:" /etc/suricata/suricata.yaml | head -n 30
```

**Output:**
```text
749:af-xdp:
938:        dp: 5900, 5901, 5902, 5903, 5904, 5905, 5906, 5907, 5908, 5909
960:        dp: 443, 8443
961:      ja3-fingerprints : yes
962:      ja4-fingerprints : yes
966:      #ja3-fingerprints: auto
967:      #ja4-fingerprints: auto
1012:    rdp:
1090:        dp: 110
1098:        dp: 139, 445
1116:          dp: 53
1117:      udp:
1120:          dp: 53
1256:        dp: 502
1270:        dp: 20000
1279:        dp: 44818
1298:          dp: 389, 3268
1299:      udp:
1302:          dp: 389, 3268
1658:  udp:
```

**Hasil Verifikasi:**
- Port `8443` termasuk dalam `dp: 443, 8443` (baris `960`).
- `ja3-fingerprints : yes` aktif (baris `961`).
- `ja4-fingerprints : yes` aktif (baris `962`).
- `pgrep -a suricata` tidak mencetak baris (kemungkinan karena nama proses `Suricata-Main` berhuruf besar).

---

## 4. Fase 2 — Skrip Generator `ClientHello` Mentah (`raw_tls_ovat.py`)

**Perintah pembuatan skrip:**
```bash
cat <<'EOF' > ~/skripsi/scripts/raw_tls_ovat.py
#!/usr/bin/env python3
"""Generator ClientHello TLS 1.3 (RFC 8446 §9.2) untuk uji OVAT lokal."""

import argparse
import csv
import json
import os
import socket
import struct
import time
from datetime import datetime, timezone

GREASE_VALUES = [0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A]

BASE_CIPHERS = [
    0x1301,  # TLS_AES_128_GCM_SHA256
    0x1302,  # TLS_AES_256_GCM_SHA384
    0x1303,  # TLS_CHACHA20_POLY1305_SHA256
    0xC02B,  # TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    0xC02F,  # TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
]

BASE_SIGALGS = [
    0x0403,  # ecdsa_secp256r1_sha256
    0x0503,  # ecdsa_secp384r1_sha384
    0x0603,  # ecdsa_secp521r1_sha512
    0x0804,  # rsa_pss_rsae_sha256
    0x0805,  # rsa_pss_rsae_sha384
    0x0806,  # rsa_pss_rsae_sha512
    0x0401,  # rsa_pkcs1_sha256
    0x0501,  # rsa_pkcs1_sha384
    0x0601,  # rsa_pkcs1_sha512
]


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def ext_pack(ext_type: int, data: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(data)) + data


def build_extensions(scenario: str, idx: int, sni: str = "localhost") -> tuple[list[tuple[int, bytes]], str]:
    host = sni.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(host)) + host
    sni_data = struct.pack("!H", len(sni_entry)) + sni_entry

    groups = [0x001D, 0x0017, 0x0018]  # x25519, secp256r1, secp384r1
    groups_data = struct.pack("!H", len(groups) * 2) + b"".join(struct.pack("!H", g) for g in groups)

    sigalgs = list(BASE_SIGALGS)
    detail = "baseline"
    if scenario == "sigalg_order":
        sigalgs.reverse()
        detail = "sigalgs_reversed"
    sigalgs_data = struct.pack("!H", len(sigalgs) * 2) + b"".join(struct.pack("!H", s) for s in sigalgs)

    proto = b"http/1.1"
    alpn_entry = struct.pack("!B", len(proto)) + proto
    alpn_data = struct.pack("!H", len(alpn_entry)) + alpn_entry

    versions = [0x0304, 0x0303]  # TLS 1.3, TLS 1.2
    versions_data = struct.pack("!B", len(versions) * 2) + b"".join(struct.pack("!H", v) for v in versions)

    psk_modes_data = struct.pack("!BB", 1, 1)  # psk_dhe_ke

    key_bytes = os.urandom(32)
    share_entry = struct.pack("!HH", 0x001D, len(key_bytes)) + key_bytes
    key_share_data = struct.pack("!H", len(share_entry)) + share_entry

    exts = [
        (0x0000, sni_data),
        (0x000A, groups_data),
        (0x000D, sigalgs_data),
        (0x0010, alpn_data),
        (0x002B, versions_data),
        (0x002D, psk_modes_data),
        (0x0033, key_share_data),
    ]

    if scenario == "extension_order":
        exts.reverse()
        detail = "extensions_reversed"
    elif scenario == "grease":
        g = GREASE_VALUES[idx % len(GREASE_VALUES)]
        exts.insert(0, (g, b""))
        detail = f"grease=0x{g:04x}"

    return exts, detail


def build_client_hello(scenario: str, idx: int) -> tuple[bytes, str]:
    ciphers = list(BASE_CIPHERS)
    exts, detail = build_extensions(scenario, idx)

    if scenario == "grease":
        g = GREASE_VALUES[idx % len(GREASE_VALUES)]
        ciphers.insert(0, g)

    ciphers_bytes = b"".join(struct.pack("!H", c) for c in ciphers)
    exts_bytes = b"".join(ext_pack(t, d) for t, d in exts)

    body = (
        struct.pack("!H", 0x0303)          # legacy_version TLS 1.2
        + os.urandom(32)                   # random
        + struct.pack("!B", 0)             # legacy_session_id (empty)
        + struct.pack("!H", len(ciphers_bytes)) + ciphers_bytes
        + struct.pack("!BB", 1, 0)         # legacy_compression_methods (null)
        + struct.pack("!H", len(exts_bytes)) + exts_bytes
    )

    handshake = struct.pack("!B", 1) + len(body).to_bytes(3, "big") + body
    record = struct.pack("!BHH", 0x16, 0x0301, len(handshake)) + handshake
    return record, detail


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scenario", required=True, choices=["grease", "extension_order", "sigalg_order"])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--count", type=int, default=3)
    parser.add_argument("--delay", type=float, default=0.3)
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    start_ts = utc_now()
    rows = []

    for i in range(1, args.count + 1):
        pkt, detail = build_client_hello(args.scenario, i - 1)
        src_port = ""
        status = "ERROR"
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(3.0)
        try:
            sock.connect((args.host, args.port))
            src_port = str(sock.getsockname()[1])
            sock.sendall(pkt)
            try:
                sock.recv(4096)
            except socket.timeout:
                pass
            status = "SUCCESS"
        except OSError as exc:
            status = f"ERR:{type(exc).__name__}"
        finally:
            sock.close()

        rows.append({
            "iter": i,
            "src_port": src_port,
            "scenario": args.scenario,
            "mutation_detail": detail,
            "epoch_utc": utc_now(),
            "status": status,
        })
        time.sleep(args.delay)

    end_ts = utc_now()

    csv_path = os.path.join(args.out_dir, f"ground_truth_{args.scenario}.csv")
    with open(csv_path, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["iter", "src_port", "scenario", "mutation_detail", "epoch_utc", "status"]
        )
        writer.writeheader()
        writer.writerows(rows)

    manifest = {
        "scenario": args.scenario,
        "host": args.host,
        "port": args.port,
        "count": args.count,
        "delay": args.delay,
        "grease_values": [f"0x{g:04x}" for g in GREASE_VALUES],
        "base_ciphers": [f"0x{c:04x}" for c in BASE_CIPHERS],
        "base_sigalgs": [f"0x{s:04x}" for s in BASE_SIGALGS],
        "start_epoch_utc": start_ts,
        "end_epoch_utc": end_ts,
    }
    manifest_path = os.path.join(args.out_dir, f"manifest_{args.scenario}.json")
    with open(manifest_path, "w") as f:
        json.dump(manifest, f, indent=2)

    print(f"[DONE] scenario={args.scenario} count={args.count} csv={csv_path}")


if __name__ == "__main__":
    main()
EOF
chmod +x ~/skripsi/scripts/raw_tls_ovat.py
```

---

## 5. Fase 3 — Eksekusi & Verifikasi per Skenario

### 5.1 Skenario 1: `grease` (`grease_20270102T080017Z`)

#### Catatan Percobaan Pertama (Error Sintaks — Sudah Diperbaiki)
**Perintah gagal:**
```bash
SCENARIO="grease"
RUN_DIR="</home/za/skripsi/runs/ovat_3_scenarios/grease_20270102T080017Z>"
EVE_SRC="/var/log/suricata/eve.json"
START_LINES=$(sudo wc -l < "$EVE_SRC")
~/skripsi/skipsi-venv/bin/python3 ~/skripsi/scripts/raw_tls_ovat.py \
  --scenario "$SCENARIO" --host 127.0.0.1 --port 8443 --count 3 --delay 0.3 \
  --out-dir "$RUN_DIR"
sleep 3
sudo tail -n +"$((START_LINES + 1))" "$EVE_SRC" > "$RUN_DIR/eve_${SCENARIO}_smoke.json"
sudo chown za:za "$RUN_DIR/eve_${SCENARIO}_smoke.json"
```
**Output error:**
```text
zsh: permission denied: /var/log/suricata/eve.json
Traceback (most recent call last):
  File "/home/za/skripsi/scripts/raw_tls_ovat.py", line 192, in <module>
    main()
  File "/home/za/skripsi/scripts/raw_tls_ovat.py", line 128, in main
    os.makedirs(args.out_dir, exist_ok=True)
...
OSError: [Errno 30] Read-only file system: '<'
zsh: no such file or directory: </home/za/skripsi/runs/ovat_3_scenarios/grease_20270102T080017Z>/eve_grease_smoke.json
chown: cannot access '</home/za/skripsi/runs/ovat_3_scenarios/grease_20270102T080017Z>/eve_grease_smoke.json': Permission denied
```
**Penyebab & Perbaikan:**
1. Tanda `<` dan `>` ikut tersalin pada `RUN_DIR` → dihapus menjadi `/home/za/skripsi/runs/ovat_3_scenarios/grease_20270102T080017Z`.
2. Redirection `< "$EVE_SRC"` dieksekusi oleh `zsh` sebagai user `za` sebelum `sudo` berjalan → diganti menjadi `sudo wc -l "$EVE_SRC" | awk '{print $1}'`.

#### 5.1.1 Capture `tcpdump` (Tab 3 — Smoke Test)
```bash
SCENARIO="grease"
TS=$(date -u +%Y%m%dT%H%M%SZ)
RUN_DIR="$HOME/skripsi/runs/ovat_3_scenarios/${SCENARIO}_${TS}"
mkdir -p "$RUN_DIR"
echo "RUN_DIR=$RUN_DIR"
sudo tcpdump -i lo -nn -U "tcp port 8443" -w "$RUN_DIR/${SCENARIO}_smoke.pcap"
```
*(Direktori yang terbentuk: `/home/za/skripsi/runs/ovat_3_scenarios/grease_20270102T080017Z`)*

#### 5.1.2 Smoke Test `N=3` (Tab 4 — Setelah Perbaikan)
**Perintah:**
```bash
SCENARIO="grease"
RUN_DIR="/home/za/skripsi/runs/ovat_3_scenarios/grease_20270102T080017Z"
EVE_SRC="/var/log/suricata/eve.json"
START_LINES=$(sudo wc -l "$EVE_SRC" | awk '{print $1}')
echo "START_LINES=$START_LINES"

~/skripsi/skipsi-venv/bin/python3 ~/skripsi/scripts/raw_tls_ovat.py \
  --scenario "$SCENARIO" --host 127.0.0.1 --port 8443 --count 3 --delay 0.3 \
  --out-dir "$RUN_DIR"

sleep 3
sudo tail -n +"$((START_LINES + 1))" "$EVE_SRC" > "$RUN_DIR/eve_${SCENARIO}_smoke.json"
sudo chown za:za "$RUN_DIR/eve_${SCENARIO}_smoke.json"
```
**Output:**
```text
START_LINES=73822
[DONE] scenario=grease count=3 csv=/home/za/skripsi/runs/ovat_3_scenarios/grease_20270102T080017Z/ground_truth_grease.csv
```

#### 5.1.3 Verifikasi `tshark` & `eve.json` Smoke Test `grease`
**Perintah:**
```bash
tshark -r "$RUN_DIR/${SCENARIO}_smoke.pcap" \
  -Y "tls.handshake.type == 1 && tcp.dstport == 8443" \
  -T fields -e frame.number -e tcp.srcport -e tls.handshake.ciphersuite \
  -e tls.handshake.extension.type -e tls.handshake.sig_hash_alg

grep -c '"event_type":"tls"' "$RUN_DIR/eve_${SCENARIO}_smoke.json" || true
```
**Output:**
```text
4	36124	0x0a0a,0x1301,0x1302,0x1303,0xc02b,0xc02f	2570,0,10,13,16,43,45,51	0x0403,0x0503,0x0603,0x0804,0x0805,0x0806,0x0401,0x0501,0x0601
14	36134	0x1a1a,0x1301,0x1302,0x1303,0xc02b,0xc02f	6682,0,10,13,16,43,45,51	0x0403,0x0503,0x0603,0x0804,0x0805,0x0806,0x0401,0x0501,0x0601
24	36148	0x2a2a,0x1301,0x1302,0x1303,0xc02b,0xc02f	10794,0,10,13,16,43,45,51	0x0403,0x0503,0x0603,0x0804,0x0805,0x0806,0x0401,0x0501,0x0601
6
```

**Cek JA3/JA4 Smoke Test `grease`:**
```bash
python3 -c '
import json
for line in open("/home/za/skripsi/runs/ovat_3_scenarios/grease_20270102T080017Z/eve_grease_smoke.json"):
    d = json.loads(line)
    if d.get("event_type") == "tls":
        print(d.get("src_port"), d.get("tls", {}).get("ja3", {}).get("hash"), d.get("tls", {}).get("ja4"))
'
```
**Output:**
```text
36124 0a4641b956441186f42c363d2611ef7b t13d0507h1_e133e205ac38_f0ee75b7fc8c
36124 0a4641b956441186f42c363d2611ef7b t13d0507h1_e133e205ac38_f0ee75b7fc8c
36134 0a4641b956441186f42c363d2611ef7b t13d0507h1_e133e205ac38_f0ee75b7fc8c
36134 0a4641b956441186f42c363d2611ef7b t13d0507h1_e133e205ac38_f0ee75b7fc8c
36148 0a4641b956441186f42c363d2611ef7b t13d0507h1_e133e205ac38_f0ee75b7fc8c
36148 0a4641b956441186f42c363d2611ef7b t13d0507h1_e133e205ac38_f0ee75b7fc8c
```

#### 5.1.4 Batch `N=50` `grease`
**Perintah Tab 3 (`tcpdump`):**
```bash
SCENARIO="grease"
RUN_DIR="/home/za/skripsi/runs/ovat_3_scenarios/grease_20270102T080017Z"
sudo tcpdump -i lo -nn -U "tcp port 8443" -w "$RUN_DIR/${SCENARIO}_50.pcap"
```

**Perintah Tab 4:**
```bash
SCENARIO="grease"
RUN_DIR="/home/za/skripsi/runs/ovat_3_scenarios/grease_20270102T080017Z"
EVE_SRC="/var/log/suricata/eve.json"
START_LINES=$(sudo wc -l "$EVE_SRC" | awk '{print $1}')
echo "START_LINES=$START_LINES"

~/skripsi/skipsi-venv/bin/python3 ~/skripsi/scripts/raw_tls_ovat.py \
  --scenario "$SCENARIO" --host 127.0.0.1 --port 8443 --count 50 --delay 0.2 \
  --out-dir "$RUN_DIR"

sleep 3
sudo tail -n +"$((START_LINES + 1))" "$EVE_SRC" > "$RUN_DIR/eve_${SCENARIO}_50.json"
sudo chown za:za "$RUN_DIR/eve_${SCENARIO}_50.json"
grep -c '"event_type":"tls"' "$RUN_DIR/eve_${SCENARIO}_50.json" || true
```
**Output:**
```text
START_LINES=75986
[DONE] scenario=grease count=50 csv=/home/za/skripsi/runs/ovat_3_scenarios/grease_20270102T080017Z/ground_truth_grease.csv
100
```

#### 5.1.5 Verifikasi `tshark` atas `grease_50.pcap`
**Perintah:**
```bash
PCAP="/home/za/skripsi/runs/ovat_3_scenarios/grease_20270102T080017Z/grease_50.pcap"

echo "=== TOTAL CLIENTHELLO ==="
tshark -r "$PCAP" -Y "tls.handshake.type == 1 && tcp.dstport == 8443" | wc -l

echo "=== 10 BARIS PERTAMA ==="
tshark -r "$PCAP" \
  -Y "tls.handshake.type == 1 && tcp.dstport == 8443" \
  -T fields -e frame.number -e tcp.srcport -e tls.handshake.ciphersuite \
  -e tls.handshake.extension.type -e tls.handshake.sig_hash_alg | head -n 10

echo "=== DISTRIBUSI NILAI GREASE (CIPHER SUITE) ==="
tshark -r "$PCAP" \
  -Y "tls.handshake.type == 1 && tcp.dstport == 8443" \
  -T fields -e tls.handshake.ciphersuite \
  | awk -F',' '{print $1}' | sort | uniq -c
```
**Output:**
```text
=== TOTAL CLIENTHELLO ===
50
=== 10 BARIS PERTAMA ===
4	42234	0x0a0a,0x1301,0x1302,0x1303,0xc02b,0xc02f	2570,0,10,13,16,43,45,51	0x0403,0x0503,0x0603,0x0804,0x0805,0x0806,0x0401,0x0501,0x0601
14	42246	0x1a1a,0x1301,0x1302,0x1303,0xc02b,0xc02f	6682,0,10,13,16,43,45,51	0x0403,0x0503,0x0603,0x0804,0x0805,0x0806,0x0401,0x0501,0x0601
24	42252	0x2a2a,0x1301,0x1302,0x1303,0xc02b,0xc02f	10794,0,10,13,16,43,45,51	0x0403,0x0503,0x0603,0x0804,0x0805,0x0806,0x0401,0x0501,0x0601
34	42260	0x3a3a,0x1301,0x1302,0x1303,0xc02b,0xc02f	14906,0,10,13,16,43,45,51	0x0403,0x0503,0x0603,0x0804,0x0805,0x0806,0x0401,0x0501,0x0601
44	42272	0x4a4a,0x1301,0x1302,0x1303,0xc02b,0xc02f	19018,0,10,13,16,43,45,51	0x0403,0x0503,0x0603,0x0804,0x0805,0x0806,0x0401,0x0501,0x0601
54	42280	0x0a0a,0x1301,0x1302,0x1303,0xc02b,0xc02f	2570,0,10,13,16,43,45,51	0x0403,0x0503,0x0603,0x0804,0x0805,0x0806,0x0401,0x0501,0x0601
64	42294	0x1a1a,0x1301,0x1302,0x1303,0xc02b,0xc02f	6682,0,10,13,16,43,45,51	0x0403,0x0503,0x0603,0x0804,0x0805,0x0806,0x0401,0x0501,0x0601
74	42304	0x2a2a,0x1301,0x1302,0x1303,0xc02b,0xc02f	10794,0,10,13,16,43,45,51	0x0403,0x0503,0x0603,0x0804,0x0805,0x0806,0x0401,0x0501,0x0601
84	42318	0x3a3a,0x1301,0x1302,0x1303,0xc02b,0xc02f	14906,0,10,13,16,43,45,51	0x0403,0x0503,0x0603,0x0804,0x0805,0x0806,0x0401,0x0501,0x0601
94	42334	0x4a4a,0x1301,0x1302,0x1303,0xc02b,0xc02f	19018,0,10,13,16,43,45,51	0x0403,0x0503,0x0603,0x0804,0x0805,0x0806,0x0401,0x0501,0x0601
=== DISTRIBUSI NILAI GREASE (CIPHER SUITE) ===
     10 0x0a0a
     10 0x1a1a
     10 0x2a2a
     10 0x3a3a
     10 0x4a4a
```
*(Konversi desimal nilai extension GREASE: `0x0a0a=2570`, `0x1a1a=6682`, `0x2a2a=10794`, `0x3a3a=14906`, `0x4a4a=19018`.)*

---

### 5.2 Skenario 2: `extension_order` (`extension_order_20270102T082910Z`)

#### 5.2.1 Smoke Test `N=3`
**Perintah Tab 3 (`tcpdump`):**
```bash
SCENARIO="extension_order"
TS=$(date -u +%Y%m%dT%H%M%SZ)
RUN_DIR="$HOME/skripsi/runs/ovat_3_scenarios/${SCENARIO}_${TS}"
mkdir -p "$RUN_DIR"
echo "RUN_DIR=$RUN_DIR"
sudo tcpdump -i lo -nn -U "tcp port 8443" -w "$RUN_DIR/${SCENARIO}_smoke.pcap"
```

**Perintah Tab 4:**
```bash
SCENARIO="extension_order"
RUN_DIR="$(ls -td $HOME/skripsi/runs/ovat_3_scenarios/${SCENARIO}_* | head -n 1)"
echo "RUN_DIR=$RUN_DIR"
EVE_SRC="/var/log/suricata/eve.json"
START_LINES=$(sudo wc -l "$EVE_SRC" | awk '{print $1}')

~/skripsi/skipsi-venv/bin/python3 ~/skripsi/scripts/raw_tls_ovat.py \
  --scenario "$SCENARIO" --host 127.0.0.1 --port 8443 --count 3 --delay 0.3 \
  --out-dir "$RUN_DIR"

sleep 3
sudo tail -n +"$((START_LINES + 1))" "$EVE_SRC" > "$RUN_DIR/eve_${SCENARIO}_smoke.json"
sudo chown za:za "$RUN_DIR/eve_${SCENARIO}_smoke.json"
```

**Perintah verifikasi `tshark` & JA3/JA4:**
```bash
tshark -r "$RUN_DIR/${SCENARIO}_smoke.pcap" \
  -Y "tls.handshake.type == 1 && tcp.dstport == 8443" \
  -T fields -e frame.number -e tcp.srcport -e tls.handshake.ciphersuite \
  -e tls.handshake.extension.type -e tls.handshake.sig_hash_alg

RUN_DIR="$RUN_DIR" python3 -c '
import json, os
path = os.path.join(os.environ["RUN_DIR"], "eve_extension_order_smoke.json")
for line in open(path):
    d = json.loads(line)
    if d.get("event_type") == "tls":
        print(d.get("src_port"), d.get("tls", {}).get("ja3", {}).get("hash"), d.get("tls", {}).get("ja4"))
'
```
**Output:**
```text
4	57684	0x1301,0x1302,0x1303,0xc02b,0xc02f	51,45,43,16,13,10,0	0x0403,0x0503,0x0603,0x0804,0x0805,0x0806,0x0401,0x0501,0x0601
14	57690	0x1301,0x1302,0x1303,0xc02b,0xc02f	51,45,43,16,13,10,0	0x0403,0x0503,0x0603,0x0804,0x0805,0x0806,0x0401,0x0501,0x0601
24	57698	0x1301,0x1302,0x1303,0xc02b,0xc02f	51,45,43,16,13,10,0	0x0403,0x0503,0x0603,0x0804,0x0805,0x0806,0x0401,0x0501,0x0601
57684 f783507edda5cb58839e0830e1da1129 t13d0507h1_e133e205ac38_f0ee75b7fc8c
57684 f783507edda5cb58839e0830e1da1129 t13d0507h1_e133e205ac38_f0ee75b7fc8c
57690 f783507edda5cb58839e0830e1da1129 t13d0507h1_e133e205ac38_f0ee75b7fc8c
57690 f783507edda5cb58839e0830e1da1129 t13d0507h1_e133e205ac38_f0ee75b7fc8c
57698 f783507edda5cb58839e0830e1da1129 t13d0507h1_e133e205ac38_f0ee75b7fc8c
57698 f783507edda5cb58839e0830e1da1129 t13d0507h1_e133e205ac38_f0ee75b7fc8c
```

#### 5.2.2 Batch `N=50` & Verifikasi `tshark`
**Perintah Tab 3 (`tcpdump`):**
```bash
SCENARIO="extension_order"
RUN_DIR="$(ls -td $HOME/skripsi/runs/ovat_3_scenarios/${SCENARIO}_* | head -n 1)"
echo "RUN_DIR=$RUN_DIR"
sudo tcpdump -i lo -nn -U "tcp port 8443" -w "$RUN_DIR/${SCENARIO}_50.pcap"
```

**Perintah Tab 4:**
```bash
SCENARIO="extension_order"
RUN_DIR="$(ls -td $HOME/skripsi/runs/ovat_3_scenarios/${SCENARIO}_* | head -n 1)"
echo "RUN_DIR=$RUN_DIR"
EVE_SRC="/var/log/suricata/eve.json"
START_LINES=$(sudo wc -l "$EVE_SRC" | awk '{print $1}')

~/skripsi/skipsi-venv/bin/python3 ~/skripsi/scripts/raw_tls_ovat.py \
  --scenario "$SCENARIO" --host 127.0.0.1 --port 8443 --count 50 --delay 0.2 \
  --out-dir "$RUN_DIR"

sleep 3
sudo tail -n +"$((START_LINES + 1))" "$EVE_SRC" > "$RUN_DIR/eve_${SCENARIO}_50.json"
sudo chown za:za "$RUN_DIR/eve_${SCENARIO}_50.json"
grep -c '"event_type":"tls"' "$RUN_DIR/eve_${SCENARIO}_50.json" || true
```

**Perintah verifikasi `tshark`:**
```bash
echo "=== TOTAL CLIENTHELLO ==="
tshark -r "$RUN_DIR/${SCENARIO}_50.pcap" -Y "tls.handshake.type == 1 && tcp.dstport == 8443" | wc -l

echo "=== DISTRIBUSI URUTAN EKSTENSI ==="
tshark -r "$RUN_DIR/${SCENARIO}_50.pcap" \
  -Y "tls.handshake.type == 1 && tcp.dstport == 8443" \
  -T fields -e tls.handshake.extension.type | sort | uniq -c
```
**Output:**
```text
=== TOTAL CLIENTHELLO ===
50
=== DISTRIBUSI URUTAN EKSTENSI ===
     50 51,45,43,16,13,10,0
```

---

### 5.3 Skenario 3: `sigalg_order` (`sigalg_order_20270102T091236Z`)

#### 5.3.1 Smoke Test `N=3`
**Perintah Tab 3 (`tcpdump`):**
```bash
SCENARIO="sigalg_order"
TS=$(date -u +%Y%m%dT%H%M%SZ)
RUN_DIR="$HOME/skripsi/runs/ovat_3_scenarios/${SCENARIO}_${TS}"
mkdir -p "$RUN_DIR"
echo "RUN_DIR=$RUN_DIR"
sudo tcpdump -i lo -nn -U "tcp port 8443" -w "$RUN_DIR/${SCENARIO}_smoke.pcap"
```

**Perintah Tab 4:**
```bash
SCENARIO="sigalg_order"
RUN_DIR="$(ls -td $HOME/skripsi/runs/ovat_3_scenarios/${SCENARIO}_* | head -n 1)"
echo "RUN_DIR=$RUN_DIR"
EVE_SRC="/var/log/suricata/eve.json"
START_LINES=$(sudo wc -l "$EVE_SRC" | awk '{print $1}')

~/skripsi/skipsi-venv/bin/python3 ~/skripsi/scripts/raw_tls_ovat.py \
  --scenario "$SCENARIO" --host 127.0.0.1 --port 8443 --count 3 --delay 0.3 \
  --out-dir "$RUN_DIR"

sleep 3
sudo tail -n +"$((START_LINES + 1))" "$EVE_SRC" > "$RUN_DIR/eve_${SCENARIO}_smoke.json"
sudo chown za:za "$RUN_DIR/eve_${SCENARIO}_smoke.json"
```

**Perintah verifikasi `tshark` & JA3/JA4:**
```bash
tshark -r "$RUN_DIR/${SCENARIO}_smoke.pcap" \
  -Y "tls.handshake.type == 1 && tcp.dstport == 8443" \
  -T fields -e frame.number -e tcp.srcport -e tls.handshake.ciphersuite \
  -e tls.handshake.extension.type -e tls.handshake.sig_hash_alg

RUN_DIR="$RUN_DIR" python3 -c '
import json, os
path = os.path.join(os.environ["RUN_DIR"], "eve_sigalg_order_smoke.json")
for line in open(path):
    d = json.loads(line)
    if d.get("event_type") == "tls":
        print(d.get("src_port"), d.get("tls", {}).get("ja3", {}).get("hash"), d.get("tls", {}).get("ja4"))
'
```
**Output:**
```text
4	42614	0x1301,0x1302,0x1303,0xc02b,0xc02f	0,10,13,16,43,45,51	0x0601,0x0501,0x0401,0x0806,0x0805,0x0804,0x0603,0x0503,0x0403
14	42628	0x1301,0x1302,0x1303,0xc02b,0xc02f	0,10,13,16,43,45,51	0x0601,0x0501,0x0401,0x0806,0x0805,0x0804,0x0603,0x0503,0x0403
24	42640	0x1301,0x1302,0x1303,0xc02b,0xc02f	0,10,13,16,43,45,51	0x0601,0x0501,0x0401,0x0806,0x0805,0x0804,0x0603,0x0503,0x0403
42614 0a4641b956441186f42c363d2611ef7b t13d0507h1_e133e205ac38_a4d45a5fbff8
42628 0a4641b956441186f42c363d2611ef7b t13d0507h1_e133e205ac38_a4d45a5fbff8
42640 0a4641b956441186f42c363d2611ef7b t13d0507h1_e133e205ac38_a4d45a5fbff8
```

#### 5.3.2 Batch `N=50` & Verifikasi `tshark`
**Perintah Tab 3 (`tcpdump`):**
```bash
SCENARIO="sigalg_order"
RUN_DIR="$(ls -td $HOME/skripsi/runs/ovat_3_scenarios/${SCENARIO}_* | head -n 1)"
echo "RUN_DIR=$RUN_DIR"
sudo tcpdump -i lo -nn -U "tcp port 8443" -w "$RUN_DIR/${SCENARIO}_50.pcap"
```

**Perintah Tab 4:**
```bash
SCENARIO="sigalg_order"
RUN_DIR="$(ls -td $HOME/skripsi/runs/ovat_3_scenarios/${SCENARIO}_* | head -n 1)"
echo "RUN_DIR=$RUN_DIR"
EVE_SRC="/var/log/suricata/eve.json"
START_LINES=$(sudo wc -l "$EVE_SRC" | awk '{print $1}')

~/skripsi/skipsi-venv/bin/python3 ~/skripsi/scripts/raw_tls_ovat.py \
  --scenario "$SCENARIO" --host 127.0.0.1 --port 8443 --count 50 --delay 0.2 \
  --out-dir "$RUN_DIR"

sleep 3
sudo tail -n +"$((START_LINES + 1))" "$EVE_SRC" > "$RUN_DIR/eve_${SCENARIO}_50.json"
sudo chown za:za "$RUN_DIR/eve_${SCENARIO}_50.json"
grep -c '"event_type":"tls"' "$RUN_DIR/eve_${SCENARIO}_50.json" || true
```

**Perintah verifikasi `tshark`:**
```bash
echo "=== TOTAL CLIENTHELLO ==="
tshark -r "$RUN_DIR/${SCENARIO}_50.pcap" -Y "tls.handshake.type == 1 && tcp.dstport == 8443" | wc -l

echo "=== DISTRIBUSI URUTAN SIGALGS ==="
tshark -r "$RUN_DIR/${SCENARIO}_50.pcap" \
  -Y "tls.handshake.type == 1 && tcp.dstport == 8443" \
  -T fields -e tls.handshake.sig_hash_alg | sort | uniq -c
```
**Output:**
```text
=== TOTAL CLIENTHELLO ===
50
=== DISTRIBUSI URUTAN SIGALGS ===
     50 0x0601,0x0501,0x0401,0x0806,0x0805,0x0804,0x0603,0x0503,0x0403
```

---

## 6. Fase 4 — Pencocokan `eve.json`, Deduplikasi, dan Metrik (`S`, `D`, `V`)

**Perintah:**
```bash
~/skripsi/skipsi-venv/bin/python3 - <<'PY'
import csv, glob, json, os
from collections import Counter

BASE_DIR = os.path.expanduser("~/skripsi/runs/ovat_3_scenarios")
OUT_CSV = os.path.expanduser("~/skripsi/reports/ovat_3_scenarios_summary.csv")
os.makedirs(os.path.dirname(OUT_CSV), exist_ok=True)

summary_rows = []
for scenario in ["grease", "extension_order", "sigalg_order"]:
    dirs = sorted(glob.glob(os.path.join(BASE_DIR, f"{scenario}_*")), key=os.path.getmtime, reverse=True)
    if not dirs:
        print(f"[SKIP] No directory for {scenario}")
        continue
    run_dir = dirs[0]
    gt_path = os.path.join(run_dir, f"ground_truth_{scenario}.csv")
    eve_path = os.path.join(run_dir, f"eve_{scenario}_50.json")

    success_ports = set()
    with open(gt_path, newline="") as f:
        for row in csv.DictReader(f):
            if row.get("status") == "SUCCESS" and row.get("src_port"):
                success_ports.add(int(row["src_port"]))

    raw_tls_events = 0
    dedup = {}
    with open(eve_path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            d = json.loads(line)
            if d.get("event_type") != "tls" or d.get("dest_port") != 8443:
                continue
            raw_tls_events += 1
            sp = d.get("src_port")
            if sp in success_ports and sp not in dedup:
                tls = d.get("tls", {})
                dedup[sp] = (tls.get("ja3", {}).get("hash", ""), tls.get("ja4", ""))

    n_gt = len(success_ports)
    n_matched = len(dedup)
    ja3_counts = Counter(v[0] for v in dedup.values())
    ja4_counts = Counter(v[1] for v in dedup.values())

    def metrics(counter, n):
        if n == 0:
            return "", 0.0, 0.0, 0
        top_val, top_cnt = counter.most_common(1)[0]
        s = top_cnt / n
        return top_val, round(s, 4), round(1.0 - s, 4), len(counter)

    ja3_dom, ja3_s, ja3_d, ja3_v = metrics(ja3_counts, n_matched)
    ja4_dom, ja4_s, ja4_d, ja4_v = metrics(ja4_counts, n_matched)

    summary_rows.append({
        "scenario": scenario,
        "run_dir": os.path.basename(run_dir),
        "gt_success": n_gt,
        "raw_tls_events": raw_tls_events,
        "matched_unique_ports": n_matched,
        "ja3_dominant": ja3_dom,
        "ja3_S": ja3_s,
        "ja3_D": ja3_d,
        "ja3_V": ja3_v,
        "ja4_dominant": ja4_dom,
        "ja4_S": ja4_s,
        "ja4_D": ja4_d,
        "ja4_V": ja4_v,
    })

with open(OUT_CSV, "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=list(summary_rows[0].keys()))
    writer.writeheader()
    writer.writerows(summary_rows)

for r in summary_rows:
    print(r)
print(f"\n[SAVED] {OUT_CSV}")
PY
```

**Output stdout:**
```text
{'scenario': 'grease', 'run_dir': 'grease_20270102T080017Z', 'gt_success': 50, 'raw_tls_events': 100, 'matched_unique_ports': 50, 'ja3_dominant': '0a4641b956441186f42c363d2611ef7b', 'ja3_S': 1.0, 'ja3_D': 0.0, 'ja3_V': 1, 'ja4_dominant': 't13d0507h1_e133e205ac38_f0ee75b7fc8c', 'ja4_S': 1.0, 'ja4_D': 0.0, 'ja4_V': 1}
{'scenario': 'extension_order', 'run_dir': 'extension_order_20270102T082910Z', 'gt_success': 50, 'raw_tls_events': 100, 'matched_unique_ports': 50, 'ja3_dominant': 'f783507edda5cb58839e0830e1da1129', 'ja3_S': 1.0, 'ja3_D': 0.0, 'ja3_V': 1, 'ja4_dominant': 't13d0507h1_e133e205ac38_f0ee75b7fc8c', 'ja4_S': 1.0, 'ja4_D': 0.0, 'ja4_V': 1}
{'scenario': 'sigalg_order', 'run_dir': 'sigalg_order_20270102T091236Z', 'gt_success': 50, 'raw_tls_events': 50, 'matched_unique_ports': 50, 'ja3_dominant': '0a4641b956441186f42c363d2611ef7b', 'ja3_S': 1.0, 'ja3_D': 0.0, 'ja3_V': 1, 'ja4_dominant': 't13d0507h1_e133e205ac38_a4d45a5fbff8', 'ja4_S': 1.0, 'ja4_D': 0.0, 'ja4_V': 1}

[SAVED] /home/za/skripsi/reports/ovat_3_scenarios_summary.csv
```

**Isi berkas `/home/za/skripsi/reports/ovat_3_scenarios_summary.csv`:**
```tsv
scenario	run_dir	gt_success	raw_tls_events	matched_unique_ports	ja3_dominant	ja3_S	ja3_D	ja3_V	ja4_dominant	ja4_S	ja4_D	ja4_V
grease	grease_20270102T080017Z	50	100	50	0a4641b956441186f42c363d2611ef7b	1	0	1	t13d0507h1_e133e205ac38_f0ee75b7fc8c	1	0	1
extension_order	extension_order_20270102T082910Z	50	100	50	f783507edda5cb58839e0830e1da1129	1	0	1	t13d0507h1_e133e205ac38_f0ee75b7fc8c	1	0	1
sigalg_order	sigalg_order_20270102T091236Z	50	50	50	0a4641b956441186f42c363d2611ef7b	1	0	1	t13d0507h1_e133e205ac38_a4d45a5fbff8	1	0	1
```

---

## 7. Pembahasan Lengkap Hasil Pengujian

### 7.1 Validitas Eksperimen & Pemisahan 3 Lapisan Bukti

Berbeda dari keterbatasan *wrapper* `ssl.SSLContext` yang tidak memungkinkan mutasi langsung terhadap GREASE, urutan *extensions*, dan urutan `signature_algorithms`, penggunaan skrip `raw_tls_ovat.py` berbasis `socket` + `struct` berhasil memenuhi seluruh syarat **RFC 8446 §9.2** (`server_name`, `supported_groups`, `signature_algorithms`, `key_share`, `psk_key_exchange_modes`, `alpn`, `supported_versions`, tanpa ekstensi `41`/`pre_shared_key`).

Pada ketiga skenario:
- **Lapisan 1 (*wire-level* `tshark`):** `50/50` *ClientHello* terekam utuh pada `lo` dan terbukti termutasi sesuai rancangan.
- **Lapisan 2 (*sensor* Suricata `8.0.9`):** `50/50` `src_port` unik berhasil dicocokkan (`matched_unique_ports = 50`). Tidak ditemukan *blind spot* / kegagalan deteksi sensor pada paket *raw ClientHello* ini.
- **Lapisan 3 (*ground truth* CSV & manifest JSON):** seluruh `50` iterasi per skenario berstatus `SUCCESS` dengan pencatatan `src_port`, `mutation_detail`, dan `epoch_utc`.

### 7.2 Analisis per Skenario

#### A. Skenario `grease` (RFC 8701)
- **Bukti *wire-level*:** Kelima nilai GREASE (`0x0a0a`, `0x1a1a`, `0x2a2a`, `0x3a3a`, `0x4a4a`) masing-masing muncul tepat **10 kali** dari 50 *ClientHello* pada posisi pertama *cipher suites*, dan kode desimal ekuivalennya (`2570`, `6682`, `10794`, `14906`, `19018`) muncul pada posisi pertama *extensions*.
- **Perilaku JA3:** Tetap konstan di `0a4641b956441186f42c363d2611ef7b` (`S = 1.0`, `D = 0.0`, `V = 1`).
- **Perilaku JA4:** Tetap konstan di `t13d0507h1_e133e205ac38_f0ee75b7fc8c` (`S = 1.0`, `D = 0.0`, `V = 1`). Perhatikan bahwa komponen `JA4_a` menunjukkan **`05`** (5 cipher non-GREASE) dan **`07`** (7 extension non-GREASE), bukan `06` dan `08`.
- **Kesimpulan `grease`:** Kedua fingerprint (JA3 maupun JA4) **invarian terhadap penyisipan GREASE** sesuai spesifikasi masing-masing. Oleh karena itu, bukti keberadaan GREASE **wajib** diambil dari PCAP mentah (`tshark`), bukan dari perubahan hash JA3/JA4.

#### B. Skenario `extension_order`
- **Bukti *wire-level*:** `50/50` *ClientHello* memiliki urutan *extensions* terbalik **`51,45,43,16,13,10,0`** (baseline: `0,10,13,16,43,45,51`), sementara daftar *cipher suites* (`0x1301,0x1302,0x1303,0xc02b,0xc02f`) dan `signature_algorithms` tetap identik.
- **Perilaku JA3:** **Berubah** dari `0a4641b956441186f42c363d2611ef7b` menjadi **`f783507edda5cb58839e0830e1da1129`**, karena JA3 menghitung MD5 dari urutan *extensions* sebagaimana tampil di paket (*wire order*).
- **Perilaku JA4:** **Tetap sama** di `t13d0507h1_e133e205ac38_f0ee75b7fc8c`, karena JA4 melakukan pengurutan kanonis (*sorting*) terhadap daftar *extensions* sebelum menghitung hash `JA4_c`.
- **Kesimpulan `extension_order`:** **JA3 sensitif** terhadap permutasi urutan *extensions*, sedangkan **JA4 invarian**.

#### C. Skenario `sigalg_order`
- **Bukti *wire-level*:** `50/50` *ClientHello* memiliki urutan `signature_algorithms` terbalik **`0x0601,0x0501,0x0401,0x0806,0x0805,0x0804,0x0603,0x0503,0x0403`**, sementara *cipher suites* dan urutan *extensions* (`0,10,13,16,43,45,51`) tetap identik.
- **Perilaku JA3:** **Tetap sama** di `0a4641b956441186f42c363d2611ef7b`, karena spesifikasi JA3 tidak memasukkan ekstensi `signature_algorithms` ke dalam string input hash.
- **Perilaku JA4:** Berubah **hanya pada komponen `JA4_c`**:
  - `JA4_a`: `t13d0507h1` → `t13d0507h1` *(tetap)*
  - `JA4_b`: `e133e205ac38` → `e133e205ac38` *(tetap)*
  - `JA4_c`: `f0ee75b7fc8c` → **`a4d45a5fbff8`** *(berubah)*
- **Kesimpulan `sigalg_order`:** **JA3 invarian** (buta) terhadap urutan `signature_algorithms`, sedangkan **JA4 sensitif** pada komponen `JA4_c` karena `JA4_c` menyertakan `signature_algorithms` dalam urutan aslinya (*wire order*).

### 7.3 Matriks Perbandingan Lintas Skenario vs Baseline

| Variabel OVAT (Wire-Level) | Terbukti di `tshark` | Dampak pada JA3 | Dampak pada JA4 | Komponen JA4 yang Berubah |
| :--- | :---: | :---: | :---: | :--- |
| `grease` (RFC 8701) | Ya (`50/50`; 10× tiap nilai) | Tetap (invarian) | Tetap (invarian) | Tidak ada |
| `extension_order` (reversed) | Ya (`50/50`; `51,...,0`) | **Berubah** (sensitif) | Tetap (invarian) | Tidak ada |
| `sigalg_order` (reversed) | Ya (`50/50`; `0x0601,...,0x0403`) | Tetap (invarian) | **Berubah** (sensitif) | Hanya **`JA4_c`** (`f0ee75b7fc8c` → `a4d45a5fbff8`) |

### 7.4 Catatan Metodologis: Duplikasi Loopback `lo` & Interpretasi `S`, `D`, `V`

1. **Duplikasi event `lo` pada Suricata `8.0.9`:**
   - Pada skenario `grease` dan `extension_order`, `eve.json` mencatat **`100`** event `event_type=="tls"` untuk `50` koneksi (`2×` per `src_port`).
   - Pada skenario `sigalg_order`, `eve.json` mencatat **`50`** event `event_type=="tls"` untuk `50` koneksi (`1×` per `src_port`).
   - Perbedaan ini menegaskan pentingnya langkah **deduplikasi 1-per-`src_port`** sebelum perhitungan metrik agar pembagi (`N = 50`) konsisten antar skenario.
2. **Makna `S = 1.0`, `D = 0.0`, `V = 1`:**
   - Nilai tersebut menunjukkan **konsistensi intra-skenario** (seluruh 50 koneksi di dalam satu skenario menghasilkan fingerprint identik karena mutasi diterapkan secara deterministik).
   - Evaluasi **sensitivitas vs invariansi** terhadap parameter TLS **tidak** ditentukan dari nilai `S/D/V` di dalam satu run saja, melainkan dari **perbandingan hash dominan lintas skenario terhadap baseline** (sebagaimana dirangkum pada tabel 7.3).
3. **Kepatuhan terhadap Integritas Bukti:**
   - Tidak ada output yang dikarang atau dimanipulasi.
   - Kendala awal (`sudo` non-interaktif di terminal agen dan error sintaks `<...>` / redirection `zsh`) didokumentasikan apa adanya untuk keperluan audit dan reproduksibilitas.

---

## 8. Daftar Artefak yang Dihasilkan

- Skrip generator: `/home/za/skripsi/scripts/raw_tls_ovat.py`
- Run `grease`: `/home/za/skripsi/runs/ovat_3_scenarios/grease_20270102T080017Z/`
  - `grease_smoke.pcap`, `grease_50.pcap`, `eve_grease_smoke.json`, `eve_grease_50.json`, `ground_truth_grease.csv`, `manifest_grease.json`
- Run `extension_order`: `/home/za/skripsi/runs/ovat_3_scenarios/extension_order_20270102T082910Z/`
  - `extension_order_smoke.pcap`, `extension_order_50.pcap`, `eve_extension_order_smoke.json`, `eve_extension_order_50.json`, `ground_truth_extension_order.csv`, `manifest_extension_order.json`
- Run `sigalg_order`: `/home/za/skripsi/runs/ovat_3_scenarios/sigalg_order_20270102T091236Z/`
  - `sigalg_order_smoke.pcap`, `sigalg_order_50.pcap`, `eve_sigalg_order_smoke.json`, `eve_sigalg_order_50.json`, `ground_truth_sigalg_order.csv`, `manifest_sigalg_order.json`
- Ringkasan CSV: `/home/za/skripsi/reports/ovat_3_scenarios_summary.csv`
- Laporan Markdown ini: `/home/za/skripsi/reports/laporan_eksekusi_ovat_3_skenario.md`
