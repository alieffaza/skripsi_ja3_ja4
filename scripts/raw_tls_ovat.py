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
