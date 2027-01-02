import argparse
import csv
import json
import socket
import ssl
import time
from datetime import datetime, timezone
from pathlib import Path

FIXED_GREASE = ["0x0a0a", "0x1a1a", "0x2a2a", "0x3a3a", "0x4a4a"]

BASE_CIPHERS = [
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_GCM_SHA256",
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES128-GCM-SHA256",
]

BASE_EXTENSIONS = [
    "server_name",
    "ec_point_formats",
    "supported_groups",
    "session_ticket",
    "application_layer_protocol_negotiation",
    "status_request",
    "signature_algorithms",
    "key_share",
    "supported_versions",
    "psk_key_exchange_modes",
]

BASE_SIGALGS = [
    "ecdsa_secp256r1_sha256",
    "rsa_pss_rsae_sha256",
    "rsa_pkcs1_sha256",
    "ecdsa_secp384r1_sha384",
    "rsa_pss_rsae_sha384",
]

BASE_KEY_SHARE = ["x25519", "secp256r1"]


def build_profile(scenario: str) -> dict:
    ciphers = list(BASE_CIPHERS)
    extensions = list(BASE_EXTENSIONS)
    sigalgs = list(BASE_SIGALGS)
    key_share = list(BASE_KEY_SHARE)
    grease_used = []

    if scenario == "grease":
        grease_used = list(FIXED_GREASE)
    elif scenario == "extension_order":
        extensions = list(reversed(extensions))
    elif scenario == "cipher_order":
        ciphers = list(reversed(ciphers))
    elif scenario == "sigalg_order":
        sigalgs = list(reversed(sigalgs))

    return {
        "scenario": scenario,
        "rfc8446_compliant_fields": {
            "signature_algorithms": sigalgs,
            "key_share": key_share,
        },
        "grease_fixed_list": FIXED_GREASE,
        "grease_active": grease_used,
        "extensions_order": extensions,
        "ciphers_order": ciphers,
    }


def run_scenario(
    scenario: str,
    target_ip: str,
    target_port: int,
    count: int,
    delay: float,
    out_dir: Path,
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    run_ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_id = f"{scenario}_{run_ts}"

    profile = build_profile(scenario)
    manifest_path = out_dir / f"manifest_{run_id}.json"
    gt_path = out_dir / f"ground_truth_{run_id}.csv"

    with manifest_path.open("w", encoding="utf-8") as mf:
        json.dump(
            {
                "run_id": run_id,
                "target": f"{target_ip}:{target_port}",
                "count": count,
                "delay_sec": delay,
                "profile": profile,
            },
            mf,
            indent=2,
        )

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.options |= getattr(ssl, "OP_NO_SESSION_RESUMPTION_SESSIONS", 0)
    context.options |= getattr(ssl, "OP_NO_TICKET", 0)
    context.set_ciphers(":".join(profile["ciphers_order"]))

    success = 0
    failed = 0

    print("=" * 60, flush=True)
    print(f"[*] RUN_ID    : {run_id}", flush=True)
    print(f"[*] SKENARIO  : {scenario}", flush=True)
    print(f"[*] TARGET    : {target_ip}:{target_port} (N={count})", flush=True)
    print(f"[*] GREASE FIX: {', '.join(FIXED_GREASE)}", flush=True)
    print("=" * 60, flush=True)

    with gt_path.open("w", newline="", encoding="utf-8") as gf:
        writer = csv.DictWriter(
            gf,
            fieldnames=[
                "run_id",
                "scenario",
                "seq",
                "src_port",
                "timestamp_utc",
                "cipher_negotiated",
                "status",
                "error",
            ],
        )
        writer.writeheader()

        for i in range(1, count + 1):
            ts_iso = datetime.now(timezone.utc).isoformat()
            src_port = -1
            cipher_used = ""
            status = "FAILED"
            err_msg = ""

            try:
                with socket.create_connection((target_ip, target_port), timeout=5.0) as raw_sock:
                    src_port = raw_sock.getsockname()[1]
                    with context.wrap_socket(raw_sock, server_hostname="localhost") as ssl_sock:
                        req = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                        ssl_sock.sendall(req)
                        _ = ssl_sock.recv(128)
                        cipher_used = ssl_sock.cipher()[0] if ssl_sock.cipher() else "UNKNOWN"
                        status = "SUCCESS"
                        success += 1
            except Exception as exc:
                err_msg = f"{type(exc).__name__}: {exc}"
                failed += 1

            writer.writerow(
                {
                    "run_id": run_id,
                    "scenario": scenario,
                    "seq": i,
                    "src_port": src_port,
                    "timestamp_utc": ts_iso,
                    "cipher_negotiated": cipher_used,
                    "status": status,
                    "error": err_msg,
                }
            )
            print(
                f"  [{status}] #{i:02d}/{count} | src_port={src_port} | cipher={cipher_used or '-'}",
                flush=True,
            )
            time.sleep(delay)

    print("-" * 60, flush=True)
    print(f"[*] Selesai: {success}/{count} sukses, {failed}/{count} gagal", flush=True)
    print(f"[*] Ground truth : {gt_path}", flush=True)
    print(f"[*] Manifest     : {manifest_path}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="OVAT TLS ClientHello Runner (Loopback)")
    parser.add_argument(
        "--scenario",
        required=True,
        choices=["baseline", "grease", "extension_order", "cipher_order", "sigalg_order"],
    )
    parser.add_argument("--target-ip", default="127.0.0.1")
    parser.add_argument("--target-port", type=int, default=8443)
    parser.add_argument("--count", type=int, default=50)
    parser.add_argument("--delay", type=float, default=0.3)
    parser.add_argument("--out-dir", default="/home/za/skripsi/runs")
    args = parser.parse_args()

    run_scenario(
        scenario=args.scenario,
        target_ip=args.target_ip,
        target_port=args.target_port,
        count=args.count,
        delay=args.delay,
        out_dir=Path(args.out_dir),
    )


if __name__ == "__main__":
    main()
