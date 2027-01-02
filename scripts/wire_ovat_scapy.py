import argparse
import csv
import os
import random
import struct
import time
from scapy.all import IP, TCP, sr1, send, conf
from scapy.layers.tls.all import TLS, TLSClientHello
from scapy.layers.tls.extensions import (
    TLS_Ext_ServerName,
    ServerName,
    TLS_Ext_SupportedGroups,
    TLS_Ext_Unknown,
)

conf.verb = 0
conf.iface = "lo"

GREASE_VALS = [0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A]
SIG_ALGS_A = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806]
SIG_ALGS_B = [0x0806, 0x0805, 0x0804, 0x0603, 0x0503, 0x0403]

def pack_sig_algs(alg_list):
    body = b"".join(struct.pack("!H", a) for a in alg_list)
    return struct.pack("!H", len(body)) + body

def build_exts(mode: str, grease_val: int):
    ext_sni = TLS_Ext_ServerName(servernames=[ServerName(nametype=0, servername=b"localhost")])
    ext_groups = TLS_Ext_SupportedGroups(groups=[grease_val, 29, 23, 24])

    sv_val = (
        b"\x06" + struct.pack("!H", grease_val) + b"\x03\x04\x03\x03"
        if mode == "grease"
        else b"\x04\x03\x04\x03\x03"
    )
    ext_versions = TLS_Ext_Unknown(type=43, val=sv_val)

    sig_list = SIG_ALGS_B if mode == "sigalg" else SIG_ALGS_A
    ext_sig = TLS_Ext_Unknown(type=13, val=pack_sig_algs(sig_list))

    exts = [ext_sni, ext_groups, ext_versions, ext_sig]
    if mode == "ext_order":
        exts = [ext_sig, ext_versions, ext_groups, ext_sni]
    return exts

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["grease", "ext_order", "sigalg"], default="grease")
    ap.add_argument("--target-ip", default="127.0.0.1")
    ap.add_argument("--target-port", type=int, default=8443)
    ap.add_argument("--count", type=int, default=5)
    ap.add_argument("--delay", type=float, default=0.3)
    ap.add_argument("--out-csv", required=True)
    args = ap.parse_args()

    os.makedirs(os.path.dirname(args.out_csv), exist_ok=True)
    with open(args.out_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["iter", "src_port", "mode", "grease_hex", "synack", "epoch"])

        for i in range(1, args.count + 1):
            sport = random.randint(49152, 65535)
            grease_val = GREASE_VALS[0] if args.mode != "grease" else random.choice(GREASE_VALS)
            ciphers = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F]
            if args.mode == "grease":
                ciphers = [grease_val] + ciphers

            syn = IP(dst=args.target_ip) / TCP(sport=sport, dport=args.target_port, flags="S", seq=1000 + i)
            synack = sr1(syn, timeout=1.5, iface="lo")
            got_synack = int(bool(synack and synack.haslayer(TCP) and (synack[TCP].flags & 0x12) == 0x12))

            if got_synack:
                ack_seq = synack[TCP].seq + 1
                ack = IP(dst=args.target_ip) / TCP(sport=sport, dport=args.target_port, flags="A", seq=1001 + i, ack=ack_seq)
                ch = TLSClientHello(ciphers=ciphers, ext=build_exts(args.mode, grease_val))
                psh = IP(dst=args.target_ip) / TCP(sport=sport, dport=args.target_port, flags="PA", seq=1001 + i, ack=ack_seq) / TLS(msg=[ch])
                send(ack, iface="lo")
                send(psh, iface="lo")
                rst = IP(dst=args.target_ip) / TCP(sport=sport, dport=args.target_port, flags="R", seq=1002 + i)
                send(rst, iface="lo")

            w.writerow([i, sport, args.mode, f"0x{grease_val:04x}", got_synack, int(time.time())])
            time.sleep(args.delay)

if __name__ == "__main__":
    main()
