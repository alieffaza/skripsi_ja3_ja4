import argparse
import random
import sys
from scapy.all import IP, TCP, sr1, conf
from scapy.layers.tls.all import (
    TLS,
    TLSClientHello,
    TLS_Ext_ServerName,
    ServerName,
    TLS_Ext_SupportedGroups,
    TLS_Ext_SupportedVersions,
)

conf.verb = 0
GREASE_VALUES = [0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A]

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--scenario", default="grease")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    args = parser.parse_args()

    grease_val = random.choice(GREASE_VALUES)
    src_port = random.randint(49152, 65535)

    ip = IP(dst=args.host)
    syn = TCP(sport=src_port, dport=args.port, flags="S", seq=1000)
    syn_ack = sr1(ip / syn, timeout=2)
    if not (syn_ack and syn_ack.haslayer(TCP) and (syn_ack[TCP].flags & 0x12) == 0x12):
        sys.exit(1)

    ack = TCP(sport=src_port, dport=args.port, flags="A", seq=syn_ack.ack, ack=syn_ack.seq + 1)
    ext_sni = TLS_Ext_ServerName(servernames=[ServerName(nametype=0, servername=b"localhost")])
    ext_groups = TLS_Ext_SupportedGroups(groups=[grease_val, 29, 23, 24])
    ext_versions = TLS_Ext_SupportedVersions(versions=[grease_val, 0x0304, 0x0303])

    ciphers = [grease_val, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F] if args.scenario == "grease" else [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F]
    ch = TLSClientHello(ciphers=ciphers, ext=[ext_sni, ext_groups, ext_versions])
    pkt = ip / TCP(sport=src_port, dport=args.port, flags="PA", seq=ack.seq, ack=ack.ack) / TLS(msg=[ch])
    sr1(pkt, timeout=1)

if __name__ == "__main__":
    main()
