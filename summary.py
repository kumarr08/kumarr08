#!/usr/bin/env python3
"""Summarise IPv4 traffic in a classic .pcap file captured on Ethernet."""
import argparse
import socket
import struct
from collections import Counter

PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}
MAGIC = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
         b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}


def read_packets(fh):
    header = fh.read(24)
    endian = MAGIC.get(header[:4])
    if len(header) < 24 or not endian:
        raise ValueError("Not a classic .pcap file (save as pcap, not pcapng)")
    if struct.unpack(endian + "I", header[20:24])[0] != 1:
        raise ValueError("Only Ethernet captures are supported")
    while len(record := fh.read(16)) == 16:
        length = struct.unpack(endian + "I", record[8:12])[0]
        yield fh.read(length)


def summarise(fh, scan_ports=20):
    protocols, sources, ports = Counter(), Counter(), Counter()
    syn_targets = {}
    for frame in read_packets(fh):
        if len(frame) < 34 or frame[12:14] != b"\x08\x00":
            continue
        ip = frame[14:]
        ihl = (ip[0] & 0x0F) * 4
        proto = ip[9]
        src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
        protocols[PROTOCOLS.get(proto, str(proto))] += 1
        sources[src] += 1
        first_fragment = struct.unpack("!H", ip[6:8])[0] & 0x1FFF == 0
        l4 = ip[ihl:]
        if proto in (6, 17) and first_fragment and len(l4) >= 4:
            dport = struct.unpack("!H", l4[2:4])[0]
            ports[f"{PROTOCOLS[proto]}/{dport}"] += 1
            # SYN without ACK: a new connection attempt
            if proto == 6 and len(l4) >= 14 and l4[13] & 0x12 == 0x02:
                syn_targets.setdefault((src, dst), set()).add(dport)
    scans = [(s, d, len(p)) for (s, d), p in syn_targets.items() if len(p) >= scan_ports]
    return {"protocols": protocols, "sources": sources, "ports": ports, "scans": scans}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("pcap")
    args = p.parse_args()
    with open(args.pcap, "rb") as fh:
        try:
            result = summarise(fh)
        except ValueError as err:
            raise SystemExit(str(err))
    for title, key in (("Protocols", "protocols"), ("Top source IPs", "sources"),
                       ("Top destination ports", "ports")):
        print(f"\n{title}")
        for name, count in result[key].most_common(5):
            print(f"  {name:<18}{count}")
    print("\nPossible port scans")
    for src, dst, count in result["scans"]:
        print(f"  {src} -> {dst}: {count} ports")
    if not result["scans"]:
        print("  none found")


if __name__ == "__main__":
    main()
