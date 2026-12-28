# PCAP Traffic Summary

Summarises protocols, busiest source IPs and destination ports in a capture, and flags possible port scans. The sample capture is synthetic.

## Run it

Needs Python 3.8 or later. No extra packages.

```bash
python3 make_sample.py
python3 summary.py sample.pcap
```

## How it works

Parses the pcap, Ethernet, IPv4 and TCP/UDP headers directly. A source sending SYN packets to 20 or more ports on one host is flagged.

## Test

```bash
python3 -m unittest discover -s tests
```

## Limitations

Classic pcap, Ethernet and IPv4 only. No pcapng, VLAN tags or IPv6. The scan rule is a simple heuristic.

## Ideas to extend

- Add IPv6 support
- Add a time window to scan detection
