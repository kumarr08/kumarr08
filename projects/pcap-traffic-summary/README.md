# PCAP Traffic Summary

Summarises IPv4 traffic in a packet capture and flags possible port scans. The sample capture is synthetic.

## Run it

Needs Python 3.8 or later. No extra packages.

```bash
python3 summary.py sample.pcap
python3 make_sample.py   # rebuilds sample.pcap
```

## How it works

Reads the classic pcap format directly with `struct`. A source sending TCP SYN packets to 20 or more ports on one host is reported as a possible scan.

## Test

```bash
python3 -m unittest discover -s tests
```

## Limitations

Classic `.pcap` only (not `pcapng`), Ethernet and IPv4 only, and no time window for scan detection.
