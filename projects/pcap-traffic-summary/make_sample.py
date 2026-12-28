"""Write sample.pcap: synthetic packets using documentation IP addresses."""
import socket, struct


def packet(src, dst, dport):
    tcp = struct.pack("!HHIIBBHHH", 40000, dport, 0, 0, 0x50, 0x02, 1024, 0, 0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 0, 0, 64, 6, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    frame = bytes(12) + b"\x08\x00" + ip + tcp
    return struct.pack("<IIII", 0, 0, len(frame), len(frame)) + frame


with open("sample.pcap", "wb") as fh:
    fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for port in range(20, 45):
        fh.write(packet("203.0.113.10", "192.0.2.5", port))
    for _ in range(8):
        fh.write(packet("198.51.100.7", "192.0.2.5", 443))
print("sample.pcap written")
