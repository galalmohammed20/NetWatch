"""Generate an entirely synthetic local PCAP. No network I/O or real payloads."""
import ipaddress
from pathlib import Path
import struct

CLIENT = "192.0.2.10"
SERVER = "198.51.100.20"
DNS = "203.0.113.53"
ETH = bytes.fromhex("0200000000020200000000010800")


def ipv4(source, destination, protocol, payload, fragment=0):
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, fragment, 64, protocol, 0,
                         ipaddress.IPv4Address(source).packed, ipaddress.IPv4Address(destination).packed)
    return ETH + header + payload


def tcp(source, dest, sport, dport, flags):
    header = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, flags, 1024, 0, 0)
    return ipv4(source, dest, 6, header)


def udp(source, dest, sport, dport, data):
    return ipv4(source, dest, 17, struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data)


def dns_message(identifier, response=False, rcode=0):
    question = b"\x07example\x04test\x00\x00\x01\x00\x01"
    flags = (0x8180 if response else 0x0100) | rcode
    return struct.pack("!HHHHHH", identifier, flags, 1, 0, 0, 0) + question


def demo_packets():
    benign = "192.0.2.1"
    packets = [
        tcp(benign, SERVER, 12345, 443, 0x02),
        tcp(SERVER, benign, 443, 12345, 0x12),
        tcp(benign, SERVER, 12345, 443, 0x10),
        udp(benign, DNS, 50500, 53, dns_message(1)),
        udp(DNS, benign, 53, 50500, dns_message(1, True)),
    ]
    packets.extend(tcp(CLIENT, SERVER, 40000 + n, 8000 + n, 0x02) for n in range(10))
    for n in range(5):
        packets.extend([udp(CLIENT, DNS, 52000 + n, 53, dns_message(n + 2)),
                        udp(DNS, CLIENT, 53, 52000 + n, dns_message(n + 2, True, 3))])
    packets.append(b"\0" * 8)  # intentionally malformed frame
    return packets


def write_pcap(path, packets, endian="<", nano=False):
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    with path.open("wb") as f:
        f.write(struct.pack(endian + "IHHIIII", magic, 2, 4, 0, 0, 65535, 1))
        for n, packet in enumerate(packets):
            f.write(struct.pack(endian + "IIII", 1_700_000_000 + n, 0, len(packet), len(packet)))
            f.write(packet)


if __name__ == "__main__":
    destination = Path(__file__).with_name("synthetic-demo.pcap")
    if destination.exists():
        raise SystemExit("Demo already exists; remove it explicitly before regenerating.")
    write_pcap(destination, demo_packets())
    print(destination.name)
