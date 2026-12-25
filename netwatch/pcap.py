"""Bounded parser for classic PCAP with Ethernet link-layer packets."""
from dataclasses import dataclass
from pathlib import Path
import struct
from typing import Iterator


class CaptureError(ValueError):
    """Malformed or unsupported capture."""


@dataclass(frozen=True)
class Record:
    timestamp: float
    data: bytes
    wire_length: int


MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}
MAX_CAPTURE = 64 * 1024 * 1024
MAX_RECORD = 1024 * 1024


def read_capture(path: Path, max_packets: int = 200_000) -> Iterator[Record]:
    if max_packets <= 0:
        raise CaptureError("Packet limit must be positive.")
    if path.stat().st_size > MAX_CAPTURE:
        raise CaptureError("Capture exceeds the 64 MiB input limit.")
    with path.open("rb") as source:
        header = source.read(24)
        if len(header) < 24:
            raise CaptureError("Incomplete PCAP header.")
        if header[:4] == b"\x0a\x0d\x0d\x0a":
            raise CaptureError("PCAPNG is not supported. Export classic PCAP in Wireshark.")
        if header[:4] not in MAGICS:
            raise CaptureError("Unknown PCAP magic; expected classic PCAP.")
        endian, resolution = MAGICS[header[:4]]
        major, minor, _, _, snaplen, linktype = struct.unpack(endian + "HHIIII", header[4:])
        if (major, minor) != (2, 4):
            raise CaptureError(f"Unsupported PCAP version {major}.{minor}.")
        if linktype != 1:
            raise CaptureError("Only Ethernet link type (1) is supported.")
        if not 0 < snaplen <= MAX_RECORD:
            raise CaptureError("Invalid or unsupported PCAP snapshot length.")
        count = 0
        while True:
            raw = source.read(16)
            if not raw:
                return
            if len(raw) != 16:
                raise CaptureError(f"Truncated record header at packet {count + 1}.")
            if count >= max_packets:
                raise CaptureError(f"Packet limit ({max_packets}) exceeded; use a smaller capture.")
            seconds, fraction, caplen, wirelen = struct.unpack(endian + "IIII", raw)
            if fraction >= resolution or caplen > snaplen or caplen > wirelen:
                raise CaptureError(f"Invalid record metadata at packet {count + 1}.")
            data = source.read(caplen)
            if len(data) != caplen:
                raise CaptureError(f"Truncated packet data at packet {count + 1}.")
            count += 1
            yield Record(seconds + fraction / resolution, data, wirelen)
