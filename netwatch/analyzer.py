"""Packet metadata extraction and transparent, non-diagnostic indicators."""
from collections import Counter, defaultdict
from dataclasses import dataclass
import ipaddress
from pathlib import Path
import struct
from .pcap import read_capture


@dataclass(frozen=True)
class Config:
    syn_threshold: int = 10
    port_threshold: int = 8
    nxdomain_threshold: int = 5
    max_packets: int = 200_000

    def __post_init__(self):
        if any(value < 1 for value in (
            self.syn_threshold, self.port_threshold, self.nxdomain_threshold, self.max_packets
        )):
            raise ValueError("All thresholds and limits must be positive.")


@dataclass
class Packet:
    protocol: str
    source: str | None = None
    destination: str | None = None
    sport: int | None = None
    dport: int | None = None
    flags: int = 0
    payload: bytes = b""
    truncated: bool = False


def parse_packet(raw: bytes) -> Packet:
    if len(raw) < 14:
        return Packet("Malformed", truncated=True)
    ether = int.from_bytes(raw[12:14], "big")
    offset = 14
    # Support up to two 802.1Q/QinQ tags.
    for _ in range(2):
        if ether not in (0x8100, 0x88A8):
            break
        if len(raw) < offset + 4:
            return Packet("Malformed", truncated=True)
        ether = int.from_bytes(raw[offset + 2:offset + 4], "big")
        offset += 4
    if ether == 0x0806:
        return Packet("ARP")
    if ether == 0x86DD:
        return Packet("IPv6 (not decoded)")
    if ether != 0x0800:
        return Packet("Other Ethernet")
    ip = raw[offset:]
    if len(ip) < 20 or ip[0] >> 4 != 4:
        return Packet("Malformed IPv4", truncated=True)
    ihl = (ip[0] & 15) * 4
    total = int.from_bytes(ip[2:4], "big")
    if ihl < 20 or total < ihl or len(ip) < ihl:
        return Packet("Malformed IPv4", truncated=True)
    source = str(ipaddress.IPv4Address(ip[12:16]))
    destination = str(ipaddress.IPv4Address(ip[16:20]))
    truncated = len(ip) < total
    frag = int.from_bytes(ip[6:8], "big")
    transport = ip[ihl:min(len(ip), total)]
    proto = ip[9]
    name = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto, "Other IPv4")
    # Do not infer transport metadata from any fragment.
    if frag & 0x3FFF:
        return Packet("IPv4 fragment", source, destination, truncated=truncated)
    if proto == 6:
        if len(transport) < 20:
            return Packet(name, source, destination, truncated=True)
        sport, dport = struct.unpack("!HH", transport[:4])
        header_len = (transport[12] >> 4) * 4
        if header_len < 20 or header_len > len(transport):
            return Packet(name, source, destination, truncated=True)
        return Packet(name, source, destination, sport, dport, transport[13], transport[header_len:], truncated)
    if proto == 17:
        if len(transport) < 8:
            return Packet(name, source, destination, truncated=True)
        sport, dport, udp_len, _ = struct.unpack("!HHHH", transport[:8])
        if udp_len < 8 or udp_len > total - ihl:
            return Packet(name, source, destination, truncated=True)
        return Packet(name, source, destination, sport, dport, payload=transport[8:udp_len],
                      truncated=truncated or len(transport) < udp_len)
    return Packet(name, source, destination, truncated=truncated)


def dns_header(packet: Packet) -> tuple[bool, int] | None:
    """Only decode the fixed UDP DNS header (no names or payload disclosure)."""
    if packet.protocol != "UDP" or 53 not in (packet.sport, packet.dport) or len(packet.payload) < 12:
        return None
    if packet.truncated:
        return None
    flags = int.from_bytes(packet.payload[2:4], "big")
    return bool(flags & 0x8000), flags & 0xF


def _rank(counter: Counter, name: str, limit: int = 15) -> list[dict]:
    return [{name: key, "count": value} for key, value in sorted(
        counter.items(), key=lambda item: (-item[1], str(item[0]))
    )[:limit]]


def analyze(path: Path, config: Config | None = None) -> dict:
    config = config or Config()
    protocols, sources, destinations, flows = Counter(), Counter(), Counter(), Counter()
    syns, nx = Counter(), Counter()
    pending = Counter()
    ports: dict[tuple[str, str], set[int]] = defaultdict(set)
    dns_queries = dns_responses = dns_nxdomain = truncated = bytes_total = total = 0
    first = last = None
    for record in read_capture(path, config.max_packets):
        total += 1
        bytes_total += record.wire_length
        first = record.timestamp if first is None else min(first, record.timestamp)
        last = record.timestamp if last is None else max(last, record.timestamp)
        packet = parse_packet(record.data)
        protocols[packet.protocol] += 1
        truncated += int(packet.truncated or len(record.data) < record.wire_length)
        if packet.source and packet.destination:
            sources[packet.source] += 1
            destinations[packet.destination] += 1
        if packet.sport is not None and packet.dport is not None:
            flow = (packet.source, packet.sport, packet.destination, packet.dport, packet.protocol)
            flows[flow] += 1
            if packet.protocol == "TCP" and not packet.truncated:
                if packet.flags & 0x02 and not packet.flags & 0x10:
                    syns[packet.source] += 1
                    pending[flow] += 1
                    ports[(packet.source, packet.destination)].add(packet.dport)
                elif packet.flags & 0x12 == 0x12 or packet.flags & 0x04:
                    reverse = (packet.destination, packet.dport, packet.source, packet.sport, "TCP")
                    if pending[reverse] > 0:
                        pending[reverse] -= 1
        dns = dns_header(packet)
        if dns:
            response, rcode = dns
            if response:
                dns_responses += 1
                if rcode == 3:
                    dns_nxdomain += 1
                    nx[packet.destination] += 1
            else:
                dns_queries += 1

    unmatched = Counter()
    for flow, count in pending.items():
        if count > 0:
            unmatched[flow[0]] += count
    indicators = []
    for source, count in sorted(unmatched.items()):
        if count >= config.syn_threshold:
            indicators.append({"type": "unanswered_tcp_syns", "source": source, "count": count,
                               "detail": "TCP SYN packets without a matched SYN-ACK or reverse RST in this capture."})
    for (source, dest), values in sorted(ports.items()):
        if len(values) >= config.port_threshold:
            indicators.append({"type": "many_tcp_destination_ports", "source": source, "destination": dest,
                               "count": len(values), "detail": "Distinct TCP SYN destination ports for one host pair."})
    for client, count in sorted(nx.items()):
        if count >= config.nxdomain_threshold:
            indicators.append({"type": "dns_nxdomain_responses", "source": client, "count": count,
                               "detail": "Observed UDP DNS NXDOMAIN responses addressed to this client."})
    top_flows = [{"source": flow[0], "source_port": flow[1], "destination": flow[2],
                  "destination_port": flow[3], "protocol": flow[4], "count": count}
                 for flow, count in sorted(flows.items(), key=lambda item: (-item[1], item[0]))[:20]]
    return {
        "schema_version": 1, "capture": path.name, "packet_count": total,
        "wire_bytes": bytes_total, "duration_seconds": round(last - first, 6) if first is not None else 0,
        "truncated_or_malformed_packets": truncated, "protocols": dict(sorted(protocols.items())),
        "top_sources": _rank(sources, "address"), "top_destinations": _rank(destinations, "address"),
        "top_directional_flows": top_flows,
        "tcp": {"syn_packets": sum(syns.values()), "unanswered_syn_packets": sum(unmatched.values())},
        "dns_udp": {"queries": dns_queries, "responses": dns_responses, "nxdomain_responses": dns_nxdomain},
        "thresholds": {"unanswered_syns": config.syn_threshold, "distinct_ports": config.port_threshold,
                       "nxdomain_responses": config.nxdomain_threshold},
        "indicators": indicators,
        "limitations": [
            "Indicators are heuristics, not proof of an attack. Missing packets, retransmission, monitoring position, and legitimate activity can affect counts.",
            "Classic Ethernet PCAP with IPv4 TCP, UDP, ICMP and ARP metadata only; IPv6, fragments, TCP DNS, encrypted payloads, and PCAPNG are not decoded.",
            "DNS fixed headers only; no names, application payloads, credential extraction, active network operations, or live capture.",
            "Counts describe the full capture, not a time-windowed rate. TCP matching is directional and does not reconstruct streams or sequence numbers.",
        ],
    }
