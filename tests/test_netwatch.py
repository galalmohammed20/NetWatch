import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from netwatch.analyzer import analyze, Config, dns_header, parse_packet
from netwatch.pcap import read_capture, CaptureError
from netwatch.report import render, write_reports
from examples.make_demo import demo_packets, write_pcap, ipv4, tcp, udp, dns_message, CLIENT, SERVER, DNS


class NetWatchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.folder = Path(self.temp.name)
        self.capture = self.folder / "sample.pcap"
        write_pcap(self.capture, demo_packets())

    def tearDown(self):
        self.temp.cleanup()

    def test_demo_summary(self):
        result = analyze(self.capture)
        self.assertEqual(result["packet_count"], 26)
        self.assertEqual(result["protocols"], {"Malformed": 1, "TCP": 13, "UDP": 12})
        self.assertEqual(result["tcp"], {"syn_packets": 11, "unanswered_syn_packets": 10})
        self.assertEqual(result["dns_udp"], {"queries": 6, "responses": 6, "nxdomain_responses": 5})
        self.assertEqual(result["truncated_or_malformed_packets"], 1)
        self.assertEqual(result["duration_seconds"], 25)
        self.assertEqual(len(result["indicators"]), 3)
        self.assertEqual({i["type"] for i in result["indicators"]},
                         {"unanswered_tcp_syns", "many_tcp_destination_ports", "dns_nxdomain_responses"})

    def test_thresholds(self):
        self.assertEqual(analyze(self.capture, Config(100, 100, 100))["indicators"], [])

    def test_empty_capture(self):
        write_pcap(self.capture, [])
        result = analyze(self.capture)
        self.assertEqual(result["packet_count"], 0)
        self.assertEqual(result["duration_seconds"], 0)
        self.assertIn("No packets.", render(result))

    def test_big_endian_and_nanoseconds(self):
        for endian in (">", "<"):
            for nano in (False, True):
                with self.subTest(endian=endian, nano=nano):
                    write_pcap(self.capture, [demo_packets()[0]], endian, nano)
                    self.assertEqual(len(list(read_capture(self.capture))), 1)
                    self.assertEqual(analyze(self.capture)["protocols"], {"TCP": 1})

    def test_truncated_record_rejected(self):
        self.capture.write_bytes(self.capture.read_bytes()[:-1])
        with self.assertRaisesRegex(CaptureError, "Truncated packet data"):
            analyze(self.capture)

    def test_bad_magic(self):
        self.capture.write_bytes(b"x" * 24)
        with self.assertRaisesRegex(CaptureError, "Unknown PCAP"):
            analyze(self.capture)

    def test_pcapng_rejected(self):
        self.capture.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\0" * 20)
        with self.assertRaisesRegex(CaptureError, "PCAPNG"):
            analyze(self.capture)

    def test_unsupported_linktype(self):
        raw = bytearray(self.capture.read_bytes())
        raw[20:24] = struct.pack("<I", 101)
        self.capture.write_bytes(raw)
        with self.assertRaisesRegex(CaptureError, "Only Ethernet"):
            analyze(self.capture)

    def test_packet_limit(self):
        with self.assertRaisesRegex(CaptureError, "Packet limit"):
            analyze(self.capture, Config(max_packets=3))

    def test_fragments_ignored(self):
        packet = parse_packet(ipv4(CLIENT, SERVER, 6, b"\0" * 20, fragment=0x2000))
        self.assertEqual(packet.protocol, "IPv4 fragment")
        self.assertIsNone(packet.dport)

    def test_vlan_tcp(self):
        raw = tcp(CLIENT, SERVER, 12345, 80, 2)
        tagged = raw[:12] + b"\x81\x00\x00\x01" + raw[12:]
        self.assertEqual(parse_packet(tagged).dport, 80)

    def test_truncated_udp_dns_not_counted(self):
        packet = parse_packet(udp(CLIENT, DNS, 1234, 53, dns_message(1))[:-2])
        self.assertTrue(packet.truncated)
        self.assertIsNone(dns_header(packet))

    def test_reverse_reset_counts_as_observed_response(self):
        write_pcap(self.capture, [tcp(CLIENT, SERVER, 12345, 80, 2),
                                  tcp(SERVER, CLIENT, 80, 12345, 4)])
        self.assertEqual(analyze(self.capture)["tcp"]["unanswered_syn_packets"], 0)

    def test_report_escaped(self):
        report = analyze(self.capture)
        report["capture"] = "<script>alert(1)</script>"
        html = render(report)
        self.assertNotIn("<script>", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("Content-Security-Policy", html)

    def test_report_write_no_overwrite(self):
        output = self.folder / "reports"
        report = analyze(self.capture)
        write_reports(report, output)
        self.assertEqual(json.loads((output / "report.json").read_text())["packet_count"], 26)
        with self.assertRaises(FileExistsError):
            write_reports(report, output)

    def test_cli_end_to_end(self):
        output = self.folder / "cli"
        result = subprocess.run([sys.executable, "-m", "netwatch", str(self.capture), "-o", str(output)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("26 packets; 3 heuristic indicators", result.stdout)
        self.assertTrue((output / "report.html").is_file())

    def test_cli_invalid_input(self):
        output = self.folder / "invalid"
        result = subprocess.run([sys.executable, "-m", "netwatch", str(self.folder / "missing"), "-o", str(output)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(output.exists())

    def test_invalid_thresholds(self):
        with self.assertRaises(ValueError):
            Config(syn_threshold=0)


if __name__ == "__main__":
    unittest.main()
