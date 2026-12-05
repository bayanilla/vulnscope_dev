"""Cisco ASA and Firepower (FTD) syslog: the reader in vulnflow/parsers/cisco.py."""
import json
import unittest

from tests.test_fallback_layouts import Base, read, threats


class Cisco(Base):
    ASA = """Dec 05 2025 12:00:00: %ASA-6-302013: Built inbound TCP connection 1001 for outside:203.0.113.5/51515 (203.0.113.5/51515) to inside:10.0.0.5/443 (198.51.100.20/443)
Dec 05 2025 12:00:09: %ASA-6-302014: Teardown TCP connection 1001 for outside:203.0.113.5/51515 to inside:10.0.0.5/443 duration 0:00:09 bytes 15320 TCP FINs from outside
Dec 05 2025 12:00:10: %ASA-6-302015: Built outbound UDP connection 1002 for outside:8.8.8.8/53 (8.8.8.8/53) to inside:10.0.0.7/53001 (198.51.100.21/53001)
Dec 05 2025 12:00:11: %ASA-6-302016: Teardown UDP connection 1002 for outside:8.8.8.8/53 to inside:10.0.0.7/53001 duration 0:00:01 bytes 120
Dec 05 2025 12:00:12: %ASA-6-302013: Built inbound TCP connection 1003 for outside:203.0.113.9/40000 (203.0.113.9/40000) to inside:10.0.0.5/22 (198.51.100.20/22)
Dec 05 2025 12:00:42: %ASA-6-302014: Teardown TCP connection 1003 for outside:203.0.113.9/40000 to inside:10.0.0.5/22 duration 0:00:30 bytes 0 SYN Timeout
Dec 05 2025 12:00:13: %ASA-4-106023: Deny tcp src outside:192.0.2.66/41000 dst inside:10.0.0.5/3389 by access-group "outside_access_in" [0x0, 0x0]
Dec 05 2025 12:00:14: %ASA-6-106100: access-list outside-acl permitted tcp outside/1.1.1.1(12345) -> inside/10.0.0.9(1357) hit-cnt 1 first hit [0x1, 0x2]
Dec 05 2025 12:00:15: %ASA-2-106001: Inbound TCP connection denied from 192.0.2.70/5555 to 10.0.0.5/23 flags SYN on interface outside
Dec 05 2025 12:00:16: %ASA-6-302020: Built inbound ICMP connection for faddr 192.0.2.80/1 gaddr 198.51.100.20/0 laddr 10.0.0.5/0 type 8 code 0
Dec 05 2025 12:00:17: %ASA-5-111008: User 'enable_15' executed the 'write mem' command.
"""
    FTD = """Dec  5 12:00:00 ftd1 %FTD-1-430002: EventPriority: Low, FirstPacketSecond: 2025-12-05T12:00:00Z, AccessControlRuleAction: Allow, SrcIP: 10.0.0.8, DstIP: 203.0.113.44, SrcPort: 50000, DstPort: 443, Protocol: tcp
Dec  5 12:00:05 ftd1 %FTD-1-430003: EventPriority: Low, FirstPacketSecond: 2025-12-05T12:00:00Z, AccessControlRuleAction: Allow, SrcIP: 10.0.0.8, DstIP: 203.0.113.44, SrcPort: 50000, DstPort: 443, Protocol: tcp, IngressZone: inside, URL: https://bad.example/x, InitiatorBytes: 900, ResponderBytes: 4000
Dec  5 12:00:06 ftd1 %FTD-1-430003: FirstPacketSecond: 2025-12-05T12:00:06Z, AccessControlRuleAction: Block, SrcIP: 192.0.2.5, DstIP: 10.0.0.8, SrcPort: 40000, DstPort: 445, Protocol: tcp, DNSQuery: evil.example
"""

    def test_asa_connections_and_denies(self):
        fmt, stats, flows, _ = read(self.write("asa.log", self.ASA))
        self.assertEqual(fmt, "cisco")
        got = [(f.src_ip, f.dst_ip, f.dst_port, f.action, f.established, f.bytes_out) for f in flows]
        self.assertEqual(got, [("203.0.113.5", "10.0.0.5", 443, "allow", True, 15320),
                               ("10.0.0.7", "8.8.8.8", 53, "allow", True, 120),
                               ("203.0.113.9", "10.0.0.5", 22, "allow", False, 0),
                               ("192.0.2.66", "10.0.0.5", 3389, "deny", False, 0),
                               ("1.1.1.1", "10.0.0.9", 1357, "allow", True, 0),
                               ("192.0.2.70", "10.0.0.5", 23, "deny", False, 0),
                               ("192.0.2.80", "10.0.0.5", None, "allow", True, 0)])
        self.assertEqual(flows[0].ts.isoformat(), "2025-12-05T12:00:00+00:00")
        self.assertEqual(stats.dropped["Cisco message 111008 (not a connection message)"], 1)

    def test_ftd_connection_events(self):
        _, stats, flows, events = read(self.write("ftd.log", self.FTD))
        self.assertEqual([(f.src_ip, f.bytes_out, f.bytes_in, f.action) for f in flows],
                         [("10.0.0.8", 900, 4000, "allow"), ("192.0.2.5", 0, 0, "deny")])
        self.assertEqual([e.fields for e in events], [{"url": "https://bad.example/x"}, {"domain": "evil.example"}])
        self.assertTrue(any("430002" in n for n in stats.notes))


class CiscoMoreMessages(Base):
    """Message forms seen in real exports (written here from Cisco's syslog guides, not copied)."""
    LINES = """<166>Dec 05 2025 12:10:00 asa1 : %ASA-session-6-302013: Built inbound Probe TCP connection 7 for outside:203.0.113.5/50001 (203.0.113.5/50001) to inside:10.0.0.5/443 (198.51.100.20/443)
<166>Dec 05 2025 12:10:04 asa1 : %ASA-session-6-302014: Teardown Probe TCP connection 7 for outside:203.0.113.5/50001 to inside:10.0.0.5/443 duration 0:00:04 bytes 900 TCP FINs
<164>Dec 05 2025 12:10:05 asa1 : %ASA-4-106023: Deny protocol 47 src outside:192.0.2.9 dst inside:10.0.0.6 by access-group "in" [0x0, 0x0]
<164>Dec 05 2025 12:10:06 asa1 : %ASA-4-106023: Deny icmp src outside:2001:db8::9 dst inside:2001:db8::5 (type 128, code 0) by access-group "in"
<164>Dec 05 2025 12:10:07 asa1 : %ASA-4-106023: Deny udp src dmz:10.9.0.4/5353(LOCAL\\svc) dst v1:outside:198.51.100.9/53 by access-group "dmz" [0x0, 0x0]
<166>Dec 05 2025 12:10:08 asa1 : %ASA-6-302016: Teardown UDP connection 8 for outside:192.0.2.1/67 to NP Identity Ifc:255.255.255.255/68 duration 0:00:01 bytes 300
<162>Dec 05 2025 12:10:09 asa1 : %ASA-2-106006: Deny inbound UDP from 192.0.2.20/40001 to 10.0.0.7/161 on interface outside
<166>Dec 05 2025 12:10:10 asa1 : %ASA-6-106015: Deny TCP (no connection) from 10.0.0.5/443 to 203.0.113.8/51000 flags RST on interface inside
<164>Dec 05 2025 12:10:11 asa1 : %ASA-4-313004: Denied ICMP type=0, from laddr 10.0.0.5 on interface inside to 192.0.2.30: no matching session
<163>Dec 05 2025 12:10:12 asa1 : %ASA-3-710003: TCP access denied by ACL from 192.0.2.40/41000 to outside:198.51.100.1/22
<166>Dec 05 2025 12:10:13 asa1 : %ASA-6-106100: access-list in permitted tcp outside/192.0.2.41(41001)(LOCAL\\bob) -> inside/10.0.0.8(8443) hit-cnt 1 first hit [0x1, 0x2]
<164>Dec 05 2025 12:10:14 asa1 : %ASA-4-338008: Dynamic Filter dropped blacklisted TCP traffic from inside:10.0.0.9/50500 (198.51.100.2/50500) to outside:203.0.113.66/443 (203.0.113.66/443), destination 203.0.113.66 resolved from dynamic list: c2.bad.example, threat-level: very-high, category: Malware
<165>Dec 05 2025 12:10:15 asa1 : %ASA-5-304002: Access denied URL http://bad.example/payload SRC 10.0.0.10 DEST 203.0.113.70 on interface inside
<162>Dec 05 2025 12:10:16 asa1 : %ASA-2-106006: message repeated 3 times: [ Deny inbound UDP from 192.0.2.21/40002 to 10.0.0.7/161 on interface outside]
<166>Dec 05 2025 12:10:17 asa1 : %ASA-6-305011: Built dynamic TCP translation from inside:10.0.0.5/50001 to outside:198.51.100.20/50001
"""

    def test_asa_forms(self):
        self.maxDiff = None
        path = self.write("asa2.log", self.LINES)
        fmt, stats, flows, events = read(path)
        self.assertEqual(fmt, "cisco")
        got = [(f.src_ip, f.dst_ip, f.dst_port, f.proto, f.action) for f in flows]
        self.assertEqual(got, [
            ("203.0.113.5", "10.0.0.5", 443, "tcp", "allow"),
            ("192.0.2.9", "10.0.0.6", None, "47", "deny"),
            ("2001:db8::9", "2001:db8::5", None, "icmp", "deny"),
            ("10.9.0.4", "198.51.100.9", 53, "udp", "deny"),
            ("255.255.255.255", "192.0.2.1", 67, "udp", "allow"),
            ("192.0.2.20", "10.0.0.7", 161, "udp", "deny"),
            ("203.0.113.8", "10.0.0.5", 443, "tcp", "deny"),       # stray reset: client put first
            ("10.0.0.5", "192.0.2.30", None, "icmp", "deny"),
            ("192.0.2.40", "198.51.100.1", 22, "tcp", "deny"),
            ("192.0.2.41", "10.0.0.8", 8443, "tcp", "allow"),
            ("10.0.0.9", "203.0.113.66", 443, "tcp", "deny"),
            ("10.0.0.10", "203.0.113.70", None, "tcp", "deny"),
            ("192.0.2.21", "10.0.0.7", 161, "udp", "deny")])
        self.assertEqual(flows[0].bytes_out, 900)
        self.assertEqual([e.fields for e in events], [{"domain": "c2.bad.example"}, {"url": "http://bad.example/payload"}])
        found = threats(path)
        self.assertEqual([(t.dst_ip, t.action) for t in found], [("203.0.113.66", "block")])
        self.assertIn("c2.bad.example", found[0].name)
        self.assertEqual(stats.dropped["Cisco message 305011: NAT translation (the connection is logged separately)"], 1)

    def test_connection_id_reused_before_teardown(self):
        text = ("Dec 05 2025 12:00:00: %FTD-6-302013: Built inbound TCP connection 5 for outside:192.0.2.1/1000 "
                "(192.0.2.1/1000) to inside:10.0.0.1/443 (10.0.0.1/443)\n"
                "Dec 05 2025 12:00:01: %FTD-6-302013: Built inbound TCP connection 5 for outside:192.0.2.2/1001 "
                "(192.0.2.2/1001) to inside:10.0.0.2/443 (10.0.0.2/443)\n")
        _, _, flows, _ = read(self.write("reuse.log", text))
        self.assertEqual(sorted(f.src_ip for f in flows), ["192.0.2.1", "192.0.2.2"])

    def test_ftd_intrusion_file_and_bypass(self):
        text = """2025-12-05T12:20:00Z ftd1 %FTD-1-430001: SrcIP: 203.0.113.80, DstIP: 10.0.0.20, SrcPort: 41000, DstPort: 80, Protocol: tcp, Priority: 1, GID: 1, SID: 2000001, Revision: 3, Message: WEB-ATTACK example traversal, InlineResult: Blocked
2025-12-05T12:20:01Z ftd1 %FTD-1-430005: SrcIP: 10.0.0.21, DstIP: 203.0.113.81, SrcPort: 52000, DstPort: 80, Protocol: tcp, FileDirection: Download, FileAction: Malware Block, FileSHA256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, FileName: x.exe, ThreatName: Example.Trojan, URI: http://203.0.113.81/x.exe
2025-12-05T12:20:02Z ftd1 %FTD-6-302303: Built TCP state-bypass connection 9 from vpn:10.8.0.2/60000 (10.8.0.2/60000) to adm:10.0.0.30/5044 (10.0.0.30/5044)
2025-12-05T12:20:09Z ftd1 %FTD-6-302304: Teardown TCP state-bypass connection 9 from vpn:10.8.0.2/60000 to adm:10.0.0.30/5044 duration 0:00:07 bytes 4096 TCP FINs
2025-12-05T12:20:10Z ftd1 %FTD-1-430002: SrcIP: 10.0.0.22, DstIP: 203.0.113.90, SrcPort: 53000, DstPort: 443, Protocol: tcp, AccessControlRuleAction: Allow
2025-12-05T12:20:11Z ftd1 %FTD-1-430002: SrcIP: 10.0.0.23, DstIP: 203.0.113.91, SrcPort: 53001, DstPort: 443, Protocol: tcp, AccessControlRuleAction: Allow
2025-12-05T12:20:15Z ftd1 %FTD-1-430003: SrcIP: 10.0.0.22, DstIP: 203.0.113.90, SrcPort: 53000, DstPort: 443, Protocol: tcp, AccessControlRuleAction: Allow, InitiatorBytes: 10, ResponderBytes: 20
"""
        path = self.write("ftd2.log", text)
        _, stats, flows, events = read(path)
        self.assertEqual([(f.src_ip, f.dst_ip, f.bytes_out) for f in flows],
                         [("10.8.0.2", "10.0.0.30", 4096), ("10.0.0.22", "203.0.113.90", 10),
                          ("10.0.0.23", "203.0.113.91", 0)])
        self.assertEqual(events[0].fields["hash"], "a" * 64)
        self.assertEqual(events[0].fields["url"], "http://203.0.113.81/x.exe")
        found = threats(path)
        self.assertEqual([(t.src_ip, t.action) for t in found], [("203.0.113.80", "block"), ("10.0.0.21", "block")])
        self.assertIn("2000001", found[0].name)
        self.assertIn("Example.Trojan", found[1].name)


class CiscoInsideFilebeat(Base):
    """The raw syslog line shipped inside a Filebeat / Elastic Agent JSON document."""

    def test_raw_line_shipped_in_message(self):
        raw = ("<166>Dec 05 2025 12:00:00 asa1 : %ASA-6-302013: Built inbound TCP connection 1 for "
               "outside:203.0.113.5/51515 (203.0.113.5/51515) to inside:10.0.0.5/443 (10.0.0.5/443)")
        docs = [{"@timestamp": "2025-12-05T12:00:00Z", "message": raw, "input": {"type": "udp"}},
                {"@timestamp": "2025-12-05T12:00:03Z", "message": raw.replace("302013: Built inbound",
                                                                             "302013: Built inbound").replace(
                    "connection 1 ", "connection 2 ").replace("51515", "51516")}]
        fmt, _, flows, _ = read(self.write("filebeat.ndjson", "\n".join(json.dumps(d) for d in docs) + "\n"))
        self.assertEqual(fmt, "cisco")
        self.assertEqual([(f.src_ip, f.src_port, f.dst_port) for f in flows],
                         [("203.0.113.5", 51515, 443), ("203.0.113.5", 51516, 443)])


if __name__ == "__main__":
    unittest.main()
