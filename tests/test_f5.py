"""F5 BIG-IP AFM, ASM, LTM and Telemetry Streaming: the reader in vulnflow/parsers/f5.py."""
import json
import unittest

from tests.test_fallback_layouts import Base, read, threats


class F5(Base):
    def test_default_and_splunk_formats(self):
        text = ('Dec  5 12:01:00 bigip1 info tmm[1]: "192.0.2.1","bigip1","Virtual Server","/Common/vs_web",'
                '"198.51.100.50","10.3.0.10","51515","443","/Common/external","TCP","0","/Common/r","Accept",""\n'
                'Dec  5 12:01:06 bigip1 info tmm[1]: date_time="Dec 05 2025 12:01:06" context_type="Global" '
                'src_ip="203.0.113.67" dest_ip="10.3.0.11" src_port="40002" dest_port="22" ip_protocol="TCP" '
                'acl_rule_name="r9" action="Drop" drop_reason="Policy"\n')
        fmt, _, flows, _ = read(self.write("afm.log", text))
        self.assertEqual(fmt, "f5")
        self.assertEqual([(f.src_ip, f.dst_port, f.action) for f in flows],
                         [("198.51.100.50", 443, "allow"), ("203.0.113.67", 22, "deny")])
        self.assertEqual(flows[1].ts.isoformat(), "2025-12-05T12:01:06+00:00")



class F5TelemetryStreaming(Base):
    def test_ts_json_afm_asm_ltm(self):
        docs = [
            {"acl_rule_name": "r1", "action": "Drop", "date_time": "Dec 05 2025 12:30:00", "source_ip": "203.0.113.4",
             "source_port": "40000", "dest_ip": "10.3.0.10", "dest_port": "22", "ip_protocol": "TCP",
             "vlan": "/Common/external", "telemetryEventCategory": "AFM"},
            {"ip_client": "203.0.113.5", "src_port": "40001", "dest_ip": "10.3.0.11", "dest_port": "443",
             "request_status": "blocked", "attack_type": "Path Traversal", "uri": "/../etc/passwd",
             "date_time": "2025-12-05 12:30:01", "telemetryEventCategory": "ASM"},
            {"event_source": "request_logging", "event_timestamp": "2025-12-05T12:30:02.000Z",
             "client_ip": "198.51.100.7", "server_ip": "10.3.0.12", "http_uri": "/login",
             "telemetryEventCategory": "LTM"},
            {"hostname": "bigip1", "ClientIP": "198.51.100.8", "HitCount": "4", "telemetryEventCategory": "AVR"}]
        path = self.write("ts.json", "\n".join(json.dumps(d) for d in docs) + "\n")
        fmt, stats, flows, events = read(path)
        self.assertEqual(fmt, "f5")
        self.assertEqual([(f.src_ip, f.dst_ip, f.dst_port, f.action) for f in flows],
                         [("203.0.113.4", "10.3.0.10", 22, "deny"), ("203.0.113.5", "10.3.0.11", 443, "deny"),
                          ("198.51.100.7", "10.3.0.12", None, "allow")])
        self.assertEqual([e.fields for e in events], [{"url": "/../etc/passwd"}, {"url": "/login"}])
        self.assertEqual([t.name for t in threats(path)], ["F5 ASM: Path Traversal"])
        self.assertEqual(stats.dropped["F5 AVR record (statistics, not a connection)"], 1)


if __name__ == "__main__":
    unittest.main()
