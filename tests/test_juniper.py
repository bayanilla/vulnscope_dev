"""Juniper SRX session logs: the reader in vulnflow/parsers/juniper.py."""
import unittest

from tests.test_fallback_layouts import Base, read


class Juniper(Base):
    SD = ('<14>1 2025-12-05T14:55:07.188+00:00 srx1 RT_FLOW - RT_FLOW_SESSION_{kind} [junos@2636.1.1.1.2.129 '
          '{extra}source-address="10.1.1.5" source-port="52000" destination-address="198.51.100.10" '
          'destination-port="443" service-name="junos-https" nat-destination-address="{nat}" '
          'nat-destination-port="443" protocol-id="6" policy-name="p" source-zone-name="untrust" '
          'destination-zone-name="dmz" session-id-32="41"{tail}] session')

    def test_structured_data_create_close_deny_and_nat(self):
        lines = [self.SD.format(kind="CREATE", extra="", nat="10.2.0.20", tail=""),
                 self.SD.format(kind="CLOSE", extra='reason="TCP FIN" ', nat="10.2.0.20",
                                tail=' packets-from-client="5" bytes-from-client="500" packets-from-server="4" '
                                     'bytes-from-server="3000"'),
                 self.SD.format(kind="DENY", extra="", nat="198.51.100.10", tail="").replace('session-id-32="41"', "")]
        fmt, stats, flows, _ = read(self.write("srx.log", "\n".join(lines) + "\n"))
        self.assertEqual(fmt, "juniper")
        self.assertEqual(len(flows), 2)
        close, deny = flows
        self.assertEqual((close.dst_ip, close.bytes_out, close.bytes_in, close.src_zone), ("10.2.0.20", 500, 3000, "untrust"))
        self.assertEqual((deny.action, deny.dst_ip), ("deny", "198.51.100.10"))
        self.assertTrue(any("destination NAT" in n for n in stats.notes))

    def test_plain_text_form(self):
        text = ("Dec  5 12:00:02 srx2 RT_FLOW: RT_FLOW_SESSION_CLOSE: session closed response received: "
                "10.1.1.6/50000->8.8.8.8/53 0x0 junos-dns-udp 10.1.1.6/50000->8.8.8.8/53 0x0 N/A N/A N/A N/A 17 "
                "allow-dns trust untrust 99 1(70) 1(120) 1 UNKNOWN\n")
        _, _, flows, _ = read(self.write("srx.txt", text))
        self.assertEqual((flows[0].proto, flows[0].dst_port, flows[0].bytes_out, flows[0].bytes_in), ("udp", 53, 70, 120))


class JuniperMore(Base):
    def test_logical_system_and_apptrack(self):
        rec = ('<14>1 2025-12-05T15:00:0{s}Z srx1 RT_FLOW - {msg} [junos@2636.1.1.1.2.129 {extra}'
               'source-address="{src}" source-port="5000{s}" destination-address="198.51.100.{s}" '
               'destination-port="443" service-name="junos-https" protocol-id="6" application="SSL"{tail}]')
        counts = ' bytes-from-client="10" bytes-from-server="20" packets-from-server="1"'
        lines = [rec.format(s=1, msg="RT_FLOW_SESSION_DENY_LS", extra="", src="10.1.1.1", tail=""),
                 rec.format(s=2, msg="RT_FLOW_SESSION_CLOSE", extra='reason="TCP FIN" ', src="10.1.1.2", tail=counts),
                 rec.format(s=2, msg="APPTRACK_SESSION_CLOSE", extra='reason="TCP FIN" ', src="10.1.1.2", tail=counts),
                 rec.format(s=3, msg="APPTRACK_SESSION_VOL_UPDATE", extra="", src="10.1.1.3", tail=counts)]
        fmt, stats, flows, _ = read(self.write("srx2.log", "\n".join(lines) + "\n"))
        self.assertEqual(fmt, "juniper")
        self.assertEqual([(f.src_ip, f.action) for f in flows],
                         [("10.1.1.1", "deny"), ("10.1.1.2", "allow"), ("10.1.1.3", "allow")])
        self.assertTrue(any("only from AppTrack" in n for n in stats.notes))
        self.assertTrue(any("not counted again" in n for n in stats.notes))


if __name__ == "__main__":
    unittest.main()
