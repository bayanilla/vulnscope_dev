# Microsoft Defender for Endpoint sample

Synthetic Defender for Endpoint exports for a fictional 14-device company (Halden Logistics). All
names, accounts and addresses are made up; outside addresses are documentation ranges. Regenerate
with `python3 -m vulnflow.sample_mde samples/mde_endpoint_network`.

- `DeviceNetworkEvents.csv`: advanced hunting results as downloaded from the Defender portal.
- `DeviceNetworkInfo.csv`: each device's adapter, MAC and addresses.
- `eventhub_web01.json`: the web server's rows as the streaming API delivers them to an Event Hub
  (one message per line).

Storyline: on `hl-ws04` (10.20.1.14), Word starts PowerShell, which beacons every five minutes to
198.51.100.77 (`cdn-sync.example.net`); `rundll32.exe` follows on port 8443 and opens a listener on
4444. The operator sweeps 10.20.0.0/24 for SMB, copies a service to `hl-fs01` over 445, RDPs to
`hl-sql01`, and `rclone.exe` on the file server uploads to 203.0.113.50. The web server takes
ordinary HTTPS from the internet and failed RDP attempts from 192.0.2.199.

Analyze the folder and open `hl-ws04` in the Explorer: its card lists the processes and accounts
behind its connections, with their command lines.
