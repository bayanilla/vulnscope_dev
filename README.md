# VulnScope

**Network telemetry and vulnerability scans, correlated into reports for system owners.**

![VulnScope Explorer in 3D: each subnet is a platform and each host a pillar sized by risk, with outside addresses on the arc overhead (ARTEX sample)](screenshots/explorer_3d_artex.jpg)

VulnScope reads the logs and scans you already have and shows which vulnerable services were
actually reached, from where, and what happened next. Each run writes an executive summary, a
technical report and an interactive Explorer. It never scans, probes or contacts the hosts in your
data.

This is the one VulnScope repository. It replaces vulnScope PRO, VulnScope MAX and VulnScope ULTRA:
it carries all of MAX's features with ULTRA's faster engine and the same reports (see
[docs/ENGINE.md](docs/ENGINE.md) and [UPGRADE.md](UPGRADE.md)). Incident triage cases live in
their own tool: [vulnscope_incident](https://github.com/bayanilla/vulnscope_incident).

> **Proof of concept, for local use.** The upload page has no login and can read any folder your
> account (or the container) can. It listens on `127.0.0.1` only. Read
> [Upload page security](ARCHITECTURE.md#upload-page-security) before running it anywhere shared.

The command-line package is `vulnflow`.

## Quickstart

**Docker** (Linux, macOS, Windows, air-gapped networks). Download `compose.yaml` and `env.example`
from the [latest release](https://github.com/bayanilla/vulnScope/releases/latest) into an empty
folder, then:

```sh
cp env.example .env      # optional: data folder, runs folder, port, memory
docker compose pull
docker compose up -d
```

Open **http://127.0.0.1:8765/**, enter or browse to a folder of logs and scans, and click
**Analyze folder**. Stop it with `docker compose down`. The image includes
[Zeek](https://zeek.org), so packet captures work out of the box. Compose shares your home folder
read-only; set `VULNSCOPE_BROWSE` in `.env` to share an evidence drive instead (see
[Docker container](ARCHITECTURE.md#docker-container)). To build from source, clone this repository,
`cp .env.example .env` and run `docker compose up -d`. With no internet, load the image from the
release file instead; see [Air-gapped networks](ARCHITECTURE.md#air-gapped-networks-and-enclaves).

**Python 3.10 or later:**

```sh
python3 -m pip install -r requirements.txt   # DuckDB, the one dependency
python3 -m vulnflow serve                    # http://127.0.0.1:8080/
```

`python3 start_upload_page.py` does the same, picks a free port and opens the browser. Packet
captures also need Zeek on the PATH (or `VULNSCOPE_ZEEK=/path/to/zeek`). If the page doesn't load,
see [Troubleshooting](docs/TROUBLESHOOTING.md).

## See the output first

`example_output/` holds a finished run on a synthetic 250-host network. Open `explorer.html`,
`executive_summary.html` or `technical_report.html` in your browser, no install needed. To analyze
a bundled sample:

```sh
python3 -m vulnflow analyze samples/gootloader_seo_poisoning -o gootloader_output
python3 -m vulnflow compare-sample    # seven site reports from two companies, plus their comparison
```

Samples include a Gootloader intrusion, a two-company comparison, and ARTEX and CyberStrikeAI
agentic intrusions replayed from public reporting. All sample data is fabricated. See
[the sample guide](samples/README.md) and the [screenshot gallery](screenshots/README.md).

## How it works

1. **Read:** every file in the folder is detected by content and streamed into Parquet, so
   multi-GB log sets fit in bounded memory.
2. **Correlate:** DuckDB de-duplicates sessions seen by more than one sensor and, when scans are
   present, matches vulnerable services to the traffic that reached them.
3. **Report:** executive summary, technical report, Explorer, and CSV and JSON for ticketing and
   automation.

With telemetry alone, VulnScope reports observed connections, IPS/IDS alerts and exact IOC matches,
and marks vulnerability status as **unknown**. Details: [Architecture](ARCHITECTURE.md) and
[Methods](METHODS.md).

<a href="screenshots/diagram_end_to_end.png"><img src="screenshots/diagram_end_to_end.png" alt="VulnScope end to end: submit telemetry and a scan, the analysis steps, and the results" width="900"></a>

The whole path from submitting files to the results. The parts of the tool and how they connect are
in the [architecture diagram](screenshots/diagram_architecture.png). Both are draw.io files you
can edit; see [Diagrams](ARCHITECTURE.md#diagrams).

## What it reads

| Input | Formats | What it adds |
| --- | --- | --- |
| Zeek | TSV or JSON, Zui/Brim exports, Filebeat via Kibana CSV or NDJSON | Connections and protocol logs |
| Palo Alto | TRAFFIC and THREAT | Sessions and IPS alerts |
| Suricata | EVE JSON | IDS alerts |
| AWS VPC Flow Logs | Text with or without a header, CloudWatch and Athena exports, local Parquet; plain or `.gz` | Connections, with both directions of a session joined |
| AWS CloudTrail | S3 delivery (`.json.gz`, one `Records` array per file), JSON arrays, JSON lines, console CSV | API calls on its own table: built-in rules flag risky calls, callers are tied to hosts and flow logs, and the Explorer adds an AWS account node. Works with CloudTrail alone |
| Microsoft Defender for Endpoint | `DeviceNetworkEvents` and `DeviceNetworkInfo`: Defender portal CSV, Microsoft Sentinel / Log Analytics CSV or JSON, Graph `runHuntingQuery` JSON, streaming API (Event Hub / storage) records; plain or `.gz` | Connections, plus the process, command line and account behind each one and device names |
| Juniper SRX | `RT_FLOW_SESSION_CREATE`/`CLOSE`/`DENY` (also logical-system `_LS` and AppTrack), structured-data or plain syslog | Sessions with bytes, zones and the real server behind destination NAT |
| Cisco ASA and Firepower (FTD) | Syslog: connection built/teardown (302013-302021, 302303/302304), ACL and other denies (106xxx, 313004/313009, 710003/710005), Dynamic Filter (338xxx), URL messages (304001/304002), FTD connection, intrusion and file/malware events (430001-430005); raw lines inside Filebeat JSON too | Sessions with the real inside address behind NAT, interfaces as zones, denies; Dynamic Filter, intrusion and malware events as alerts; URLs, DNS queries, block-listed domains and file SHA-256s for IOC matching |
| F5 BIG-IP | AFM network firewall events (default syslog format, Splunk key=value); Telemetry Streaming JSON for AFM, ASM, LTM request logs and APM | Accepted and dropped connections (no byte counts); ASM attacks as alerts; request URLs for IOC matching |
| Flow records | nfdump, SIEM CSV exports | Connections |
| Any other network log | CSV/TSV with or without a header, JSON lines, Elasticsearch `_search` or elasticdump JSON, Kibana CSV, key=value (CEF, LEEF, FortiGate) | Columns worked out from their names (Elastic ECS, OCSF, Splunk CIM, Sentinel ASIM, CEF, LEEF) or their values; used straight away and flagged as a guess. Approve or correct the guess once on the results page and later files with that layout use it. See [Unknown log layouts](docs/UNKNOWN_LOGS.md) |
| Packet captures | `.pcap`, `.pcapng`, plain or `.gz` | Run through Zeek offline |
| Nessus | `.nessus` or CSV | Vulnerability findings |
| IOC list | CSV: `type,indicator[,source_url]`, or a plain list with one IP address (or domain, URL, hash, CVE) per line | Exact matches on IPs, domains, URLs, hashes, CVEs, packages. IP indicators are also looked for in every input file, whatever its format: text in any encoding, `.gz`/`.bz2`/`.xz`, zip and tar archives, Excel, Word, PowerPoint and OpenDocument files, Parquet, and the text written in binary files. Those hits show as "line(s) in <file>" (or rows, paragraphs, strings); turn off with `--no-ioc-text-sweep`. See [IOC addresses in any file](docs/UNKNOWN_LOGS.md#ioc-addresses-in-any-file) |
| Network map | `network_map.csv` (`cidr,name,type`) | Names cloud networks such as AWS VPCs |
| Known scanners | `known_scanners.csv` (`address,name`) | Labels your own scanners "expected" instead of "review" |

If detection guesses a format wrong, force it with `--format file.csv=paloalto`.
[Methods](METHODS.md#inputs-and-normalization) lists what each source can and cannot contribute.

## Analyze your data

The start page lists your **investigations**. Click **New investigation**, give it a title, point
it at a folder (or upload files) and click **Create case and analyze folder**. Severity, network,
ticket, owner and scope are optional. The case opens on **Triage** when the analysis is done: its
page links to the results and the Explorer, keeps notes and a timeline, and **Add data** analyzes
more evidence together with what the case already has. A case moves Intake → Analysis → Triage →
Remediation → Report & close. From Remediation on, the case page links an **incident report** with
its indicators (CSV, STIX 2.1) and evidence manifest; closing the case saves the final version with it.
Remediation → Report & close. On the **Team** page (`/team`) add your analysts, choose who you
are and set SLA targets; cases can then be assigned, and the list shows each case's SLA clock.
Remediation → Report & close. **Metrics** (`/metrics`) shows how many cases come in and close, how
long they take and how they end, by period, network and severity.
Remediation → Report & close.
**Observables** lists the indicators, hosts and CVEs seen across cases, marks those in more than one,
and keeps a watchlist that every new case analysis also looks for.

To analyze without a case, use **Analyze files** (`/analyze`). On that page:

1. Optionally fill in **Report details** to name the run and its network. These label the reports
   and group runs in Compare reports.
2. Optionally set **Options**: your internal networks (the default is RFC 1918, CGNAT, loopback,
   link-local and ULA ranges), an IOC list, and **Skip full copies** for large inputs. They apply to
   a folder run and to uploads alike.
3. Enter a folder path or click **Browse…**, then **Analyze folder**. Files are read where they
   sit; nothing is copied. Or open **Upload files instead** (up to 1 GB per upload by default).

From the command line:

```sh
python3 -m vulnflow analyze /path/to/case -o out --internal-net 10.0.0.0/8
python3 -m vulnflow explore /path/to/case        # analyze and open the Explorer
```

**Several sites or companies.** One analysis treats a folder as one network. To keep sites apart,
give each its own folder and add a `sites.csv`; see [Compare reports](docs/COMPARE.md#several-sites-in-one-folder).

**Large inputs.** DuckDB sizes itself to the machine and spills to disk; plan for free disk about
the size of the uncompressed logs. `--workdir` (or `VULNSCOPE_WORKDIR`) moves the temporary files.
See [Large inputs](ARCHITECTURE.md#large-inputs-and-resource-sizing).

## Read the results

Every scored finding has a priority from **P1** (act now) to **P4** (routine) and a plain-English
rationale built from CVSS, exploit availability, observed exposure and blast radius. Indicators are
graded so reports never overstate them:

- **Lead, not confirmed:** worth investigating, for example a return connection to an outside
  address that reached the vulnerable service, or an unblocked IPS/IDS alert.
- **Likely exploitation:** an unblocked alert on the vulnerable service **and** follow-on behaviour
  from the host. Reports ask for incident response and host forensics; they never state a
  compromise as confirmed.

No traffic means "not observed by these sensors", not "safe". Scanned hosts never seen on the wire,
and active servers never scanned, are listed as coverage gaps. The reports also warn when the
sensor looks unreliable (packet loss, or one-direction capture).

**The Explorer** (`explorer.html`, one offline file) shows the same run as a 3D or flat map, an
Attack paths view of the likeliest ways in, a Timeline of every flow, and an Investigate view that
follows one lead outward entity by entity. Click a host to see who it talked to inside and out. Press **?** in any view for help; the
[Explorer guide](docs/EXPLORER.md) covers the controls.

![Explorer overview of the synthetic 250-host example run in 3D, with the host list grouped by subnet](screenshots/explorer_current_overview.jpg)

- **Find host, IP, CVE** also searches traffic. Type an IP and it finds every host that exchanged
  traffic with it, outside (north/south) or inside (east/west). A partial address (`198.51.100.`) or a
  range (`198.51.100.0/24`) works too, and clicking a result opens that host's card filtered to the
  address. Opened through VulnScope, the search covers every host's full lists, not only the top 2,000
  kept in the page.
- **Investigate** (N, or **Investigate from here** on a host) builds an investigation graph from one
  lead: hosts, outside addresses, services, findings, CVEs, IPS alerts, IOC domains and source
  articles, joined by labelled arrows. Each entity offers pivots, such as who reached this host or
  which hosts share this CVE. Pivots are checkboxes, so unchecking one takes back what it added.
  The start host's outside addresses open to its left and everything else to its right. Tree, Radial
  and Organic layouts are available, and nothing is looked up online.

![Investigate view of web02: outside addresses and an IPS alert on the left; services, findings, a CVE and IOC domains on the right](screenshots/explorer_investigate.jpg)

For a guided walk-through, analyze the Gootloader sample and follow `hr-ws-07` in the Timeline.
[Methods](METHODS.md) explains every score and estimate.

## What each run writes

- Executive summary and technical report, as Markdown and standalone HTML (print or save as PDF
  from your browser)
- `explorer.html`, the offline Explorer
- `correlated_findings.csv` for ticketing and `results.json` for automation
- Normalized inputs under `normalized/` (skip the large copies with `--no-normalized-copies`)
- `hostile_activity.svg`, and the Security Assistant brief and audit log when used

To reopen a saved run with the current version, choose its output folder on the upload page and
click **Open report**. Keep `explorer.html` with `results.json`: it holds the traffic the Explorer
is drawn from.

## More features

- **Compare reports:** find IOCs and vulnerabilities shared across runs and networks, and draw
  every network on one map. [Guide](docs/COMPARE.md)
- **Security Assistant:** ask about hosts, CVEs and IOCs. Offline by default with no AI and nothing
  sent; optionally Claude, OpenAI or a local model. [Guide](docs/SECURITY_ASSISTANT.md)
- **Branding and themes:** your name and logo on every report, and seven
  themes. [Guide](docs/BRANDING.md)

## Privacy

| Topic | What to expect |
| --- | --- |
| Target contact | Never scans, probes or resolves anything in your data. Zeek reads captures offline. |
| Outbound connections | Only four, each tied to a feature: IOC article previews, Cloudflare Radar, a hosted Security Assistant model, and article briefs. See [Methods](METHODS.md#privacy-and-outbound-network-use). |
| Offline mode | `VULNSCOPE_OFFLINE=1` turns off article previews only. On air-gapped systems, also leave Radar and AI providers unconfigured. |
| API keys | Held in memory only, never written to disk, logs or reports. |
| Retention | Runs stay on disk, readable by your account only, until you delete them. Reports are not encrypted. |
| Deployment | Local use. A shared server needs `--allow-remote` behind your SSO proxy and its own security review. |

Every numeric bound is listed in [Configured limits](docs/LIMITS.md).

## Updating

Run `docker compose pull && docker compose up -d` (from source: `git pull`, then
`docker compose up -d --build`), then analyze your data again. Each run keeps the version it was
made with. Settings, runs and branding are kept. Coming from PRO, MAX or ULTRA? See
[UPGRADE.md](UPGRADE.md).

## Documentation

| Doc | Covers |
| --- | --- |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Port in use, proxies, updates that don't show, Docker on macOS |
| [Methods](METHODS.md) | Formats, correlation and scoring, Explorer estimates, what VulnScope cannot establish |
| [Architecture](ARCHITECTURE.md) | Pipeline, large inputs, Docker, air-gapped bundle, upload page security |
| [Diagrams](ARCHITECTURE.md#diagrams) | Architecture and end-to-end workflow, as draw.io files and pictures |
| [Explorer](docs/EXPLORER.md) | Views, controls, deep links, supported browsers |
| [Compare reports](docs/COMPARE.md) | Comparisons, several sites, the all-networks map |
| [Security Assistant](docs/SECURITY_ASSISTANT.md) | Providers, redaction, article briefs, command-line use |
| [Branding](docs/BRANDING.md) | Name, logo, themes |
| [Development](DEVELOPMENT.md) | Tests, benchmarks, builds and releases |
| [Local API](API.md) | The upload page's HTTP routes |
| [Configured limits](docs/LIMITS.md) | Every numeric bound in one table |
| [Engine](docs/ENGINE.md) | The DuckDB engine changes carried over from ULTRA, and their speed |
| [Upgrade](UPGRADE.md) | Moving from vulnScope PRO, VulnScope MAX or ULTRA |
| [Changelog](CHANGELOG.md) | Notable changes per release |

## License

MIT. See [LICENSE](LICENSE). The Múcaro browser tab icon keeps its original MIT attribution in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
