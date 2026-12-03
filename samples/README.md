# VulnScope synthetic sample

Choose one of the folders directly under `samples/`:

- `scan_and_telemetry/` contains the 250-host network telemetry, Nessus and CSV scan findings,
  five fabricated IOC storylines, and an IOC CSV that links exact matches to source articles.
- `telemetry_only/` contains the same network records without scan or IOC files: a generic flow CSV,
  Palo Alto firewall traffic and IPS alerts, NetFlow, Zeek connection, DNS, and Modbus logs, and a
  Zeek notice. Vulnerability status is therefore unknown, while connections and alerts remain visible.
- `hosts_onprem_and_aws/` is a separate, larger example: 4,324 hosts at a fictional company whose
  on-prem network extends into AWS. It has a Nessus scan of every host, Palo Alto firewall traffic
  and IPS alerts, a Zeek connection log, AWS VPC Flow Logs for two VPCs, and an AWS CloudTrail file. See
  [the host sample](#the-4324-host-sample-on-prem-and-aws) below.
- `aws_cloudtrail_only/` holds only the AWS CloudTrail file from the host sample, as CloudTrail
  delivers it to S3. With no network logs the Explorer centres on the AWS account: identities and the
  resources they touched stand in for hosts. See [the CloudTrail story](#aws-cloudtrail-in-the-host-sample).
- `gootloader_seo_poisoning/` replays one published intrusion, from a poisoned search result to the
  domain controllers, as Zeek, Suricata, Palo Alto and Nessus data for a fictional 115-host company.
  See [the Gootloader sample](#the-gootloader-sample-seo-poisoning-to-domain-control) below.
- `compare_two_companies/` is for **Compare reports**: six more sites of two fictional companies, one
  of them the Gootloader sample's company, in one folder per company (`corvane/`, `ridgeline/`) with a
  folder per site and a `sites.csv` naming each site's report and company. **Analyze folder** on it
  makes six site reports and opens their comparison, one cluster per company;
  `python3 -m vulnflow compare-sample` adds the Gootloader sample as Ridgeline's head office and loads
  all seven. See [the Compare sample](#the-compare-sample-two-companies-seven-sites) below.
- `artex_ai_agentic_intrusion/` and `cyberstrike_ai_fortigate_intrusion/` replay public reporting on two
  agentic offensive frameworks (ARTEX and CyberStrikeAI) against fictional companies, as Zeek, Suricata
  and Nessus data. See [the agentic framework samples](#the-agentic-offensive-framework-samples-artex-ai-and-cyberstrike-ai) below.
- `mde_endpoint_network/` is Microsoft Defender for Endpoint network data (`DeviceNetworkEvents`,
  `DeviceNetworkInfo`, and Event Hub streaming records) for a fictional 14-device company, with the
  process, command line and account behind each connection. See its own README.

On the upload page, choose either subfolder under **Analyze files with VulnScope** and click
**Analyze folder**. The scan-backed folder's executive report, technical report, and Explorer show
28 matched indicators across five source articles. Click a matched indicator to see its article
overview and full source link.

The repository also includes prebuilt reports in `example_output/`. Open
`example_output/explorer.html` locally to explore the same scenario immediately. GitHub's source
preview does not run the interactive HTML.

## Scenario

This combines the existing 250-host sample with fabricated events on five of its hosts. A web server
receives a synthetic exploitation alert, then contacts addresses reported in [Sansec's StyleSmuggler
research](https://sansec.io/research/stylesmuggler-0day), including a large outbound transfer to a
reported C2 address. A Linux server matches indicators from [Unit 42's Linux campaign
research](https://unit42.paloaltonetworks.com/ai-campaign-targets-linux-infrastructure/), and a Windows
workstation matches [Microsoft's RedFlick research](https://www.microsoft.com/en-us/security/blog/2026/09/29/star-blizzard-refines-phishing-and-malware-delivery-with-the-redflick-technique/).
Another Windows host has DNS matches from [Microsoft's remote management abuse
research](https://www.microsoft.com/en-us/security/blog/2026/09/29/phishing-abuses-rmm-tools-persistent-access/),
and a second workstation matches delivery indicators from [Cisco Talos's Antino
research](https://blog.talosintelligence.com/china-nexus-uat-11587-targets-government-and-policy-organizations-across-asia-with-antino-backdoor/).
The original web01 exploitation and outbound-upload storyline remains in the baseline sample.

### Small OT segment

Five of the 250 scanned hosts form a synthetic packaging line in `10.10.6.0/24`: an operator HMI
(`10.10.6.10`), engineering workstation (`10.10.6.11`), historian (`10.10.6.12`), and two PLCs
(`10.10.6.13` and `10.10.6.14`). Routine Zeek connections show the HMI polling the PLCs over
Modbus TCP and sending data to the historian; `modbus.log` records four read operations. An existing
VPN-pool laptop (`10.10.7.46`, `eng-lt01`) is the fictional engineer's remote machine. The firewall
traffic log records two allowed RDP sessions from that laptop to the OT engineering workstation
under the fictional `GlobalProtect-Engineer-VPN` policy, from the VPN zone to the OT zone. This is
legitimate remote engineering access and does not itself suggest compromise. The laptop and
workstation also make two and three outbound HTTPS sessions, respectively, to the same reserved
example address
`198.51.100.77`. In the fictional story the laptop is the presumed initial foothold; the shared
external contact is a **C2-like investigation lead**, not proof that either host was compromised.
There is no suspicious PLC-control action or observed physical process change in the sample.
Both sample folders contain this network telemetry; only `scan_and_telemetry/` contains the scan.

| Demo host | Exact IOC matches | Source article |
| --- | ---: | --- |
| web02 (10.10.1.11) | 7 | Sansec StyleSmuggler |
| mon01 (10.10.2.42) | 7 | Unit 42 Linux campaign |
| ws-048 (10.10.3.48) | 6 | Microsoft RedFlick |
| fs01 (10.10.2.25) | 4 | Microsoft remote management abuse |
| ws-049 (10.10.3.49) | 4 | Cisco Talos Antino |

The bundled `scan_and_telemetry/ioc_indicators.csv` is a **28-indicator, source-reviewed sample** with article links.
It keeps this demo reproducible. The
telemetry, scan result, and large transfer are fictional: the source articles do not document activity
on these demo hosts, and a large transfer is an investigation lead rather than proof of exfiltration.

```sh
python3 -m vulnflow analyze samples/scan_and_telemetry \
  --article-preview-cache samples/scan_and_telemetry/article_previews.json \
  -o example_output

python3 -m vulnflow analyze samples/telemetry_only -o telemetry_output
```

The scan-backed result has 250 scanned hosts and 28 exact IOC matches across five source articles.
The telemetry-only result keeps the same observed connections and alerts, but has no vulnerability
findings or scores. The web server is a clearly labeled synthetic corroborated-exploitation scenario.
Source links and short overviews
are saved in the executive report, technical report, and VulnScope Explorer. In Explorer, cyan rings
mark linked IP traffic nodes. Domain matches appear as cyan `D` markers above the selected host;
their dashed lines represent observed DNS queries, not confirmed connections. Click either marker to
open the saved article overview.

The bundled `scan_and_telemetry/article_previews.json` provides short source overviews for repeatable offline command-line
runs. The upload page fetches available overviews when it analyzes the folder; if a source cannot be
read, its full article link still appears. Exported IOC associations should be reviewed against each
source article before using them to make a security claim.

## The 4,324-host sample (on-prem and AWS)

`hosts_onprem_and_aws/` is generated by `vulnflow/sample_hosts.py` and is unrelated to the 250-host
story above. Every name and address is fictional; outside addresses come from reserved
documentation and benchmarking ranges plus a few service-provider ranges.

| Where | Hosts | What is there |
| --- | ---: | --- |
| On-prem `10.40.0.0/16` (`hq.example`) | 3,911 | Domain controllers, DNS, DHCP, two PAN-OS firewalls, Cisco switches, Wi-Fi controllers; 360 servers (VMware ESXi and vCenter, SQL, Oracle, file, print, backup, monitoring, SIEM, Git, on-prem Kubernetes); 2,400 Windows desktops, 400 Macs, 120 Linux developer machines; 300 VoIP phones, 60 printers, 80 Wi-Fi access points, 90 cameras, 72 building devices (badge readers, HVAC, UPS, lobby screens) |
| AWS prod VPC `10.60.0.0/16` (us-east-2) | 280 | Web, API, worker and batch EC2 instances, EKS nodes, bastions, RDS, ElastiCache and MSK endpoints |
| AWS dev VPC `10.61.0.0/16` (us-west-2) | 133 | Developer instances, EKS nodes, CI runners, AD domain controllers, a bastion and sandbox instances |

The AWS VPCs connect to the office over a site-to-site VPN that ends on the firewall's `aws` zone, so
office-to-cloud traffic appears in the firewall log and traffic inside AWS appears in
`aws_vpcflow_prod_us-east-2.log` and `aws_vpcflow_dev_us-west-2.log` (default version 2 flow log
format). All 4,324 hosts are in `estate_scan.nessus` and in the network logs, so a run reports
4,324 scanned hosts, all of them seen.

`network_map.csv` names the three ranges (HQ on-prem, AWS prod, AWS dev). It is optional; the
Explorer uses it to mark the AWS subnets and hosts and the reports add a Networks table. Remove it
to see the same run without network names.

Fictional investigation leads in the data:

- `fw01` (GlobalProtect, CVE-2024-3400 in the scan) receives four exploit attempts that the IPS resets.
- `web-prod-07` in AWS (Log4Shell on 443 in the scan) is reached by `203.0.113.66`, then connects
  back to it on port 4444 and later sends it about 46 MB. There is no IPS in AWS, so this is a lead
  to investigate, not corroborated exploitation.
- `sbx-dev-03` has SSH open to the internet; a burst of attempts arrives and three are accepted.

#### AWS CloudTrail in the host sample

`111122223333_CloudTrail_us-east-2_..._Sample0CloudTr01.json` is two days of API calls for the
fictional account `111122223333`, in the S3 delivery layout (one JSON file with a `Records` array,
records in no particular order; S3 gzips it as `.json.gz`, which reads the same). Routine activity: administrators sign in (one without MFA),
the web and worker instance roles read their secrets and parameters from inside the VPC, AWS
services act for the account, Terraform launches `web-prod-07`, and root signs in once.

The story continues the `web-prod-07` lead above. On the second day `203.0.113.66` uses
`web-prod-07`'s instance role credentials from outside AWS, probes about 30 calls that are denied,
and reads two secrets. Then, with the `svc-deploy` access key it found, it creates a new access key,
opens SSH to `0.0.0.0/0` on a security group, makes a bucket policy public, and stops the trail.
Separately, `198.51.100.23` fails eight console sign-ins in a few minutes. In the Explorer the
AWS account node sits above the internet arc with a red beam from `203.0.113.66`, `web-prod-07`'s
card has a Cloud activity section, and the Timeline has the flagged calls on its Cloud API rail.
Regenerate with `python3 -m vulnflow.sample_cloudtrail samples`.
- Some desktops reach the OpenSLP service on ESXi hosts that the scan flags for CVE-2021-21974.

The Explorer draws at most 2,000 hosts. With this sample it draws the riskiest 2,000 of the hosts with
findings (hosts with leads first, then by priority and score); subnet totals still count every host.

```sh
python3 -m vulnflow analyze samples/hosts_onprem_and_aws -o hosts_output
```

## The Gootloader sample (SEO poisoning to domain control)

`gootloader_seo_poisoning/` is generated by `vulnflow/sample_gootloader.py`. It replays the intrusion in
The DFIR Report's [SEO Poisoning to Domain Control: The Gootloader Saga Continues](https://thedfirreport.com/2024/02/26/seo-poisoning-to-domain-control-the-gootloader-saga-continues/)
(2024-02-26) against a fictional company, `ridgeline.example`: nine servers in `10.20.0.0/24`, 100
workstations in `10.20.10.0/24` and six printers. Times follow the report's relative timeline; the dates,
host names, the user and every internal address are invented.

| When (UTC) | What the data shows |
| --- | --- |
| 26 Oct 14:02 | `hr-ws-07` (10.20.10.27) searches, then downloads a zip over HTTPS from a fictional poisoned blog. |
| 14:04 to 23:02 | Gootloader polls ten compromised WordPress sites (`/xmlrpc.php`) every 35 to 55 minutes: DNS, TLS and two plain-HTTP sites answering 405. |
| 23:02 | The weaponized server `46.28.105.94` answers 200 with the payload; the firewall alerts. |
| 23:04 | Cobalt Strike HTTPS beacon to `91.215.85.143:443` (22-second sleep, 37% jitter). |
| 23:12 to 23:17 | LDAP (389, 3268) to both domain controllers, then a burst of port-445 probes. |
| 23:22 to 23:51 | Remote service (svcctl) and a beacon `.exe` copied over SMB to `dc01` (twice: Defender blocks the first), `dc02`, `fs01` and `sql01`; Zeek `files.log` has the report's beacon hashes. `dc01` starts its own HTTPS beacon. |
| 27 Oct 00:35 | SystemBC SOCKS5 tunnel to `91.92.136.20:4001`, then RDP through it to `dc01`. |
| 00:52 to 01:20 | Advanced IP Scanner sweep from `dc01`; the attacker opens `IT$\Passwords.xlsx` on `fs01`. |
| 01:18 to 01:30 | WinRM, then RDP, to `backup01`; `s5.ps1` copied over SMB; SystemBC and a beacon start there. |
| 02:00 to 06:00 | Quiet: the beacons slow to every five minutes. |
| 06:05 to 11:05 | Hands-on review of the file share and backup settings over RDP, then the activity stops. |

Files: Zeek `conn.log`, `dns.log`, `http.log`, `ssl.log` (a sample of the beacon sessions, with the
report's JA3/JA3S) and `files.log`; Suricata `suricata_eve.json` with the ET signature names the report
lists (the signature ids are local placeholders); Palo Alto `paloalto_traffic.csv` with traffic and
threat rows (Start Time filled in, so each alert keeps its own time); `domain_scan.nessus`; and
`ioc_indicators.csv`, the report's published domains, URLs, addresses and file hashes with a link to the
report. Outside addresses are documentation and benchmarking ranges, except the three the report
publishes as indicators, which appear in the traffic so they match. Which server received which beacon
file is fictional. The network data cannot show what happened inside a host (registry payloads,
`getsystem`, LSASS access); the report covers that.

```sh
python3 -m vulnflow analyze samples/gootloader_seo_poisoning \
  --article-preview-cache samples/gootloader_seo_poisoning/article_previews.json -o gootloader_output
```

The run reports 115 scanned hosts, 23 IDS/IPS alerts and 25 IOC matches (ten domains, three addresses
and the twelve hashes of the four beacons). In the Explorer, `hr-ws-07` carries the IOC matches and its
beacon; the domain controllers, `fs01`, `sql01` and `backup01` are leads because alerts fired on SMB
services the scan flags. The Timeline shows nine hours of Gootloader polling, the burst of alerts at the
payload and the steady beacon traffic after it.

## The Compare sample (two companies, seven sites)

`compare_two_companies/` is generated by `vulnflow/sample_compare.py`. It gives **Compare reports**
something to find: two fictional companies, one report per site, with indicators and vulnerabilities
that show up at more than one site and in both companies. Each company has its own intrusion, and the
ARTEX activity in Unit 42's note of 30 October reaches both. The folder holds one folder per company,
each with a folder per site:

```text
compare_two_companies/
  sites.csv            folder,name,network,description: one line per site
  corvane/             hq/  phoenix/  austin/  dresden/
  ridgeline/           denver/  tampa/
```

On the upload page, choose `compare_two_companies` under **Analyze folder**. Because of `sites.csv`
the button reads **Analyze 6 sites and compare**: each site is analyzed into its own named report,
then they are compared, and the comparison opens with Corvane (four sites) and Ridgeline (Denver and
Tampa) as two clusters on the all-networks map. From the command line:
`python3 -m vulnflow analyze-sites samples/compare_two_companies`.

To include Ridgeline's head office (the Gootloader sample) as well, one command analyzes all seven
sites into the upload page's data folder, names each report and sets its network, and saves a
comparison of all seven:

```sh
python3 -m vulnflow compare-sample                       # into vulnflow_runs/, the upload page's default
python3 -m vulnflow compare-sample --data-dir my_runs    # the folder you pass to serve --data-dir
docker compose run --rm vulnscope compare-sample         # Docker: the runs folder the upload page uses
```

It takes a few seconds and never goes online. On the upload page, **Compare reports** then lists the
seven reports, ready to tick for a comparison of your own, and the saved comparison under **Earlier
comparisons**. Run it again and it says the reports are already there; `--again` adds another set.

| Report (network) | Folder | What happens (26 to 27 Oct 2026, UTC) |
| --- | --- | --- |
| Ridgeline HQ (Ridgeline) | `gootloader_seo_poisoning/` | The Gootloader sample, unchanged. |
| Ridgeline Denver office (Ridgeline) | `ridgeline/denver/` | `dc01`'s Advanced IP Scanner sweep reaches the office over the site VPN. On 27 Oct at 07:20 the attacker opens RDP from `dc01` to `den-fs01`, copies the same Cobalt Strike beacon over SMB (Suricata alerts, the report's hashes in `files.log`), and `den-fs01` calls the report's C2 `91.215.85.143` through the office's own internet line until the activity stops at 11:05. On 27 Oct at 13:06 the ARTEX scanner `103.100.158.103` probes the office's FortiGate `vpn-den`. At 14:20 `31.40.205.155` tries a made-up user, then `admin`, then sprays passwords at the SSL-VPN login: 262 TLS sessions in 46 bursts with 25-31 s pauses (a Suricata alert, and a Zeek notice for the pace); the second factor holds. From 14:47 `152.233.51.12` tries the FortiGate's REST API on the admin port, and at 15:30 `173.254.220.78` reads the portal's configuration and makes 340 tries at internal applications' ports, which the firewall drops. |
| Ridgeline Tampa office (Ridgeline) | `ridgeline/tampa/` | Only the sweep from the Gootloader intrusion. On 27 Oct ARTEX works on `vpn-tpa` as in Denver: the scanner at 13:13, the SSL-VPN spray from 14:24 (this SSL-VPN takes a password alone, but none matches), the REST API from 14:49 and, at 15:38, 380 tries at internal applications' ports, dropped. Nothing gets in. |
| Corvane HQ (Corvane) | `corvane/hq/` | 01:40 port sweep and content discovery on the public servers; 02:10 brute force of the partner portal; 02:16 a credential works and user lists, email lists and application data are pulled (38.5 MB in the largest session), admin accounts and an API token created; the token is used every few hours until 27 Oct 10:00. On 27 Oct ARTEX arrives: at 12:40 `31.40.205.155` runs ffuf against the supplier portal `supply01` and maps it from its source maps and OpenAPI documents; at 12:58 `103.100.158.103` scans the public servers, then sends OAuth requests for 40 client IDs to the sign-in service `id01`; from 13:15 `31.40.205.155` probes `id01` (a made-up user, `admin`, a password spray, password resets), and at 13:46 turns to the portal's API, where nine self-registered accounts read about 50 MB and approve themselves. At 14:10 `152.233.51.12` writes to the development API `api-dev01`, reading each write back within two seconds. The firewall's custom signatures flag each step. |
| Corvane Phoenix plant (Corvane) | `corvane/phoenix/` | 03:05 VPN login with a leaked group password; a port scan, a password spray on the file server, directory lookups and RDP tries, then hours of file reads; back on 27 Oct 01:10 for more files. The ARTEX scanner probes the VPN gateway on 27 Oct at 13:21. |
| Corvane Austin design center (Corvane) | `corvane/austin/` | 04:55 VPN login; a port scan, Jenkins probed (an IPS alert for CVE-2024-23897), SSH to the build server, source code cloned from GitLab, tools fetched from the staging server; back on 27 Oct 06:30 for more code. Separately, at 16:20 a user looking for an agreement template lands on two Gootloader sites, which the firewall blocks. The ARTEX scanner probes the VPN gateway on 27 Oct at 13:29. |
| Corvane Dresden service center (Corvane) | `corvane/dresden/` | The group password was changed here: only failed VPN logins, on both days. The ARTEX scanner probes the VPN gateway on 27 Oct at 13:36. |

Each site folder has Zeek `conn.log`, `dns.log` and `ssl.log` (Denver also `files.log`, the Ridgeline
offices `notice.log`), Palo Alto traffic and threat rows, a Nessus scan, an IOC CSV and its article
previews; the Ridgeline offices also have Suricata alerts. The IOC CSV holds all three reports'
indicators, as a service provider's one feed for every client would, except in Dresden, whose list is
from before Unit 42's Cairn report and so lacks the two Cairn addresses.

**Where it comes from.** Ridgeline's head office is the Gootloader sample; the two branches and
everything in them are invented, since The DFIR Report describes one site. Corvane, a semiconductor
equipment supplier, follows Unit 42's
[Attackers Use Autonomous AI to Target Semiconductor, Defense and Civil Society Sectors](https://unit42.paloaltonetworks.com/cairn-framework-ai-autonomous-attacks/)
(2026-11-12): CL-STA-1238 ran a customized fork of the open-source Cairn AI penetration-testing
framework, whose agents brute-forced a production credential on one semiconductor company's
partner-integration application, pulled data and user and email lists, and created administrator
accounts and a persistent API token, and whose task for a semiconductor equipment supplier carried
VPN gateway addresses, group names and shared group passwords for several sites. The report publishes
two addresses and no other indicators: the Cairn server `154.44.31.4` and the staging and attack-egress
node `82.29.129.54`. Here every attack session comes from `82.29.129.54`; `154.44.31.4` is only in the
IOC list. Which site saw what, the times, the volumes and the bursts of machine-paced requests are
invented. Internal addresses overlap on purpose: both head offices put their servers in
`10.20.0.0/24`, and Compare never matches internal addresses.

The ARTEX activity follows Unit 42's timely threat intel note
[ARTEX Agentic AI Framework Used to Abuse Exposed APIs and Probe Identity Providers](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-10-30-activity-using-ARTEX-agentic-AI.txt)
(2026-10-30), with Unit 42's
[ARTEX and AI-Powered Red Teaming Tools](https://unit42.paloaltonetworks.com/artex-and-ai-powered-red-teaming-tools/)
(2026-11-11) and Google's
[GTIG AI Threat Tracker: Agentic Threat Activity Crosses a Significant Threshold](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)
(2026-11-16) for context. ARTEX is an openly published multi-agent AI penetration-testing framework. In
the intrusions Unit 42 describes, it mapped applications from source maps, runtime configuration and
OpenAPI documents, probed identity providers (made-up users, OAuth redirect-URI abuse, password
spraying, account recovery), then fell back to exposed APIs, where self-registered accounts read about
50 MB and approved changes and a development API took unauthenticated writes. A planner model picks each
step, so requests come in bursts of 1-14 about a second apart with 25-31 s pauses; Ridgeline's Zeek
flags that pace although it sees the FortiGates only as TLS. The note's four addresses play the parts
it gives them: `31.40.205.155` (an HTTP Basic realm named ARTEX and a Sub2API LLM gateway) is the
primary source, `103.100.158.103` starts 18 minutes after it and scans and probes OAuth,
`152.233.51.12` writes to APIs, and `173.254.220.78`, on the same Sub2API gateway, harvests
configuration and makes the denied requests. Its two domains, `lanmao666.com` and `lanmao666.xyz`, are
only in the IOC list. Unit 42 says not all ARTEX activity is malicious, so the list gives all six as
Suspicious rather than Actionable. Which sites it reaches, the times and the volumes are invented.
Corvane HQ is given a sign-in service, a supplier portal and a development API, and Ridgeline's offices
FortiGates for staff remote access, in the office DMZ behind the Palo Alto.

**What the comparison shows.** 7 reports from 2 networks; 11 of 30 IOCs and 11 of 29 vulnerabilities
are in more than one report.

- `103.100.158.103`, the ARTEX scanner, at all six sites of both companies; `31.40.205.155` and
  `152.233.51.12` at Corvane HQ and both Ridgeline offices; `173.254.220.78` at both Ridgeline offices.
- `82.29.129.54` in all four Corvane reports: the public servers at HQ, the VPN gateways in Phoenix
  and Austin, and Austin's build server. In Dresden only the re-hunt finds it (34 failed VPN
  logins), since that report was analyzed without the indicator.
- `my-little-kitchen.com` and `pocketofpreschool.com` in both companies: Ridgeline HQ's `hr-ws-07`
  and Austin's `aus-ws-14`. Corvane HQ's `eng-ws-07` has the same address as `hr-ws-07`, 10.20.10.27,
  and is not counted with it.
- `91.215.85.143` and the beacon's three hashes in Ridgeline HQ and Denver.
- IKE Aggressive Mode on the three Corvane site VPN gateways; FortiOS CVE-2024-21762 and an admin page
  open to the internet on both Ridgeline FortiGates (only Tampa's takes a password alone); SMB signing,
  Microsoft Edge and the Print Spooler at every site, in both companies. Corvane HQ's source-map,
  OpenAPI and sign-in findings use the Artex AI sample's plugin IDs, so a comparison with that sample's
  report matches them.

On **Open all networks in the Explorer**, hover a host to see what it shares with the other
reports, or an outside address such as `103.100.158.103` to see how many of the reports it exchanged
traffic with.
Each report also opens on its own: Corvane HQ's leads are `www01` and `partners01` (Cairn) and `id01`,
`supply01` and `api-dev01` (ARTEX), Phoenix's is
`phx-fs01`, Austin's is `build01`, Dresden has none, Denver's are `den-fs01` and its FortiGate
`vpn-den`, and Tampa's are `tpa-fs01` and `vpn-tpa`.

## The agentic offensive framework samples (Artex AI and CyberStrike AI)

Two folders, one per tool, each with its own README that cites the sources and lists what an analyst
should find. Both are generated (`vulnflow/sample_artex.py`, `vulnflow/sample_cyberstrike.py`) and
contain only text logs: no payloads, binaries or captures. Published operator addresses appear in the
traffic so the bundled IOC lists match; everything else is fictional.

| Folder | Company | What happens | Likely exploitation |
| --- | --- | --- | --- |
| `artex_ai_agentic_intrusion/` | Northfold Systems, software vendor, 92 hosts | ARTEX-style mapping (`norma/0.4`), SSO password spray with address rotation, MySQL general_log web shell on the portal, webhook.site C2, Kerberoasting, DCSync, mass mail, exfiltration; plus a lab benchmark agent (LLM API calls) that escapes to the sales API | portal01 |
| `cyberstrike_ai_fortigate_intrusion/` | Tallmast Logistics, 79 hosts | FortiGate management-port fingerprinting, fixed-interval SSL-VPN login bursts, a VPN login with stolen credentials, gogo/Nuclei discovery, Veeam CVE-2023-27532 and CVE-2024-40711, DCSync; sqlmap against the web server, proxy then Tor fallback, CyberStrikeAI WebShell and a 5-second no-jitter implant | web01 |

```sh
python3 -m vulnflow analyze samples/artex_ai_agentic_intrusion -o artex_output
python3 -m vulnflow analyze samples/cyberstrike_ai_fortigate_intrusion -o cyberstrike_output
```

A folder's `README.md` and `article_previews.json` are not read as telemetry; the previews file is used
as the article overview cache when no other cache is given.
