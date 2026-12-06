# Changelog

Notable changes for analysts and operators. Each release's image is published as
`ghcr.io/bayanilla/vulnscope:<version>`. Reports keep the version they were made with; analyze
again to get a release's changes. Moving from PRO, MAX or ULTRA: see [UPGRADE.md](UPGRADE.md).

## Unreleased

- **Leads and incident timeline.** A case's **Leads** card lists what is pinned besides hosts (outside
  addresses, domains, URLs, file hashes, CVEs, cloud identities, alerts, events) with its reason, the analysis
  it came from and who pinned it, and a form to pin one by hand, with an optional time. The **Incident
  timeline** card puts pins that have a time and the case's key times in order, oldest first.
- **Remediation tasks.** From Triage on, a case's Tasks card lists what is left to fix (action,
  owner, due date; overdue ones highlighted), with done ones folded away and fixes suggested from the
  latest analysis for pinned hosts and top leads. Closing warns while tasks are still open.
- **Key times and evidence on the case page.** A Key times card under the phases shows first
  malicious activity, detected, contained and eradicated, with dwell time and time to contain; edit
  them in place, or take the earliest pinned event as first activity. An Evidence card lists every
  file the case's analyses read with its size and SHA-256, warns about files changed since an
  earlier analysis or unreadable, and downloads the manifests as JSON. Sites folders and reopened
  report folders are now hashed too.
- **Incident report.** From Remediation on, a case's Incident report card links its report (summary, key
  times and durations, scope and hosts, incident timeline, indicators and ATT&CK techniques, tasks,
  evidence hashes, analyses and activity log) as HTML or Markdown, its indicators as CSV or a STIX 2.1
  bundle, and its evidence manifest as CSV. It is a draft until the case is closed; closing saves the
  final versions in the case folder (`cases/<id>/report/`).
- **MITRE ATT&CK tags.** Each finding and host in `results.json` lists the ATT&CK techniques its
  exposure and leads point to (`techniques`), and the run adds an `attack` summary (technique, name,
  hosts, count) that includes CloudTrail's flagged calls. The technical report adds an **ATT&CK
  techniques seen** table, and a case page an **ATT&CK** card linking each technique to
  attack.mitre.org. Tags never change scores or priorities. See [METHODS.md](METHODS.md).
- **Pin to case from the Explorer.** Opened through VulnScope for an analysis of an open
  investigation, the Explorer offers **Pin to case** on a host's panel, on an Investigate entity
  (host, outside address, IOC domain, source article, CVE, IPS alert, AWS identity or key, flagged
  call) and on an alert, IOC lookup or flagged AWS call clicked in the Timeline (pinned with its time).
  The pin keeps its kind, the analysis it came from and who pinned it. Opened from disk, or as a
  reopened report, the Explorer has no pin controls.
- **Metrics.** A new **Metrics** tab (`/metrics`) shows cases opened and closed, the open backlog,
  median time to triage, to close (MTTR), to contain and dwell time, the benign rate and, where SLA
  targets are set, cases over SLA. Bars show opened against closed per week, the backlog by age,
  time to close by severity, outcomes, cases by network and open load per assignee. Choose the last
  7, 30 or 90 days or all time, and filter by network and severity; `/metrics.json` gives the same figures.
- **Observables across cases.** A new **Observables** page lists every IOC match, host with
  indicators, P1 or P2 CVE and pin from all investigations, with the cases each appears in, first and
  last seen and a count; values in 2 or more cases are marked recurring. Search, filter by type, sort by
  cases or last seen, or get it all from `/observables.json`. A **watchlist** of indicators
  (`observables/watchlist.csv`, the IOC list format) is kept there, and every new case analysis also
  looks for it. A case page shows **Related cases** that share observables with it.
- **AWS CloudTrail.** CloudTrail files (S3 delivery `.json.gz`, JSON, JSON lines, the console CSV)
  are read into their own table. Built-in rules flag risky calls (failed or no-MFA sign-ins, root use,
  new keys and users, admin policies, opened firewall rules, logging turned off, secrets read from
  outside, public buckets, bursts of denied calls, instance credentials used elsewhere). Callers are
  tied to hosts and to flow logs by address and time. The Explorer adds an AWS account node, a cloud
  badge and Cloud activity section on hosts, Investigate pivots (address, identity, access key, call,
  resource) and a Cloud API rail in the Timeline; the reports add an AWS account activity section.
  With CloudTrail alone, the Explorer shows the account: identities and resources stand in for hosts.
- **Investigations.** The start page is now a list of investigations, each with its phase
  (Intake, Analysis, Triage, Remediation, Report & close), status, severity and network. **New
  investigation** needs only a title and the evidence (a folder read in place, or uploads, as
  before); severity, network or site, ticket, owner and scope are optional. The case is saved when
  it's created and opens straight away: the analysis runs in the background and the case page
  shows its stage and each kind of evidence (files, size, records read), so the analyst can leave
  the page; the case moves to Triage when it is done. A case's analysis that finds another one
  running waits its turn instead of being refused. A case page lists its analyses with
  links to the results and the Explorer, takes notes, keeps a timeline, and moves from Triage to
  Remediation. **Start here: top leads** shows the hosts of the latest analysis to look at first
  (indicator matches, then priority, with Explorer links); the analyst can pin hosts to the case.
  In Remediation the case is closed with its outcome (remediated, risk accepted, benign,
  inconclusive) and a summary, and can be reopened. **Add data** analyzes new evidence together with what the case already has, as a new
  analysis; earlier ones stay. A failed analysis keeps the case and says what went wrong. The old
  form is still there as **Analyze files** (`/analyze`) for work that doesn't need a case. Cases are
  plain files under `<data folder>/cases/`; runs are unchanged. See [API.md](API.md).
- **Queue, assignment and SLA clocks.** A **Team** page (`/team`, linked from the investigations
  list and settings) keeps the analysts' names, lets each browser say who is using it (an honor
  system, not a sign-in) and sets SLA targets per severity: time to Triage and time to contain
  (defaults Critical 1h/24h, High 4h/72h, Medium 24h/168h, Low 72h/720h). Cases can be assigned
  from their page or the New investigation form, logged with who did it. The investigations list
  adds Assignee and SLA columns, an **Over SLA** tile, My cases and Unassigned views and a sort
  (updated, severity, oldest, SLA soonest); the case header shows the assignee and the running clock.

- **Microsoft Defender for Endpoint network events.** `DeviceNetworkEvents` and `DeviceNetworkInfo`
  exports are read as their own format (`mde`): CSV from the Defender portal or Microsoft Sentinel,
  Graph `runHuntingQuery` JSON, and streaming API records from an Event Hub or storage account.
  Connections join the map, Timeline, Investigate and Attack paths like any other traffic, with
  direction taken from each row's ActionType. Each host card gets an **Endpoint** section: which
  processes and accounts made its connections, their command lines, listening ports opened and
  Defender's protocol signals; each connection example names its process and account. Device names
  label hosts that have no scan name. Defender logs no byte counts, so these sessions show 0 bytes.
  Process hashes and remote host names are matched against the IOC list. Sample:
  `samples/mde_endpoint_network/`.
- **Big reports open faster and in far less memory.** A host's long lists (outside addresses,
  internal peers, second hops) are now packed per host inside `explorer.html` and unpacked when
  the host is opened, not all at once when the page opens. On a 1 GB test set with 2,000 hosts the
  map is drawn in 1.6 s (was 4.4 s) and the page peaks at 190 MB (was 834 MB). It is still one
  offline file, the same size, and pages from earlier versions open as before. Search by address,
  Attack paths and Investigate read every host once in the background after the map is drawn; in a
  very large report they are ready a few seconds later.
- **Longer host lists.** A host's card now keeps its top 2,000 outside addresses and internal peers
  (was 200). `VULNSCOPE_EXPLORER_LIST_CAP` sets the number: on a 1 GB test set 2,000 made a 132 MB
  file and an analysis that peaked at 13.8 GB, against 39 MB and 8.6 GB at 200.
- **The Explorer stops repainting when nothing can change:** behind Attack paths, Timeline or
  Investigate, and with Motion off until the next input.
- **three.js r187.** The 3D view and Timeline now use three.js r187 (was r149, from January 2023),
  bundled with only the classes they use (554 KB, was 608 KB) by `scripts/vendor/build_three.sh`.
  Colours look the same as before. 3D and the Timeline now need WebGL 2, which every current browser
  has. Without it the Explorer opens in Flat, as it already did without WebGL.
- **Investigate: outside addresses open to the left.** The start host's outside addresses (who
  reached it from outside, where it connects out), and anything pivoted to from them, now open to
  its left. Everything else opens to its right. In the Radial layout they take the left half.
- **Investigate: uncheck a pivot.** Pivots are now checkboxes. Unchecking one takes back what it
  added and whatever was pivoted to from there. Entities that a still-checked pivot also reached stay.
- **Explorer: search by traffic.** Typing an IP in **Find host, IP, CVE** now also finds every host
  that exchanged traffic with it, outside (N/S) or internal (E/W), and `a.b.c.d/n` searches a range.
  Clicking a result opens the host's card filtered to that address. Opened through VulnScope, the
  search covers every host's full lists, not only the top 200 kept in the page.
- **Explorer: new Investigate view** (N key, or **Investigate from here** on a host). An
  investigation graph that grows outward from one lead: typed entity icons, labelled arrows, and
  pivots such as "who reached this host" or "hosts with this CVE". It reads only the report's own
  data and adds nothing to the report's size. See the [Explorer guide](docs/EXPLORER.md).
- **One repository.** VulnScope now lives in [bayanilla/vulnScope](https://github.com/bayanilla/vulnScope),
  which replaces vulnScope PRO, VulnScope MAX and VulnScope ULTRA. The ready-made image is
  `ghcr.io/bayanilla/vulnscope` (was `ghcr.io/bayanilla/vulnscope-max`), the image built from
  source is `vulnscope:latest`, and release files are named `vulnscope-image-<arch>` and
  `vulnscope-source.tar.gz`. Reports, settings and the `vulnflow` command are unchanged. See
  [UPGRADE.md](UPGRADE.md).
- **Branding:** the default name is now just "VulnScope" (no "Múcaro" in front), and the Branding
  page has no password any more: the analyst sets the name and logo directly. The
  `branding-password` command, `/branding/unlock`, `/branding/lock` and
  `VULNSCOPE_BRANDING_PASSWORD_HASH` are gone; a saved `branding.json` keeps working.
- **Zeek JSON with `id_orig_h` field names** (SimpleRock, some Logstash and Elastic exports) is now
  read; every connection in such files used to be dropped. Results on all samples are unchanged.
- **Incident cases moved out** into their own tool, [vulnscope_incident](https://github.com/bayanilla/vulnscope_incident), which
  has its own CLI, web page and container. The `vulnflow incident` commands and the "Investigate an
  incident" page are gone from here. Internal networks, the IOC CSV and Skip full copies sit in one
  Options section used by either way of analyzing, so a folder run can take an IOC CSV too; the
  upload form is folded under "Upload files instead".
- **Faster engine, from ULTRA** (reports unchanged, checked against MAX on every sample): Zeek conn logs
  and Palo Alto exports are parsed by DuckDB; IOC matching, `flows.csv` and alert matching run as
  SQL; the correlation queries live in `vulnflow/model.sql`; results.json has a published format
  (`docs/results.schema.json`) that saved reports are checked against; DuckDB 1.3.0 and anything
  older than 1.2 are refused, and DuckDB no longer downloads extensions on demand. See
  [docs/ENGINE.md](docs/ENGINE.md).
- **AWS VPC Flow Logs** have their own reader. It also reads records with no header line,
  CloudWatch exports and local Parquet files. It joins each session's request and reply, which AWS
  logs separately, so replies no longer show up as sessions to the client's port and received bytes
  are counted.
- **Several sites in one folder.** A `sites.csv` next to per-company folders makes one report per
  site and opens their comparison (`vulnflow analyze-sites`).
- **All-networks map:** each company is drawn as its own labelled cluster; hovering a host shows
  what it shares with other reports; faint moving dots show which way each internet beam's traffic
  went.
- **Explorer:** report data is unpacked with the browser's built-in gzip decoder (Chrome or Edge
  80+, Firefox 113+, Safari 16.4+); reports up to 1 GB unpacked open, with a clear note beyond that.
- **3D and Timeline:** middle-drag moves the picture up or down.
- **Samples:** the two-company Compare sample is grouped by company and shares ARTEX activity
  between the two.

## 0.1.2 (2026-11-15)

- **Explorer on large inputs:** busy hosts keep their top 200 outside addresses and internal peers
  in the page, with exact totals; the upload page loads a host's full lists when you click it.
  Explorer files are much smaller.
- Every input reader is fuzz tested; several crashes and bad records on malformed input are fixed.

## 0.1.1 (2026-11-15)

- **Docker uses port 8765** on your computer by default (8080 is often taken by local proxies such
  as Burp Suite or OWASP ZAP). The release `compose.yaml` runs as its own Compose project, so it can
  run beside a copy built from source.
- New [Troubleshooting](docs/TROUBLESHOOTING.md) guide for a busy port and proxies.

## 0.1.0 (2026-11-15)

First release of the ready-made image for linux/amd64 and linux/arm64, with offline image files for
air-gapped networks. Compared with vulnScope PRO, see [UPGRADE.md](UPGRADE.md#coming-from-pro).
