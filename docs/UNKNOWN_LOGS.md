# Unknown log layouts

VulnScope has named readers for Zeek, Palo Alto, Suricata, AWS VPC Flow Logs and CloudTrail,
Microsoft Defender for Endpoint, Juniper SRX, Cisco ASA / Firepower (FTD) and F5 BIG-IP AFM. Any other file goes to the
**general reader**, which works out which column holds what so the file still feeds the IOC
matching, the reports and the Explorer.

## How a layout is worked out

1. **A saved mapping.** If you approved a mapping for this layout before, it is used.
2. **A header with known names.** `src_ip`, `dst_ip`, `srcaddr`, `Source address`, ... read as before.
3. **A guess.** The reader looks at the first 400 lines:
   * how they are written: CSV/TSV/pipe/semicolon (title lines above the header and rows with a
     field too many or too few are handled), JSON lines, a whole JSON document (an array, or an
     Elasticsearch `_search` response; each hit's `_source` is unwrapped), or `key=value` pairs
     (CEF, LEEF, FortiGate);
   * **by name:** column names are compared with case, spaces and punctuation ignored, against the
     names in Elastic ECS 9.5, OCSF, Splunk CIM 6.0 Network Traffic, Microsoft Sentinel ASIM
     Network Session 1.0, ArcSight CEF, IBM QRadar LEEF and MDE `DeviceNetworkEvents`
     (`parsers/layout.py` lists them and the documents they come from);
   * **by value**, for a table, for what the names did not give: the first two columns of
     addresses, port-like columns next to them, a column of times, a protocol column, an action
     column. Which address is the source is decided by the ports: the server side has few,
     repeating, mostly low ports; the client side's ports are high and change. Domain, URL and
     hash columns are only ever taken by name.

A guessed file is used straight away. The technical report lists it under "Files read by a guessed
or saved column mapping", with each column it used and which ones were guessed from the values.

## Approving or correcting a guess

On the run's page, the card **Log layouts read by a guess** shows each guessed file with a
drop-down per field. Correct anything wrong and click **Approve this mapping**. The mapping is
saved under a fingerprint of the layout (its column names, or its delimiter and width when it has
no header), so every later file with the same layout is read with it. Approving the same layout
again saves a new version; the newest one that is not retired is used. **Saved column mappings**
(`/mappings`) lists them and retires one.

From the command line:

```
vulnflow mappings show OUT_FOLDER
vulnflow mappings approve OUT_FOLDER --file export.csv --name "Branch router" --set bytes_out='column 7'
vulnflow mappings list
vulnflow mappings retire FINGERPRINT-vN
```

Mappings are stored in `$VULNSCOPE_HOME/mappings.json` (default `~/.vulnscope`; `/runs/.vulnscope`
in the container). They hold column names and positions only, never log values, and nothing is
sent anywhere: the general reader makes no network calls and uses no AI.

## Limits

* A table with two address columns, no header and no ports can't be told apart: the first column
  is taken as the source and the guess is flagged.
* Kibana CSV times are written in the exporting browser's time zone; they are read as UTC.
* A whole-file JSON document is loaded at once and must be under 512 MB; export larger ones as
  JSON lines (NDJSON).
* F5 LTM request logs sent through Telemetry Streaming (JSON with `telemetryEventCategory`) are read
  by the F5 reader. A request-log template sent as plain syslog goes through the general reader
  (names such as `client_ip`, `virtual_ip`, `virtual_port`, `http_uri` are known).

## Logs that come through Elastic (Filebeat, Elastic Agent, Logstash)

* Documents the ingest pipeline has already parsed into ECS (`source.ip`, `destination.ip`, ...)
  go to the general reader, whether they are JSON lines, a one-line or pretty-printed `_search`
  response, or a Kibana Discover CSV. Fields only some events carry (ports, `url.original`,
  `dns.question.name`, `file.hash.sha256`) are still picked up.
* Documents that carry only the raw line (`message`, or `event.original`) go to the vendor reader
  that knows that line (Cisco, Juniper, F5); the shipper's `@timestamp` is used when the line has no
  time of its own.
* Elastic labels the two sides of a Cisco ASA connection by the "for"/"to" order in the message;
  vulnScope uses Cisco's documented meaning (inbound: the "for" side started it; outbound: the "to"
  side did), so client and server can be the other way round from what Kibana shows.

## IOC addresses in any file

When an IOC list is part of the run, its IP addresses are also looked for in the plain text of every
input file: logs no reader understood, lines a reader dropped, notes, exports of any kind (plain or
`.gz`). Each hit is counted once per line and shown in the IOC matches as "N line(s) in <file>",
next to any sessions the readers found; other scanned or observed hosts written on the same line
become its related hosts. DuckDB reads the files on all cores (about 100 to 200 MB a second on a
4-core machine). Limits: an IPv4 address written with leading zeros (`010.0.0.1`) is not found;
binary files (Parquet, captures, archives other than gzip) are skipped; related hosts come from the
first 200,000 matching lines of a file. `--no-ioc-text-sweep` turns it off.
