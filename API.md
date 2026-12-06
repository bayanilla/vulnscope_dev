# Local API

The upload page is served by a small HTTP server (`python3 -m vulnflow serve`). Its routes are for
the page itself and for local experiments; there is no stable public API and no authentication
beyond the checks below. Do not expose it as a remote or multi-user service.

Every request must be addressed to `127.0.0.1`, `localhost` or `[::1]` (or the access-token link
printed with `--allow-remote`). Every `POST` must come from the same origin and carry the page's
CSRF token: a `csrf` form field, a `csrf` JSON field, or an `X-CSRF-Token` header for `ask`.

| Method and path | Purpose |
| --- | --- |
| `GET /` | Investigations: every case with its phase, status, severity, assignee, SLA clock and network (query `q` searches, `show=active\|attention\|closed\|all` filters, `view=everyone\|mine\|unassigned`, `sort=updated\|severity\|oldest\|sla`). |
| `GET /cases/new` | The analysis form as a new investigation. Both of its forms carry `case=new`. |
| `GET /cases/<id>/` | A case: phase, analyses, details, notes and timeline. Case ids look like `VS-2026-014`. |
| `GET /cases/<id>/add` | The analysis form, adding evidence to that case (both forms carry `case=<id>`). |
| `GET /cases/<id>/status` | JSON: whether the case's analysis is still running (`running`), its `phase`, `status` and `job` (stage, evidence grouped by format with files, bytes, files read and records kept); while running, `html` is the progress shown on the case page. |
| `POST /cases/<id>/notes` | Adds a note to the case's timeline (form: `note`). |
| `POST /cases/<id>/phase` | Moves the case on (form: `phase`, `triage` or `remediation`). |
| `POST /cases/<id>/pin` | Keeps a lead on the case (form: `value`, or `host` for a host; optional `kind`, one of `host` (default), `ip`, `domain`, `url`, `hash`, `cve`, `identity`, `alert`, `event`; `when`, an ISO date and time that puts it on the incident timeline; `why`; `source`, the run id it came from). `POST /cases/<id>/unpin` takes it off (form: `kind` and `value`, or `host`). |
| `POST /cases/<id>/pin` | Keeps a host on the case as a lead (form: `host`, optional `why`). `POST /cases/<id>/unpin` takes it off (form: `host`). |
| `POST /cases/<id>/pin.json` | Pin to case from the Explorer. JSON: `csrf`, `kind` (one of `cases.PIN_KINDS`), `value`, optional `why` and `when` (ISO time), `source` (the run id, which must be one of the case's analyses). Answers `{ok, case, pins, added}` or `{error}`; refused (409) for a closed case. |
| `POST /cases/<id>/close` | Closes the case (form: `outcome`, one of `remediated`, `accepted`, `benign`, `inconclusive`; optional `summary`). Refused while an analysis runs. |
| `GET /cases/<id>/report.html` | The case's incident report (a draft until the case is closed, then the final version saved on close). `report.md` is the same in Markdown; `iocs.csv` (type, indicator, source run), `iocs.stix.json` (STIX 2.1 bundle of IP, domain, URL and file hash indicators) and `evidence-manifest.csv` (file, size, SHA-256 per analysis) download as attachments. |
| `POST /cases/<id>/reopen` | Reopens a closed case, in Remediation (or Intake if it has no analysis). |
| `POST /cases/<id>/tasks` | Adds a remediation task (form: `text`, optional `owner` and `due` as YYYY-MM-DD). `POST /cases/<id>/tasks/status` marks one `done`, `dropped` or `open` (form: `task`, e.g. `T1`, and `status`); `POST /cases/<id>/tasks/edit` changes it (form: `task`, any of `text`, `owner`, `due`). Refused on a closed case. |
| `POST /cases/<id>/times` | Sets or clears key incident times (form: `first_activity`, `detected`, `contained`, `eradicated`, each `YYYY-MM-DDTHH:MM` or empty; fields left out are kept). Refused on a closed case. |
| `GET /cases/<id>/evidence.json` | Download: every analysis's evidence manifest (`case`, `exported`, `manifests`: each with `run`, `hashed` and `files` with `path`, `size`, `mtime`, `sha256`, and `changed`/`previous_sha256` or `error`). |
| `POST /cases/<id>/assign` | Assigns the case to an analyst on the team (form: `assignee`; empty unassigns). Logged on the timeline with who did it. |
| `GET /team` | Team page: who you are, the analysts, the SLA targets. |
| `POST /team/me` | Sets the `vs_analyst` cookie (form: `name`, one of the analysts; empty forgets it). An honor-system name, not a sign-in. |
| `POST /team/analysts` | Adds an analyst (form: `name`) or removes one (`action=remove`). Kept in `<data folder>/analysts.json`. |
| `POST /team/sla` | Saves SLA targets in hours (form: `<Severity>_triage`, `<Severity>_contain`), or `action=reset` for the defaults. Kept in `<data folder>/sla.json` (seconds). |
| `GET /analyze` | The analysis form without a case (the old upload page). |
| `POST /analyze-folder` | Analyzes a folder in place (multipart: `path`, optional `internal_nets`, `ioc_archive` IOC CSV, `skip_copies=1`, the `report_*` fields and `case`: `new` with the `case_*` fields to create an investigation, or a case id to add data to it; the case's page opens afterwards). A completed report's output folder (with `results.json`) is reopened instead, without reanalyzing; a folder with a `sites.csv` is analyzed one report per site and then compared. |
| `POST /folder-kind` | Whether `path` is a completed report's output folder (JSON `{"report": true}`); the page then labels its button Open report. |
| `POST /analyze` | Analyzes uploaded files (multipart: `folder`, `telemetry`, `scans`, `ioc_archive`, optional `internal_nets`, `skip_copies=1`, the `report_*` fields and `case` as above). |
| `POST /browse` | Lists the subfolders of `path` for the in-page folder picker. |
| `POST /pick-folder` | Opens the macOS Choose Folder dialog (native runs on a Mac only). |
| `POST /locate-folder` | Finds a folder picked in the browser among the shared folders, from its `name` and sample file names, sizes and times. |
| `GET /settings`, `POST /settings` | Security Assistant provider, model, endpoint, key and redaction. |
| `GET /branding`, `POST /branding` | Branding page and its changes (name prefix, logo, logo size). No password. |
| `GET /runs/<id>/` | Results page for a run; other paths under it serve that run's reports. |
| `GET /runs/<id>/ai-status` | Whether a Security Assistant provider is ready, and where data goes. |
| `POST /runs/<id>/brief` | Writes the Security Assistant brief for the run. |
| `POST /runs/<id>/ask` | Asks the Security Assistant a question (JSON). |
| `POST /runs/<id>/article-briefs` | Generates OpenAI article briefs for matched source articles. |
| `GET /runs/<id>/contacts/<token>/<host>` | One host's full Explorer lists (JSON `attackers`, `peers`) from the run's `normalized/explorer_contacts.parquet`. The token is made by this server and given to the Explorer page it sends (`<meta name="vulnscope-contacts">`); it changes when the server restarts. |
| `GET /runs/<id>/contacts/<token>/search/<query>` | Hosts whose full Explorer lists hold a matching address, for the Explorer's host search (JSON `hosts`: `[host, side, first matching address, matches]`, `more`). `<query>` is a full IP (exact match), the start of one, or an IPv4 range `a.b.c.d/n`; anything else gets 400. Same token as above. |
| `GET /runs/<id>/radar-status` | Whether a Cloudflare Radar token is configured. |
| `POST /runs/<id>/radar` | Looks up one matched IP or domain IOC on Cloudflare Radar (JSON `type`, `value`). |
| `GET /metrics` | Metrics over the investigations: tiles and bar charts (query `period=7\|30\|90\|all`, default 30; optional `network` and `severity`). |
| `GET /metrics.json` | The same figures as JSON (same query): `counts`, `medians` (seconds and number of cases), `benign_rate`, `weekly`, `backlog_age`, `close_by_severity`, `outcomes`, `networks`, `assignees`. |
| `GET /compare` | The Compare reports page: saved runs to choose from, and earlier comparisons. |
| `POST /compare` | Compares the ticked runs (multipart: `run_<id>=1` per run, optional `net_<id>` network names, `crosscheck=1`, `ioc_csv` files) and redirects to the result. |
| `GET /compare/<time>/` | A saved comparison; `comparison.json`, `ioc_overlap.csv`, `vulnerability_overlap.csv`, and the all-networks Explorer `explorer.html` with its data `explorer.json` under it. |
| `GET /observables` | Observables across cases: IOC matches, hosts with indicators, P1/P2 CVEs and pins, with their cases, first and last seen and count (query `q` searches values, case IDs and titles; `type` filters; `sort=cases\|last`). Also the watchlist. |
| `GET /observables.json` | The same, as JSON: `observables` (each with `type`, `value`, `cases` [`id`, `title`, `status`], `first_seen`, `last_seen`, `count`, `recurring`, `watched`) and `watchlist` (`type`, `indicator`, `source_url`). Takes the same query. |
| `POST /observables/watch` | Adds an indicator to the watchlist (form: `type` one of `ip`, `domain`, `url`, `hash`, `cve`, `package`, or `host` as its address; `value`; optional `source_url`). `POST /observables/unwatch` takes it off (form: `type`, `value`). Every new case analysis reads the watchlist as an extra IOC list. |

Cases are saved as `<data folder>/cases/<id>/case.json` plus an append-only `timeline.jsonl`; each
analysis stays an ordinary run, and the case lists its run IDs. Closing a case saves its final report and exports
under `cases/<id>/report/`.
analysis stays an ordinary run, and the case lists its run IDs. The observables index and the
watchlist are `<data folder>/observables/index.json` and `watchlist.csv`; a case analysis keeps the
watchlist it read as `in/observables_watchlist.csv` in its run folder.

Run IDs are the report name (or 16 hex characters) and the time, such as
`Plant-3-November_2026-11-01_09-00-00`. Paths under `/runs/<id>/` are confined to that run's output folder.
For a reopened report, a fixed list of raw-data files (`normalized/*`, `correlated_findings.csv`,
`hostile_activity.svg`, `ai_analyst_brief.html`, `ai_chat_log.md`) is also served read-only from
the original report folder, and every page of that run is sent with a `sandbox` Content-Security-Policy,
as is every comparison page.
A second analysis while one is running is refused with a message rather than queued; so is a comparison
that looks for IOCs again.

## Analyze a folder

```sh
# The CSRF token is embedded in the upload page; a browser session is the supported client.
curl -s http://127.0.0.1:8080/ | grep -o 'name="csrf" value="[^"]*"'
```

For scripted runs, prefer the command line, which needs no server:

```sh
python3 -m vulnflow analyze /path/to/case -o out --internal-net 10.0.0.0/8
```

See [methods and limits](METHODS.md) for input formats, privacy and outbound network use.
