# Explorer

`explorer.html` is written with every run: a single offline file that opens in Chrome or Edge 80+,
Firefox 113+ or Safari 16.4+. The upload page links it from each results page; you can also open
the file directly.

## Views

The view switcher offers:

- **3D** (the default where WebGL 2 works). Each subnet is a platform and each host a pillar whose
  height is its risk score. Risky paths and the most significant outside addresses, on an arc
  overhead, are drawn. Drag to rotate, right-drag or Shift-drag to pan, middle-drag to move the
  picture up or down, scroll to zoom.
- **Flat** (the 2 key; `explorer.html?2d` always opens flat).
- **Attack paths**, the most likely ways in drawn like a transit map (internet origin, entry, first
  and second pivot). **Simulate fix** shows how much path risk fixing or isolating one host would
  remove; nothing on the network changes.
- **Timeline** (the I key, or `explorer.html#timeline`), a tunnel through time where every flow is a
  chord at the moment it happened, with alerts as rings and IOC lookups as dots.
- **Investigate** (the N key, **Investigate from here** on a host's panel, or
  `explorer.html#investigate=10.0.1.10`), an investigation graph that grows outward from one lead.
  Each entity (host, outside address, service, finding, CVE, IPS alert, IOC domain, source article,
  subnet) is an icon and each arrow says how two are connected, such as "IPS alert :443" or "tracked
  as". Click an entity for its properties and the pivots it offers (who reached this host, the hosts
  with this CVE, where an alert came from); double-click runs its next pivot. Pivots are checkboxes:
  unchecking one takes back what it added and whatever was pivoted to from there, while entities a
  still-checked pivot also reached stay. The start host's outside addresses (who reached it from
  outside, where it connects out) and what was pivoted to from them open to its left; everything else
  opens to its right. Tree, Radial and
  Organic layouts; type a host, IP, CVE or domain at the top to start a new case. Pivots read only
  the report's own data; nothing is looked up online.

## Pin to case

Opened through VulnScope for an analysis that belongs to an open investigation, the Explorer can keep
leads on the case. **Pin to case** is on a host's panel and on the selected entity in Investigate
(an outside address, IOC domain, source article, CVE, IPS alert with the first time it was seen, AWS
identity or access key, flagged AWS call). In the Timeline, clicking an alert, an IOC lookup or a
flagged AWS call offers to pin it with its time, so it goes on the case's incident timeline. Each pin
asks for an optional reason and says "Pinned to VS-2026-001" when it is kept. Flows are drawn as
lines and can't be pinned one by one. The file opened from disk, a reopened report and a closed case
have no pin controls.

## Hosts and peers

Click a host, or pick it from the host list (grouped by subnet, riskiest first), and the camera
flies to it. The left side shows outside addresses that exchanged traffic with it; the right side
shows internal peers with an estimated likelihood that a compromise could spread there. The panel
lists every recorded IP with session counts and connection tuples. **Focus** pivots to a peer; Esc
or **← All hosts** goes back. The **?** button explains the current view. Deep links work:
`explorer.html#host=10.0.1.10`.

**Find host, IP, CVE** (the box above the host list, or `/`) matches a host's name, IP, OS, network,
findings and CVEs. Type an IP and it also finds every host that exchanged traffic with that address,
whether it is outside (north/south) or internal (east/west). A full address matches exactly, a partial
one from its start (`198.51.100.`), and `198.51.100.0/24` matches a range. Hosts found this way show
the address in cyan under their name (for example `↔ N/S 198.51.100.65 +152`, meaning 152 more matches).
Clicking one opens its card with the list already filtered to that address.

On busy hosts the page keeps only the top 2,000 outside addresses and peers per host
(`VULNSCOPE_EXPLORER_LIST_CAP`). Opened through
VulnScope (a run, or **Open report**), the search also asks VulnScope to search every host's full lists,
so an address in the part left out is still found. Opened straight from disk, the list says when the
search may have missed hosts because of that cut.

## Large runs

On busy networks each host keeps its top 2,000 outside addresses and internal peers in the page
(`VULNSCOPE_EXPLORER_LIST_CAP`; a lower number, such as 200, makes a smaller file and an analysis that
needs less memory). A host's lists are unpacked when the host is opened, not when the page opens;
counts use the full lists, and the upload page loads a host's full lists when you click it. Very
large reports may need Firefox or Safari; see [Configured limits](LIMITS.md).

Drawing limits keep large runs responsive; [Methods](../METHODS.md#explorer-drawing-and-sampling)
explains what is drawn and how the likelihood is estimated.
