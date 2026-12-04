# HoneyLabs

Maintained by [HoneyLabs, honeypot threat intelligence](https://honeylabs.net).

**Honeypot threat intelligence as MCP tools.** Query 90 days of probe
data from our honeypot sensor network: IP reputation, scanner
classification, CVE probing trends, TLS/HTTP/SSH fingerprints (JA4, JA3, Akin,
HASSH), mTLS client certificates, Community ID flow hashes, and attack
timelines. Use it straight from Claude, Cursor, Gemini, Cline, or any
other Model Context Protocol client.

- 🌐 **Web:** https://honeylabs.net
- 🔌 **MCP endpoint:** https://mcp.honeylabs.net/mcp (streamable HTTP)
- 🧰 **Tool catalog & worked prompts:** https://honeylabs.net/mcp
- 📖 **Docs:** https://honeylabs.net/docs
- 🔑 **Access:** free with a key, within fair-use limits

---

## Install

### Claude Code

```bash
claude mcp add honeylabs \
  --transport http \
  https://mcp.honeylabs.net/mcp \
  --header "Authorization: Bearer <your-key>"
```

Get a key at https://honeylabs.net/dashboard?src=github (magic-link sign-in, no
password).

### Claude Desktop / Cursor

Add to your MCP config:

```json
{
  "mcpServers": {
    "honeylabs": {
      "url": "https://mcp.honeylabs.net/mcp",
      "headers": {
        "Authorization": "Bearer <your-key>"
      }
    }
  }
}
```

### Cline

Same JSON config as Claude Desktop / Cursor. Install via the MCP
Marketplace listing or paste the config block above into your settings.

### Gemini CLI

```bash
gemini /mcp add honeylabs https://mcp.honeylabs.net/mcp
gemini /mcp auth honeylabs    # OAuth flow, no static key
```

OAuth 2.1 with PKCE + DCR is supported at `/oauth/authorize`. Any MCP
client that speaks standard OAuth (Gemini, MCP Inspector, Smithery,
Cline's OAuth flow) works out of the box.

---

## Tools

| Tool | What it answers |
|---|---|
| `ioc_lookup` | Is this IP / domain known to be probing? Returns our verdict, whether it is a recognised benign scanner, the CVEs it probed, plus ports / paths / fingerprints, and a summary of the sessions the address held with the interactive sensors (`interactive`), which count in the verdict. |
| `top_attackers` | Ranked leaderboard of source IPs, ASNs, countries, ports, user-agents, or CVEs (`by='cve'`) over a time window. Every ranking takes `country`, `dest_port` and `asn` filters, `by='cve'` included ("which CVEs does AS14593 probe"). |
| `search_events` | Raw honeypot events matching filters (IP, ASN, country, dest_port, protocol, http_method, ja4/ja3/akin, community_id, has_client_cert). |
| `attack_timeline` | Hourly, daily, weekly or monthly attack volume over a window, with protocol / country / port / ASN (`filter_asn`) filters. |
| `asn_enrich` | Full profile for an ASN: total events, unique IPs, top ports, source countries, registered name and network type. Pass a name fragment (`asn='starlink'`) to find the matching network numbers first. |
| `fingerprint_search` | Search by TLS JA4 / JA3, HTTP Akin or SSH HASSH fingerprint to find shared infrastructure. |
| `fingerprint_similar` | Request shapes within a few headers of an Akin HTTP fingerprint, what those clients ask for, and the family the token belongs to. |
| `cve_lookup` | Who is probing a named CVE: severity, KEV status, top probing IPs with ASN and scanner tag, fingerprints, sample paths, daily timeline. |
| `payload_search` | Substring search across request paths, bodies and headers. Never a CVE id. |
| `fingerprint_population` | How many addresses and networks carry one fingerprint, and whether it looks like one operation. |
| `udp_activity` | DNS questions, QUIC client fingerprints and other UDP probes. UDP sources can be forged. |
| `interactive_credentials` | Logins tried against the interactive sensors, per service. `source` takes an address, a CIDR or a network (`AS14593`). |
| `interactive_files` | Files clients handed to the interactive sensors, by SHA-256, with name, size and type. `source` takes an address, a CIDR or a network. |
| `interactive_sessions` | Sessions one address, range or network (`AS14593`) held with the interactive sensors, with BitTorrent-port sessions and placeholder download hosts flagged. |

Every tool is free to call. Plans differ by how much you can pull, not by
which tools exist: each row in a response counts as one credit, and a free
key gives 500 credits a day, with higher limits for heavier use. See
https://honeylabs.net/docs#plans for the breakdown, or
https://honeylabs.net/pricing.json for the same as JSON.

Tool names on the server carry a `_tool` suffix (`ioc_lookup_tool`). The
server card is at https://mcp.honeylabs.net/mcp/server-card.

---

## What the data is

HoneyLabs runs a fleet of honeypots that get probed by the public
internet all day. Every probe, meaning every connection, TLS
handshake, and HTTP request, is logged with the source IP, ASN,
geo, TLS/HTTP/SSH fingerprints, and full URL path. We retain the
last 90 days and expose it through this MCP server, a JSON API, a
public lookup web UI at `/lookup/<ip>`, and CSV / STIX exports.

This is our own ground-truth record of what is actively scanning the
internet right now, gathered first-hand rather than copied from a CVSS
database or a third-party reputation feed.

---

## Showcase prompts

Things to ask Claude / Cursor / Gemini once HoneyLabs is wired in:

- *"Is 80.82.77.202 a known scanner? When was it last seen and what
  does it probe?"*
- *"Pull every IP that hit port 445 with a non-Windows User-Agent in
  the last 24 hours."*
- *"Show CVE-2024-4577 probing volume per day for the last 7 days,
  broken down by ASN."*
- *"Which CVEs are being mass-scanned this week, and who is behind the
  top one?"*
- *"167.94.146.63 is hammering my firewall logs. Is that an attack or
  a research scanner?"*
- *"For the top 10 attackers on port 6379 right now, what TLS JA4
  fingerprints do they share?"*

More worked examples at https://honeylabs.net/mcp.

---

## Open source

The honeypot fleet itself ([Spip-Go](https://github.com/honeylabshq/Spip-Go))
and the enrichment pipeline ([Loom](https://github.com/honeylabshq/Loom))
are public. This repo (the MCP / API surface) is closed.

---

## Contact

- info@honeylabs.net
- https://www.linkedin.com/company/honeylabsnet/
