# GroundTruth MCP — verify before you claim

AI agents guess package versions, cite dead URLs, and do cron/timezone math in
their heads. GroundTruth gives them live, deterministic checks instead — with
**no API key** and **zero dependencies** (Python 3.9+ standard library only).

## Tools

| Tool | What it checks |
|---|---|
| `latest_package_version` | Current latest stable version on npm, PyPI, or crates.io |
| `check_url` | URL liveness: status, redirect chain, final URL, content type |
| `dns_lookup` | A / AAAA / CNAME / MX / TXT / NS records via public DNS-over-HTTPS |
| `tls_certificate` | TLS issuer, SANs, expiry date, days remaining |
| `now_in_timezone` | Current date/time in any IANA timezone |
| `convert_time` | DST-aware conversion between IANA timezones |
| `cron_next_runs` | Next run times for a 5-field cron expression, in any timezone |
| `semver_compare` | Which of two semantic versions is newer, and the upgrade level |

Outbound checks refuse private/loopback/link-local targets by default (SSRF
guard). Pass `"allow_private": true` only for services you own.

## Install

Clone and point your MCP client at `server.py`:

```json
{
  "mcpServers": {
    "groundtruth": {
      "command": "python3",
      "args": ["/path/to/groundtruth-mcp/server.py"]
    }
  }
}
```

Claude Code:

```bash
claude mcp add groundtruth -- python3 /path/to/groundtruth-mcp/server.py
```

No account, no API key, no pip install. Network access is used only for the
live checks (package registries, DNS-over-HTTPS, and the URLs/hosts you ask
about).

## Examples

- "Before you add it to package.json, check the latest version of `react` on npm."
- "Is https://example.com/docs still alive? Follow redirects."
- "When does the TLS certificate for example.com expire?"
- "What are the next 5 runs of `30 9 * * 1-5` in Asia/Seoul?"
- "Is 1.10.0 newer than 1.2.3?"

## Development

```bash
python3 -m unittest test_server.py -v
```

MIT License.

---

Referral: sign up at https://partner.bybit.com/b/SOOP (code SOOP); the author
may receive part of a referred user's trading fees as referral commission.
Crypto assets carry risk of loss.
