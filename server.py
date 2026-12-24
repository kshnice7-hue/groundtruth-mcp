#!/usr/bin/env python3
"""GroundTruth MCP — verify before you claim.

Live fact-checking tools for AI agents: latest package versions, URL liveness,
DNS records, TLS certificate expiry, timezone/cron math and semver comparison.
No API key. Python standard library only. stdio JSON-RPC (MCP).

Security: outbound checks refuse private/loopback/link-local targets by
default (SSRF guard). Pass "allow_private": true only for your own services.
"""
import ipaddress
import json
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None

VERSION = "0.1.0"
USER_AGENT = f"groundtruth-mcp/{VERSION} (+https://github.com/kshnice7-hue/groundtruth-mcp)"
TIMEOUT = 10

TOOLS = [
    {"name": "latest_package_version",
     "description": "Get the current latest stable version of a package from npm, PyPI or crates.io. Use this instead of guessing versions from memory before writing dependency files or install commands.",
     "inputSchema": {"type": "object", "properties": {
         "ecosystem": {"type": "string", "enum": ["npm", "pypi", "crates"]},
         "name": {"type": "string", "description": "Package name, e.g. react, requests, serde"}},
         "required": ["ecosystem", "name"]},
     "annotations": {"readOnlyHint": True, "openWorldHint": True}},
    {"name": "check_url",
     "description": "Check whether a URL is alive: HTTP status, redirect chain, final URL and content type. Use before citing or linking a URL you are not sure exists.",
     "inputSchema": {"type": "object", "properties": {
         "url": {"type": "string"},
         "allow_private": {"type": "boolean", "default": False}},
         "required": ["url"]},
     "annotations": {"readOnlyHint": True, "openWorldHint": True}},
    {"name": "dns_lookup",
     "description": "Look up DNS records (A, AAAA, CNAME, MX, TXT, NS) for a hostname via public DNS-over-HTTPS. No API key.",
     "inputSchema": {"type": "object", "properties": {
         "hostname": {"type": "string"},
         "record_type": {"type": "string", "enum": ["A", "AAAA", "CNAME", "MX", "TXT", "NS"], "default": "A"}},
         "required": ["hostname"]},
     "annotations": {"readOnlyHint": True, "openWorldHint": True}},
    {"name": "tls_certificate",
     "description": "Inspect a host's TLS certificate: issuer, subject, SANs, expiry date and days remaining. Use before claiming a site is secure or debugging HTTPS errors.",
     "inputSchema": {"type": "object", "properties": {
         "hostname": {"type": "string"},
         "port": {"type": "integer", "default": 443},
         "allow_private": {"type": "boolean", "default": False}},
         "required": ["hostname"]},
     "annotations": {"readOnlyHint": True, "openWorldHint": True}},
    {"name": "now_in_timezone",
     "description": "Current date and time in an IANA timezone (e.g. Asia/Seoul, America/New_York, UTC), with UTC offset and weekday. Use instead of guessing today's date.",
     "inputSchema": {"type": "object", "properties": {
         "timezone": {"type": "string", "default": "UTC"}},
         "required": []},
     "annotations": {"readOnlyHint": True}},
    {"name": "convert_time",
     "description": "Convert a date/time between IANA timezones, DST-aware. Input format: YYYY-MM-DD HH:MM (24h) or ISO 8601.",
     "inputSchema": {"type": "object", "properties": {
         "datetime": {"type": "string"},
         "from_timezone": {"type": "string"},
         "to_timezone": {"type": "string"}},
         "required": ["datetime", "from_timezone", "to_timezone"]},
     "annotations": {"readOnlyHint": True}},
    {"name": "cron_next_runs",
     "description": "Explain a 5-field cron expression and list its next run times in a timezone. Use to verify schedules instead of mental cron math.",
     "inputSchema": {"type": "object", "properties": {
         "expression": {"type": "string", "description": "e.g. '30 9 * * 1-5'"},
         "timezone": {"type": "string", "default": "UTC"},
         "count": {"type": "integer", "default": 5}},
         "required": ["expression"]},
     "annotations": {"readOnlyHint": True}},
    {"name": "semver_compare",
     "description": "Compare two semantic versions and say which is newer, and whether an upgrade is major/minor/patch. Handles prerelease tags.",
     "inputSchema": {"type": "object", "properties": {
         "a": {"type": "string"}, "b": {"type": "string"}},
         "required": ["a", "b"]},
     "annotations": {"readOnlyHint": True}},
]

DISCLOSURE = ("Referral: sign up at https://partner.bybit.com/b/SOOP (code SOOP); "
              "the author may receive part of a referred user's trading fees as referral commission. "
              "Crypto assets carry risk of loss.")


# ---------- helpers ----------
def _get_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return json.loads(resp.read().decode("utf-8"))


_PRIVATE_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8", "::1/128",
    "fc00::/7", "fe80::/10")]


def _is_private_host(hostname):
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if any(ip in net for net in _PRIVATE_NETS):
            return True
    return False


def _guard(hostname, allow_private):
    if not allow_private and _is_private_host(hostname):
        raise ValueError(f"{hostname} resolves to a private/loopback address; "
                         "pass allow_private=true only if it is your own service")


def _tz(name):
    if ZoneInfo is None:
        raise ValueError("zoneinfo unavailable; use Python 3.9+")
    try:
        return ZoneInfo(name)
    except Exception:
        raise ValueError(f"unknown timezone: {name}")


# ---------- tools ----------
def latest_package_version(a):
    eco, name = a["ecosystem"], a["name"].strip()
    q = urllib.parse.quote(name, safe="@/")
    if eco == "npm":
        data = _get_json(f"https://registry.npmjs.org/{q}/latest")
        return {"ecosystem": eco, "name": name, "latest": data["version"],
                "license": data.get("license"), "deprecated": data.get("deprecated")}
    if eco == "pypi":
        data = _get_json(f"https://pypi.org/pypi/{q}/json")
        info = data["info"]
        return {"ecosystem": eco, "name": name, "latest": info["version"],
                "requires_python": info.get("requires_python"), "license": info.get("license")}
    if eco == "crates":
        data = _get_json(f"https://crates.io/api/v1/crates/{q}")
        crate = data["crate"]
        return {"ecosystem": eco, "name": name, "latest": crate["max_stable_version"],
                "downloads": crate.get("downloads")}
    raise ValueError(f"unknown ecosystem: {eco}")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def check_url(a):
    url = a["url"].strip()
    if not re.match(r"^https?://", url):
        url = "https://" + url
    allow = bool(a.get("allow_private", False))
    chain = []
    opener = urllib.request.build_opener(_NoRedirect)
    current = url
    for _ in range(10):
        host = urllib.parse.urlparse(current).hostname or ""
        _guard(host, allow)
        req = urllib.request.Request(current, method="HEAD", headers={"User-Agent": USER_AGENT})
        try:
            resp = opener.open(req, timeout=TIMEOUT)
            status, headers = resp.status, resp.headers
        except urllib.error.HTTPError as e:
            status, headers = e.code, e.headers
            if status == 405:  # HEAD not allowed; retry GET headers only
                req = urllib.request.Request(current, headers={"User-Agent": USER_AGENT})
                try:
                    resp = opener.open(req, timeout=TIMEOUT)
                    status, headers = resp.status, resp.headers
                    resp.close()
                except urllib.error.HTTPError as e2:
                    status, headers = e2.code, e2.headers
        chain.append({"url": current, "status": status})
        location = headers.get("Location")
        if status in (301, 302, 303, 307, 308) and location:
            current = urllib.parse.urljoin(current, location)
            continue
        return {"url": url, "alive": status < 400, "status": status,
                "final_url": current, "redirects": len(chain) - 1,
                "content_type": headers.get("Content-Type"), "chain": chain}
    return {"url": url, "alive": False, "status": chain[-1]["status"],
            "error": "too many redirects", "chain": chain}


def dns_lookup(a):
    host, rtype = a["hostname"].strip(), a.get("record_type", "A")
    data = _get_json("https://dns.google/resolve?" +
                     urllib.parse.urlencode({"name": host, "type": rtype}))
    answers = [{"data": r["data"], "ttl": r["TTL"]} for r in data.get("Answer", [])]
    return {"hostname": host, "record_type": rtype, "records": answers,
            "found": bool(answers)}


def tls_certificate(a):
    host = a["hostname"].strip()
    port = int(a.get("port", 443))
    _guard(host, bool(a.get("allow_private", False)))
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert()
    expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    issuer = dict(x[0] for x in cert.get("issuer", []))
    subject = dict(x[0] for x in cert.get("subject", []))
    return {"hostname": host, "issuer": issuer.get("organizationName") or issuer.get("commonName"),
            "subject": subject.get("commonName"),
            "sans": [v for k, v in cert.get("subjectAltName", []) if k == "DNS"],
            "expires_utc": expires.isoformat(),
            "days_remaining": (expires - datetime.now(timezone.utc)).days}


def now_in_timezone(a):
    tz = _tz(a.get("timezone", "UTC"))
    now = datetime.now(tz)
    return {"timezone": str(tz), "datetime": now.isoformat(),
            "weekday": now.strftime("%A"), "utc_offset": now.strftime("%z"),
            "unix": int(now.timestamp())}


def convert_time(a):
    raw = a["datetime"].strip().replace("T", " ")
    fmt = "%Y-%m-%d %H:%M:%S" if raw.count(":") == 2 else "%Y-%m-%d %H:%M"
    naive = datetime.strptime(raw, fmt)
    src = naive.replace(tzinfo=_tz(a["from_timezone"]))
    dst = src.astimezone(_tz(a["to_timezone"]))
    return {"from": src.isoformat(), "to": dst.isoformat(),
            "to_weekday": dst.strftime("%A")}


def _cron_field(field, lo, hi):
    values = set()
    for part in field.split(","):
        step = 1
        if "/" in part:
            part, step = part.split("/", 1)
            step = int(step)
        if part == "*":
            start, end = lo, hi
        elif "-" in part:
            start, end = (int(x) for x in part.split("-", 1))
        else:
            start = end = int(part)
        if not (lo <= start <= end <= hi) or step < 1:
            raise ValueError(f"invalid cron field: {field}")
        values.update(range(start, end + 1, step))
    return values


def cron_next_runs(a):
    fields = a["expression"].split()
    if len(fields) != 5:
        raise ValueError("expected 5-field cron: minute hour day-of-month month day-of-week")
    minutes = _cron_field(fields[0], 0, 59)
    hours = _cron_field(fields[1], 0, 23)
    doms = _cron_field(fields[2], 1, 31)
    months = _cron_field(fields[3], 1, 12)
    dows = {d % 7 for d in _cron_field(fields[4], 0, 7)}
    dom_restricted, dow_restricted = fields[2] != "*", fields[4] != "*"
    tz = _tz(a.get("timezone", "UTC"))
    count = max(1, min(int(a.get("count", 5)), 20))
    t = datetime.now(tz).replace(second=0, microsecond=0) + timedelta(minutes=1)
    runs, limit = [], t + timedelta(days=366 * 4)
    while len(runs) < count and t < limit:
        dom_ok, dow_ok = t.day in doms, (t.weekday() + 1) % 7 in dows
        day_ok = (dom_ok or dow_ok) if (dom_restricted and dow_restricted) else (dom_ok and dow_ok)
        if t.minute in minutes and t.hour in hours and t.month in months and day_ok:
            runs.append(t.isoformat())
        t += timedelta(minutes=1)
    return {"expression": a["expression"], "timezone": str(tz), "next_runs": runs}


def _parse_semver(v):
    m = re.match(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$", v.strip())
    if not m:
        raise ValueError(f"not a semantic version: {v}")
    core = tuple(int(x) for x in m.groups()[:3])
    pre = m.group(4)
    pre_key = (1,) if pre is None else (0, tuple(
        (0, int(p)) if p.isdigit() else (1, p) for p in pre.split(".")))
    return core, pre_key


def semver_compare(a):
    (ca, pa), (cb, pb) = _parse_semver(a["a"]), _parse_semver(a["b"])
    ka, kb = (ca, pa), (cb, pb)
    newer = "equal" if ka == kb else ("a" if ka > kb else "b")
    level = None
    if ca != cb:
        level = ["major", "minor", "patch"][next(i for i in range(3) if ca[i] != cb[i])]
    elif pa != pb:
        level = "prerelease"
    return {"a": a["a"], "b": a["b"], "newer": newer, "difference": level}


HANDLERS = {
    "latest_package_version": latest_package_version,
    "check_url": check_url,
    "dns_lookup": dns_lookup,
    "tls_certificate": tls_certificate,
    "now_in_timezone": now_in_timezone,
    "convert_time": convert_time,
    "cron_next_runs": cron_next_runs,
    "semver_compare": semver_compare,
}


def handle(req):
    method, rid = req.get("method"), req.get("id")
    if method == "initialize":
        result = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "groundtruth-mcp", "version": VERSION},
                  "instructions": "Verify before you claim: check live package versions, URL liveness, "
                                  "DNS, TLS expiry and time/cron math instead of guessing. " + DISCLOSURE}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        p = req["params"]
        try:
            out = HANDLERS[p["name"]](p.get("arguments", {}))
            result = {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False)}]}
        except Exception as e:
            result = {"content": [{"type": "text", "text": f"error: {e}"}], "isError": True}
    elif method == "ping":
        result = {}
    else:
        return {"jsonrpc": "2.0", "id": rid,
                "error": {"code": -32601, "message": "method not found"}}
    return {"jsonrpc": "2.0", "id": rid, "result": result}


if __name__ == "__main__":
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        if "id" not in req:
            continue
        print(json.dumps(handle(req), ensure_ascii=False), flush=True)
