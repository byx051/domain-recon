import argparse
import json
import socket
import ssl
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from . import __version__

UA = {"User-Agent": "domain-recon/1.0"}
RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CAA"]
SECURITY_HEADERS = {
    "strict-transport-security": 20,
    "content-security-policy": 25,
    "x-content-type-options": 10,
    "x-frame-options": 10,
    "referrer-policy": 10,
    "permissions-policy": 10,
    "cross-origin-opener-policy": 15,
}

C = {"dim": "\033[2m", "b": "\033[1m", "g": "\033[32m", "y": "\033[33m", "r": "\033[31m", "x": "\033[0m"}


def get_json(url, timeout=12):
    req = urllib.request.Request(url, headers={**UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def dns(domain):
    out = {}
    for t in RECORD_TYPES:
        try:
            data = get_json(f"https://cloudflare-dns.com/dns-query?name={domain}&type={t}")
            out[t] = [a["data"].strip('"') for a in data.get("Answer", []) if a.get("type") != 5]
        except Exception:
            out[t] = []
    return out


def rdap(domain):
    try:
        data = get_json(f"https://rdap.org/domain/{domain}")
    except Exception as e:
        return {"error": str(e)}
    events = {e.get("eventAction"): e.get("eventDate", "")[:10] for e in data.get("events", [])}
    registrar = ""
    for ent in data.get("entities", []):
        if "registrar" in ent.get("roles", []):
            vcard = ent.get("vcardArray", [None, []])[1]
            registrar = next((v[3] for v in vcard if v[0] == "fn"), "")
    return {
        "registrar": registrar,
        "created": events.get("registration", ""),
        "updated": events.get("last changed", ""),
        "expires": events.get("expiration", ""),
        "status": data.get("status", []),
        "nameservers": [n.get("ldhName", "").lower() for n in data.get("nameservers", [])],
    }


def subdomains(domain, limit):
    try:
        rows = get_json(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=25)
    except Exception as e:
        return {"error": str(e), "names": []}
    names = set()
    for row in rows:
        for n in row.get("name_value", "").split("\n"):
            n = n.strip().lower().lstrip("*.")
            if n.endswith(domain):
                names.add(n)
    return {"count": len(names), "names": sorted(names)[:limit]}


def tls(domain):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=8) as s:
            with ctx.wrap_socket(s, server_hostname=domain) as ss:
                cert = ss.getpeercert()
                version = ss.version()
    except Exception as e:
        return {"error": str(e)}
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    return {
        "issuer": issuer.get("organizationName", issuer.get("commonName", "")),
        "expires": not_after.date().isoformat(),
        "days_left": (not_after - datetime.now(timezone.utc)).days,
        "protocol": version,
        "san_count": len(cert.get("subjectAltName", ())),
    }


def headers(domain):
    req = urllib.request.Request(f"https://{domain}", headers=UA, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            h = {k.lower(): v for k, v in r.headers.items()}
            status = r.status
    except urllib.error.HTTPError as e:
        h = {k.lower(): v for k, v in e.headers.items()}
        status = e.code
    except Exception as e:
        return {"error": str(e)}
    score = sum(w for name, w in SECURITY_HEADERS.items() if name in h)
    grade = "A" if score >= 85 else "B" if score >= 65 else "C" if score >= 45 else "D" if score >= 25 else "F"
    return {
        "status": status,
        "server": h.get("server", ""),
        "powered_by": h.get("x-powered-by", ""),
        "present": [n for n in SECURITY_HEADERS if n in h],
        "missing": [n for n in SECURITY_HEADERS if n not in h],
        "score": score,
        "grade": grade,
    }


def run(domain, limit):
    jobs = {
        "dns": lambda: dns(domain),
        "whois": lambda: rdap(domain),
        "subdomains": lambda: subdomains(domain, limit),
        "tls": lambda: tls(domain),
        "headers": lambda: headers(domain),
    }
    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        futures = {k: pool.submit(f) for k, f in jobs.items()}
        return {"domain": domain, **{k: f.result() for k, f in futures.items()}}


def section(title):
    print(f"\n{C['b']}{title}{C['x']}")


def row(k, v):
    print(f"  {C['dim']}{k:<14}{C['x']} {v}")


def pretty(r):
    print(f"{C['b']}domain-recon{C['x']} {C['dim']}>{C['x']} {r['domain']}")

    section("dns")
    for t, vals in r["dns"].items():
        if vals:
            row(t, vals[0])
            for v in vals[1:]:
                row("", v)

    section("whois")
    w = r["whois"]
    if "error" in w:
        row("error", w["error"])
    else:
        for k in ("registrar", "created", "updated", "expires"):
            row(k, w[k] or "-")
        row("nameservers", ", ".join(w["nameservers"]) or "-")

    section("tls")
    t = r["tls"]
    if "error" in t:
        row("error", t["error"])
    else:
        col = C["g"] if t["days_left"] > 30 else C["y"] if t["days_left"] > 7 else C["r"]
        row("issuer", t["issuer"])
        row("expires", f"{t['expires']} {col}({t['days_left']}d){C['x']}")
        row("protocol", t["protocol"])

    section("headers")
    h = r["headers"]
    if "error" in h:
        row("error", h["error"])
    else:
        col = {"A": C["g"], "B": C["g"], "C": C["y"]}.get(h["grade"], C["r"])
        row("grade", f"{col}{h['grade']}{C['x']} ({h['score']}/100)")
        row("server", h["server"] or "-")
        if h["missing"]:
            row("missing", ", ".join(h["missing"]))

    section("subdomains")
    s = r["subdomains"]
    if s.get("error"):
        row("error", s["error"])
    else:
        row("found", s["count"])
        for n in s["names"]:
            print(f"    {n}")


def main():
    p = argparse.ArgumentParser(prog="domain-recon", description="passive recon for a domain you own or are allowed to test")
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("domain")
    p.add_argument("--json", action="store_true", help="print raw json")
    p.add_argument("--limit", type=int, default=25, help="max subdomains to list")
    a = p.parse_args()
    domain = a.domain.lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    result = run(domain, a.limit)
    if a.json:
        json.dump(result, sys.stdout, indent=2)
        print()
    else:
        pretty(result)


if __name__ == "__main__":
    main()
