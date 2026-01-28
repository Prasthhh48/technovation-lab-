#!/usr/bin/env python3
"""
TechNovation Lab - Web Recon Automation Tool (Safe / Lightweight)

Purpose:
- Fingerprint headers and quickly check common endpoints.
- Produce JSON + TXT reports for repeatable documentation (Phase 4 requirement).
- Designed for a controlled lab (no heavy scanning).

Usage example:
  python3 tools/recon_web.py --base http://localhost:8080
Outputs:
  reports/recon_report.json
  reports/recon_report.txt
"""

import argparse
import json
import sys
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from urllib.parse import urljoin

import requests


COMMON_PATHS = [
    "/", "/robots.txt", "/sitemap.xml",
    "/login", "/logout", "/products", "/product?id=1", "/search?q=test",
    "/cart", "/checkout", "/admin", "/api", "/api/login", "/health", "/status",
    "/static/", "/favicon.ico",
]

# Tiny wordlist for safe discovery (no heavy scanning)
BRUTE_PATHS = [
    "admin", "administrator", "dashboard", "manage",
    "api", "api/v1", "docs", "swagger", "openapi.json",
    "health", "status", "metrics",
    "debug", "error",
]


@dataclass
class EndpointResult:
    url: str
    status: int | None
    reason: str | None
    length: int | None
    server: str | None
    content_type: str | None
    redirected_to: str | None
    elapsed_ms: int | None


def safe_get(session: requests.Session, url: str, timeout: int = 8) -> EndpointResult:
    start = time.time()
    try:
        r = session.get(url, timeout=timeout, allow_redirects=False)
        elapsed_ms = int((time.time() - start) * 1000)
        return EndpointResult(
            url=url,
            status=r.status_code,
            reason=r.reason,
            length=len(r.content or b""),
            server=r.headers.get("Server"),
            content_type=r.headers.get("Content-Type"),
            redirected_to=r.headers.get("Location") if r.is_redirect else None,
            elapsed_ms=elapsed_ms,
        )
    except requests.RequestException as e:
        elapsed_ms = int((time.time() - start) * 1000)
        return EndpointResult(
            url=url,
            status=None,
            reason=str(e),
            length=None,
            server=None,
            content_type=None,
            redirected_to=None,
            elapsed_ms=elapsed_ms,
        )


def guess_tech(headers: dict[str, str]) -> list[str]:
    tech: list[str] = []
    server = headers.get("Server", "").lower()
    powered = headers.get("X-Powered-By", "").lower()

    if "werkzeug" in server or "werkzeug" in powered:
        tech.append("Werkzeug (Python/Flask dev server)")
    if "gunicorn" in server:
        tech.append("Gunicorn (Python WSGI)")
    if "nginx" in server:
        tech.append("Nginx")
    if "apache" in server:
        tech.append("Apache")
    if "flask" in powered:
        tech.append("Flask")

    return tech


def main() -> None:
    ap = argparse.ArgumentParser(description="TechNovation Lab - Web Recon Automation (safe).")
    ap.add_argument("--base", default="http://localhost:8080", help="Base URL, e.g. http://localhost:8080")
    ap.add_argument("--out", default="reports/recon_report.json", help="Output JSON report path")
    ap.add_argument("--txt", default="reports/recon_report.txt", help="Output text summary path")
    args = ap.parse_args()

    base = args.base.rstrip("/") + "/"

    # Ensure output folders exist
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.txt).parent.mkdir(parents=True, exist_ok=True)

    s = requests.Session()
    s.headers.update({"User-Agent": "TechNovationRecon/1.0 (lab)"})

    # 1) Reachability + header fingerprint on "/"
    root = safe_get(s, base)
    if root.status is None:
        print(f"[!] Target unreachable: {root.reason}", file=sys.stderr)
        sys.exit(2)

    # One request with redirects to collect headers more accurately
    r2 = s.get(base, timeout=8, allow_redirects=True)
    header_snapshot = dict(r2.headers)
    tech = guess_tech(header_snapshot)

    # 2) Known endpoints
    known_results = [safe_get(s, urljoin(base, p.lstrip("/"))) for p in COMMON_PATHS]

    # 3) Light directory brute
    brute_results = [safe_get(s, urljoin(base, p)) for p in BRUTE_PATHS]

    report = {
        "target": args.base,
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "reachability": asdict(root),
        "headers": header_snapshot,
        "tech_guess": tech,
        "known_endpoints": [asdict(x) for x in known_results],
        "bruteforce_endpoints": [asdict(x) for x in brute_results],
        "notes": [
            "This recon tool is intentionally lightweight to keep scanning safe and controlled.",
            "Because the target is localhost, OSINT/DNS/WHOIS are documented as simulated in the report.",
        ],
    }

    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    # Text summary (easy for screenshots)
    lines: list[str] = []
    lines.append("TechNovation Lab - Reconnaissance Summary")
    lines.append("=" * 44)
    lines.append(f"Target: {args.base}")
    lines.append(f"Time:   {report['timestamp']}")
    lines.append("")
    lines.append("Header Fingerprint (key fields):")
    for k in ["Server", "Content-Type", "Set-Cookie", "X-Powered-By"]:
        if k in header_snapshot:
            v = header_snapshot[k]
            if len(v) > 120:
                v = v[:120] + "..."
            lines.append(f"  {k}: {v}")
    lines.append("")
    lines.append("Tech Guess:")
    lines.append("  " + (", ".join(tech) if tech else "No obvious tech from headers"))
    lines.append("")
    lines.append("Checked Endpoints (status):")
    for x in known_results:
        lines.append(f"  {x.status or 'ERR':>3}  {x.url}")
    lines.append("")
    lines.append("Light Brute-force (status):")
    for x in brute_results:
        lines.append(f"  {x.status or 'ERR':>3}  {x.url}")
    lines.append("")

    txt = "\n".join(lines)
    with open(args.txt, "w", encoding="utf-8") as f:
        f.write(txt)

    print(txt)
    print(f"[+] Saved JSON: {args.out}")
    print(f"[+] Saved TXT : {args.txt}")


if __name__ == "__main__":
    main()
