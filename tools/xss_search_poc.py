
"""
TechNovation Lab - Reflected XSS PoC / Verification Tool (Automated)

Modes:
- vuln  : expects vulnerable behavior (payload reflected unsafely)
- fixed : expects patched behavior (payload escaped / not executed)

Usage:
  python3 tools/xss_search_poc.py --base http://localhost:8080 --mode fixed
Output:
  reports/xss_report.txt
"""

import argparse
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

import requests


@dataclass
class Result:
    mode: str
    request_url: str
    http_status: int
    raw_reflection_found: bool
    escaped_reflection_found: bool
    outcome: str  # "VULNERABLE" or "BLOCKED/LIKELY FIXED" or "INCONCLUSIVE"


def main() -> None:
    ap = argparse.ArgumentParser(description="TechNovation Lab XSS PoC / Verification tool (/search?q=).")
    ap.add_argument("--base", default="http://localhost:8080", help="Base URL, e.g. http://localhost:8080")
    ap.add_argument("--mode", choices=["vuln", "fixed"], default="fixed", help="Run mode")
    ap.add_argument("--out", default="reports/xss_report.txt", help="Output report file path")
    args = ap.parse_args()

    base = args.base.rstrip("/")
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)

    payload = "<img src=x onerror=alert('XSS')>"
    url = f"{base}/search?q={quote(payload)}"

    try:
        r = requests.get(url, timeout=10)
        status = r.status_code
        r.raise_for_status()
        html = r.text
    except requests.RequestException as e:
        print(f"[!] Request failed: {e}", file=sys.stderr)
        sys.exit(2)

    raw_reflection = payload in html

    escaped_payload = payload.replace("<", "&lt;").replace(">", "&gt;").replace("'", "&#39;")
    escaped_reflection = ("&lt;img" in html) or (escaped_payload in html)

    if args.mode == "vuln":
        outcome = "VULNERABLE" if raw_reflection else "INCONCLUSIVE"
    else:
        # In fixed mode, we expect raw_reflection to be false.
        if not raw_reflection:
            outcome = "BLOCKED/LIKELY FIXED"
        else:
            outcome = "INCONCLUSIVE"

    res = Result(
        mode=args.mode,
        request_url=url,
        http_status=status,
        raw_reflection_found=raw_reflection,
        escaped_reflection_found=escaped_reflection,
        outcome=outcome,
    )

    lines: list[str] = []
    lines.append("TechNovation Lab - Reflected XSS PoC / Verification Report")
    lines.append("=" * 60)
    lines.append(f"Target: {base}")
    lines.append(f"Mode:   {args.mode}")
    lines.append(f"Time:   {time.strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("")
    lines.append("Tested Endpoint: GET /search?q=")
    lines.append("Vulnerability: Reflected XSS (OWASP A07:2021)")
    lines.append("")
    lines.append(f"Payload: {payload}")
    lines.append(f"Request URL: {url}")
    lines.append(f"HTTP Status: {status}")
    lines.append("")
    lines.append("Detection:")
    lines.append(f"  Raw payload reflected in HTML: {res.raw_reflection_found}")
    lines.append(f"  Escaped payload present:       {res.escaped_reflection_found}")
    lines.append("")
    lines.append(f"Outcome: {res.outcome}")
    lines.append("")
    lines.append("Impact (summary if vulnerable):")
    lines.append("  - Attacker can execute arbitrary JavaScript in the victim browser.")
    lines.append("  - Can steal cookies/session tokens and perform actions as the user.")
    lines.append("")
    lines.append("Remediation Notes (Phase 3):")
    lines.append("  - Remove unsafe template rendering (e.g., '| safe').")
    lines.append("  - Rely on output encoding / auto-escaping.")
    lines.append("  - Add security headers (CSP) where applicable.")
    lines.append("")

    report = "\n".join(lines)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(report)

    print(report)
    print(f"\n[+] Saved report to: {args.out}")


if __name__ == "__main__":
    main()
