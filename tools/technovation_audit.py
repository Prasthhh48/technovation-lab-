
import re
import sys
import json
import argparse
from urllib.parse import quote

import requests

DEFAULT_BASE = "http://localhost:8080"

SQLI_TESTS = [
    ("sqli_basic_or_true", "admin@technovation.local' OR '1'='1' #", "anything"),
    ("sqli_quote_break", "test@example.com'", "x"),
]

XSS_TESTS = [
    ("xss_svg_onload", "<svg onload=alert(1)>"),
    ("xss_img_onerror", "<img src=x onerror=alert(1)>"),
]

def safe_get(session: requests.Session, url: str):
    try:
        r = session.get(url, allow_redirects=False, timeout=8)
        return r
    except Exception as e:
        return {"error": str(e)}

def safe_post(session: requests.Session, url: str, data: dict):
    try:
        r = session.post(url, data=data, allow_redirects=False, timeout=8)
        return r
    except Exception as e:
        return {"error": str(e)}

def header_check(resp):
    if isinstance(resp, dict) and "error" in resp:
        return {"error": resp["error"]}

    headers = {k.lower(): v for k, v in resp.headers.items()}
    return {
        "status_code": resp.status_code,
        "x_frame_options": headers.get("x-frame-options"),
        "x_content_type_options": headers.get("x-content-type-options"),
        "content_security_policy": headers.get("content-security-policy"),
        "location": headers.get("location"),
    }

def looks_like_login_page(text: str) -> bool:
    if not text:
        return False
    return ("<h2>Login</h2>" in text) or ("Invalid login" in text) or ("name=\"password\"" in text)

def main():
    parser = argparse.ArgumentParser(description="TechNovation Lab - Automated Security Audit (Recon + Basic Checks)")
    parser.add_argument("--base", default=DEFAULT_BASE, help="Base URL (default: http://localhost:8080)")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of pretty text")
    args = parser.parse_args()

    base = args.base.rstrip("/")
    s = requests.Session()

    results = {
        "base": base,
        "availability": {},
        "headers": {},
        "access_control": {},
        "sqli_checks": [],
        "xss_checks": [],
    }

    for path in ["/api/health", "/login", "/products", "/admin"]:
        url = base + path
        r = safe_get(s, url)
        results["availability"][path] = header_check(r)

    r_home = safe_get(s, base + "/login")
    results["headers"]["/login"] = header_check(r_home)

    r_admin = safe_get(s, base + "/admin")
    if isinstance(r_admin, dict):
        results["access_control"]["admin_requires_auth"] = {"error": r_admin["error"]}
    else:
        results["access_control"]["admin_requires_auth"] = {
            "status_code": r_admin.status_code,
            "redirects_to_login": (r_admin.status_code == 302 and r_admin.headers.get("Location", "").startswith("/login")),
        }

    for name, email, password in SQLI_TESTS:
        r = safe_post(s, base + "/login", {"email": email, "password": password})
        entry = {"test": name}
        if isinstance(r, dict):
            entry["error"] = r["error"]
        else:
            entry["status_code"] = r.status_code
            entry["location"] = r.headers.get("Location")
            entry["likely_vulnerable"] = (r.status_code == 302 and r.headers.get("Location") not in ("/login", None))
        results["sqli_checks"].append(entry)

    
    for name, payload in XSS_TESTS:
        q = quote(payload, safe="")
        r = safe_get(s, base + f"/search?q={q}")
        entry = {"test": name, "payload": payload}
        if isinstance(r, dict):
            entry["error"] = r["error"]
        else:
            text = r.text or ""
            entry["status_code"] = r.status_code
            entry["reflected_in_html"] = (payload in text)
            entry["likely_vulnerable_if_unsafe_filter"] = entry["reflected_in_html"] and not re.search(r"&lt;|&gt;|&amp;", text)
        results["xss_checks"].append(entry)

    if args.json:
        print(json.dumps(results, indent=2))
        return

    print("\n=== TechNovation Automated Audit ===")
    print(f"Target: {base}")

    print("\n[Availability]")
    for path, info in results["availability"].items():
        print(f"  {path:12} -> {info.get('status_code')} (Location: {info.get('location')})")

    print("\n[Security Headers] (/login)")
    h = results["headers"]["/login"]
    print(f"  X-Frame-Options:       {h.get('x_frame_options')}")
    print(f"  X-Content-Type-Options:{h.get('x_content_type_options')}")
    print(f"  CSP:                   {h.get('content_security_policy')}")

    print("\n[Access Control]")
    ac = results["access_control"]["admin_requires_auth"]
    print(f"  /admin requires auth: {ac}")

    print("\n[SQL Injection Checks]")
    for t in results["sqli_checks"]:
        print(f"  {t['test']}: status={t.get('status_code')} location={t.get('location')} likely_vuln={t.get('likely_vulnerable')}")

    print("\n[XSS Reflection Checks]")
    for t in results["xss_checks"]:
        print(f"  {t['test']}: status={t.get('status_code')} reflected={t.get('reflected_in_html')}")

    print("\nDone.\n")

if __name__ == "__main__":
    main()