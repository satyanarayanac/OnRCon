#!/usr/bin/env python3
"""
OnCon+ — Onion Recon Tool (Passive + Safe Active Recon)
Educational & defensive research only
"""

import requests
import json
import re
import time
import sys
import hashlib
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
from stem import Signal
from stem.control import Controller
from requests.exceptions import Timeout, ConnectionError, ProxyError

# ================= CONFIG ================= #

TOR_PROXY = "socks5h://127.0.0.1:9050"
PROXIES = {"http": TOR_PROXY, "https": TOR_PROXY}

HEADERS = {"User-Agent": "OnCon+/2.0 (Defensive Recon)"}

TIMEOUT = 60
RETRIES = 3
ROTATE_TOR = True
NEWNYM_WAIT = 10

# ================= TOR ================= #

def rotate_identity():
    if not ROTATE_TOR:
        return
    with Controller.from_port(port=9051) as c:
        c.authenticate()
        c.signal(Signal.NEWNYM)
    time.sleep(NEWNYM_WAIT)

# ================= VALIDATION ================= #

def normalize_onion(url):
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    h = urlparse(url).hostname
    if not h or not h.endswith(".onion") or len(h.replace(".onion", "")) != 56:
        raise ValueError("Invalid onion address")
    return url

# ================= ACTIVE PROBES ================= #

def check_protocol_support(base_url, session):
    support = {"http": False, "https": False}
    for proto in ["http", "https"]:
        try:
            r = session.head(proto + "://" + urlparse(base_url).hostname, timeout=20)
            support[proto] = True
        except:
            pass
    return support

def fetch_optional_file(base_url, path, session):
    try:
        r = session.get(urljoin(base_url, path), timeout=20)
        return r.status_code == 200
    except:
        return False

def favicon_hash(base_url, session):
    try:
        r = session.get(urljoin(base_url, "/favicon.ico"), timeout=20)
        if r.status_code == 200:
            return hashlib.md5(r.content).hexdigest()
    except:
        pass
    return None

# ================= EXTRACTION ================= #

EMAIL_RE = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")
PGP_RE = re.compile(r"BEGIN PGP PUBLIC KEY BLOCK", re.I)

def extract_emails_and_pgp(text):
    return list(set(EMAIL_RE.findall(text))), len(PGP_RE.findall(text))

def extract_links(soup, base_url):
    base = urlparse(base_url).hostname
    internal, external = set(), set()
    for a in soup.select("a[href]"):
        u = urljoin(base_url, a["href"])
        if urlparse(u).hostname == base:
            internal.add(u)
        elif urlparse(u).hostname:
            external.add(u)
    return list(internal), list(external)

def extract_cookies(resp):
    return [{
        "name": c.name,
        "secure": c.secure,
        "http_only": c.has_nonstandard_attr("HttpOnly"),
        "expires": c.expires
    } for c in resp.cookies]

# ================= RECON CORE ================= #

def recon(url):
    url = normalize_onion(url)
    session = requests.Session()
    session.proxies.update(PROXIES)
    session.headers.update(HEADERS)

    start = time.time()
    r = session.get(url, timeout=TIMEOUT)
    latency = int((time.time() - start) * 1000)

    soup = BeautifulSoup(r.text, "html.parser")
    emails, pgp = extract_emails_and_pgp(r.text)
    cookies = extract_cookies(r)
    internal, external = extract_links(soup, url)

    active_notes = []
    protocol = check_protocol_support(url, session)
    if not protocol["https"]:
        active_notes.append("HTTPS not supported")

    data = {
        "target": url,
        "status_code": r.status_code,
        "response_timing_ms": latency,
        "server_headers": dict(r.headers),
        "cookies": cookies,
        "protocol_support": protocol,
        "content_fingerprint": {
            "length": len(r.content),
            "compression": r.headers.get("Content-Encoding"),
            "etag": r.headers.get("ETag")
        },
        "robots_txt": fetch_optional_file(url, "/robots.txt", session),
        "security_txt": fetch_optional_file(url, "/.well-known/security.txt", session),
        "favicon_hash": favicon_hash(url, session),
        "page_title": soup.title.string.strip() if soup.title else None,
        "internal_links": internal,
        "external_links": external,
        "emails_found": emails,
        "pgp_keys_found": pgp,
        "active_recon_notes": active_notes
    }

    return data

# ================= MAIN ================= #

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python Onrecon.py <onion_url>")
        sys.exit(1)

    rotate_identity()
    result = recon(sys.argv[1])

    outfile = f"oncon_plus_{int(time.time())}.json"
    with open(outfile, "w") as f:
        json.dump(result, f, indent=4)

    print(f"[✔] Recon complete → {outfile}")

    # Ask user whether to display output
    choice = input("Do you want to view the recon output now? (y/n): ").strip().lower()

    if choice in ("y", "yes"):
        print("\n========== RECON OUTPUT ==========\n")
        with open(outfile, "r") as f:
            print(f.read())
        print("\n========== END OF OUTPUT ==========\n")

