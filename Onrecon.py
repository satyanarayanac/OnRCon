#!/usr/bin/env python3
"""
OnCon - Onion Recon Tool (Optimized)
Passive reconnaissance of public .onion services via Tor
"""

import requests
import json
import re
import time
import sys
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
from stem import Signal
from stem.control import Controller
from requests.exceptions import Timeout, ConnectionError, ProxyError

# ================= CONFIG ================= #

TOR_SOCKS = "socks5h://127.0.0.1:9050"
PROXIES = {"http": TOR_SOCKS, "https": TOR_SOCKS}

HEADERS = {
    "User-Agent": "OnCon/1.1 (Passive Onion Recon)"
}

TIMEOUT = 60
RETRIES = 3
ROTATE_TOR = True     # set False to skip NEWNYM
NEWNYM_WAIT = 10      # reduced wait (Tor minimum ~10s)

# ================= TOR ================= #

def rotate_identity():
    if not ROTATE_TOR:
        return

    print("[*] Rotating Tor identity...")
    with Controller.from_port(port=9051) as controller:
        controller.authenticate()
        controller.signal(Signal.NEWNYM)
    time.sleep(NEWNYM_WAIT)
    print("[+] New Tor identity acquired")

# ================= VALIDATION ================= #

def normalize_onion(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    if not parsed.hostname or not parsed.hostname.endswith(".onion"):
        raise ValueError("Target is not a .onion address")

    if len(parsed.hostname.replace(".onion", "")) != 56:
        raise ValueError("Invalid v3 onion address")

    return url

# ================= EXTRACTION ================= #

EMAIL_REGEX = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+", re.I)
PGP_REGEX = re.compile(
    r"-----BEGIN PGP PUBLIC KEY BLOCK-----.*?-----END PGP PUBLIC KEY BLOCK-----",
    re.DOTALL
)

def extract_emails_and_pgp(text):
    return list(set(EMAIL_REGEX.findall(text))), len(PGP_REGEX.findall(text))

def extract_links(soup, base_url):
    base_host = urlparse(base_url).hostname
    internal, external = set(), set()

    for a in soup.select("a[href]"):
        link = urljoin(base_url, a["href"])
        host = urlparse(link).hostname
        if host == base_host:
            internal.add(link)
        elif host:
            external.add(link)

    return list(internal), list(external)

# ================= COOKIE RECON ================= #

def extract_cookies(response):
    return [{
        "name": c.name,
        "value_length": len(c.value),
        "domain": c.domain,
        "path": c.path,
        "secure": c.secure,
        "http_only": c.has_nonstandard_attr("HttpOnly"),
        "expires": c.expires,
        "same_site": c.get_nonstandard_attr("SameSite")
    } for c in response.cookies]

def assess_cookie_risk(cookies):
    if not cookies:
        return {"level": "Low", "reason": "No HTTP cookies issued"}

    insecure = any(not c["secure"] or not c["http_only"] for c in cookies)
    return {
        "level": "High" if insecure else "Medium",
        "reason": "Insecure cookie attributes detected"
        if insecure else "Cookies present but properly secured"
    }

# ================= INFERENCE ================= #

def infer_session_model(headers):
    if "Set-Cookie" in headers:
        return "Stateful (Cookie-Based)"
    if "Authorization" in headers:
        return "Token-Based"
    if "no-cache" in headers.get("Cache-Control", ""):
        return "Stateless / Privacy-Oriented"
    return "Unknown"

def rate_privacy_posture(headers, cookies, emails):
    score = (
        (2 if not cookies else 0) +
        (2 if "Content-Security-Policy" in headers else 0) +
        (1 if "Strict-Transport-Security" in headers else 0) +
        (1 if not emails else 0)
    )
    return "Excellent" if score >= 5 else "Good" if score >= 3 else "Weak"

def generate_summary(data):
    return (
        f"The onion service {data['target']} responded with HTTP "
        f"{data['status_code']} and is served via "
        f"{data['server_headers'].get('Server', 'unknown server')}. "
        f"It demonstrates a {data['privacy_posture']} privacy posture "
        f"with {data['session_model']} session handling."
    )

# ================= RECON CORE ================= #

def recon(url):
    url = normalize_onion(url)
    print(f"[*] Recon target → {url}")

    session = requests.Session()
    session.proxies.update(PROXIES)
    session.headers.update(HEADERS)

    for attempt in range(1, RETRIES + 1):
        try:
            print(f"[*] Attempt {attempt}")
            response = session.get(url, timeout=TIMEOUT, allow_redirects=True)
            break
        except (Timeout, ProxyError, ConnectionError) as e:
            print(f"[!] Network error: {e}")
            time.sleep(5)
    else:
        raise RuntimeError("Target unreachable after retries")

    soup = BeautifulSoup(response.text, "html.parser")

    emails, pgp_count = extract_emails_and_pgp(response.text)
    cookies = extract_cookies(response)

    data = {
        "target": url,
        "status_code": response.status_code,
        "server_headers": dict(response.headers),
        "cookies": cookies,
        "cookie_risk": assess_cookie_risk(cookies),
        "session_model": infer_session_model(response.headers),
        "privacy_posture": rate_privacy_posture(response.headers, cookies, emails),
        "page_title": soup.title.string.strip() if soup.title else None,
        "meta_description": (
            soup.find("meta", attrs={"name": "description"}).get("content")
            if soup.find("meta", attrs={"name": "description"}) else None
        ),
        "internal_links": extract_links(soup, url)[0],
        "external_links": extract_links(soup, url)[1],
        "emails_found": emails,
        "pgp_keys_found": pgp_count
    }

    data["summary"] = generate_summary(data)
    return data

# ================= MAIN ================= #

if __name__ == "__main__":

    if len(sys.argv) != 2:
        print("Usage: python onion_recon.py <onion_url>")
        sys.exit(1)

    try:
        rotate_identity()
        result = recon(sys.argv[1])

        outfile = f"oncon_{int(time.time())}.json"
        with open(outfile, "w") as f:
            json.dump(result, f, indent=4)

        print(f"[✔] Recon complete → {outfile}")

    except Exception as e:
        print(f"[!] Error: {e}")
