#!/usr/bin/env python3
"""
OnCon - Onion Recon Tool
Passive reconnaissance of public .onion services via Tor
Features:
- Tor routing + identity rotation
- Headers, title, meta description
- Internal/external links
- Emails & PGP blocks
- Cookie metadata capture (safe)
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

# ================= CONFIG ================= #

PROXIES = {
    "http": "socks5h://127.0.0.1:9050",
    "https": "socks5h://127.0.0.1:9050"
}

HEADERS = {
    "User-Agent": "OnCon/1.0 (Passive Research Tool)"
}

TIMEOUT = 90
RETRIES = 3

# ================= TOR ================= #

def rotate_identity():
    print("[*] Requesting new Tor identity...")
    with Controller.from_port(port=9051) as controller:
        controller.authenticate()
        controller.signal(Signal.NEWNYM)
    time.sleep(15)
    print("[+] Tor identity rotated")

# ================= VALIDATION ================= #

def normalize_onion(url):
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    host = parsed.hostname

    if not host or not host.endswith(".onion"):
        raise ValueError("Target is not a .onion address")

    if len(host.replace(".onion", "")) != 56:
        raise ValueError("Invalid v3 onion address")


    return url

# ================= EXTRACTION ================= #

def extract_emails_and_pgp(text):
    emails = list(set(re.findall(
        r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+", text
    )))

    pgp_keys = re.findall(
        r"-----BEGIN PGP PUBLIC KEY BLOCK-----.*?-----END PGP PUBLIC KEY BLOCK-----",
        text,
        re.DOTALL
    )

    return emails, len(pgp_keys)

def extract_links(soup, base_url):
    internal = set()
    external = set()

    for a in soup.find_all("a", href=True):
        link = urljoin(base_url, a["href"])
        if ".onion" in link:
            internal.add(link)
        else:
            external.add(link)

    return list(internal), list(external)

# 🍪 COOKIE RECON (SAFE)

def extract_cookies(response):
    cookies_info = []

    for cookie in response.cookies:
        cookies_info.append({
            "name": cookie.name,
            "value_length": len(cookie.value),
            "domain": cookie.domain,
            "path": cookie.path,
            "secure": cookie.secure,
            "http_only": cookie.has_nonstandard_attr("HttpOnly"),
            "expires": cookie.expires,
            "same_site": cookie.get_nonstandard_attr("SameSite")
        })

    return cookies_info

# ================= RECON CORE ================= #

def recon(url):
    url = normalize_onion(url)
    print(f"[*] Fetching target via Tor → {url}")

    for attempt in range(1, RETRIES + 1):
        try:
            print(f"[*] Attempt {attempt}")
            response = requests.get(
                url,
                proxies=PROXIES,
                headers=HEADERS,
                timeout=TIMEOUT,
                allow_redirects=True
            )
            break
        except requests.exceptions.Timeout:
            print("[!] Timeout, retrying...")
            time.sleep(10)
    else:
        raise Exception("Target unreachable after retries")

    soup = BeautifulSoup(response.text, "html.parser")

    title = soup.title.string.strip() if soup.title else None
    meta = soup.find("meta", attrs={"name": "description"})
    meta_desc = meta.get("content") if meta else None

    internal_links, external_links = extract_links(soup, url)
    emails, pgp_count = extract_emails_and_pgp(response.text)
    cookies = extract_cookies(response)

    return {
        "target": url,
        "status_code": response.status_code,
        "server_headers": dict(response.headers),
        "cookies": cookies,
        "page_title": title,
        "meta_description": meta_desc,
        "internal_links": internal_links,
        "external_links": external_links,
        "emails_found": emails,
        "pgp_keys_found": pgp_count
    }

# ================= MAIN ================= #

if __name__ == "__main__":

    if len(sys.argv) != 2:
        print("Usage: python onion_recon.py <onion_url>")
        sys.exit(1)

    try:
        rotate_identity()
        data = recon(sys.argv[1])

        outfile = f"oncon_{int(time.time())}.json"
        with open(outfile, "w") as f:
            json.dump(data, f, indent=4)

        print(f"[✔] Recon complete → {outfile}")

    except Exception as e:
        print(f"[!] Error: {e}")

