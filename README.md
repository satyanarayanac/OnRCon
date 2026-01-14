# 🧅 OnRCon — Onion Reconnaissance Tool

**OnRCon** is a Python-based **Tor-enabled reconnaissance framework** designed for **OSINT, threat intelligence, and defensive security research** on public `.onion` services.

It performs **passive and safe active reconnaissance** over the Tor network, extracting technical, behavioral, and security-relevant metadata **without exploiting or damaging targets**.

> ⚠️ **Disclaimer:**  
> This tool is intended **strictly for educational, research, and defensive security purposes**.  
> Users are responsible for complying with all applicable laws and ethical guidelines.

---

## 🚀 Key Features

### 🔐 Tor Integration
- Routes all traffic via Tor (`SOCKS5 127.0.0.1:9050`)
- Supports **Tor identity rotation** via `stem` ControlPort (9051)

### 🔍 Reconnaissance Capabilities
- HTTP status & response latency
- Server & security headers
- Page title & metadata
- Internal vs external link mapping
- Email & PGP key discovery
- Cookie metadata capture (safe, non-intrusive)
- Protocol support detection (HTTP / HTTPS)
- Optional resource probing:
  - `/robots.txt`
  - `/.well-known/security.txt`
- Favicon hashing (basic fingerprinting)
- Content fingerprinting (size, compression, ETag)

### 📊 Intelligence-Oriented Output
- Structured **JSON output**
- Auto-generated **human-readable recon summary**
- Optional interactive display of recon output

---

## 🧠 Why OnRCon?

Unlike generic crawlers, **OnRCon is built with a threat-intel mindset**:

- Designed for **Dark Web analysis**
- Focused on **metadata, posture, and exposure**
- Avoids exploitation and brute-force behavior
- Suitable for:
  - SOC analysts
  - Threat intelligence teams
  - Cybersecurity researchers
  - Students & professionals building portfolios

---

## 🛠️ Installation

### 1️⃣ Clone the Repository
```bash
git clone https://github.com/satyanarayanac/OnRCon.git
cd OnRCon

