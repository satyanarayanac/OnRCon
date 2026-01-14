# OnRCon 🧅
**Onion Reconnaissance Tool (Tor-based OSINT)**

OnRCon is a passive + safe active reconnaissance tool designed for analyzing
public Tor (.onion) services. It focuses on metadata, privacy posture, session
handling, and structural intelligence without exploitation.

---

## 🔍 Features
- Tor routing with identity rotation
- HTTP header fingerprinting
- Cookie & session analysis
- Protocol support detection (HTTP/HTTPS)
- Content fingerprinting
- robots.txt & security.txt checks
- Internal/external link mapping
- OSINT leakage detection (emails, PGP)
- Auto-generated recon summary
- Optional JSON output display

---

## ⚙️ Requirements
- Tor service running
- Python 3.9+
- Kali Linux / Linux recommended

---

## 📦 Installation

```bash
git clone https://github.com/YOUR_USERNAME/OnRCon.git
cd OnRCon
pip install -r requirements.txt
