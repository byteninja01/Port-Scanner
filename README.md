# Q-Guardian — Smart Port Scanner Dashboard

> **⚠️ For educational and authorized use only. Never scan systems you don't own.**

A Flask-powered network security tool that scans target IPs for open ports, identifies known vulnerabilities (CVEs), calculates a risk score, and generates an actionable remediation plan — all served through a premium dark-mode web interface.

![Python](https://img.shields.io/badge/Python-3.8+-blue?style=flat-square&logo=python)
![Flask](https://img.shields.io/badge/Flask-3.x-black?style=flat-square&logo=flask)
![Nmap](https://img.shields.io/badge/Nmap-Required-orange?style=flat-square)

---

## Features

| Feature | Description |
|---|---|
| 🔍 **4 Scan Modes** | Quick (top 1000), Full (all 65535 + OS detection), Stealth (SYN), Vulnerability (nmap scripts) |
| 🎯 **Risk Scoring** | 0–100 score with Critical / High / Medium / Low breakdown |
| 🐛 **CVE Database** | Known CVEs with CVSS scores and exploit flags for common ports |
| 🧠 **Attack Simulation** | Heuristic messages like EternalBlue, credential theft, lateral movement |
| 📋 **Remediation Plan** | Actionable fix steps per open port, colour-coded by urgency |
| 🔌 **Plug Animation** | Interactive drag-to-scan animation on the landing page |
| 🖥️ **Live Port Tracker** | View real-time local connections and process names (psutil) |
| 📤 **Export** | Download scan results as JSON |
| 🌗 **Dark / Light Mode** | Persisted via localStorage |

---

## Prerequisites

- Python 3.8+
- **[Nmap](https://nmap.org/download.html) must be installed** and available in `PATH`
  - Windows: Download installer from nmap.org and ensure "Add to PATH" is checked
  - Linux/Mac: `sudo apt install nmap` / `brew install nmap`
- Stealth scan (`-sS`) requires **administrator / root privileges**

---

## Installation

```bash
# 1. Clone the repository
git clone https://github.com/yourusername/q-guardian.git
cd q-guardian

# 2. Create a virtual environment
python -m venv venv
venv\Scripts\activate        # Windows
# source venv/bin/activate   # Linux/Mac

# 3. Install dependencies
pip install -r requirements.txt

# 4. Set up your environment
cp .env.example .env
# Edit .env and set a proper SECRET_KEY

# 5. Run the app
cd scanner
python app.py
```

Open your browser at **http://127.0.0.1:5000**

---

## Usage

1. Enter an IP address or hostname (e.g. `127.0.0.1`, `scanme.nmap.org`)
2. Choose a scan type
3. Click **Initiate Scan** — or drag the plug into the socket on the landing page
4. Review open ports, CVEs, risk score, and remediation steps

---

## Project Structure

```
port scanner/
├── requirements.txt
├── .env                    # Secrets (gitignored)
├── .env.example
├── README.md
└── scanner/
    ├── app.py              # Flask routes
    ├── scanner.py          # Nmap wrapper
    ├── parser.py           # Raw scan → structured dict
    ├── risk_engine.py      # Risk scoring + attack simulations
    ├── recommendation.py   # Remediation plan generator
    ├── data/
    │   ├── ports.json          # Port intelligence DB
    │   └── vulnerabilities.json # CVE database
    ├── static/
    │   ├── style.css
    │   └── issue_details.json  # Deep-dive remediation content
    └── templates/
        ├── index.html          # Landing page + plug animation
        └── result.html         # Scan results dashboard
```

---

## Legal Disclaimer

This tool is intended for **educational purposes and authorized security testing only**. Running port scans against systems you do not own or have explicit written permission to test may be illegal under applicable laws. The authors assume no responsibility for misuse.

---

## Tech Stack

- **Backend**: Python, Flask, python-nmap, psutil
- **Frontend**: Vanilla HTML/CSS/JS, Font Awesome
- **Data**: Custom JSON vulnerability & port intelligence databases
