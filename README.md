# 🛡️ Q-Guardian: Smart Port Scanner

> **⚠️ For educational and authorized use only. Please don't scan systems you don't own—keep it legal, keep it ethical, and stay out of trouble!**

Welcome to **Q-Guardian**! This isn't just another generic Nmap wrapper. It's a Flask-powered network security dashboard designed to help you understand your attack surface. It maps out open ports, cross-references them against a built-in vulnerability database, calculates a bespoke risk score, and gives you a plain-English remediation plan. 

Oh, and it does it all from a beautifully crafted, dark-mode native web interface. 😎

![Python](https://img.shields.io/badge/Python-3.8+-blue?style=flat-square&logo=python)
![Flask](https://img.shields.io/badge/Flask-3.x-black?style=flat-square&logo=flask)
![Nmap](https://img.shields.io/badge/Nmap-Required-orange?style=flat-square)

---

## ✨ Why Q-Guardian?

We built this to prove that security tools don't have to look like a terminal from 1995. Here's what makes it tick:

- 🔍 **4 Scan Modes**: Choose from a Quick top-1000 scan, a Full 65k port sweep, a Stealthy SYN scan, or a deep-dive Vulnerability scan using Nmap scripts.
- 🎯 **Risk Scoring Engine**: We don't just dump raw data on you. We calculate a `0–100` risk score and break your posture down into Critical, High, Medium, or Low.
- 🐛 **CVE & Vulnerability Database**: We've mapped dozens of critical ports (like Docker, Redis, Elasticsearch, databases, and archaic cleartext services) to their famous vulnerabilities and CVEs. 
- 📋 **No-Nonsense Remediation**: We tell you exactly how to fix what we find. No fluff, just actionable steps.
- ⚡ **Asynchronous & Safe**: Built for the real world. Under the hood, we use background threading to prevent server hangs, in-memory task isolation so users don't step on each other's toes, and strict SSRF + Rate Limiting protections.
- 🖥️ **Live Local Tracker**: See what's running on your machine *right now* with our real-time local connection viewer.
- 📤 **Export Ready**: Need a report for the boss? Download professional PDF reports or raw JSON data with one click.
- 🌗 **Beautiful UI**: Dark mode by default (because we're not monsters), but light mode is there if you need it. We even threw in a fun, interactive plug-and-socket animation on the homepage!

---

## 🛠️ Getting Started

Before you start, make sure you have **Python 3.8+** installed. You also **must have Nmap installed** and available in your system's `PATH`.
- **Windows**: Grab the installer from [nmap.org](https://nmap.org/download.html) (make sure "Add to PATH" is checked during install).
- **Linux/Mac**: Just run `sudo apt install nmap` or `brew install nmap`.

*(Note: If you want to use the Stealth scan mode, you'll need to run the app with Administrator/root privileges!)*

### Installation

```bash
# 1. Grab the code
git clone https://github.com/byteninja01/port-scanner.git
cd port-scanner/scanner

# 2. Set up a virtual environment so we don't mess up your global Python
python -m venv venv

# Activate it:
venv\Scripts\activate        # Windows
# source venv/bin/activate   # Linux/Mac

# 3. Install the required packages
pip install -r requirements.txt

# 4. Set up your environment variables
cp .env.example .env
# Important: Open .env and set a proper, long, random SECRET_KEY!

# 5. Fire it up!
python app.py
```

Once it's running, jump into your browser and head to **http://127.0.0.1:5000**. 

---

## 🎮 How to Use It

1. Enter an IP address or hostname (e.g., `127.0.0.1` or `scanme.nmap.org`). Note: Q-Guardian is smart enough to block you from scanning private internal IPs!
2. Choose how deep you want to scan using the dropdown.
3. Click **Initiate Scan** (or just click and drag that neon plug into the socket!).
4. Sit back while we do the heavy lifting. Our asynchronous engine will poll the results and automatically redirect you when it's done. 
5. Review your score, read the remediation steps, and export your PDF report!

---

## 🏗️ Under the Hood

Curious how it's put together? Here's the layout:

```
scanner/
├── app.py              # The Flask brain: routing, rate-limiting, async task queue
├── scanner.py          # The muscle: talks to Nmap safely
├── parser.py           # The translator: turns Nmap gibberish into clean JSON
├── risk_engine.py      # The judge: calculates risk scores and flags vulnerabilities
├── recommendation.py   # The doctor: prescribes remediation steps for 35+ critical ports
├── pdf_exporter.py     # The reporter: generates slick PDF summaries
├── data/               # Our custom JSON intelligence databases
├── static/             # CSS styling and shared JavaScript magic
└── templates/          # Jinja2 HTML templates
    ├── index.html      # Landing page & plug animation
    ├── scanning.html   # Real-time async polling page
    └── result.html     # The beautiful results dashboard
```

---

## ⚖️ The Boring (But Important) Legal Stuff

This tool is strictly intended for **authorized security testing and educational purposes only**. Using Q-Guardian to scan systems you do not own, or do not have explicit written permission to test, may result in severe legal consequences. Please be a responsible hacker. The authors assume exactly zero liability for any misuse of this software.

---

## 💻 Tech Stack

- **Backend**: Python 3, Flask, python-nmap, psutil, reportlab, flask-limiter
- **Frontend**: Vanilla HTML5, CSS3, ES6 JavaScript, Font Awesome
- **Data**: Custom JSON intelligence datasets built from community vulnerability data
