<div align="center">

# 🛡️ PenTerra

### Cybersecurity Monitoring & Penetration Testing Platform

[![Python](https://img.shields.io/badge/Python-3.8%2B-blue?style=for-the-badge&logo=python)](https://python.org)
[![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-557C94?style=for-the-badge&logo=linux)](https://kali.org)
[![License](https://img.shields.io/badge/License-Educational-green?style=for-the-badge)](LICENSE)
[![University](https://img.shields.io/badge/Tanta%20University-2023-red?style=for-the-badge)](https://tanta.edu.eg)

**Faculty of Computers & Information — Graduation Project 2023**

> A multi-module Python-based cybersecurity platform for network monitoring,  
> live traffic analysis, threat detection, and penetration testing.

</div>

---

## 📌 Table of Contents

- [Overview](#-overview)
- [Modules](#-modules)
  - [Keylogger](#️-keylogger)
  - [Screenshot & URL Scanner](#-screenshot--url-scanner)
  - [Traffic Analyzer](#-traffic-analyzer)
  - [Network Scanner](#-network-scanner-arp)
  - [Port Scanner](#-port-scanner)
- [Tech Stack](#-tech-stack)
- [Installation](#-installation)
- [Usage](#-usage)
- [Project Structure](#-project-structure)
- [Configuration](#️-configuration)
- [Team](#-team)
- [Legal Notice](#️-legal-notice)
- [References](#-references)

---

## 🔍 Overview

PenTerra is a desktop cybersecurity application built with Python and Tkinter. It was developed as a graduation project to demonstrate real-world security concepts including:

- **Spyware detection awareness** — understanding how keyloggers and screen recorders work
- **Network reconnaissance** — discovering live hosts and open services on a LAN
- **Traffic analysis** — capturing and inspecting live packets for malicious patterns
- **Threat detection** — identifying DDoS, ARP spoofing, port scanning, SQL injection, and XSS patterns in real time
- **URL reputation scanning** — integrating with VirusTotal API to check if URLs are malicious

The platform provides a clean dark-themed GUI with a sidebar navigation, making it accessible for both beginners and experienced security practitioners.

---

## 🔧 Modules

### ⌨️ Keylogger

The keylogger module silently records every keystroke made on the system, along with timestamps. It uses the `pynput` library to hook into keyboard events at the OS level.

**How it works:**
1. When started, a `keyboard.Listener` is attached to the OS keyboard input stream
2. Every key press triggers the `on_press` callback
3. Printable characters are logged directly; special keys (Shift, Ctrl, Enter, etc.) are logged by their name
4. All entries are written to `logs/keylog.txt` with `[HH:MM:SS]` timestamps
5. Pressing `ESC` automatically stops the listener

**Features:**
- Start / Stop controls with live status indicator
- Live scrolling log display inside the GUI
- Timestamps on every keystroke
- Persistent log file saved to `logs/keylog.txt`
- Detects both regular keys and special keys (Backspace, Enter, Tab, arrow keys, etc.)

**Sample log output:**
```
==================================================
Session started: 2023-07-15 14:32:10
==================================================
[14:32:12] KEY: s
[14:32:12] KEY: u
[14:32:12] KEY: d
[14:32:12] KEY: o
[14:32:13] SPECIAL: Key.space
[14:32:14] KEY: a
[14:32:14] KEY: p
[14:32:14] KEY: t
```

**Libraries used:** `pynput`, `datetime`, `threading`

---

### 📸 Screenshot & URL Scanner

This module captures a screenshot of the current screen, extracts any URLs from the image using OCR (Optical Character Recognition), and scans them against the VirusTotal threat intelligence database.

**How it works:**
1. `PIL.ImageGrab.grab()` captures the full screen as a bitmap
2. The image is saved to `output/screenshot_TIMESTAMP.png`
3. `pytesseract.image_to_string()` runs OCR on the image to extract all visible text
4. A regex pattern `https?://[^\s'"<>]+` finds all URLs in the extracted text
5. Each URL is submitted to the VirusTotal v2 API via HTTP POST
6. The API response shows how many antivirus engines flagged the URL as malicious

**Features:**
- Full-screen capture with one click
- OCR-based URL extraction from screenshots
- Manual URL input field for direct scanning
- VirusTotal API integration (shows X/89 vendors flagged)
- Direct link to full VirusTotal report

**VirusTotal API flow:**
```
POST /vtapi/v2/url/scan  →  Submit URL, get scan_id
      ↓ (wait 3 seconds)
GET  /vtapi/v2/url/report →  Get results: positives/total
```

**Libraries used:** `Pillow`, `pytesseract`, `requests`, `re`, `threading`

---

### 📡 Traffic Analyzer

The traffic analyzer captures live network packets from a specified interface and applies multiple threat detection rules to identify suspicious activity in real time.

**How it works:**
1. `pyshark.LiveCapture` creates a packet capture session on the selected interface
2. A BPF (Berkeley Packet Filter) expression filters which packets are captured (e.g. `tcp or udp or arp`)
3. For each packet, the `analyze_packet()` function inspects headers and payload
4. If a threat pattern is matched, a warning is logged in red with details

**Threat detection rules:**

| Threat | Detection Logic |
|--------|----------------|
| **DDoS / Flood** | Packet size > 1500 bytes |
| **ARP Spoofing** | ARP Reply (opcode = 2) detected |
| **Port Scan** | TCP SYN flag set, ACK flag not set (half-open) |
| **SQL Injection** | HTTP payload matches patterns: `UNION SELECT`, `1=1`, `DROP TABLE`, `--` |
| **XSS Attack** | HTTP payload matches: `<script`, `javascript:`, `onerror=`, `alert()` |
| **DDoS Keywords** | HTTP payload contains: `ddos`, `flood`, `botnet`, `amplification` |

**Features:**
- Configurable interface, BPF filter, and packet limit
- Real-time packet display with source → destination → protocol → size
- Color-coded output: green = normal, red = threat, yellow = warning
- Live counters for total packets and threats detected
- Stop/start controls

**Libraries used:** `pyshark`, `scapy`, `re`, `threading`, `tkinter`

---

### 🔍 Network Scanner (ARP)

The network scanner uses ARP (Address Resolution Protocol) broadcast requests to discover all active hosts on the local network, along with their MAC addresses and manufacturer (vendor) names.

**How it works:**
1. An ARP request is broadcast to all IPs in the specified CIDR range (e.g. `192.168.1.1/24`)
2. `scapy.srp()` sends the Ethernet+ARP packet and collects all responses
3. Each response reveals: the IP address and MAC address of a live host
4. The MAC address OUI (first 3 bytes) is sent to the `macvendors.com` API to identify the manufacturer

**ARP scan flow:**
```
Attacker                     Network
   │                             │
   │── ARP Who has 192.168.1.x? ──▶ (broadcast ff:ff:ff:ff:ff:ff)
   │                             │
   │◀─ ARP Reply: I am at XX:XX:XX ── Host responds with MAC
```

**Features:**
- Configurable CIDR target, timeout, and retry count
- Results table showing: #, IP, MAC, Vendor
- Vendor lookup via macvendors.com API
- CSV export of all discovered hosts
- Requires root/sudo (raw socket access)

**Sample output:**
```
#   IP Address      MAC Address         Vendor
1   192.168.1.1     74:da:88:c9:77:a0   TP-LINK TECHNOLOGIES CO.,LTD.
2   192.168.1.4     58:fb:84:33:ef:a5   Intel Corporate
3   192.168.1.5     f2:df:a6:2c:06:fc   Unknown
```

**Libraries used:** `scapy`, `requests`, `tkinter`, `threading`, `csv`

---

### 🚪 Port Scanner

The port scanner performs multi-threaded TCP connect scans against a target IP to identify open ports, the services running on them, and optionally grab service banners.

**How it works:**
1. The user specifies a target IP and port range (e.g. `1-1024`) or a comma-separated list
2. The port list is divided among multiple threads (configurable, default 50)
3. For each port, `socket.connect_ex(ip, port)` attempts a full TCP connection
4. Return code `0` = port is open; non-zero = closed or filtered
5. For open ports, `socket.getservbyport()` identifies the service name
6. A quick `HTTP HEAD` request attempts to grab the server banner

**Scan types supported:**

| Type | Description |
|------|-------------|
| **TCP Connect** | Full 3-way handshake — reliable, detectable |
| **Range scan** | `1-1024`, `1-65535`, any custom range |
| **List scan** | `80,443,3306,3389` comma-separated |
| **Common ports** | Pre-defined list of 22 well-known ports |

**Features:**
- Multi-threaded scanning (up to 100+ threads)
- Real-time progress bar
- Results table: Port, State, Service, Banner
- CSV export
- Stop scan at any time

**Libraries used:** `socket`, `threading`, `csv`, `ipaddress`, `tkinter`

---

## 🛠 Tech Stack

| Category | Technology |
|----------|-----------|
| **Language** | Python 3.8+ |
| **GUI** | Tkinter + ttk |
| **Packet Capture** | PyShark (Wireshark/tshark wrapper) |
| **Packet Crafting** | Scapy |
| **Keyboard Hook** | pynput |
| **Screen Capture** | Pillow (PIL) |
| **OCR** | pytesseract + Tesseract-OCR |
| **HTTP Requests** | requests |
| **Threat Intelligence** | VirusTotal API v2 |
| **Vendor Lookup** | macvendors.com API |
| **Development** | PyCharm, VS Code, GitHub Desktop |
| **Virtualization** | VMware, VirtualBox |
| **OS** | Kali Linux 2023 |

---

## 📋 Installation

### Prerequisites — System packages

```bash
sudo apt update
sudo apt install -y python3-tk tshark tesseract-ocr python3-pip
```

> `tshark` is required by pyshark for live packet capture.  
> `tesseract-ocr` is required by pytesseract for OCR on screenshots.

### Python packages

```bash
pip install -r requirements.txt
```

Or install manually:

```bash
pip install pynput Pillow pytesseract requests pyshark scapy
```

### One-command setup (Kali Linux)

```bash
chmod +x install.sh && ./install.sh
```

---

## 🚀 Usage

```bash
# Standard launch (Keylogger, Screenshot, Port Scanner work without root)
python3 main.py

# With root privileges (required for Network Scanner and Traffic Analyzer)
sudo python3 main.py
```

### Module quick-start guide

| Module | Steps |
|--------|-------|
| **Keylogger** | Click `▶ Start Logging` → type anywhere → click `■ Stop` → check `logs/keylog.txt` |
| **Screenshot** | Click `📷 Take Screenshot` → click `🔍 Extract & Scan URLs` |
| **Traffic** | Set interface (e.g. `eth0`) → set BPF filter → click `▶ Start Capture` |
| **Network Scanner** | Enter CIDR (e.g. `192.168.1.1/24`) → click `🔍 Start ARP Scan` |
| **Port Scanner** | Enter IP + port range → click `🚪 Start Scan` → export CSV |

---

## 📁 Project Structure

```
PenTerra/
│
├── main.py                  # Application entry point, main window, sidebar navigation
├── requirements.txt         # Python dependencies
├── install.sh               # One-command setup script for Kali Linux
├── README.md
├── .gitignore
│
├── modules/
│   ├── __init__.py
│   ├── keylogger.py         # pynput-based keystroke capture with timestamps
│   ├── screenshot.py        # PIL screen capture + pytesseract OCR + VirusTotal scan
│   ├── traffic.py           # pyshark live capture + DDoS/ARP/SQLi/XSS detection
│   ├── network.py           # Scapy ARP scanner + macvendors.com vendor lookup
│   └── portscanner.py       # Multi-threaded TCP connect scan + banner grab + CSV
│
├── logs/
│   └── keylog.txt           # Keystroke log output (auto-created)
│
└── output/
    ├── screenshot_*.png     # Captured screenshots
    ├── network_scan_*.csv   # Network scan results
    └── portscan_*.csv       # Port scan results
```

---

## ⚙️ Configuration

### VirusTotal API Key

PenTerra uses the free VirusTotal API to scan URLs. To enable this feature:

1. Register for a free account at [virustotal.com](https://www.virustotal.com/gui/join-us)
2. Go to your profile → **API Key**
3. Copy your key and paste it in the app's API Key field, or set it permanently in `modules/screenshot.py`:

```python
VT_API_KEY = "your_api_key_here"
```

> The free tier allows 4 requests/minute and 500 requests/day — sufficient for educational use.

### Network Interface

For Traffic Analyzer and Network Scanner, set the correct interface name:

```bash
ip link show        # list available interfaces
# common names: eth0, wlan0, ens33, any
```

---

## 👥 Team

| # | Name | Role |
|---|------|------|
| 1 | Seif Aldin Tarek Abu-Alyazed | Team Lead |
| 2 | **Abdelmageed Abdelhalem Elfiky** | Network & Security |
| 3 | Mahmoud Gooda Rakha | Development |
| 4 | Eslam Omar Elfiky | Development |
| 5 | Ahmed Soliman Rehab | Testing |
| 6 | Ahmed Atiaa Dahma | Documentation |

**Supervisor:** Prof. Dr. Aida Nasr  
**Institution:** Tanta University — Faculty of Computers & Information  
**Year:** July 2023

---

## ⚠️ Legal Notice

> **PenTerra is developed strictly for educational and authorized security testing purposes.**
>
> - Only use this tool on systems and networks **you own or have explicit written permission to test**
> - Unauthorized use of keyloggers, network scanners, or packet analyzers may violate local laws
> - The authors and Tanta University are **not responsible for any misuse** of this software
> - This project was built to demonstrate cybersecurity concepts as part of an academic curriculum

---

## 📚 References

**Books:**
- Aycock, J. — *Spyware and Adware* (Springer, 2011)
- Ligh, M. et al. — *Malware Analyst's Cookbook* (Wiley, 2010)
- Chapple, M. et al. — *Information Security: Principles and Practices* (Pearson, 2021)
- Merkow, M. & Breithaupt, J. — *Information Security: Principles and Practices*
- Rash, M. — *Linux Firewalls: Attack Detection and Response*

**Tools & Documentation:**
- [Nmap](https://nmap.org) — Network exploration & security auditing
- [Nessus](https://www.tenable.com/products/nessus) — Vulnerability assessment
- [OpenVAS](https://openvas.org) — Open vulnerability assessment system
- [Burp Suite](https://portswigger.net/burp) — Web application security testing
- [Metasploit](https://www.metasploit.com) — Penetration testing framework
- [Wireshark](https://www.wireshark.org) — Network protocol analyzer
- [VirusTotal API](https://developers.virustotal.com) — Threat intelligence
- [OWASP Top 10](https://owasp.org/Top10/) — Web application security risks

---

<div align="center">

Made with ❤️ by the PenTerra Team — Tanta University 2023

</div>
