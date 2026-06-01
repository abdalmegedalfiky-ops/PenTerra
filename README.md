# 🛡 PenTerra

**Tanta University — Faculty of Computers & Information — Graduation Project 2023**

> A multi-module cybersecurity platform for network monitoring, threat detection, and penetration testing.

---

## 👥 Team

| # | Name |
|---|------|
| 1 | Seif Aldin Tarek Abu-Alyazed |
| 2 | Abdelmageed Abdelhalem Elfiky |
| 3 | Mahmoud Gooda Rakha |
| 4 | Eslam Omar Elfiky |
| 5 | Ahmed Soliman Rehab |
| 6 | Ahmed Atiaa Dahma |

**Supervisor:** Prof. Dr. Aida Nasr

---

## 🔧 Modules

| Module | Description |
|--------|-------------|
| ⌨️ **Keylogger** | Records keystrokes with timestamps, saves to `logs/keylog.txt` |
| 📸 **Screenshot + URL Scanner** | Captures screen, extracts URLs via OCR, scans with VirusTotal API |
| 📡 **Traffic Analyzer** | Live packet capture with threat detection (DDoS, ARP spoofing, SQL injection, XSS, port scan) |
| 🔍 **Network Scanner** | ARP scan to discover hosts: IP, MAC address, and vendor lookup |
| 🚪 **Port Scanner** | Multi-threaded TCP connect scan with service identification and CSV export |

---

## 📋 Requirements

### System packages (Kali / Debian)
```bash
sudo apt update
sudo apt install python3-tk tshark tesseract-ocr -y
```

### Python packages
```bash
pip install -r requirements.txt
```

> ⚠️ **Network Scanner and Traffic Analyzer require root privileges** (raw socket access).

---

## 🚀 Usage

```bash
# Normal run
python3 main.py

# With root (for network/traffic modules)
sudo python3 main.py
```

---

## 📁 Project Structure

```
penterra/
├── main.py               # Entry point + GUI shell
├── requirements.txt
├── README.md
├── modules/
│   ├── keylogger.py      # Keystroke capture
│   ├── screenshot.py     # Screen capture + URL scan
│   ├── traffic.py        # Live packet analysis
│   ├── network.py        # ARP network scanner
│   └── portscanner.py    # TCP port scanner
├── logs/                 # Keylogger output
└── output/               # Screenshots, CSV exports
```

---

## ⚙️ Configuration

### VirusTotal API Key
Edit `modules/screenshot.py` and replace:
```python
VT_API_KEY = "YOUR_VIRUSTOTAL_API_KEY"
```
Get a free key at: https://www.virustotal.com/gui/join-us

---

## ⚠️ Legal Notice

> PenTerra is intended for **authorized security testing and educational purposes only**.  
> Never use this tool on systems or networks without explicit written permission.  
> The authors are not responsible for any misuse.

---

## 📚 References

- Aycock, J. — *Spyware and Adware*
- Ligh et al. — *Malware Analyst's Cookbook*
- Chapple et al. — *Information Security: Principles and Practices*
- https://nmap.org | https://www.wireshark.org | https://www.metasploit.com
