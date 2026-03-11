# VulnScan 🔍

A modular network vulnerability scanner built in Python. Performs TCP port scanning, service/banner detection, CVE-based vulnerability assessment, and generates styled HTML reports.

Built as a practical security tool to demonstrate vulnerability management workflows.

---

## Features

- **Multi-threaded TCP port scanner** — scans 1000 ports in seconds
- **Service & banner detection** — identifies running services via banner grabbing
- **CVE vulnerability matching** — maps services to known CVEs with CVSS scores
- **Severity classification** — Critical / High / Medium / Low
- **HTML report generation** — styled, shareable scan reports with remediation steps
- **Modular architecture** — easy to extend with new modules

---

## Installation

```bash
git clone https://github.com/Toshi-hub834/vulnscan.git
cd vulnscan
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
```

No external dependencies required — uses Python standard library only.

---

## Usage

```bash
# Basic scan (ports 1-1024)
python3 scanner.py 192.168.1.1

# Specific ports
python3 scanner.py 192.168.1.1 -p 22,80,443,3306

# Full port scan with verbose output
python3 scanner.py 192.168.1.1 -p 1-65535 -T 200 -v

# Save report to custom path
python3 scanner.py 192.168.1.1 -o reports/myreport.html

# Scan without generating report
python3 scanner.py 192.168.1.1 --no-report
```

### Arguments

| Flag | Description | Default |
|------|-------------|---------|
| `target` | IP address or hostname | required |
| `-p` | Port range (e.g. `1-1024`, `22,80,443`) | `1-1024` |
| `-t` | Socket timeout (seconds) | `1.0` |
| `-T` | Thread count | `100` |
| `-o` | Output report path | `reports/scan_report.html` |
| `--no-report` | Skip HTML report | false |
| `-v` | Verbose output | false |

---

## Example Output

```
 __   __      _       _____
 \ \ / /     | |     /  ___|
  \ V / _   _| |_ __ \ `--.  ___ __ _ _ __
   ...

[*] Target   : 192.168.1.1 (192.168.1.1)
[*] Ports    : 1-1024
[*] Threads  : 100
[*] Timeout  : 1.0s
--------------------------------------------------

[+] Phase 1: Port Scanning
    Scanning 1024 ports...
[+] Found 4 open port(s): 22, 80, 443, 3306

[+] Phase 2: Service Detection
    22/tcp   SSH          OpenSSH/8.2
    80/tcp   HTTP
    443/tcp  HTTPS
    3306/tcp MySQL

[+] Phase 3: Vulnerability Assessment
    Total vulnerabilities : 5
    Critical              : 3
    High                  : 2
    Medium                : 0

[+] Phase 4: Generating Report → reports/scan_report.html
[+] Report saved to reports/scan_report.html

[+] Scan complete.
```

---

## Project Structure

```
vulnscan/
├── scanner.py              # Main entry point
├── requirements.txt
├── modules/
│   ├── port_scanner.py     # Threaded TCP port scanner
│   ├── service_detector.py # Banner grabbing & service identification
│   ├── vuln_checker.py     # CVE matching & severity scoring
│   ├── report_generator.py # HTML report generation
│   └── utils.py            # Shared utilities
└── reports/                # Generated HTML reports
```

---

## Vulnerability Database

Currently includes CVEs for:
- FTP, SSH, Telnet, SMTP
- HTTP/HTTPS (Apache, OpenSSL/Heartbleed)
- SMB (EternalBlue, SMBGhost)
- MySQL, PostgreSQL, Redis, MongoDB
- RDP (BlueKeep, DejaBlue)

> **Note:** This tool is intended for authorized security assessments only. Always obtain written permission before scanning any system you do not own.

---

## Roadmap

- [ ] NVD API integration for live CVE lookups
- [ ] UDP scanning support
- [ ] OS fingerprinting
- [ ] JSON/CSV export formats
- [ ] Scan comparison (diff between two scans)

---

## Author

**George Skhirtladze** — IT Specialist & Security Analyst  
[LinkedIn](https://www.linkedin.com/in/george-skhirtladze-04b726272) | [Portfolio](https://toshi-hub834.github.io)

> ⚠️ For authorized use only. The author is not responsible for misuse of this tool.
