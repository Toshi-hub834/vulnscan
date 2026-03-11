"""
Vulnerability Checker Module
Matches detected services against a local CVE knowledge base.
In production, this would query the NVD API or a local vulnerability database.
"""

from typing import Dict, List

# Local vulnerability knowledge base
# Format: service_name -> list of known vulnerabilities
VULN_DB = {
    "FTP": [
        {
            "cve": "CVE-2010-4221",
            "description": "ProFTPD 1.3.2rc3 - 1.3.3b remote code execution via Telnet IAC buffer overflow",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "remediation": "Upgrade ProFTPD to version 1.3.3c or later"
        },
        {
            "cve": "CVE-2015-3306",
            "description": "ProFTPD mod_copy module allows unauthenticated remote file copy",
            "severity": "CRITICAL",
            "cvss": 10.0,
            "remediation": "Disable mod_copy or upgrade ProFTPD to patched version"
        },
    ],
    "SSH": [
        {
            "cve": "CVE-2023-38408",
            "description": "OpenSSH ssh-agent remote code execution via PKCS#11 provider",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "remediation": "Upgrade OpenSSH to 9.3p2 or later"
        },
        {
            "cve": "CVE-2016-0777",
            "description": "OpenSSH client roaming feature leaks private keys",
            "severity": "MEDIUM",
            "cvss": 6.5,
            "remediation": "Disable roaming in client config: UseRoaming no"
        },
    ],
    "Telnet": [
        {
            "cve": "TELNET-PLAINTEXT",
            "description": "Telnet transmits credentials and data in plaintext",
            "severity": "HIGH",
            "cvss": 7.5,
            "remediation": "Disable Telnet entirely. Use SSH instead."
        },
    ],
    "SMTP": [
        {
            "cve": "CVE-2020-7247",
            "description": "OpenSMTPD remote code execution in smtp_lookup_source",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "remediation": "Upgrade OpenSMTPD to 6.6.4p1 or later"
        },
    ],
    "HTTP": [
        {
            "cve": "CVE-2021-41773",
            "description": "Apache HTTP Server 2.4.49 path traversal and RCE",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "remediation": "Upgrade Apache to 2.4.51 or later immediately"
        },
        {
            "cve": "HTTP-NO-TLS",
            "description": "Service running over unencrypted HTTP — data transmitted in plaintext",
            "severity": "MEDIUM",
            "cvss": 5.3,
            "remediation": "Redirect all HTTP traffic to HTTPS. Obtain a TLS certificate."
        },
    ],
    "HTTPS": [
        {
            "cve": "CVE-2014-0160",
            "description": "Heartbleed — OpenSSL memory disclosure via malformed heartbeat",
            "severity": "CRITICAL",
            "cvss": 7.5,
            "remediation": "Upgrade OpenSSL to 1.0.1g or later, reissue SSL certificates"
        },
    ],
    "SMB": [
        {
            "cve": "CVE-2017-0144",
            "description": "EternalBlue — SMBv1 remote code execution (used by WannaCry/NotPetya)",
            "severity": "CRITICAL",
            "cvss": 9.3,
            "remediation": "Apply MS17-010, disable SMBv1 immediately"
        },
        {
            "cve": "CVE-2020-0796",
            "description": "SMBGhost — SMBv3 compression RCE vulnerability",
            "severity": "CRITICAL",
            "cvss": 10.0,
            "remediation": "Apply KB4551762 patch, disable SMBv3 compression if unpatched"
        },
    ],
    "MySQL": [
        {
            "cve": "CVE-2012-2122",
            "description": "MySQL authentication bypass via timing attack on password comparison",
            "severity": "HIGH",
            "cvss": 8.1,
            "remediation": "Upgrade MySQL, restrict network access to database port"
        },
        {
            "cve": "MYSQL-EXPOSED",
            "description": "MySQL port exposed to network — database should not be publicly accessible",
            "severity": "HIGH",
            "cvss": 7.5,
            "remediation": "Bind MySQL to localhost (127.0.0.1) or use firewall rules to restrict access"
        },
    ],
    "RDP": [
        {
            "cve": "CVE-2019-0708",
            "description": "BlueKeep — RDP pre-auth remote code execution (wormable)",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "remediation": "Apply KB4499175 patch, enable NLA, block RDP from internet"
        },
        {
            "cve": "CVE-2019-1182",
            "description": "DejaBlue — RDP remote code execution via integer overflow",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "remediation": "Apply August 2019 Patch Tuesday updates"
        },
    ],
    "Redis": [
        {
            "cve": "REDIS-NOAUTH",
            "description": "Redis instance has no authentication configured — full data access possible",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "remediation": "Set requirepass in redis.conf, bind to localhost only"
        },
    ],
    "MongoDB": [
        {
            "cve": "MONGO-NOAUTH",
            "description": "MongoDB accessible without authentication — full database exposure",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "remediation": "Enable --auth flag, create admin user, restrict network access"
        },
    ],
    "PostgreSQL": [
        {
            "cve": "PGSQL-EXPOSED",
            "description": "PostgreSQL port exposed to network",
            "severity": "MEDIUM",
            "cvss": 5.0,
            "remediation": "Restrict pg_hba.conf to trusted IPs only"
        },
    ],
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


class VulnChecker:
    def __init__(self, verbose: bool = False):
        self.verbose = verbose

    def check(self, services: Dict) -> Dict[int, List[Dict]]:
        """Match services against vulnerability database."""
        results = {}

        for port, service_info in services.items():
            service_name = service_info["name"]
            vulns = VULN_DB.get(service_name, [])

            if vulns:
                results[port] = sorted(vulns, key=lambda x: SEVERITY_ORDER.get(x["severity"], 99))
                if self.verbose:
                    for v in vulns:
                        print(f"    [{v['severity']}] {port}/{service_name} — {v['cve']}")
            else:
                results[port] = []

        return results

    def get_summary(self, vulnerabilities: Dict) -> Dict:
        """Return severity summary counts."""
        summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for vulns in vulnerabilities.values():
            for v in vulns:
                sev = v.get("severity", "LOW")
                summary[sev] = summary.get(sev, 0) + 1
        return summary
