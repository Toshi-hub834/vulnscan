"""
Service Detection Module
Identifies services running on open ports via banner grabbing and port mapping.
"""

import socket
from typing import Dict, List

# Common port-to-service mapping
PORT_SERVICE_MAP = {
    21: {"name": "FTP",     "probe": b""},
    22: {"name": "SSH",     "probe": b""},
    23: {"name": "Telnet",  "probe": b"\r\n"},
    25: {"name": "SMTP",    "probe": b"EHLO test\r\n"},
    53: {"name": "DNS",     "probe": b""},
    80: {"name": "HTTP",    "probe": b"HEAD / HTTP/1.0\r\n\r\n"},
    110: {"name": "POP3",   "probe": b""},
    143: {"name": "IMAP",   "probe": b""},
    443: {"name": "HTTPS",  "probe": b"HEAD / HTTP/1.0\r\n\r\n"},
    445: {"name": "SMB",    "probe": b""},
    3306: {"name": "MySQL", "probe": b""},
    3389: {"name": "RDP",   "probe": b""},
    5432: {"name": "PostgreSQL", "probe": b""},
    6379: {"name": "Redis", "probe": b"PING\r\n"},
    8080: {"name": "HTTP-Alt", "probe": b"HEAD / HTTP/1.0\r\n\r\n"},
    8443: {"name": "HTTPS-Alt", "probe": b""},
    27017: {"name": "MongoDB", "probe": b""},
}


class ServiceDetector:
    def __init__(self, target: str, timeout: float = 2.0, verbose: bool = False):
        self.target = target
        self.timeout = timeout
        self.verbose = verbose

    def _grab_banner(self, port: int, probe: bytes) -> str:
        """Attempt to grab service banner."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((self.target, port))
            if probe:
                sock.send(probe)
            banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
            sock.close()
            return banner[:100] if banner else ""
        except Exception:
            return ""

    def detect(self, open_ports: List[int]) -> Dict:
        """Detect services on open ports."""
        services = {}
        for port in open_ports:
            info = PORT_SERVICE_MAP.get(port, {"name": "unknown", "probe": b""})
            banner = self._grab_banner(port, info["probe"])

            services[port] = {
                "name": info["name"],
                "banner": banner,
                "version": self._extract_version(banner),
            }

            if self.verbose and banner:
                print(f"    [{port}] Banner: {banner[:60]}")

        return services

    def _extract_version(self, banner: str) -> str:
        """Extract version info from banner string."""
        if not banner:
            return ""
        # Try to extract version-like patterns
        import re
        match = re.search(r"[\w\-_]+[/ ]([\d]+\.[\d]+[\.\d]*)", banner)
        if match:
            return match.group(0)[:30]
        return banner[:40] if banner else ""
