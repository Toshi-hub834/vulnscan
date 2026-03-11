"""
Port Scanner Module
Performs TCP connect scanning with threading support.
"""

import socket
import concurrent.futures
from typing import List


class PortScanner:
    def __init__(self, target: str, timeout: float = 1.0, threads: int = 100, verbose: bool = False):
        self.target = target
        self.timeout = timeout
        self.threads = threads
        self.verbose = verbose
        self.open_ports = []

    def _scan_port(self, port: int):
        """Attempt TCP connection to a single port."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((self.target, port))
            sock.close()
            if result == 0:
                if self.verbose:
                    print(f"    [OPEN] {port}/tcp")
                return port
        except (socket.timeout, socket.error):
            pass
        return None

    def _parse_ports(self, port_str: str) -> List[int]:
        """Parse port string into list of integers."""
        ports = []
        for part in port_str.split(","):
            part = part.strip()
            if "-" in part:
                start, end = part.split("-")
                ports.extend(range(int(start), int(end) + 1))
            else:
                ports.append(int(part))
        return sorted(set(ports))

    def scan(self, port_range: str) -> List[int]:
        """Scan ports using thread pool."""
        ports = self._parse_ports(port_range)
        print(f"    Scanning {len(ports)} ports...")

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            results = executor.map(self._scan_port, ports)

        self.open_ports = sorted([p for p in results if p is not None])
        return self.open_ports
