#!/usr/bin/env python3
"""
VulnScan - Network Vulnerability Scanner
Author: George Skhirtladze
Description: Modular vulnerability scanner that performs port scanning,
             service detection, CVE lookups, and generates HTML reports.
"""

import argparse
import sys
from modules.port_scanner import PortScanner
from modules.service_detector import ServiceDetector
from modules.vuln_checker import VulnChecker
from modules.report_generator import ReportGenerator
from modules.utils import print_banner, validate_target


def parse_args():
    parser = argparse.ArgumentParser(
        description="VulnScan - Network Vulnerability Scanner",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("target", help="Target IP address or hostname")
    parser.add_argument(
        "-p", "--ports",
        default="1-1024",
        help="Port range to scan (default: 1-1024)\nExamples: 80,443 | 1-65535 | 22,80,443"
    )
    parser.add_argument(
        "-t", "--timeout",
        type=float, default=1.0,
        help="Socket timeout in seconds (default: 1.0)"
    )
    parser.add_argument(
        "-T", "--threads",
        type=int, default=100,
        help="Number of threads for scanning (default: 100)"
    )
    parser.add_argument(
        "-o", "--output",
        default="reports/scan_report.html",
        help="Output report path (default: reports/scan_report.html)"
    )
    parser.add_argument(
        "--no-report",
        action="store_true",
        help="Skip HTML report generation"
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose output"
    )
    return parser.parse_args()


def main():
    args = parse_args()
    print_banner()

    # Validate target
    target_ip = validate_target(args.target)
    if not target_ip:
        print(f"[!] Invalid target: {args.target}")
        sys.exit(1)

    print(f"[*] Target   : {args.target} ({target_ip})")
    print(f"[*] Ports    : {args.ports}")
    print(f"[*] Threads  : {args.threads}")
    print(f"[*] Timeout  : {args.timeout}s")
    print("-" * 50)

    # Phase 1: Port Scanning
    print("\n[+] Phase 1: Port Scanning")
    scanner = PortScanner(target_ip, args.timeout, args.threads, args.verbose)
    open_ports = scanner.scan(args.ports)

    if not open_ports:
        print("[!] No open ports found. Exiting.")
        sys.exit(0)

    print(f"[+] Found {len(open_ports)} open port(s): {', '.join(map(str, open_ports))}")

    # Phase 2: Service Detection
    print("\n[+] Phase 2: Service Detection")
    detector = ServiceDetector(target_ip, args.timeout, args.verbose)
    services = detector.detect(open_ports)

    for port, info in services.items():
        print(f"    {port}/tcp  {info['name']:<12} {info.get('version', '')}")

    # Phase 3: Vulnerability Check
    print("\n[+] Phase 3: Vulnerability Assessment")
    checker = VulnChecker(args.verbose)
    vulnerabilities = checker.check(services)

    total_vulns = sum(len(v) for v in vulnerabilities.values())
    critical = sum(1 for vulns in vulnerabilities.values() for v in vulns if v["severity"] == "CRITICAL")
    high = sum(1 for vulns in vulnerabilities.values() for v in vulns if v["severity"] == "HIGH")
    medium = sum(1 for vulns in vulnerabilities.values() for v in vulns if v["severity"] == "MEDIUM")

    print(f"    Total vulnerabilities : {total_vulns}")
    print(f"    Critical              : {critical}")
    print(f"    High                  : {high}")
    print(f"    Medium                : {medium}")

    # Phase 4: Report Generation
    if not args.no_report:
        print(f"\n[+] Phase 4: Generating Report → {args.output}")
        reporter = ReportGenerator()
        reporter.generate(
            target=args.target,
            target_ip=target_ip,
            open_ports=open_ports,
            services=services,
            vulnerabilities=vulnerabilities,
            output_path=args.output
        )
        print(f"[+] Report saved to {args.output}")

    print("\n[+] Scan complete.")


if __name__ == "__main__":
    main()
