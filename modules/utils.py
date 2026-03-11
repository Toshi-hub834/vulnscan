"""
Utility functions for VulnScan.
"""

import socket


def print_banner():
    print(r"""
 __   __      _       _____
 \ \ / /     | |     /  ___|
  \ V / _   _| |_ __ \ `--.  ___ __ _ _ __
   \ / | | | | | '_ \ `--. \/ __/ _` | '_ \
   | | | |_| | | | | /\__/ / (_| (_| | | | |
   \_/  \__,_|_|_| |_\____/ \___\__,_|_| |_|

  Network Vulnerability Scanner
  github.com/Toshi-hub834
    """)


def validate_target(target: str):
    """Resolve hostname to IP, return None if invalid."""
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        return None
