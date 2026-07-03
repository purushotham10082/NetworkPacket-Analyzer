"""
config.py
=========
Centralized configuration for the Network Packet Analyzer.

This module defines file paths, logging configuration, protocol
identifiers, and threshold values used for basic suspicious-traffic
heuristics. Keeping configuration in one place makes the rest of the
application easier to maintain and test.
"""

import os

# --------------------------------------------------------------------------
# Base directories
# --------------------------------------------------------------------------
# BASE_DIR points to the project root (one level above the src/ directory).
BASE_DIR: str = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CAPTURES_DIR: str = os.path.join(BASE_DIR, "captures")
OUTPUT_DIR: str = os.path.join(BASE_DIR, "output")
LOGS_DIR: str = os.path.join(BASE_DIR, "logs")

# Ensure required directories exist at import time.
for _directory in (CAPTURES_DIR, OUTPUT_DIR, LOGS_DIR):
    os.makedirs(_directory, exist_ok=True)

# --------------------------------------------------------------------------
# Logging configuration
# --------------------------------------------------------------------------
LOG_FILE: str = os.path.join(LOGS_DIR, "analyzer.log")
LOG_LEVEL: str = "INFO"
LOG_FORMAT: str = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
LOG_DATE_FORMAT: str = "%Y-%m-%d %H:%M:%S"

# --------------------------------------------------------------------------
# Protocol identifiers
# --------------------------------------------------------------------------
# Protocols that the analyzer explicitly tracks. Any protocol layer found
# in a packet that is not in this list is bucketed under "OTHER".
TRACKED_PROTOCOLS = ["TCP", "UDP", "HTTP", "TLS", "DNS", "ICMP", "ARP"]

# Common ports used to infer HTTPS traffic when the TLS layer is present.
HTTPS_PORTS = {443}
HTTP_PORTS = {80, 8080}

# --------------------------------------------------------------------------
# Report output file names
# --------------------------------------------------------------------------
JSON_REPORT_NAME: str = "report.json"
TXT_REPORT_NAME: str = "report.txt"

# --------------------------------------------------------------------------
# Suspicious traffic heuristic thresholds
# --------------------------------------------------------------------------
# These are intentionally simple, transparent thresholds intended for
# educational / defensive triage only. They do NOT constitute a full
# intrusion detection system.

# Number of SYN packets (without a matching ACK) from a single source
# before it is flagged as a possible SYN-flood / port-scan indicator.
SYN_FLOOD_THRESHOLD: int = 50

# Number of DNS queries for the same domain before it is flagged as
# repeated/suspicious DNS activity (e.g. possible beaconing or DNS
# tunneling reconnaissance).
REPEATED_DNS_QUERY_THRESHOLD: int = 20

# Number of packets observed within BURST_WINDOW_SECONDS before the
# window is flagged as a traffic burst.
TRAFFIC_BURST_PACKET_COUNT: int = 200
BURST_WINDOW_SECONDS: float = 1.0

# Protocols considered "known"; anything else seen on the wire is
# reported as an unknown/unrecognized protocol.
KNOWN_PROTOCOLS = {
    "TCP", "UDP", "HTTP", "HTTPS", "TLS", "DNS", "ICMP", "ARP",
    "ICMPV6", "IGMP", "SSDP", "MDNS", "NBNS", "DHCP", "QUIC",
}
