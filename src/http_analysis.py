"""
http_analysis.py
=================
Analyzes HTTP traffic within a capture: HTTP methods, hosts, requested
URLs, and response status codes (when present).
"""

import logging
from collections import Counter
from typing import Any, Dict, List

from pyshark.packet.packet import Packet

import utils


class HTTPAnalyzer:
    """
    Extracts and summarizes HTTP request/response activity from a list
    of parsed packets.
    """

    def __init__(self, packets: List[Packet]) -> None:
        """
        Args:
            packets: List of PyShark Packet objects to analyze.
        """
        self.packets: List[Packet] = packets
        self.logger: logging.Logger = utils.setup_logger(self.__class__.__name__)

    def analyze(self) -> Dict[str, Any]:
        """
        Perform full HTTP analysis over the loaded packets.

        Returns:
            A dictionary containing method counts, hosts seen, requested
            URLs, and response status code counts.
        """
        method_counter: Counter = Counter()
        host_counter: Counter = Counter()
        status_code_counter: Counter = Counter()
        requests: List[Dict[str, str]] = []

        for packet in self.packets:
            if not hasattr(packet, "http"):
                continue

            http_layer = packet.http

            method = utils.safe_getattr(http_layer, "request_method", None)
            host = utils.safe_getattr(http_layer, "host", None)
            uri = utils.safe_getattr(http_layer, "request_uri", None)
            status_code = utils.safe_getattr(http_layer, "response_code", None)

            if method and method != "N/A":
                method_counter[method] += 1
            if host and host != "N/A":
                host_counter[host] += 1
            if status_code and status_code != "N/A":
                status_code_counter[status_code] += 1

            if method and method != "N/A":
                requests.append({
                    "method": method,
                    "host": host if host else "N/A",
                    "url": uri if uri else "N/A",
                })

        return {
            "http_methods": dict(method_counter.most_common()),
            "hosts": sorted(host_counter.keys()),
            "host_frequency": dict(host_counter.most_common()),
            "requested_urls": requests,
            "response_status_codes": dict(status_code_counter.most_common()),
        }
