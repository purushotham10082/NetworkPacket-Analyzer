"""
dns_analysis.py
================
Analyzes DNS traffic within a capture: counts queries and responses,
and lists the domains that were requested.
"""

import logging
from collections import Counter
from typing import Any, Dict, List

from pyshark.packet.packet import Packet

import utils


class DNSAnalyzer:
    """
    Extracts and summarizes DNS query/response activity from a list of
    parsed packets.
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
        Perform full DNS analysis over the loaded packets.

        Returns:
            A dictionary containing query count, response count, the
            list of unique requested domains, and a per-domain query
            frequency count.
        """
        query_count = 0
        response_count = 0
        domain_counter: Counter = Counter()

        for packet in self.packets:
            if not hasattr(packet, "dns"):
                continue

            dns_layer = packet.dns
            is_query = self._is_query(dns_layer)

            if is_query:
                query_count += 1
                domain = utils.safe_getattr(dns_layer, "qry_name", None)
                if domain and domain != "N/A":
                    domain_counter[domain] += 1
            else:
                response_count += 1

        return {
            "total_dns_queries": query_count,
            "total_dns_responses": response_count,
            "unique_domains_requested": sorted(domain_counter.keys()),
            "domain_query_frequency": dict(domain_counter.most_common()),
        }

    @staticmethod
    def _is_query(dns_layer: Any) -> bool:
        """
        Determine whether a DNS layer represents a query (as opposed to
        a response), based on the standard DNS flags.qr field.

        Args:
            dns_layer: The PyShark DNS layer object.

        Returns:
            True if the packet is a DNS query, False if it's a response
            or the flag could not be determined.
        """
        try:
            # flags_response is "0" for queries and "1" for responses
            # in PyShark's DNS dissection.
            return str(dns_layer.flags_response) == "0"
        except AttributeError:
            pass
        try:
            return str(dns_layer.qr) == "0"
        except AttributeError:
            # Fall back: assume it's a query if a query name is present
            # and no answer count is found.
            return hasattr(dns_layer, "qry_name") and not hasattr(dns_layer, "a")

    def get_repeated_queries(self, threshold: int) -> Dict[str, int]:
        """
        Identify domains that were queried more than the given threshold
        number of times, which may indicate beaconing or excessive
        lookups.

        Args:
            threshold: Minimum number of queries for a domain to be
                considered "repeated".

        Returns:
            A dictionary mapping domain -> query count for domains that
            exceed the threshold.
        """
        results = self.analyze()
        frequency: Dict[str, int] = results["domain_query_frequency"]
        return {
            domain: count
            for domain, count in frequency.items()
            if count > threshold
        }
