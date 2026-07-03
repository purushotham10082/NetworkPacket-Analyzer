"""
protocol_analyzer.py
=====================
Analyzes protocol distribution and extracts per-packet metadata such as
source/destination IPs and ports, packet length, and timestamp.
"""

import logging
from collections import Counter
from typing import Any, Dict, List

from pyshark.packet.packet import Packet

import config
import utils


class ProtocolAnalyzer:
    """
    Examines a list of parsed packets to determine protocol distribution
    and extract common packet-level fields.
    """

    def __init__(self, packets: List[Packet]) -> None:
        """
        Args:
            packets: List of PyShark Packet objects to analyze.
        """
        self.packets: List[Packet] = packets
        self.logger: logging.Logger = utils.setup_logger(self.__class__.__name__)

    def get_protocol_distribution(self) -> Dict[str, int]:
        """
        Count how many packets belong to each tracked protocol.

        A packet may be counted under multiple protocols if it contains
        multiple relevant layers (e.g. a packet can be both TCP and HTTP).

        Returns:
            A dictionary mapping protocol name -> packet count, sorted
            in descending order of frequency.
        """
        counts: Counter = Counter()

        for packet in self.packets:
            protocol_found = False

            if hasattr(packet, "tcp"):
                counts["TCP"] += 1
                protocol_found = True
            if hasattr(packet, "udp"):
                counts["UDP"] += 1
                protocol_found = True
            if hasattr(packet, "http"):
                counts["HTTP"] += 1
                protocol_found = True
            if hasattr(packet, "tls") or self._is_https_by_port(packet):
                counts["HTTPS"] += 1
                protocol_found = True
            if hasattr(packet, "dns"):
                counts["DNS"] += 1
                protocol_found = True
            if hasattr(packet, "icmp"):
                counts["ICMP"] += 1
                protocol_found = True
            if hasattr(packet, "arp"):
                counts["ARP"] += 1
                protocol_found = True

            if not protocol_found:
                counts["OTHER"] += 1

        return dict(counts.most_common())

    def _is_https_by_port(self, packet: Packet) -> bool:
        """
        Infer HTTPS traffic based on well-known TCP port 443 when no
        explicit TLS layer was dissected.

        Args:
            packet: The PyShark packet to inspect.

        Returns:
            True if the packet appears to be HTTPS traffic by port.
        """
        try:
            if hasattr(packet, "tcp"):
                src_port = int(packet.tcp.srcport)
                dst_port = int(packet.tcp.dstport)
                return src_port in config.HTTPS_PORTS or dst_port in config.HTTPS_PORTS
        except (AttributeError, ValueError):
            pass
        return False

    def extract_packet_summary(self, packet: Packet) -> Dict[str, Any]:
        """
        Extract common fields (IPs, ports, length, timestamp) from a
        single packet for reporting purposes.

        Args:
            packet: The PyShark packet to extract data from.

        Returns:
            A dictionary of extracted packet metadata.
        """
        summary: Dict[str, Any] = {
            "timestamp": utils.format_timestamp(
                utils.safe_getattr(packet, "sniff_timestamp", None)
            ),
            "length": utils.safe_getattr(packet, "length", "0"),
            "source_ip": "N/A",
            "destination_ip": "N/A",
            "source_port": "N/A",
            "destination_port": "N/A",
            "highest_layer": utils.safe_getattr(packet, "highest_layer", "UNKNOWN"),
        }

        if hasattr(packet, "ip"):
            summary["source_ip"] = utils.safe_getattr(packet.ip, "src")
            summary["destination_ip"] = utils.safe_getattr(packet.ip, "dst")
        elif hasattr(packet, "ipv6"):
            summary["source_ip"] = utils.safe_getattr(packet.ipv6, "src")
            summary["destination_ip"] = utils.safe_getattr(packet.ipv6, "dst")
        elif hasattr(packet, "arp"):
            summary["source_ip"] = utils.safe_getattr(packet.arp, "src_proto_ipv4")
            summary["destination_ip"] = utils.safe_getattr(packet.arp, "dst_proto_ipv4")

        if hasattr(packet, "tcp"):
            summary["source_port"] = utils.safe_getattr(packet.tcp, "srcport")
            summary["destination_port"] = utils.safe_getattr(packet.tcp, "dstport")
        elif hasattr(packet, "udp"):
            summary["source_port"] = utils.safe_getattr(packet.udp, "srcport")
            summary["destination_port"] = utils.safe_getattr(packet.udp, "dstport")

        return summary

    def extract_all_packet_summaries(self) -> List[Dict[str, Any]]:
        """
        Extract packet-level summaries for every loaded packet.

        Returns:
            A list of dictionaries, one per packet.
        """
        return [self.extract_packet_summary(packet) for packet in self.packets]

    def get_unknown_protocols(self) -> List[str]:
        """
        Identify protocol/highest-layer names encountered in the capture
        that fall outside the well-known protocol set defined in config.

        Returns:
            A sorted list of unique unrecognized protocol names.
        """
        unknown = set()
        for packet in self.packets:
            highest_layer = utils.safe_getattr(packet, "highest_layer", "UNKNOWN")
            if highest_layer.upper() not in config.KNOWN_PROTOCOLS:
                unknown.add(highest_layer)
        return sorted(unknown)
