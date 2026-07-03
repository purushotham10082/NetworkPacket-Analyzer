"""
tcp_analysis.py
================
Analyzes TCP-layer traffic: counts control flags (SYN/ACK/FIN/RST) and
determines whether complete TCP three-way handshakes are present between
communicating hosts. This is defensive/diagnostic analysis only.
"""

import logging
from collections import defaultdict
from typing import Any, Dict, List, Tuple

from pyshark.packet.packet import Packet

import utils


class TCPAnalyzer:
    """
    Performs TCP flag counting and handshake completeness analysis over
    a list of parsed packets.
    """

    def __init__(self, packets: List[Packet]) -> None:
        """
        Args:
            packets: List of PyShark Packet objects to analyze.
        """
        self.packets: List[Packet] = packets
        self.logger: logging.Logger = utils.setup_logger(self.__class__.__name__)

    def count_tcp_flags(self) -> Dict[str, int]:
        """
        Count the number of packets containing each TCP control flag.

        Returns:
            A dictionary with counts for SYN, ACK, FIN, and RST flags.
        """
        flag_counts = {"SYN": 0, "ACK": 0, "FIN": 0, "RST": 0}

        for packet in self.packets:
            if not hasattr(packet, "tcp"):
                continue
            tcp_layer = packet.tcp

            if self._flag_is_set(tcp_layer, "flags_syn"):
                flag_counts["SYN"] += 1
            if self._flag_is_set(tcp_layer, "flags_ack"):
                flag_counts["ACK"] += 1
            if self._flag_is_set(tcp_layer, "flags_fin"):
                flag_counts["FIN"] += 1
            if self._flag_is_set(tcp_layer, "flags_reset"):
                flag_counts["RST"] += 1

        return flag_counts

    @staticmethod
    def _flag_is_set(tcp_layer: Any, field_name: str) -> bool:
        """
        Safely determine whether a specific TCP flag bit is set to 1.

        Args:
            tcp_layer: The PyShark TCP layer object.
            field_name: The flag field to check (e.g. "flags_syn").

        Returns:
            True if the flag is present and set to "1".
        """
        try:
            value = getattr(tcp_layer, field_name)
            return str(value) == "1"
        except AttributeError:
            return False

    def _get_connection_key(self, packet: Packet) -> Tuple[str, str, str, str]:
        """
        Build a normalized, direction-independent key identifying a TCP
        connection between two endpoints.

        Args:
            packet: A PyShark packet containing a TCP layer.

        Returns:
            A tuple of (ip_a, port_a, ip_b, port_b) sorted for consistency
            regardless of packet direction.
        """
        ip_field = "ip" if hasattr(packet, "ip") else "ipv6"
        src_ip = utils.safe_getattr(getattr(packet, ip_field, packet), "src")
        dst_ip = utils.safe_getattr(getattr(packet, ip_field, packet), "dst")
        src_port = utils.safe_getattr(packet.tcp, "srcport")
        dst_port = utils.safe_getattr(packet.tcp, "dstport")

        endpoint_a = (src_ip, src_port)
        endpoint_b = (dst_ip, dst_port)
        ordered = sorted([endpoint_a, endpoint_b])
        return ordered[0][0], ordered[0][1], ordered[1][0], ordered[1][1]

    def analyze_handshakes(self) -> Dict[str, Any]:
        """
        Determine which TCP connections completed a full three-way
        handshake (SYN -> SYN/ACK -> ACK).

        Returns:
            A dictionary summarizing total connections observed, how
            many completed a full handshake, and how many appear
            incomplete.
        """
        connections: Dict[Tuple[str, str, str, str], Dict[str, bool]] = defaultdict(
            lambda: {"syn": False, "syn_ack": False, "final_ack": False}
        )

        for packet in self.packets:
            if not hasattr(packet, "tcp") or not (
                hasattr(packet, "ip") or hasattr(packet, "ipv6")
            ):
                continue

            key = self._get_connection_key(packet)
            tcp_layer = packet.tcp
            syn = self._flag_is_set(tcp_layer, "flags_syn")
            ack = self._flag_is_set(tcp_layer, "flags_ack")

            if syn and not ack:
                connections[key]["syn"] = True
            elif syn and ack:
                connections[key]["syn_ack"] = True
            elif ack and not syn:
                # Any subsequent ACK after SYN/ACK is treated as
                # completing the handshake for this simplified analysis.
                connections[key]["final_ack"] = True

        total_connections = len(connections)
        complete_handshakes = sum(
            1
            for state in connections.values()
            if state["syn"] and state["syn_ack"] and state["final_ack"]
        )
        incomplete_handshakes = total_connections - complete_handshakes

        return {
            "total_tcp_connections": total_connections,
            "complete_handshakes": complete_handshakes,
            "incomplete_handshakes": incomplete_handshakes,
        }

    def get_syn_counts_by_source(self) -> Dict[str, int]:
        """
        Count SYN (non-ACK) packets grouped by source IP address. Useful
        as an input to suspicious-activity heuristics (e.g. potential
        SYN floods or port scans).

        Returns:
            A dictionary mapping source IP -> SYN packet count.
        """
        syn_counts: Dict[str, int] = defaultdict(int)

        for packet in self.packets:
            if not hasattr(packet, "tcp"):
                continue
            if not (hasattr(packet, "ip") or hasattr(packet, "ipv6")):
                continue

            tcp_layer = packet.tcp
            if self._flag_is_set(tcp_layer, "flags_syn") and not self._flag_is_set(
                tcp_layer, "flags_ack"
            ):
                ip_field = "ip" if hasattr(packet, "ip") else "ipv6"
                src_ip = utils.safe_getattr(getattr(packet, ip_field), "src")
                syn_counts[src_ip] += 1

        return dict(syn_counts)
