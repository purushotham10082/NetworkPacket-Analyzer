"""
parser.py
=========
Responsible for loading .pcap/.pcapng files using PyShark and exposing
the parsed packets to the rest of the application.

This module isolates all direct PyShark interaction so that the rest
of the codebase does not need to know the details of the underlying
capture library.
"""

import logging
from typing import List, Optional

import pyshark
from pyshark.packet.packet import Packet

import utils


class CaptureParseError(Exception):
    """Raised when a capture file cannot be parsed."""


class PacketParser:
    """
    Loads a packet capture file and provides access to its packets.

    Attributes:
        file_path: Path to the .pcap/.pcapng file being analyzed.
        packets: List of parsed PyShark Packet objects (populated after
            calling ``load_packets``).
    """

    def __init__(self, file_path: str) -> None:
        """
        Initialize the parser for a given capture file.

        Args:
            file_path: Path to the .pcap or .pcapng file.

        Raises:
            CaptureParseError: If the file path is invalid or not a
                supported capture format.
        """
        self.logger: logging.Logger = utils.setup_logger(self.__class__.__name__)

        if not utils.validate_capture_file(file_path):
            message = (
                f"Invalid capture file: '{file_path}'. "
                "File must exist and end with .pcap or .pcapng."
            )
            self.logger.error(message)
            raise CaptureParseError(message)

        self.file_path: str = file_path
        self.packets: List[Packet] = []

    def load_packets(self, display_filter: Optional[str] = None) -> List[Packet]:
        """
        Parse the capture file and load all packets into memory.

        Args:
            display_filter: An optional Wireshark display filter (e.g.
                "tcp" or "dns") to restrict which packets are loaded.

        Returns:
            A list of parsed PyShark Packet objects.

        Raises:
            CaptureParseError: If PyShark fails to open or parse the file.
        """
        self.logger.info("Loading capture file: %s", self.file_path)

        try:
            capture = pyshark.FileCapture(
                self.file_path,
                display_filter=display_filter,
                keep_packets=True,
            )
            # Force PyShark to read the entire file now rather than
            # lazily, so that parsing errors surface immediately.
            self.packets = list(capture)
            capture.close()
        except FileNotFoundError as exc:
            message = f"Capture file not found: {self.file_path}"
            self.logger.error(message)
            raise CaptureParseError(message) from exc
        except Exception as exc:  # PyShark can raise various TShark errors
            message = f"Failed to parse capture file '{self.file_path}': {exc}"
            self.logger.error(message)
            raise CaptureParseError(message) from exc

        self.logger.info("Successfully loaded %d packets.", len(self.packets))
        return self.packets

    def get_capture_duration(self) -> float:
        """
        Calculate the total duration of the capture in seconds, based on
        the timestamp of the first and last packets.

        Returns:
            Duration in seconds as a float. Returns 0.0 if fewer than
            two packets are available.
        """
        if len(self.packets) < 2:
            return 0.0

        try:
            first_ts = float(self.packets[0].sniff_timestamp)
            last_ts = float(self.packets[-1].sniff_timestamp)
            return max(0.0, last_ts - first_ts)
        except (AttributeError, ValueError, TypeError) as exc:
            self.logger.warning("Could not compute capture duration: %s", exc)
            return 0.0

    def get_total_packets(self) -> int:
        """
        Return the total number of packets currently loaded.

        Returns:
            The packet count.
        """
        return len(self.packets)
