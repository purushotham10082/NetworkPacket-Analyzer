"""
utils.py
========
Shared utility functions used across the Network Packet Analyzer,
including logging configuration and small formatting helpers.
"""

import logging
import os
import sys
from datetime import datetime
from typing import Optional

import config


def setup_logger(name: str = "packet_analyzer") -> logging.Logger:
    """
    Configure and return a logger that writes to both the console and
    a rotating log file inside the logs/ directory.

    Args:
        name: The name of the logger instance.

    Returns:
        A fully configured ``logging.Logger`` instance.
    """
    logger = logging.getLogger(name)

    # Avoid adding duplicate handlers if the logger is fetched multiple
    # times (e.g. from different modules) during a single run.
    if logger.handlers:
        return logger

    logger.setLevel(getattr(logging, config.LOG_LEVEL, logging.INFO))

    formatter = logging.Formatter(config.LOG_FORMAT, datefmt=config.LOG_DATE_FORMAT)

    # File handler: persistent record of every run.
    try:
        file_handler = logging.FileHandler(config.LOG_FILE, encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
    except OSError as exc:  # pragma: no cover - defensive, filesystem issue
        print(f"Warning: could not open log file ({exc}). Logging to console only.")

    # Console handler: only warnings and above, to keep the CLI clean.
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)
    console_handler.setLevel(logging.WARNING)
    logger.addHandler(console_handler)

    return logger


def format_timestamp(raw_timestamp: Optional[str]) -> str:
    """
    Convert a raw epoch timestamp string (as provided by PyShark) into a
    human-readable timestamp.

    Args:
        raw_timestamp: The epoch time as a string, e.g. "1700000000.123456".

    Returns:
        A formatted date/time string, or "Unknown" if parsing fails.
    """
    if not raw_timestamp:
        return "Unknown"
    try:
        epoch_seconds = float(raw_timestamp)
        return datetime.fromtimestamp(epoch_seconds).strftime("%Y-%m-%d %H:%M:%S.%f")
    except (ValueError, TypeError, OSError):
        return "Unknown"


def safe_getattr(obj: object, attribute: str, default: str = "N/A") -> str:
    """
    Safely retrieve an attribute from a PyShark layer object, returning a
    default value instead of raising an exception if the attribute does
    not exist on that particular packet.

    Args:
        obj: The object (typically a PyShark packet layer) to inspect.
        attribute: The attribute name to retrieve.
        default: The value to return if the attribute is missing.

    Returns:
        The attribute value as a string, or the default value.
    """
    try:
        value = getattr(obj, attribute)
        return str(value) if value is not None else default
    except AttributeError:
        return default


def bytes_to_human_readable(num_bytes: float) -> str:
    """
    Convert a byte count into a human-readable string (e.g. "12.4 KB").

    Args:
        num_bytes: The number of bytes.

    Returns:
        A human-readable string representation.
    """
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0:
            return f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{size:.2f} PB"


def validate_capture_file(file_path: str) -> bool:
    """
    Validate that a given path points to an existing, readable
    .pcap or .pcapng file.

    Args:
        file_path: Path to the capture file.

    Returns:
        True if the file exists and has a supported extension.
    """
    if not file_path:
        return False
    if not os.path.isfile(file_path):
        return False
    valid_extensions = (".pcap", ".pcapng")
    return file_path.lower().endswith(valid_extensions)


def print_section_header(title: str, width: int = 60) -> None:
    """
    Print a formatted section header to the console for readability.

    Args:
        title: The title text to display.
        width: Total width of the header line.
    """
    print("\n" + "=" * width)
    print(f" {title}")
    print("=" * width)
