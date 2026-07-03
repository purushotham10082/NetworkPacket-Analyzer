# Network Packet Analyzer

A modular, defensive-focused Python application for analyzing Wireshark
packet capture files (`.pcap` / `.pcapng`). It parses packets with
**PyShark**, reports protocol distribution, inspects TCP/DNS/HTTP
traffic in detail, flags simple suspicious-activity indicators, and
exports JSON and TXT reports.

> **Scope note:** This tool is for **educational and defensive network
> analysis only**. It does not generate traffic, exploits, or attacks
> of any kind — it only reads and summarizes existing capture files.

---

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Folder Structure](#folder-structure)
- [Required Software](#required-software)
- [Installation](#installation)
- [How to Run](#how-to-run)
- [Example Commands](#example-commands)
- [Expected Output](#expected-output)
- [Suspicious Indicator Heuristics](#suspicious-indicator-heuristics)
- [Running Tests](#running-tests)
- [Future Improvements](#future-improvements)
- [License](#license)

---

## Overview

Network Packet Analyzer loads a `.pcap`/`.pcapng` file and walks
through it using [PyShark](https://github.com/KimiNewt/pyshark) (a
Python wrapper around `tshark`, the command-line version of
Wireshark). It breaks the capture down into:

- General capture statistics (packet count, duration, protocol mix)
- Per-packet metadata (source/destination IP & port, length, timestamp)
- TCP flag analysis and three-way handshake completeness
- DNS query/response summaries and requested domains
- HTTP methods, hosts, URLs, and response status codes
- Simple, transparent suspicious-traffic indicators

Results can be viewed directly in the console or exported as
structured **JSON** and readable **TXT** reports.

---

## Features

- Accepts `.pcap` and `.pcapng` capture files
- Parses packets using PyShark
- Displays total packets, capture duration, and protocol distribution
- Counts TCP, UDP, HTTP, HTTPS, DNS, ICMP, and ARP traffic
- Extracts source/destination IP and port for each packet
- Displays packet length and timestamp
- Analyzes TCP SYN / ACK / FIN / RST flag counts
- Detects complete vs. incomplete TCP handshakes
- Analyzes DNS queries, responses, and requested domains
- Analyzes HTTP methods, hosts, URLs, and response codes
- Detects simple suspicious indicators:
  - High SYN packet counts from a single source
  - Repeated DNS requests for the same domain
  - Large traffic bursts within a short time window
  - Unknown/unrecognized protocols
- Generates console, JSON, and TXT reports
- Fully object-oriented, modular, type-hinted, logged, and PEP 8 compliant

---

## Folder Structure

```
Network-Packet-Analyzer/
│
├── captures/                # Place your .pcap/.pcapng files here
├── output/                  # Generated JSON/TXT reports are saved here
├── logs/                    # Application log files
│
├── src/
│   ├── main.py               # CLI entry point & interactive menu
│   ├── analyzer.py           # Orchestrates the full analysis pipeline
│   ├── parser.py             # PyShark capture loading wrapper
│   ├── protocol_analyzer.py  # Protocol distribution & packet extraction
│   ├── tcp_analysis.py       # TCP flag counts & handshake detection
│   ├── dns_analysis.py       # DNS query/response analysis
│   ├── http_analysis.py      # HTTP method/host/URL/status analysis
│   ├── report_generator.py   # Suspicious indicators & report output
│   ├── utils.py               # Logging, formatting, validation helpers
│   └── config.py              # Paths, thresholds, and constants
│
├── tests/                    # Unit tests (unittest)
│
├── README.md
├── requirements.txt
├── .gitignore
└── LICENSE
```

---

## Required Software

1. **Python 3.8+**
2. **Wireshark / TShark** — PyShark relies on the `tshark` command-line
   utility to dissect packets. Install one of the following:
   - **Windows/macOS:** Install [Wireshark](https://www.wireshark.org/download.html)
     (TShark is included as an optional component during setup).
   - **Linux (Debian/Ubuntu):**
     ```bash
     sudo apt update
     sudo apt install tshark
     ```
   - **Linux (Fedora):**
     ```bash
     sudo dnf install wireshark-cli
     ```

   Verify installation:
   ```bash
   tshark --version
   ```

---

## Installation

1. Clone or download this project and open it in VS Code.
2. (Recommended) Create and activate a virtual environment:
   ```bash
   python -m venv venv
   source venv/bin/activate      # macOS/Linux
   venv\Scripts\activate         # Windows
   ```
3. Install Python dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Place a `.pcap` or `.pcapng` file inside the `captures/` folder
   (or note its full path — you can also point to a file anywhere on
   disk).

---

## How to Run

From the project root:

```bash
python src/main.py
```

You'll see an interactive menu:

```
=============================
 Network Packet Analyzer
=============================
1. Analyze Capture
2. TCP Analysis
3. DNS Analysis
4. HTTP Analysis
5. Generate Report
6. Exit
```

- **Option 1** — Prompts for a capture file, loads it, and runs the
  full analysis pipeline, printing a complete console summary.
- **Options 2–4** — Load a capture (if not already loaded) and show
  targeted TCP, DNS, or HTTP analysis.
- **Option 5** — Generates `output/report.json` and `output/report.txt`
  from the most recent analysis.
- **Option 6** — Exits the application.

---

## Example Commands

Run with the interactive menu and select a file when prompted:

```bash
python src/main.py
```

Run and immediately load a specific capture file at startup:

```bash
python src/main.py --file captures/sample_traffic.pcapng
```

---

## Expected Output

**Console summary (abbreviated example):**

```
============================================================
 CAPTURE SUMMARY
============================================================
File analyzed      : sample_traffic.pcapng
Total packets      : 4523
Capture duration   : 118.42 seconds

============================================================
 PROTOCOL DISTRIBUTION
============================================================
  TCP       : 3012
  UDP       : 980
  DNS       : 210
  HTTP      : 145
  HTTPS     : 900
  ICMP      : 12
  ARP       : 6

============================================================
 TCP ANALYSIS
============================================================
  SYN packets        : 320
  ACK packets        : 2890
  FIN packets        : 150
  RST packets        : 22
  TCP connections    : 180
  Complete handshakes: 162
  Incomplete handshakes: 18

============================================================
 SUSPICIOUS INDICATORS
============================================================
  No suspicious indicators detected.
```

**Generated report files:**

- `output/report.json` — Full structured results (machine-readable)
- `output/report.txt` — Human-readable formatted summary

---

## Suspicious Indicator Heuristics

These are intentionally simple, transparent, defensive triage aids —
**not** a replacement for a full intrusion detection system:

| Indicator | Trigger Condition (see `src/config.py`) |
|---|---|
| High SYN packet count | A single source IP sends ≥ `SYN_FLOOD_THRESHOLD` (default 50) SYN packets without matching ACKs |
| Repeated DNS requests | A single domain is queried ≥ `REPEATED_DNS_QUERY_THRESHOLD` (default 20) times |
| Large traffic burst | ≥ `TRAFFIC_BURST_PACKET_COUNT` (default 200) packets observed within `BURST_WINDOW_SECONDS` (default 1.0s) |
| Unknown protocol | A packet's highest layer isn't in the `KNOWN_PROTOCOLS` set in `config.py` |

All thresholds are adjustable in `src/config.py`.

---

## Running Tests

Unit tests cover formatting/validation helpers and the suspicious
indicator/report generation logic (they do not require a live
capture file):

```bash
python -m unittest discover -s tests -v
```

---

## Future Improvements

- Add support for filtering analysis by IP address, port, or time range
- Add a `--display-filter` CLI flag to pass raw Wireshark filters
- Export reports in CSV format alongside JSON/TXT
- Add geo-IP lookups for source/destination addresses (offline database)
- Add a configurable allow-list/deny-list for suspicious-indicator tuning
- Add support for live capture analysis (with explicit user consent and
  appropriate permissions) as a separate, clearly-labeled mode

---

## License

See [LICENSE](LICENSE) for details.
