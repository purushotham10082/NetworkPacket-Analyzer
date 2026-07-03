"""
main.py
=======
Command-line entry point for the Network Packet Analyzer.

Provides an interactive menu that lets the user select a capture file,
run full or targeted (TCP/DNS/HTTP) analysis, and generate reports.

Usage:
    python src/main.py
    python src/main.py --file captures/example.pcapng
"""

import argparse
import logging
import os
import sys
from typing import Optional

from analyzer import PacketAnalyzer
from parser import CaptureParseError


import config
import utils


MENU_TEXT = """
=============================
 Network Packet Analyzer
=============================
1. Analyze Capture
2. TCP Analysis
3. DNS Analysis
4. HTTP Analysis
5. Generate Report
6. Exit
"""


class PacketAnalyzerCLI:
    """
    Interactive command-line interface for the Network Packet Analyzer.
    """

    def __init__(self) -> None:
        self.logger: logging.Logger = utils.setup_logger("main")
        self.analyzer: Optional[PacketAnalyzer] = None
        self.current_file: Optional[str] = None

    def prompt_for_capture_file(self) -> Optional[str]:
        """
        Prompt the user to enter the path to a .pcap/.pcapng file,
        defaulting to searching the captures/ directory.

        Returns:
            A valid file path, or None if the user cancels.
        """
        print(f"\nLooking for capture files in: {config.CAPTURES_DIR}")
        available = []
        if os.path.isdir(config.CAPTURES_DIR):
            available = [
                f for f in os.listdir(config.CAPTURES_DIR)
                if f.lower().endswith((".pcap", ".pcapng"))
            ]

        if available:
            print("Available capture files:")
            for idx, name in enumerate(available, start=1):
                print(f"  {idx}. {name}")
        else:
            print("  (No .pcap/.pcapng files found in captures/)")

        raw_input_value = input(
            "\nEnter the full path to a .pcap/.pcapng file "
            "(or a number from the list above), or leave blank to cancel: "
        ).strip()

        if not raw_input_value:
            return None

        if raw_input_value.isdigit() and available:
            index = int(raw_input_value) - 1
            if 0 <= index < len(available):
                return os.path.join(config.CAPTURES_DIR, available[index])
            print("Invalid selection number.")
            return None

        return raw_input_value

    def load_capture(self, file_path: Optional[str] = None) -> bool:
        """
        Initialize the PacketAnalyzer for a given capture file, prompting
        the user for a path if one was not supplied.

        Args:
            file_path: Optional path to a capture file.

        Returns:
            True if the capture was loaded successfully.
        """
        if file_path is None:
            file_path = self.prompt_for_capture_file()

        if not file_path:
            print("No capture file selected.")
            return False

        try:
            self.analyzer = PacketAnalyzer(file_path)
            print(f"\nLoading and parsing '{file_path}'... this may take a moment.")
            self.analyzer.load()
            self.current_file = file_path
            print(
                f"Loaded {self.analyzer.parser.get_total_packets()} packets "
                f"from '{os.path.basename(file_path)}'."
            )
            return True
        except CaptureParseError as exc:
            print(f"Error: {exc}")
            self.logger.error("Failed to load capture: %s", exc)
            return False

    def ensure_capture_loaded(self) -> bool:
        """
        Ensure a capture file has been loaded, prompting the user to
        load one if not.

        Returns:
            True if a capture is loaded and ready for analysis.
        """
        if self.analyzer is not None:
            return True
        print("\nNo capture file is currently loaded.")
        return self.load_capture()

    def handle_analyze_capture(self) -> None:
        """Menu option 1: Load a capture and run the full analysis."""
        if not self.load_capture():
            return
        assert self.analyzer is not None
        results = self.analyzer.run_full_analysis()
        self.analyzer.report_generator.print_console_summary(results)

    def handle_tcp_analysis(self) -> None:
        """Menu option 2: Display TCP-specific analysis."""
        if not self.ensure_capture_loaded():
            return
        assert self.analyzer is not None
        utils.print_section_header("TCP ANALYSIS")
        tcp_results = self.analyzer.get_tcp_analysis()
        flags = tcp_results["flag_counts"]
        print(f"SYN packets           : {flags.get('SYN', 0)}")
        print(f"ACK packets           : {flags.get('ACK', 0)}")
        print(f"FIN packets           : {flags.get('FIN', 0)}")
        print(f"RST packets           : {flags.get('RST', 0)}")

        handshake = tcp_results["handshake_analysis"]
        print(f"\nTotal TCP connections : {handshake['total_tcp_connections']}")
        print(f"Complete handshakes   : {handshake['complete_handshakes']}")
        print(f"Incomplete handshakes : {handshake['incomplete_handshakes']}")

        syn_sources = tcp_results.get("syn_counts_by_source", {})
        if syn_sources:
            print("\nSYN packets by source IP:")
            for ip, count in sorted(syn_sources.items(), key=lambda x: -x[1])[:10]:
                print(f"  {ip:<20}: {count}")

    def handle_dns_analysis(self) -> None:
        """Menu option 3: Display DNS-specific analysis."""
        if not self.ensure_capture_loaded():
            return
        assert self.analyzer is not None
        utils.print_section_header("DNS ANALYSIS")
        dns_results = self.analyzer.get_dns_analysis()
        print(f"DNS queries   : {dns_results['total_dns_queries']}")
        print(f"DNS responses : {dns_results['total_dns_responses']}")

        domains = dns_results["unique_domains_requested"]
        print(f"\nUnique domains requested ({len(domains)}):")
        for domain in domains:
            print(f"  - {domain}")

        repeated = self.analyzer.dns_analyzer.get_repeated_queries(
            config.REPEATED_DNS_QUERY_THRESHOLD
        )
        if repeated:
            print(f"\nRepeated queries (>{config.REPEATED_DNS_QUERY_THRESHOLD} requests):")
            for domain, count in repeated.items():
                print(f"  {domain}: {count}")

    def handle_http_analysis(self) -> None:
        """Menu option 4: Display HTTP-specific analysis."""
        if not self.ensure_capture_loaded():
            return
        assert self.analyzer is not None
        utils.print_section_header("HTTP ANALYSIS")
        http_results = self.analyzer.get_http_analysis()

        print("HTTP methods:")
        for method, count in http_results["http_methods"].items():
            print(f"  {method:<8}: {count}")

        print(f"\nUnique hosts ({len(http_results['hosts'])}):")
        for host in http_results["hosts"]:
            print(f"  - {host}")

        print("\nResponse status codes:")
        for code, count in http_results["response_status_codes"].items():
            print(f"  {code}: {count}")

        requests = http_results["requested_urls"]
        if requests:
            print(f"\nSample requests (showing up to 15 of {len(requests)}):")
            for req in requests[:15]:
                print(f"  {req['method']:<6} {req['host']}{req['url']}")

    def handle_generate_report(self) -> None:
        """Menu option 5: Generate JSON and TXT reports."""
        if not self.ensure_capture_loaded():
            return
        assert self.analyzer is not None
        paths = self.analyzer.generate_reports()
        print("\nReports generated:")
        print(f"  JSON report: {paths['json_report']}")
        print(f"  TXT report : {paths['txt_report']}")

    def run(self) -> None:
        """Run the main interactive menu loop."""
        while True:
            print(MENU_TEXT)
            choice = input("Select an option (1-6): ").strip()

            if choice == "1":
                self.handle_analyze_capture()
            elif choice == "2":
                self.handle_tcp_analysis()
            elif choice == "3":
                self.handle_dns_analysis()
            elif choice == "4":
                self.handle_http_analysis()
            elif choice == "5":
                self.handle_generate_report()
            elif choice == "6":
                print("Exiting Network Packet Analyzer. Goodbye.")
                break
            else:
                print("Invalid option. Please select a number between 1 and 6.")


def parse_arguments() -> argparse.Namespace:
    """
    Parse command-line arguments.

    Returns:
        Parsed arguments namespace.
    """
    parser = argparse.ArgumentParser(
        description="Network Packet Analyzer - analyze .pcap/.pcapng files "
        "for defensive traffic analysis."
    )
    parser.add_argument(
        "--file",
        "-f",
        type=str,
        default=None,
        help="Path to a .pcap or .pcapng file to load at startup.",
    )
    return parser.parse_args()


def main() -> None:
    """Application entry point."""
    args = parse_arguments()
    cli = PacketAnalyzerCLI()

    if args.file:
        cli.load_capture(args.file)

    try:
        cli.run()
    except KeyboardInterrupt:
        print("\n\nInterrupted by user. Exiting.")
        sys.exit(0)


if __name__ == "__main__":
    main()
