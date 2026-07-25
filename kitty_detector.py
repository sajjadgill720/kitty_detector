"""
kitty_detector.py — Main CLI Entry Point

Kitty Detector: Heuristic & Behavioral Detection Tool
Analyzes PE files for anti-sandbox, anti-analysis, and evasion techniques.

Usage:
    python kitty_detector.py <file_path>
    python kitty_detector.py <file_path> --output-dir ./reports
    python kitty_detector.py <file_path> --json-only
    python kitty_detector.py <file_path> --verbose
"""

import argparse
import json
import os
import sys
import time

# Fix Windows console encoding
try:
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')
except (AttributeError, OSError):
    pass

# Add the project root to path for imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pe_parser import parse_pe
from scoring import calculate_threat_assessment
from report_generator import (
    generate_json_report,
    generate_markdown_report,
    save_report,
)
from detectors import ALL_DETECTORS


# ─── ANSI Color Codes ────────────────────────────────────────────────────────

class Colors:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"

    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"

    BG_RED = "\033[41m"
    BG_GREEN = "\033[42m"
    BG_YELLOW = "\033[43m"

    @staticmethod
    def disable():
        """Disable colors (for non-TTY output)."""
        for attr in dir(Colors):
            if attr.isupper() and not attr.startswith("_"):
                setattr(Colors, attr, "")


# ─── Banner ──────────────────────────────────────────────────────────────────

BANNER = r"""
  _  _____ _____ _______   __
 | |/ /_ _|_   _|_   _\ \ / /
 | ' / | |  | |   | |  \ V / 
 | . \ | |  | |   | |   | |  
 |_|\_\___| |_|   |_|   |_|  
                              
   D E T E C T O R   v1.0.0
   Heuristic & Behavioral Analysis Tool
"""


# ─── Console Output Helpers ──────────────────────────────────────────────────

def print_banner():
    print(f"{Colors.CYAN}{BANNER}{Colors.RESET}")


def print_section(title: str):
    width = 60
    print(f"\n{Colors.BOLD}{Colors.BLUE}{'-' * width}{Colors.RESET}")
    print(f"{Colors.BOLD}{Colors.BLUE}  {title}{Colors.RESET}")
    print(f"{Colors.BOLD}{Colors.BLUE}{'-' * width}{Colors.RESET}")


def print_status(message: str, status: str = "info"):
    icons = {
        "info": f"{Colors.BLUE}[i]{Colors.RESET}",
        "ok": f"{Colors.GREEN}[+]{Colors.RESET}",
        "warn": f"{Colors.YELLOW}[!]{Colors.RESET}",
        "error": f"{Colors.RED}[x]{Colors.RESET}",
        "scan": f"{Colors.MAGENTA}[>]{Colors.RESET}",
    }
    icon = icons.get(status, icons["info"])
    print(f"  {icon} {message}")


def print_finding(finding, index: int):
    sev_colors = {
        "INFO": Colors.DIM,
        "LOW": Colors.BLUE,
        "MEDIUM": Colors.YELLOW,
        "HIGH": Colors.RED,
        "CRITICAL": f"{Colors.BG_RED}{Colors.WHITE}",
    }
    sev = finding.severity.value
    color = sev_colors.get(sev, Colors.RESET)
    print(f"    {Colors.DIM}{index}.{Colors.RESET} {color}[{sev}]{Colors.RESET} {finding.indicator}")
    print(f"       {Colors.DIM}{finding.description}{Colors.RESET}")


def print_classification(assessment):
    class_colors = {
        "SAFE": (Colors.GREEN, Colors.BG_GREEN),
        "SUSPICIOUS": (Colors.YELLOW, Colors.BG_YELLOW),
        "MALICIOUS": (Colors.RED, Colors.BG_RED),
    }
    fg, bg = class_colors.get(assessment.classification, (Colors.WHITE, ""))

    print(f"\n{Colors.BOLD}{'=' * 60}{Colors.RESET}")
    print(f"{Colors.BOLD}  VERDICT: {bg}{Colors.WHITE}{Colors.BOLD} {assessment.classification} {Colors.RESET}")
    print(f"{Colors.BOLD}{'=' * 60}{Colors.RESET}")
    print(f"  {fg}Threat Score: {assessment.threat_score}/100{Colors.RESET}")
    print(f"  {fg}Confidence:   {assessment.confidence}{Colors.RESET}")
    print(f"  Findings:     {assessment.total_findings} total "
          f"({assessment.critical_findings} critical, {assessment.high_findings} high)")
    print(f"  Categories:   {assessment.total_categories_triggered}/9 triggered")
    print(f"{Colors.BOLD}{'=' * 60}{Colors.RESET}")


# ─── Main Analysis Pipeline ─────────────────────────────────────────────────

def analyze_file(filepath: str, verbose: bool = False, json_only: bool = False,
                 output_dir: str = None, no_color: bool = False,
                 dynamic: bool = False, timeout: int = 30, assume_yes: bool = False) -> dict:
    """
    Main analysis pipeline.

    Args:
        filepath: Path to the PE file to analyze
        verbose: Show detailed findings in console
        json_only: Only output JSON to stdout
        output_dir: Directory to save reports
        no_color: Disable colored output
        dynamic: Run file in sandbox for dynamic analysis
        timeout: Sandbox timeout in seconds
        assume_yes: Bypass safety prompt for dynamic analysis

    Returns:
        JSON report dictionary
    """
    if no_color or not sys.stdout.isatty():
        Colors.disable()

    if not json_only:
        print_banner()

    # ── Step 1: Validate input file ──
    if not os.path.isfile(filepath):
        if not json_only:
            print_status(f"File not found: {filepath}", "error")
        sys.exit(1)

    if not json_only:
        print_section("FILE ANALYSIS")
        print_status(f"Target: {os.path.basename(filepath)}", "info")
        print_status(f"Path:   {os.path.abspath(filepath)}", "info")

    # ── Step 2: Parse file (PE or non-PE document/script) ──
    if not json_only:
        print_status("Parsing file structure...", "scan")

    start_time = time.time()
    pe_data = parse_pe(filepath)
    parse_time = time.time() - start_time

    if not pe_data.is_valid_pe:
        # Fallback to generic/PDF parser for non-PE files (e.g. PDF, scripts, Office documents)
        from pdf_parser import parse_generic_file
        pe_data = parse_generic_file(filepath)
        if not json_only:
            print_status(f"File Type:  {pe_data.file_type} ({pe_data.extension})", "ok")
            print_status(f"Size:       {pe_data.file_size:,} bytes | Entropy: {pe_data.entropy}", "ok")
            print_status(f"Strings:    {len(pe_data.all_strings)} extracted", "ok")
            if pe_data.pdf_indicators:
                print_status(f"PDF Indicators Found: {len(pe_data.pdf_indicators)} suspicious structures", "warn")
    else:
        if not json_only:
            print_status(f"PE Type:    {pe_data.pe_type} ({pe_data.machine_type})", "ok")
            print_status(f"Subsystem:  {pe_data.subsystem}", "ok")
            print_status(f"Compiled:   {pe_data.compile_timestamp}", "ok")
            print_status(f"Size:       {pe_data.file_size:,} bytes", "ok")
            print_status(f"Imports:    {len(pe_data.imported_functions)} functions from {len(pe_data.imported_dlls)} DLLs", "ok")
            print_status(f"Sections:   {len(pe_data.sections)}", "ok")
            print_status(f"Strings:    {len(pe_data.all_strings)} extracted", "ok")
            print_status(f"Parsed in:  {parse_time:.2f}s", "ok")

            if pe_data.parse_warnings:
                for warning in pe_data.parse_warnings:
                    print_status(warning, "warn")

    # ── Step 3: Run static detectors ──
    if not json_only:
        print_section("STATIC DETECTION SCAN")

    detection_results = []
    scan_start = time.time()

    for detector_class in ALL_DETECTORS:
        detector = detector_class()
        
        # Skip PE-specific detectors for non-PE files to avoid string matching false positives
        if not pe_data.is_valid_pe and detector_class.__name__ != "PDFExploitDetector":
            continue
            
        if not json_only:
            print_status(f"Scanning: {detector.CATEGORY}...", "scan")

        result = detector.analyze(pe_data)
        detection_results.append(result)

        if not json_only:
            if result.has_findings:
                sev = result.severity.value
                print_status(
                    f"  → {result.finding_count} finding(s), "
                    f"score: {result.risk_score}, severity: {sev}",
                    "warn" if sev in ("MEDIUM", "LOW", "INFO") else "error"
                )
                if verbose:
                    for i, finding in enumerate(result.findings, 1):
                        print_finding(finding, i)
            else:
                print_status(f"  → Clean", "ok")

    scan_time = time.time() - scan_start

    if not json_only:
        print_status(f"Static scan completed in {scan_time:.2f}s", "ok")

    # ── Step 4: Optional Dynamic Sandbox Analysis ──
    dynamic_result = None
    if dynamic:
        if not json_only:
            print_section("DYNAMIC SANDBOX ANALYSIS")
            print(f"  {Colors.YELLOW}{Colors.BOLD}[!] WARNING: Dynamic analysis will EXECUTE this binary on your machine!{Colors.RESET}")

            if not assume_yes:
                try:
                    resp = input(f"  {Colors.BOLD}Proceed with execution in sandbox? (y/N): {Colors.RESET}").strip().lower()
                except EOFError:
                    resp = "n"
                if resp != "y":
                    print_status("Dynamic analysis cancelled by user.", "warn")
                    dynamic = False

        if dynamic:
            from sandbox.dynamic_analyzer import DynamicAnalyzer
            if not json_only:
                print_status(f"Launching target binary (Timeout: {timeout}s)...", "scan")

            def sandbox_callback(event_type, data):
                if not json_only and verbose:
                    if event_type == "suspicious_child":
                        print_status(f"Spawned suspicious process: {data['name']} (PID: {data['pid']}) - {data['reason']}", "error")
                    elif event_type == "suspicious_network":
                        print_status(f"Outbound connection flag: {data['remote']} - {data['reason']}", "error")
                    elif event_type == "suspicious_file":
                        print_status(f"File modification flag: {data['path']} - {data['reason']}", "error")

            analyzer = DynamicAnalyzer(timeout=timeout)
            dynamic_result = analyzer.analyze(filepath, callback=sandbox_callback)

            if not json_only:
                if dynamic_result.ran_successfully:
                    print_status(f"Sandbox run completed: {dynamic_result.execution_summary}", "ok")
                    if dynamic_result.findings:
                        from detectors.base_detector import DetectionResult
                        d_cat_result = DetectionResult(
                            category="Dynamic Analysis",
                            description="Runtime execution behavior captured in sandbox",
                            findings=dynamic_result.findings,
                            risk_score=dynamic_result.risk_score,
                            severity=dynamic_result.severity,
                        )
                        detection_results.append(d_cat_result)
                else:
                    print_status(f"Sandbox execution failed: {dynamic_result.error_message}", "error")

    # ── Step 5: Calculate threat assessment ──
    if not json_only:
        print_section("THREAT ASSESSMENT")

    threat_assessment = calculate_threat_assessment(detection_results)

    if not json_only:
        print_classification(threat_assessment)

        # Show category breakdown
        print(f"\n  {Colors.BOLD}Category Breakdown:{Colors.RESET}")
        for result in sorted(detection_results, key=lambda r: r.risk_score, reverse=True):
            if result.risk_score > 0:
                bar_len = int(result.risk_score / 2)
                bar = "#" * bar_len + "." * (50 - bar_len)
                color = Colors.RED if result.risk_score >= 60 else (
                    Colors.YELLOW if result.risk_score >= 25 else Colors.GREEN
                )
                print(f"    {result.category:<30} {color}{bar}{Colors.RESET} {result.risk_score}")

        # Executive summary
        print(f"\n  {Colors.BOLD}Summary:{Colors.RESET}")
        words = threat_assessment.executive_summary.split()
        line = "    "
        for word in words:
            if len(line) + len(word) + 1 > 80:
                print(line)
                line = "    " + word
            else:
                line += " " + word if line.strip() else "    " + word
        if line.strip():
            print(line)

    # ── Step 6: Generate reports ──
    json_report = generate_json_report(pe_data, detection_results, threat_assessment, dynamic_result=dynamic_result)
    markdown_report = generate_markdown_report(pe_data, detection_results, threat_assessment, dynamic_result=dynamic_result)

    if json_only:
        output = {k: v for k, v in json_report.items() if k != "llm_analysis_prompt"}
        print(json.dumps(output, indent=2, default=str))
    else:
        if output_dir is None:
            output_dir = os.path.join(os.getcwd(), "kitty_reports")

        base_name = f"kitty_report_{os.path.splitext(pe_data.filename)[0]}_{int(time.time())}"
        json_path, md_path = save_report(json_report, markdown_report, output_dir, base_name)

        print_section("REPORTS SAVED")
        print_status(f"JSON Report:     {json_path}", "ok")
        print_status(f"Markdown Report: {md_path}", "ok")

        llm_prompt_path = os.path.join(output_dir, f"{base_name}_llm_prompt.txt")
        with open(llm_prompt_path, "w", encoding="utf-8") as f:
            f.write(json_report["llm_analysis_prompt"])
        print_status(f"LLM Prompt:      {llm_prompt_path}", "ok")

        total_time = time.time() - start_time
        print(f"\n  {Colors.DIM}Total analysis time: {total_time:.2f}s{Colors.RESET}\n")

    return json_report


# ─── CLI ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        prog="kitty_detector",
        description="🐱 Kitty Detector — Heuristic & Behavioral PE Analysis Tool",
        epilog="Analyzes PE files for anti-sandbox, anti-analysis, and evasion techniques.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "file",
        help="Path to the PE file (.exe, .dll) to analyze",
    )

    parser.add_argument(
        "-o", "--output-dir",
        help="Directory to save reports (default: ./kitty_reports next to the input file)",
        default=None,
    )

    parser.add_argument(
        "-v", "--verbose",
        help="Show detailed findings in console output",
        action="store_true",
    )

    parser.add_argument(
        "-d", "--dynamic",
        help="Execute file in sandbox for dynamic behavioral analysis",
        action="store_true",
    )

    parser.add_argument(
        "-t", "--timeout",
        type=int,
        default=30,
        help="Sandbox execution timeout in seconds (default: 30)",
    )

    parser.add_argument(
        "-y", "--yes",
        help="Automatically confirm safety prompt for dynamic analysis",
        action="store_true",
    )

    parser.add_argument(
        "--json-only",
        help="Output JSON report to stdout (no files saved, no banner)",
        action="store_true",
    )

    parser.add_argument(
        "--no-color",
        help="Disable colored output",
        action="store_true",
    )

    args = parser.parse_args()

    analyze_file(
        filepath=args.file,
        verbose=args.verbose,
        json_only=args.json_only,
        output_dir=args.output_dir,
        no_color=args.no_color,
        dynamic=args.dynamic,
        timeout=args.timeout,
        assume_yes=args.yes,
    )


if __name__ == "__main__":
    main()
