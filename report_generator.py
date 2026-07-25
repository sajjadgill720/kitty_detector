"""
report_generator.py — Report Generator for Kitty Detector

Generates structured reports in two formats:
1. JSON — structured for LLM consumption with pre-crafted analysis prompt
2. Markdown — human-readable report for manual review
"""

import json
import os
from datetime import datetime, timezone


def generate_json_report(pe_data, detection_results, threat_assessment, dynamic_result=None) -> dict:
    """
    Generate a structured JSON report suitable for LLM consumption.

    Args:
        pe_data: PEData from pe_parser
        detection_results: List of DetectionResult from all detectors
        threat_assessment: ThreatAssessment from scoring engine
        dynamic_result: Optional DynamicAnalysisResult from sandbox execution

    Returns:
        Dictionary containing the full report
    """
    report = {
        "report_metadata": {
            "tool": "Kitty Detector",
            "version": "1.0.0",
            "analysis_timestamp": datetime.now(timezone.utc).isoformat(),
            "report_format": "kitty_detector_v1",
        },
        "file_metadata": {
            "filename": pe_data.filename,
            "filepath": pe_data.filepath,
            "size_bytes": pe_data.file_size,
            "size_human": _human_readable_size(pe_data.file_size),
            "md5": pe_data.md5,
            "sha1": pe_data.sha1,
            "sha256": pe_data.sha256,
            "file_type": getattr(pe_data, "file_type", "PE"),
            "pe_type": getattr(pe_data, "pe_type", "N/A"),
            "machine_type": getattr(pe_data, "machine_type", "N/A"),
            "compile_timestamp": getattr(pe_data, "compile_timestamp", "N/A"),
            "entry_point": f"0x{getattr(pe_data, 'entry_point', 0):X}",
            "image_base": f"0x{getattr(pe_data, 'image_base', 0):X}",
            "subsystem": getattr(pe_data, "subsystem", "N/A"),
            "is_dll": getattr(pe_data, "is_dll", False),
            "is_exe": getattr(pe_data, "is_exe", False),
            "imported_dll_count": len(getattr(pe_data, "imported_dlls", [])),
            "imported_function_count": len(getattr(pe_data, "imported_functions", [])),
            "export_count": len(getattr(pe_data, "exports", [])),
            "section_count": len(getattr(pe_data, "sections", [])),
        },
        "sections": [
            {
                "name": s.name,
                "virtual_size": s.virtual_size,
                "raw_size": s.raw_size,
                "entropy": s.entropy,
                "flags": s.characteristics_flags,
                "high_entropy": s.entropy > 7.0,
            }
            for s in pe_data.sections
        ],
        "classification": {
            "verdict": threat_assessment.classification,
            "threat_score": threat_assessment.threat_score,
            "confidence": threat_assessment.confidence,
            "highest_severity": threat_assessment.highest_severity,
            "total_findings": threat_assessment.total_findings,
            "critical_findings": threat_assessment.critical_findings,
            "high_findings": threat_assessment.high_findings,
            "categories_triggered": threat_assessment.total_categories_triggered,
        },
        "executive_summary": threat_assessment.executive_summary,
        "top_threats": threat_assessment.top_threats,
        "detection_results": [],
        "parse_warnings": pe_data.parse_warnings if pe_data.parse_warnings else None,
    }

    # Add per-category detection results
    for result in detection_results:
        category_result = {
            "category": result.category,
            "description": result.description,
            "risk_score": result.risk_score,
            "severity": result.severity.value,
            "finding_count": result.finding_count,
            "findings": [],
        }

        for finding in result.findings:
            category_result["findings"].append({
                "indicator": finding.indicator,
                "description": finding.description,
                "severity": finding.severity.value,
                "evidence_type": finding.evidence_type.value,
                "evidence_detail": finding.evidence_detail,
                "confidence": finding.confidence,
            })

        report["detection_results"].append(category_result)

    # Add dynamic analysis section if present
    if dynamic_result and dynamic_result.enabled:
        report["dynamic_analysis"] = {
            "enabled": True,
            "ran_successfully": dynamic_result.ran_successfully,
            "timed_out": dynamic_result.timed_out,
            "duration_seconds": dynamic_result.duration,
            "pid": dynamic_result.pid,
            "exit_code": dynamic_result.exit_code,
            "risk_score": dynamic_result.risk_score,
            "severity": dynamic_result.severity.value,
            "summary": dynamic_result.execution_summary,
            "metrics": {
                "child_processes_spawned": dynamic_result.total_child_processes,
                "network_connections": dynamic_result.total_network_connections,
                "file_events": dynamic_result.total_file_events,
                "dropped_executables": dynamic_result.dropped_executables_count,
            },
            "findings": [
                {
                    "indicator": f.indicator,
                    "description": f.description,
                    "severity": f.severity.value,
                    "evidence_detail": f.evidence_detail,
                }
                for f in dynamic_result.findings
            ],
            "error_message": dynamic_result.error_message if dynamic_result.error_message else None,
        }

    # Pre-crafted LLM analysis prompt
    report["llm_analysis_prompt"] = _generate_llm_prompt(report)

    return report


def _generate_llm_prompt(report: dict) -> str:
    """Generate a pre-crafted prompt for LLM-based analysis."""
    return (
        "You are a malware analyst. Analyze the following PE file detection report "
        "from the Kitty Detector heuristic analysis tool. The tool has performed "
        "static analysis checking for 9 categories of anti-sandbox and anti-analysis "
        "evasion techniques.\n\n"
        "Based on the report:\n"
        "1. Confirm or challenge the automated classification\n"
        "2. Identify the most concerning findings and explain WHY they are suspicious\n"
        "3. Note any findings that could be false positives (legitimate software behavior)\n"
        "4. If malicious, hypothesize what type of malware this could be based on the evasion profile\n"
        "5. Recommend next steps for analysis\n\n"
        "Important context:\n"
        "- Not every API import is malicious by itself — context and combinations matter\n"
        "- Legitimate software (e.g., games, system tools) may use some of these APIs normally\n"
        "- The presence of anti-analysis techniques COMBINED with suspicious API hiding "
        "is the strongest indicator of malicious intent\n\n"
        f"=== DETECTION REPORT ===\n"
        f"{json.dumps(report, indent=2, default=str)}"
    )


def generate_markdown_report(pe_data, detection_results, threat_assessment, dynamic_result=None) -> str:
    """
    Generate a human-readable Markdown report.

    Args:
        pe_data: PEData from pe_parser
        detection_results: List of DetectionResult from all detectors
        threat_assessment: ThreatAssessment from scoring engine
        dynamic_result: Optional DynamicAnalysisResult from sandbox execution

    Returns:
        Markdown string
    """
    lines = []

    # Header
    lines.append("# 🐱 Kitty Detector — Analysis Report")
    lines.append("")
    lines.append(f"**Analysis Date:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("")

    # Classification banner
    emoji = {"SAFE": "🟢", "SUSPICIOUS": "🟡", "MALICIOUS": "🔴"}.get(
        threat_assessment.classification, "⚪"
    )
    lines.append(f"## {emoji} Classification: **{threat_assessment.classification}**")
    lines.append("")
    lines.append(f"| Metric | Value |")
    lines.append(f"|--------|-------|")
    lines.append(f"| Threat Score | **{threat_assessment.threat_score}** / 100 |")
    lines.append(f"| Confidence | {threat_assessment.confidence} |")
    lines.append(f"| Total Findings | {threat_assessment.total_findings} |")
    lines.append(f"| Critical Findings | {threat_assessment.critical_findings} |")
    lines.append(f"| High Findings | {threat_assessment.high_findings} |")
    lines.append(f"| Categories Triggered | {threat_assessment.total_categories_triggered} / 9 |")
    lines.append("")

    # Executive summary
    lines.append("## Executive Summary")
    lines.append("")
    lines.append(threat_assessment.executive_summary)
    lines.append("")

    # File metadata
    lines.append("## File Metadata")
    lines.append("")
    lines.append(f"| Property | Value |")
    lines.append(f"|----------|-------|")
    lines.append(f"| Filename | `{pe_data.filename}` |")
    lines.append(f"| Size | {_human_readable_size(pe_data.file_size)} ({pe_data.file_size:,} bytes) |")
    lines.append(f"| MD5 | `{pe_data.md5}` |")
    lines.append(f"| SHA256 | `{pe_data.sha256}` |")
    lines.append(f"| File Type | {getattr(pe_data, 'file_type', 'PE')} |")
    if getattr(pe_data, 'is_valid_pe', True):
        lines.append(f"| PE Type | {getattr(pe_data, 'pe_type', 'N/A')} |")
        lines.append(f"| Machine | {getattr(pe_data, 'machine_type', 'N/A')} |")
        lines.append(f"| Compiled | {getattr(pe_data, 'compile_timestamp', 'N/A')} |")
        lines.append(f"| Subsystem | {getattr(pe_data, 'subsystem', 'N/A')} |")
        lines.append(f"| Entry Point | `0x{getattr(pe_data, 'entry_point', 0):X}` |")
        lines.append(f"| Imports | {len(getattr(pe_data, 'imported_functions', []))} functions from {len(getattr(pe_data, 'imported_dlls', []))} DLLs |")
        lines.append(f"| Exports | {len(getattr(pe_data, 'exports', []))} functions |")
    else:
        lines.append(f"| Entropy | {getattr(pe_data, 'entropy', 0.0)} |")
        lines.append(f"| Extracted Strings | {len(getattr(pe_data, 'all_strings', []))} strings |")
    lines.append("")

    # Sections
    lines.append("## PE Sections")
    lines.append("")
    lines.append("| Section | Virtual Size | Raw Size | Entropy | Flags |")
    lines.append("|---------|-------------|----------|---------|-------|")
    for s in pe_data.sections:
        entropy_flag = " ⚠️" if s.entropy > 7.0 else ""
        lines.append(
            f"| `{s.name}` | {s.virtual_size:,} | {s.raw_size:,} | "
            f"{s.entropy:.2f}{entropy_flag} | {', '.join(s.characteristics_flags)} |"
        )
    lines.append("")

    # Category scores overview
    lines.append("## Category Risk Scores")
    lines.append("")
    lines.append("| Category | Score | Severity | Findings |")
    lines.append("|----------|-------|----------|----------|")

    for result in detection_results:
        sev_emoji = {
            "INFO": "⬜", "LOW": "🟦", "MEDIUM": "🟨", "HIGH": "🟧", "CRITICAL": "🟥"
        }.get(result.severity.value, "⬜")
        lines.append(
            f"| {result.category} | {result.risk_score} | "
            f"{sev_emoji} {result.severity.value} | {result.finding_count} |"
        )
    lines.append("")

    # Detailed findings per category
    lines.append("## Detailed Findings")
    lines.append("")

    for result in detection_results:
        if not result.has_findings:
            continue

        lines.append(f"### {result.category}")
        lines.append(f"*{result.description}*")
        lines.append(f"")
        lines.append(f"**Risk Score:** {result.risk_score} | **Severity:** {result.severity.value}")
        lines.append("")

        for i, finding in enumerate(result.findings, 1):
            sev_emoji = {
                "INFO": "⬜", "LOW": "🟦", "MEDIUM": "🟨", "HIGH": "🟧", "CRITICAL": "🟥"
            }.get(finding.severity.value, "⬜")

            lines.append(f"{i}. {sev_emoji} **{finding.indicator}**")
            lines.append(f"   - {finding.description}")
            if finding.evidence_detail:
                lines.append(f"   - Evidence: `{finding.evidence_detail}`")
            lines.append(f"   - Confidence: {finding.confidence}")
            lines.append("")

        lines.append("---")
        lines.append("")

    # Parse warnings
    if pe_data.parse_warnings:
        lines.append("## ⚠️ Parse Warnings")
        lines.append("")
        for warning in pe_data.parse_warnings:
            lines.append(f"- {warning}")
        lines.append("")

    lines.append("---")
    lines.append("*Report generated by Kitty Detector v1.0.0*")

    return "\n".join(lines)


def save_report(report_data: dict, markdown_report: str,
                output_dir: str, base_name: str) -> tuple:
    """
    Save both JSON and Markdown reports to disk.

    Args:
        report_data: JSON report dictionary
        markdown_report: Markdown string
        output_dir: Directory to save reports
        base_name: Base filename (without extension)

    Returns:
        Tuple of (json_path, markdown_path)
    """
    os.makedirs(output_dir, exist_ok=True)

    json_path = os.path.join(output_dir, f"{base_name}.json")
    md_path = os.path.join(output_dir, f"{base_name}.md")

    # Save JSON (without the embedded LLM prompt for the file version — too large)
    json_report_clean = {k: v for k, v in report_data.items() if k != "llm_analysis_prompt"}
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(json_report_clean, f, indent=2, default=str, ensure_ascii=False)

    # Save Markdown
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(markdown_report)

    return json_path, md_path


def _human_readable_size(size_bytes: int) -> str:
    """Convert bytes to human-readable string."""
    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024 ** 2:
        return f"{size_bytes / 1024:.1f} KB"
    elif size_bytes < 1024 ** 3:
        return f"{size_bytes / (1024 ** 2):.1f} MB"
    else:
        return f"{size_bytes / (1024 ** 3):.1f} GB"
