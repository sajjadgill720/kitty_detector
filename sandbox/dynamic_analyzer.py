"""
sandbox/dynamic_analyzer.py — High-Level Dynamic Analyzer & Scoring Adapter

Converts runtime execution telemetry from ProcessExecutor into structured findings:
- Maps process/network/filesystem events to severity levels
- Produces DynamicAnalysisResult object compatible with report generators
"""

from dataclasses import dataclass, field
from typing import Optional

from detectors.base_detector import Finding, Severity, EvidenceType
from .executor import ProcessExecutor, ExecutionResult


@dataclass
class DynamicAnalysisResult:
    """Consolidated findings from dynamic analysis."""
    enabled: bool = False
    ran_successfully: bool = False
    timed_out: bool = False
    duration: float = 0.0
    pid: Optional[int] = None
    exit_code: Optional[int] = None

    risk_score: float = 0.0
    severity: Severity = Severity.INFO
    findings: list = field(default_factory=list)      # List[Finding]

    # Metrics overview
    total_child_processes: int = 0
    total_network_connections: int = 0
    total_file_events: int = 0
    dropped_executables_count: int = 0

    execution_summary: str = ""
    error_message: str = ""


class DynamicAnalyzer:
    """
    Orchestrates execution of the target PE file in a sandbox
    and translates runtime behavior into security findings.
    """

    def __init__(self, timeout: int = 30):
        self.timeout = timeout

    def analyze(self, filepath: str, callback=None) -> DynamicAnalysisResult:
        """
        Execute file in sandbox and analyze findings.

        Args:
            filepath: Target file path
            callback: Event listener for progress reporting

        Returns:
            DynamicAnalysisResult
        """
        result = DynamicAnalysisResult(enabled=True)
        executor = ProcessExecutor(filepath, timeout=self.timeout)

        if callback:
            executor.set_event_callback(callback)

        exec_res: ExecutionResult = executor.execute()

        result.ran_successfully = exec_res.started_successfully
        result.timed_out = exec_res.timed_out
        result.duration = exec_res.duration
        result.pid = exec_res.pid
        result.exit_code = exec_res.exit_code
        result.error_message = exec_res.error_message

        if not exec_res.started_successfully:
            result.execution_summary = f"Execution failed: {exec_res.error_message}"
            return result

        # Parse findings from executor results
        findings = []

        # 1. Process monitor findings
        proc_res = exec_res.process_result
        if proc_res:
            result.total_child_processes = proc_res.total_children_spawned

            for child_info in proc_res.suspicious_children:
                findings.append(Finding(
                    indicator=f"Runtime Spawn: {child_info['name']} (PID: {child_info['pid']})",
                    description=f"Target spawned suspicious process: {child_info['reason']} (Cmd: '{child_info['cmdline']}')",
                    severity=Severity.HIGH,
                    evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                    evidence_detail=f"Cmdline: {child_info['cmdline']}",
                    confidence=0.9,
                ))

            if proc_res.total_children_spawned > 5:
                findings.append(Finding(
                    indicator=f"High Process Spawning ({proc_res.total_children_spawned} children)",
                    description="Target spawned a unusually large process tree at runtime",
                    severity=Severity.MEDIUM,
                    evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                    confidence=0.75,
                ))

        # 2. Network monitor findings
        net_res = exec_res.network_result
        if net_res:
            result.total_network_connections = net_res.total_connections

            for conn in net_res.suspicious_connections:
                findings.append(Finding(
                    indicator=f"Suspicious Connection: {conn['remote']}",
                    description=f"Outbound runtime network connection to flagged port/range: {conn['reason']}",
                    severity=Severity.CRITICAL,
                    evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                    evidence_detail=f"Status: {conn['status']}",
                    confidence=0.95,
                ))

            if net_res.has_outbound and not net_res.suspicious_connections:
                remotes = [f"{ip}" for ip in net_res.unique_remote_ips]
                findings.append(Finding(
                    indicator=f"Runtime Network Traffic ({len(remotes)} remote IPs)",
                    description=f"Target initiated outbound network connections: {', '.join(remotes[:5])}",
                    severity=Severity.MEDIUM,
                    evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                    confidence=0.8,
                ))

        # 3. File system monitor findings
        fs_res = exec_res.filesystem_result
        if fs_res:
            result.total_file_events = fs_res.total_file_events
            result.dropped_executables_count = len(fs_res.dropped_executables)

            for drop in fs_res.dropped_executables:
                findings.append(Finding(
                    indicator=f"Dropped Binary: {drop}",
                    description="Target created an executable/script file on disk during runtime execution",
                    severity=Severity.CRITICAL,
                    evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                    evidence_detail=f"File path: {drop}",
                    confidence=0.95,
                ))

            for sevt in fs_res.suspicious_file_events:
                if sevt['path'] not in fs_res.dropped_executables:
                    findings.append(Finding(
                        indicator=f"Suspicious File Modification: {sevt['path']}",
                        description=sevt['reason'],
                        severity=Severity.HIGH,
                        evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                        confidence=0.85,
                    ))

        result.findings = findings
        result.risk_score = self._calculate_risk_score(findings)
        result.severity = self._determine_severity(result.risk_score)

        # Generate summary string
        summary_parts = []
        if exec_res.timed_out:
            summary_parts.append(f"Execution timed out after {self.timeout}s and was terminated.")
        else:
            summary_parts.append(f"Execution completed naturally in {exec_res.duration}s with exit code {exec_res.exit_code}.")

        if findings:
            summary_parts.append(f"Captured {len(findings)} runtime behavioral indicators ({result.dropped_executables_count} dropped binaries, {result.total_child_processes} child processes).")
        else:
            summary_parts.append("No suspicious runtime activity detected during the execution window.")

        result.execution_summary = " ".join(summary_parts)
        return result

    def _calculate_risk_score(self, findings: list) -> float:
        if not findings:
            return 0.0
        weights = {Severity.INFO: 1, Severity.LOW: 5, Severity.MEDIUM: 15, Severity.HIGH: 30, Severity.CRITICAL: 50}
        total = sum(weights.get(f.severity, 5) * f.confidence for f in findings)
        import math
        score = 100.0 * (1 - math.exp(-total / 40.0))
        return round(min(score, 100.0), 1)

    def _determine_severity(self, score: float) -> Severity:
        if score >= 80:
            return Severity.CRITICAL
        elif score >= 60:
            return Severity.HIGH
        elif score >= 35:
            return Severity.MEDIUM
        elif score >= 15:
            return Severity.LOW
        return Severity.INFO
