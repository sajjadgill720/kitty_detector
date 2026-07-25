"""
detectors/hardware_check.py — Hardware Check Detector

Detects attempts to identify sandbox VMs by querying hardware specs:
- RAM size (< 4GB = likely VM)
- CPU core count (< 2 = likely VM)
- Disk size (< 60GB = likely VM)
- CPUID hypervisor detection
"""

from .base_detector import BaseDetector, DetectionResult, Finding, Severity, EvidenceType
from signatures import (
    HARDWARE_CHECK_APIS,
    HARDWARE_CHECK_STRINGS,
)


class HardwareCheckDetector(BaseDetector):

    CATEGORY = "Hardware Check"
    DESCRIPTION = (
        "Detects if the file queries system hardware specifications (RAM, CPU, disk) "
        "to identify sandbox VMs that typically have minimal resources."
    )

    def analyze(self, pe_data) -> DetectionResult:
        findings = []

        # 1. Check imports for hardware query APIs
        findings.extend(self._check_imports(pe_data, HARDWARE_CHECK_APIS))

        # 2. Check strings for hardware/WMI-related patterns
        findings.extend(self._check_strings(pe_data, HARDWARE_CHECK_STRINGS))

        # 3. Check for CPUID instruction byte pattern (0F A2)
        cpuid_pattern = {"CPUID instruction": b"\x0F\xA2"}
        cpuid_findings = self._check_byte_patterns(pe_data, cpuid_pattern)
        for f in cpuid_findings:
            f.description = "CPUID instruction detected — can reveal hypervisor presence"
            f.severity = Severity.HIGH
        findings.extend(cpuid_findings)

        # 4. Behavioral: multiple hardware APIs together = stronger signal
        hw_apis_found = [f for f in findings
                         if f.evidence_type == EvidenceType.IMPORT_TABLE]
        if len(hw_apis_found) >= 3:
            findings.append(Finding(
                indicator="Behavioral: Multiple hardware queries",
                description=(
                    f"File imports {len(hw_apis_found)} hardware query APIs — "
                    "strong indicator of VM/sandbox environment detection"
                ),
                severity=Severity.HIGH,
                evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                confidence=0.85,
            ))

        # Calculate risk score
        risk_score = self._calculate_risk_score(findings)
        severity = self._determine_severity(risk_score)

        return DetectionResult(
            category=self.CATEGORY,
            description=self.DESCRIPTION,
            findings=findings,
            risk_score=risk_score,
            severity=severity,
        )
