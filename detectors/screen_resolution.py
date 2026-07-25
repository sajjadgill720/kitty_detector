"""
detectors/screen_resolution.py — Screen Resolution Check Detector

Detects attempts to identify sandbox environments via display settings:
- Checking screen resolution (800x600 / 1024x768 = sandbox default)
- Monitor count queries (sandboxes typically have 1 monitor)
- Display capability queries
"""

from .base_detector import BaseDetector, DetectionResult, Finding, Severity, EvidenceType
from signatures import (
    SCREEN_RESOLUTION_APIS,
    SCREEN_RESOLUTION_STRINGS,
)


class ScreenResolutionDetector(BaseDetector):

    CATEGORY = "Screen Resolution"
    DESCRIPTION = (
        "Detects if the file queries screen resolution or display settings "
        "to identify headless sandbox environments that use default low resolutions."
    )

    def analyze(self, pe_data) -> DetectionResult:
        findings = []

        # 1. Check imports
        findings.extend(self._check_imports(pe_data, SCREEN_RESOLUTION_APIS))

        # 2. Check strings for resolution-related patterns
        findings.extend(self._check_strings(pe_data, SCREEN_RESOLUTION_STRINGS))

        # 3. Behavioral: GetSystemMetrics + resolution strings = gating logic
        has_metrics_api = any("GetSystemMetrics" in f.indicator or "EnumDisplaySettings" in f.indicator
                             for f in findings if f.evidence_type == EvidenceType.IMPORT_TABLE)
        has_resolution_str = any("800" in f.indicator or "1024" in f.indicator or "SM_CX" in f.indicator
                                for f in findings if f.evidence_type == EvidenceType.STRING_MATCH)

        if has_metrics_api and has_resolution_str:
            findings.append(Finding(
                indicator="Behavioral: Resolution API + resolution value strings",
                description=(
                    "File imports display query APIs AND contains resolution value strings — "
                    "likely implements resolution-based sandbox detection"
                ),
                severity=Severity.HIGH,
                evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                confidence=0.85,
            ))

        # 4. Check for monitor count queries
        has_monitor_api = any("EnumDisplayMonitors" in f.indicator or "GetMonitorInfo" in f.indicator
                             for f in findings)
        if has_monitor_api:
            findings.append(Finding(
                indicator="Behavioral: Monitor enumeration",
                description=(
                    "File queries monitor count/info — sandboxes typically report single monitor"
                ),
                severity=Severity.MEDIUM,
                evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                confidence=0.6,
            ))

        risk_score = self._calculate_risk_score(findings)
        severity = self._determine_severity(risk_score)

        return DetectionResult(
            category=self.CATEGORY,
            description=self.DESCRIPTION,
            findings=findings,
            risk_score=risk_score,
            severity=severity,
        )
