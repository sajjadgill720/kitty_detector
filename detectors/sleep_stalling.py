"""
detectors/sleep_stalling.py — Sleep & Stalling Detector

Detects time-wasting techniques used to outlast sandbox analysis:
- Extended Sleep() calls (> 10 seconds)
- NtDelayExecution for hook bypass
- Stalling loops using timing APIs
- Ping commands to burn time
- Timer-based delayed execution
"""

from .base_detector import BaseDetector, DetectionResult, Finding, Severity, EvidenceType
from signatures import (
    SLEEP_STALLING_APIS,
    SLEEP_STALLING_STRINGS,
)


class SleepStallingDetector(BaseDetector):

    CATEGORY = "Sleep / Stalling"
    DESCRIPTION = (
        "Detects time-wasting techniques — extended sleeps, stalling loops, "
        "and timing tricks used to outlast sandbox analysis timeouts."
    )

    def analyze(self, pe_data) -> DetectionResult:
        findings = []

        # 1. Check imports for sleep/timing APIs
        findings.extend(self._check_imports(pe_data, SLEEP_STALLING_APIS))

        # 2. Check strings for stalling-related commands
        findings.extend(self._check_strings(pe_data, SLEEP_STALLING_STRINGS))

        # 3. Check for large sleep values in raw bytes
        # Sleep takes a DWORD milliseconds — look for large constants
        # 900000ms = 15 min, 600000ms = 10 min, 300000ms = 5 min
        large_sleep_values = {
            "15 min sleep (900000ms)": (900000).to_bytes(4, "little"),
            "10 min sleep (600000ms)": (600000).to_bytes(4, "little"),
            "5 min sleep (300000ms)":  (300000).to_bytes(4, "little"),
            "30 min sleep (1800000ms)": (1800000).to_bytes(4, "little"),
            "1 hour sleep (3600000ms)": (3600000).to_bytes(4, "little"),
            "INFINITE wait (0xFFFFFFFF)": b"\xFF\xFF\xFF\xFF",
        }

        has_sleep_import = any("Sleep" in func for func in pe_data.imported_functions)

        if has_sleep_import:
            for name, value in large_sleep_values.items():
                if value in pe_data.raw_bytes:
                    findings.append(Finding(
                        indicator=f"Large Constant: {name}",
                        description=f"Large time constant found ({name}) — combined with Sleep import suggests extended delay",
                        severity=Severity.HIGH,
                        evidence_type=EvidenceType.BYTE_PATTERN,
                        evidence_detail=f"Value bytes: {value.hex().upper()}",
                        confidence=0.7,
                    ))

        # 4. Behavioral: timing API pair = stalling loop detection
        timing_apis = {"GetTickCount", "GetTickCount64", "QueryPerformanceCounter",
                       "timeGetTime", "GetSystemTime", "GetLocalTime"}
        found_timing = timing_apis.intersection(set(pe_data.imported_functions))

        sleep_apis = {"Sleep", "SleepEx", "NtDelayExecution",
                      "WaitForSingleObject", "WaitForMultipleObjects"}
        found_sleep = sleep_apis.intersection(set(pe_data.imported_functions))

        if found_timing and found_sleep:
            findings.append(Finding(
                indicator="Behavioral: Timing + Sleep APIs combined",
                description=(
                    f"File imports timing APIs ({', '.join(found_timing)}) AND "
                    f"sleep APIs ({', '.join(found_sleep)}) — "
                    "pattern consistent with stalling loops that measure elapsed time"
                ),
                severity=Severity.HIGH,
                evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                confidence=0.8,
            ))

        # 5. NtDelayExecution specifically = anti-hook sleep
        if "NtDelayExecution" in pe_data.imported_functions:
            # Elevate this finding
            for f in findings:
                if "NtDelayExecution" in f.indicator:
                    f.severity = Severity.HIGH
                    f.confidence = 0.85
                    f.description = (
                        "NtDelayExecution (native Sleep) — bypasses user-mode Sleep() hooks "
                        "placed by behavioral monitors"
                    )

        risk_score = self._calculate_risk_score(findings)
        severity = self._determine_severity(risk_score)

        return DetectionResult(
            category=self.CATEGORY,
            description=self.DESCRIPTION,
            findings=findings,
            risk_score=risk_score,
            severity=severity,
        )
