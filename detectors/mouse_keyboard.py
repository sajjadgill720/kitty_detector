"""
detectors/mouse_keyboard.py — Mouse & Keyboard Tracking Detector

Detects human-interaction verification techniques:
- Cursor position tracking to detect static/robotic movement
- Keyboard activity monitoring
- Input hooks (WH_MOUSE_LL, WH_KEYBOARD_LL)
- Last input time queries
- Raw input device monitoring
"""

from .base_detector import BaseDetector, DetectionResult, Finding, Severity, EvidenceType
from signatures import (
    MOUSE_KEYBOARD_APIS,
    MOUSE_KEYBOARD_STRINGS,
)


class MouseKeyboardDetector(BaseDetector):

    CATEGORY = "Mouse / Keyboard Tracking"
    DESCRIPTION = (
        "Detects human-interaction verification — cursor tracking, keyboard monitoring, "
        "and input hooks used to confirm human presence before executing malicious payload."
    )

    def analyze(self, pe_data) -> DetectionResult:
        findings = []

        # 1. Check imports
        findings.extend(self._check_imports(pe_data, MOUSE_KEYBOARD_APIS))

        # 2. Check strings
        findings.extend(self._check_strings(pe_data, MOUSE_KEYBOARD_STRINGS))

        # 3. Behavioral: GetCursorPos is the classic mouse tracking indicator
        has_cursor_pos = "GetCursorPos" in pe_data.imported_functions
        has_last_input = "GetLastInputInfo" in pe_data.imported_functions
        has_async_key = "GetAsyncKeyState" in pe_data.imported_functions

        if has_cursor_pos and (has_last_input or has_async_key):
            findings.append(Finding(
                indicator="Behavioral: Mouse + keyboard activity monitoring",
                description=(
                    "File imports GetCursorPos with keyboard/input activity APIs — "
                    "classic pattern for detecting automated sandbox environments "
                    "where no real user interaction occurs"
                ),
                severity=Severity.HIGH,
                evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                confidence=0.85,
            ))

        # 4. Hook-based input monitoring
        has_hook = any("SetWindowsHookEx" in func for func in pe_data.imported_functions)
        has_hook_strings = any(
            hook_type.lower() in s.lower()
            for hook_type in ["WH_MOUSE_LL", "WH_KEYBOARD_LL", "WH_MOUSE", "WH_KEYBOARD"]
            for s in pe_data.all_strings
        )

        if has_hook:
            severity = Severity.HIGH if has_hook_strings else Severity.MEDIUM
            findings.append(Finding(
                indicator="Behavioral: Input hook installation",
                description=(
                    "File installs input hooks (SetWindowsHookEx) — "
                    "may monitor mouse/keyboard to verify human activity"
                ),
                severity=severity,
                evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                confidence=0.7 if not has_hook_strings else 0.85,
            ))

        # 5. BlockInput is particularly suspicious
        if "BlockInput" in pe_data.imported_functions:
            findings.append(Finding(
                indicator="Suspicious Import: BlockInput",
                description=(
                    "BlockInput API blocks all keyboard and mouse input — "
                    "commonly used by malware to prevent user interference during execution"
                ),
                severity=Severity.CRITICAL,
                evidence_type=EvidenceType.IMPORT_TABLE,
                confidence=0.9,
            ))

        # 6. Raw input monitoring
        has_raw_input = ("RegisterRawInputDevices" in pe_data.imported_functions or
                         "GetRawInputData" in pe_data.imported_functions)
        if has_raw_input:
            findings.append(Finding(
                indicator="Behavioral: Raw input device monitoring",
                description=(
                    "File uses raw input APIs — low-level input monitoring "
                    "that can detect presence/absence of real input devices"
                ),
                severity=Severity.MEDIUM,
                evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                confidence=0.65,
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
