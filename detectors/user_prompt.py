"""
detectors/user_prompt.py — User Prompt Detector

Detects fake dialog/error message techniques:
- MessageBox calls with deceptive text
- Dialog boxes requiring user interaction
- Fake error messages ("File corrupted", "Click OK")
- Decoy document opening
"""

from .base_detector import BaseDetector, DetectionResult, Finding, Severity, EvidenceType
from signatures import (
    USER_PROMPT_APIS,
    USER_PROMPT_STRINGS,
)


class UserPromptDetector(BaseDetector):

    CATEGORY = "User Prompt"
    DESCRIPTION = (
        "Detects fake dialog boxes and error messages used to stall automated "
        "sandbox analysis — sandboxes don't click buttons, so malware waits "
        "for human interaction before detonating."
    )

    def analyze(self, pe_data) -> DetectionResult:
        findings = []

        # 1. Check imports for dialog/message APIs
        findings.extend(self._check_imports(pe_data, USER_PROMPT_APIS))

        # 2. Check strings for fake error message text
        prompt_string_findings = self._check_strings(pe_data, USER_PROMPT_STRINGS)
        for f in prompt_string_findings:
            # Strings suggesting deceptive prompts are higher severity
            deceptive_keywords = ["corrupted", "damaged", "click ok", "press ok",
                                  "error occurred", "not compatible", "click to continue"]
            if any(kw in f.indicator.lower() for kw in deceptive_keywords):
                f.severity = Severity.HIGH
                f.confidence = 0.8
                f.description = f"Deceptive error message text — {f.indicator}"
        findings.extend(prompt_string_findings)

        # 3. Behavioral: MessageBox + deceptive strings = classic sandbox evasion
        has_msgbox = any("MessageBox" in func for func in pe_data.imported_functions)
        has_deceptive_text = any(
            f.severity == Severity.HIGH
            for f in prompt_string_findings
        )

        if has_msgbox and has_deceptive_text:
            findings.append(Finding(
                indicator="Behavioral: MessageBox + deceptive error text",
                description=(
                    "File imports MessageBox AND contains deceptive error message text — "
                    "classic technique where a fake error dialog stalls automated analysis"
                ),
                severity=Severity.CRITICAL,
                evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                confidence=0.9,
            ))

        # 4. Check for dialog box APIs (more sophisticated than MessageBox)
        has_dialog = any("DialogBox" in func for func in pe_data.imported_functions)
        if has_dialog and has_deceptive_text:
            findings.append(Finding(
                indicator="Behavioral: Custom dialog + deceptive content",
                description=(
                    "File creates custom dialog boxes with deceptive content — "
                    "more sophisticated variant of user-interaction evasion"
                ),
                severity=Severity.HIGH,
                evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                confidence=0.8,
            ))

        # 5. ShellExecute with suspicious context = decoy document opening
        has_shell_exec = any("ShellExecute" in func for func in pe_data.imported_functions)
        doc_extensions = [".pdf", ".docx", ".doc", ".xlsx", ".pptx", ".txt"]
        has_doc_string = any(
            ext.lower() in s.lower()
            for ext in doc_extensions
            for s in pe_data.all_strings
        )

        if has_shell_exec and has_doc_string:
            findings.append(Finding(
                indicator="Behavioral: ShellExecute + document extension strings",
                description=(
                    "File may open a decoy document via ShellExecute to appear legitimate "
                    "while executing malicious payload in background"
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
