"""
detectors/pdf_detector.py — PDF Security & Exploit Detector

Inspects PDF files for malicious structures and evasion techniques:
- Embedded JavaScript execution (/JS, /JavaScript)
- Automatic trigger actions (/OpenAction, /AA)
- Embedded files and payloads (/EmbeddedFile, /Launch)
- Encoded/Obfuscated streams and high entropy
"""

from .base_detector import BaseDetector, DetectionResult, Finding, Severity, EvidenceType


class PDFExploitDetector(BaseDetector):

    CATEGORY = "PDF Exploit Analysis"
    DESCRIPTION = (
        "Inspects PDF documents for malicious embedded objects, automatic trigger actions, "
        "embedded JavaScript scripts, and hidden executable file payloads."
    )

    def analyze(self, pe_data) -> DetectionResult:
        findings = []

        # Check if file has PDF indicators
        pdf_indicators = getattr(pe_data, "pdf_indicators", [])
        file_type = getattr(pe_data, "file_type", "PE")

        if file_type != "PDF" and not pdf_indicators:
            return DetectionResult(
                category=self.CATEGORY,
                description=self.DESCRIPTION,
                findings=[],
                risk_score=0.0,
                severity=Severity.INFO,
            )

        # 1. Inspect PDF Structural Indicators
        for ind in pdf_indicators:
            sev = Severity.HIGH
            if ind.risk_level == "CRITICAL":
                sev = Severity.CRITICAL
            elif ind.risk_level == "MEDIUM":
                sev = Severity.MEDIUM

            findings.append(Finding(
                indicator=f"PDF Indicator: {ind.name} (Count: {ind.count})",
                description=ind.description,
                severity=sev,
                evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                evidence_detail=f"Matched object pattern '{ind.name}' x{ind.count}",
                confidence=0.9,
            ))

        # 2. Check for PDF entropy (obfuscated or encrypted streams)
        entropy = getattr(pe_data, "entropy", 0.0)
        if entropy > 7.2:
            findings.append(Finding(
                indicator=f"High PDF Stream Entropy ({entropy})",
                description="High stream entropy indicates encrypted, compressed, or obfuscated payload stream",
                severity=Severity.MEDIUM,
                evidence_type=EvidenceType.STATISTICAL,
                confidence=0.75,
            ))

        # 3. Check strings for external download URLs or shell execution
        all_strings = getattr(pe_data, "all_strings", [])
        urls = [s for s in all_strings if s.startswith(("http://", "https://", "ftp://"))]
        if urls:
            findings.append(Finding(
                indicator=f"Embedded Outbound URLs ({len(urls)} links)",
                description=f"PDF contains outbound URL links: {', '.join(urls[:3])}",
                severity=Severity.LOW if len(urls) < 3 else Severity.MEDIUM,
                evidence_type=EvidenceType.STRING_MATCH,
                confidence=0.8,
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
