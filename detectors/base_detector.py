"""
detectors/base_detector.py — Abstract Base Class for All Detection Modules

Defines the interface that all detectors must implement and
the standard result format for detection findings.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Severity(Enum):
    """Severity levels for individual findings."""
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class EvidenceType(Enum):
    """Types of evidence that can be collected."""
    IMPORT_TABLE = "import_table"
    STRING_MATCH = "string_match"
    BYTE_PATTERN = "byte_pattern"
    BEHAVIORAL_PATTERN = "behavioral_pattern"
    SECTION_ANOMALY = "section_anomaly"
    STATISTICAL = "statistical"


@dataclass
class Finding:
    """A single detection finding."""
    indicator: str                          # What was found (e.g., "Import: GetProcAddress")
    description: str                        # Human-readable explanation
    severity: Severity = Severity.INFO      # Severity level
    evidence_type: EvidenceType = EvidenceType.IMPORT_TABLE
    evidence_detail: Optional[str] = None   # Additional context (e.g., matched string)
    confidence: float = 0.5                 # 0.0 to 1.0


@dataclass
class DetectionResult:
    """Result from a single detector module."""
    category: str                           # e.g., "Hardware Check"
    description: str                        # What this category checks for
    findings: list = field(default_factory=list)    # List[Finding]
    risk_score: float = 0.0                 # 0 to 100
    severity: Severity = Severity.INFO      # Overall severity for this category
    details: str = ""                       # Additional narrative

    @property
    def has_findings(self) -> bool:
        return len(self.findings) > 0

    @property
    def finding_count(self) -> int:
        return len(self.findings)


class BaseDetector(ABC):
    """
    Abstract base class for all detection modules.
    
    Each detector analyzes PE data for a specific category of
    anti-sandbox / anti-analysis evasion technique.
    """

    # Subclasses must define these
    CATEGORY: str = "Unknown"
    DESCRIPTION: str = "Unknown detection category"

    # Weight multipliers for different evidence types
    IMPORT_WEIGHT = 1.0
    STRING_WEIGHT = 0.6
    BYTE_PATTERN_WEIGHT = 1.5
    BEHAVIORAL_WEIGHT = 2.0

    @abstractmethod
    def analyze(self, pe_data) -> DetectionResult:
        """
        Analyze the parsed PE data and return detection results.
        
        Args:
            pe_data: PEData object from pe_parser.parse_pe()
            
        Returns:
            DetectionResult with findings and risk score
        """
        pass

    def _check_imports(self, pe_data, api_signatures: dict) -> list:
        """
        Check PE imports against a dictionary of suspicious API signatures.
        
        Args:
            pe_data: PEData object
            api_signatures: Dict of {api_name: description}
            
        Returns:
            List of Finding objects
        """
        findings = []
        imported_set = set(pe_data.imported_functions)

        for api_name, description in api_signatures.items():
            if api_name in imported_set:
                findings.append(Finding(
                    indicator=f"Import: {api_name}",
                    description=description,
                    severity=Severity.MEDIUM,
                    evidence_type=EvidenceType.IMPORT_TABLE,
                    evidence_detail=f"Found in import table",
                    confidence=0.7,
                ))

        return findings

    def _check_strings(self, pe_data, suspicious_strings: list,
                       case_sensitive: bool = False) -> list:
        """
        Scan PE strings for suspicious patterns.
        
        Args:
            pe_data: PEData object
            suspicious_strings: List of strings to search for
            case_sensitive: Whether to match case-sensitively
            
        Returns:
            List of Finding objects
        """
        findings = []
        found_strings = set()

        # Skip string checks for non-PE files to avoid false positives
        if not getattr(pe_data, "is_valid_pe", True):
            return findings

        for target in suspicious_strings:
            target_check = target if case_sensitive else target.lower()

            for s in pe_data.all_strings:
                s_check = s if case_sensitive else s.lower()

                if target_check in s_check and target_check not in found_strings:
                    found_strings.add(target_check)
                    findings.append(Finding(
                        indicator=f"String: \"{target}\"",
                        description=f"Suspicious string found matching pattern: '{target}'",
                        severity=Severity.LOW,
                        evidence_type=EvidenceType.STRING_MATCH,
                        evidence_detail=f"Matched in: \"{s[:100]}\"",
                        confidence=0.5,
                    ))
                    break  # Only report each target string once

        return findings

    def _check_byte_patterns(self, pe_data, patterns: dict) -> list:
        """
        Scan raw PE bytes for specific byte patterns.
        
        Args:
            pe_data: PEData object
            patterns: Dict of {pattern_name: bytes_pattern}
            
        Returns:
            List of Finding objects
        """
        findings = []

        for pattern_name, pattern_bytes in patterns.items():
            # Search in executable sections only for better accuracy
            for section in pe_data.sections:
                if "EXECUTE" in section.characteristics_flags or "CODE" in section.characteristics_flags:
                    section_data = pe_data.section_data.get(section.name, b"")
                    count = section_data.count(pattern_bytes)
                    if count > 0:
                        findings.append(Finding(
                            indicator=f"Byte Pattern: {pattern_name}",
                            description=f"Found {count} occurrence(s) of '{pattern_name}' instruction in section '{section.name}'",
                            severity=Severity.HIGH,
                            evidence_type=EvidenceType.BYTE_PATTERN,
                            evidence_detail=f"Pattern: {pattern_bytes.hex().upper()} in {section.name} ({count}x)",
                            confidence=0.8,
                        ))

        return findings

    def _calculate_risk_score(self, findings: list, max_score: float = 100.0) -> float:
        """
        Calculate a risk score based on findings.
        
        Uses a weighted scoring system based on severity levels
        with diminishing returns to cap at max_score.
        """
        if not findings:
            return 0.0

        severity_weights = {
            Severity.INFO: 1,
            Severity.LOW: 3,
            Severity.MEDIUM: 7,
            Severity.HIGH: 15,
            Severity.CRITICAL: 25,
        }

        evidence_multipliers = {
            EvidenceType.IMPORT_TABLE: self.IMPORT_WEIGHT,
            EvidenceType.STRING_MATCH: self.STRING_WEIGHT,
            EvidenceType.BYTE_PATTERN: self.BYTE_PATTERN_WEIGHT,
            EvidenceType.BEHAVIORAL_PATTERN: self.BEHAVIORAL_WEIGHT,
            EvidenceType.SECTION_ANOMALY: 1.2,
            EvidenceType.STATISTICAL: 1.0,
        }

        raw_score = 0
        for finding in findings:
            weight = severity_weights.get(finding.severity, 1)
            multiplier = evidence_multipliers.get(finding.evidence_type, 1.0)
            raw_score += weight * multiplier * finding.confidence

        # Apply diminishing returns: score = max_score * (1 - e^(-raw/scale))
        import math
        scale = 30.0  # Controls how quickly score approaches max
        score = max_score * (1 - math.exp(-raw_score / scale))

        return round(min(score, max_score), 1)

    def _determine_severity(self, risk_score: float) -> Severity:
        """Determine overall severity based on risk score."""
        if risk_score >= 80:
            return Severity.CRITICAL
        elif risk_score >= 60:
            return Severity.HIGH
        elif risk_score >= 35:
            return Severity.MEDIUM
        elif risk_score >= 15:
            return Severity.LOW
        else:
            return Severity.INFO
