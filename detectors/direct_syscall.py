"""
detectors/direct_syscall.py — Direct Syscall Detector

Detects direct system call techniques that bypass user-mode hooks:
- syscall (0F 05) / sysenter (0F 34) / int 2Eh instructions in code
- Nt*/Zw* function names as strings without ntdll imports
- Syscall stub patterns (mov eax, SSN; syscall)
- Hell's Gate / Halo's Gate / SysWhispers indicators
"""

import re

from .base_detector import BaseDetector, DetectionResult, Finding, Severity, EvidenceType
from signatures import (
    DIRECT_SYSCALL_APIS,
    SYSCALL_BYTE_PATTERNS,
    SYSCALL_STUB_PATTERN_REGEX,
    HELLS_GATE_STRINGS,
)


class DirectSyscallDetector(BaseDetector):

    CATEGORY = "Direct Syscalls"
    DESCRIPTION = (
        "Detects direct system call techniques — syscall/sysenter instructions "
        "and Nt*/Zw* API resolution that bypasses user-mode hooks placed by "
        "behavioral monitors and EDR products."
    )

    # Syscall patterns are very strong indicators
    BYTE_PATTERN_WEIGHT = 2.0

    def analyze(self, pe_data) -> DetectionResult:
        findings = []

        # 1. Check for syscall/sysenter/int2E byte patterns in executable sections
        syscall_pattern_findings = self._check_byte_patterns(pe_data, SYSCALL_BYTE_PATTERNS)
        for f in syscall_pattern_findings:
            f.severity = Severity.CRITICAL
            f.confidence = 0.7  # These patterns can appear legitimately (e.g., ntdll.dll)
        findings.extend(syscall_pattern_findings)

        # 2. Check for syscall stub pattern: mov eax, <SSN>; ... syscall
        for section in pe_data.sections:
            if "EXECUTE" in section.characteristics_flags or "CODE" in section.characteristics_flags:
                section_data = pe_data.section_data.get(section.name, b"")
                stub_matches = list(re.finditer(SYSCALL_STUB_PATTERN_REGEX, section_data))
                if stub_matches:
                    # Extract unique SSNs (syscall numbers)
                    ssns = set()
                    for match in stub_matches:
                        data = match.group()
                        ssn = int.from_bytes(data[1:3], "little")
                        ssns.add(ssn)

                    findings.append(Finding(
                        indicator=f"Syscall Stub: {len(stub_matches)} stubs, {len(ssns)} unique SSNs",
                        description=(
                            f"Found {len(stub_matches)} syscall stub patterns (mov eax, SSN; syscall) "
                            f"in section '{section.name}' with {len(ssns)} unique syscall numbers — "
                            "strong indicator of direct syscall implementation"
                        ),
                        severity=Severity.CRITICAL,
                        evidence_type=EvidenceType.BYTE_PATTERN,
                        evidence_detail=f"SSNs found: {sorted(list(ssns))[:20]}",
                        confidence=0.95,
                    ))

        # 3. Check for Nt*/Zw* function names as STRINGS without ntdll imports
        ntdll_imported = "ntdll.dll" in pe_data.imported_dlls

        nt_functions_in_strings = []
        for api_name in DIRECT_SYSCALL_APIS:
            if any(api_name in s for s in pe_data.all_strings):
                # Check if it's also properly imported from ntdll
                is_imported = api_name in pe_data.imported_functions
                if not is_imported:
                    nt_functions_in_strings.append(api_name)
                    findings.append(Finding(
                        indicator=f"Nt/Zw String: {api_name}",
                        description=(
                            f"Native API '{api_name}' found as string but NOT imported from ntdll — "
                            "suggests manual syscall number resolution for direct kernel calls"
                        ),
                        severity=Severity.HIGH,
                        evidence_type=EvidenceType.STRING_MATCH,
                        evidence_detail=f"String present, ntdll import absent",
                        confidence=0.8,
                    ))

        # 4. Check for Hell's Gate / SysWhispers indicators
        gate_findings = self._check_strings(pe_data, HELLS_GATE_STRINGS)
        for f in gate_findings:
            f.severity = Severity.CRITICAL
            f.confidence = 0.95
            f.description = f"Syscall framework indicator — {f.indicator} — known direct syscall toolkit"
        findings.extend(gate_findings)

        # 5. Behavioral: multiple Nt* strings + syscall bytes = confirmed direct syscalls
        has_syscall_bytes = any(f.evidence_type == EvidenceType.BYTE_PATTERN for f in findings)
        has_nt_strings = len(nt_functions_in_strings) >= 2

        if has_syscall_bytes and has_nt_strings:
            findings.append(Finding(
                indicator="Behavioral: Direct syscall implementation confirmed",
                description=(
                    f"File contains syscall/sysenter instructions AND "
                    f"{len(nt_functions_in_strings)} Nt/Zw API strings without ntdll imports — "
                    "confirmed direct syscall implementation to bypass user-mode hooks"
                ),
                severity=Severity.CRITICAL,
                evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                confidence=0.95,
            ))

        # 6. Check for ntdll.dll manual mapping strings
        ntdll_mapping_strings = [
            "\\ntdll.dll",
            "ntdll.dll",
            "NtReadVirtualMemory",
            "\\KnownDlls\\",
            "\\SystemRoot\\System32\\ntdll",
        ]
        if not ntdll_imported:
            mapping_findings = self._check_strings(pe_data, ntdll_mapping_strings)
            for f in mapping_findings:
                f.severity = Severity.HIGH
                f.confidence = 0.75
                f.description = (
                    f"ntdll reference without import — {f.indicator} — "
                    "may manually map ntdll to read syscall numbers"
                )
            findings.extend(mapping_findings)

        risk_score = self._calculate_risk_score(findings)
        severity = self._determine_severity(risk_score)

        return DetectionResult(
            category=self.CATEGORY,
            description=self.DESCRIPTION,
            findings=findings,
            risk_score=risk_score,
            severity=severity,
        )
