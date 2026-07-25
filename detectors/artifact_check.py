"""
detectors/artifact_check.py — VM/Sandbox Artifact Check Detector

Detects attempts to find virtualization artifacts:
- VM-specific files and drivers (VBoxMouse.sys, vmtoolsd.exe, etc.)
- VM-related registry keys
- Sandbox product files (cuckoomon.dll, SbieDll.dll)
- Process enumeration for analysis tools
- MAC address checks for VM vendor prefixes
"""

from .base_detector import BaseDetector, DetectionResult, Finding, Severity, EvidenceType
from signatures import (
    ARTIFACT_CHECK_APIS,
    VM_FILE_ARTIFACTS,
    VM_REGISTRY_KEYS,
    VM_MAC_PREFIXES,
)


class ArtifactCheckDetector(BaseDetector):

    CATEGORY = "Artifact Check"
    DESCRIPTION = (
        "Detects if the file searches for virtualization artifacts — "
        "VM-specific files, drivers, registry keys, and sandbox products "
        "like VMware, VirtualBox, QEMU, Cuckoo, Sandboxie."
    )

    def analyze(self, pe_data) -> DetectionResult:
        findings = []

        # 1. Check imports for file/registry/process enumeration APIs
        findings.extend(self._check_imports(pe_data, ARTIFACT_CHECK_APIS))

        # 2. Check strings for VM file artifacts
        vm_file_findings = self._check_strings(pe_data, VM_FILE_ARTIFACTS)
        for f in vm_file_findings:
            f.severity = Severity.HIGH
            f.confidence = 0.8
            f.description = f"VM/Sandbox artifact string detected — {f.indicator}"
        findings.extend(vm_file_findings)

        # 3. Check strings for VM registry keys
        vm_reg_findings = self._check_strings(pe_data, VM_REGISTRY_KEYS)
        for f in vm_reg_findings:
            f.severity = Severity.HIGH
            f.confidence = 0.85
            f.description = f"VM-related registry key path found — {f.indicator}"
        findings.extend(vm_reg_findings)

        # 4. Check for MAC address prefixes
        mac_findings = self._check_strings(pe_data, VM_MAC_PREFIXES)
        for f in mac_findings:
            f.severity = Severity.MEDIUM
            f.confidence = 0.7
            f.description = f"VM vendor MAC address prefix found — {f.indicator}"
        findings.extend(mac_findings)

        # 5. Behavioral: combination of registry + file checks = very suspicious
        has_reg_api = any("RegOpenKey" in f.indicator or "RegQueryValue" in f.indicator
                         for f in findings if f.evidence_type == EvidenceType.IMPORT_TABLE)
        has_vm_strings = any(f.severity == Severity.HIGH
                            for f in findings if f.evidence_type == EvidenceType.STRING_MATCH)

        if has_reg_api and has_vm_strings:
            findings.append(Finding(
                indicator="Behavioral: Registry API + VM artifact strings",
                description=(
                    "File imports registry APIs AND contains VM/sandbox artifact strings — "
                    "strong indicator of active virtualization environment detection"
                ),
                severity=Severity.CRITICAL,
                evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                confidence=0.9,
            ))

        # 6. Check for process enumeration combined with analysis tool strings
        has_process_enum = any("Process32" in f.indicator or "CreateToolhelp32Snapshot" in f.indicator
                              for f in findings)
        analysis_tools = ["wireshark", "procmon", "ollydbg", "x64dbg", "x32dbg", "idaq", "Fiddler"]
        has_tool_strings = any(
            tool.lower() in s.lower()
            for tool in analysis_tools
            for s in pe_data.all_strings
        )

        if has_process_enum and has_tool_strings:
            findings.append(Finding(
                indicator="Behavioral: Process enumeration + analysis tool names",
                description=(
                    "File enumerates processes AND contains names of analysis tools — "
                    "likely checking if being analyzed"
                ),
                severity=Severity.CRITICAL,
                evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                confidence=0.9,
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
