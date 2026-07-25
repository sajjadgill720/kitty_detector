"""
detectors/dynamic_api.py — Dynamic API Resolution Detector

Detects runtime API resolution techniques:
- GetProcAddress + LoadLibrary usage
- LdrGetProcedureAddress / LdrLoadDll (ntdll-level)
- Strings of suspicious APIs found in data but NOT in import table
- High ratio of dynamic vs. static imports
"""

from .base_detector import BaseDetector, DetectionResult, Finding, Severity, EvidenceType
from signatures import (
    DYNAMIC_API_RESOLUTION_APIS,
    DYNAMICALLY_RESOLVED_SUSPICIOUS_APIS,
)


class DynamicAPIDetector(BaseDetector):

    CATEGORY = "Dynamic API Resolution"
    DESCRIPTION = (
        "Detects runtime API resolution — GetProcAddress/LoadLibrary usage to hide "
        "true API dependencies from static analysis and heuristic scanners."
    )

    def analyze(self, pe_data) -> DetectionResult:
        findings = []

        # 1. Check imports for dynamic resolution APIs
        findings.extend(self._check_imports(pe_data, DYNAMIC_API_RESOLUTION_APIS))

        # 2. Core check: does the file use GetProcAddress / LoadLibrary?
        has_getprocaddress = "GetProcAddress" in pe_data.imported_functions
        has_loadlibrary = any(
            func.startswith("LoadLibrary") for func in pe_data.imported_functions
        )
        has_ldr_apis = any(
            func.startswith("Ldr") for func in pe_data.imported_functions
        )

        uses_dynamic_resolution = has_getprocaddress or has_ldr_apis

        # 3. Check for suspicious API names in STRINGS that are NOT in the import table
        # This is the key indicator — if an API name appears as a string but not as an import,
        # the malware is likely resolving it dynamically via GetProcAddress
        dynamically_resolved = []
        imported_set = set(pe_data.imported_functions)

        for api_name in DYNAMICALLY_RESOLVED_SUSPICIOUS_APIS:
            if api_name not in imported_set:
                # Check if the API name appears in strings
                if any(api_name in s for s in pe_data.all_strings):
                    dynamically_resolved.append(api_name)
                    findings.append(Finding(
                        indicator=f"Dynamic Resolution: {api_name}",
                        description=(
                            f"Suspicious API '{api_name}' found as string but NOT in import table — "
                            "likely resolved dynamically at runtime to evade static analysis"
                        ),
                        severity=Severity.HIGH,
                        evidence_type=EvidenceType.STRING_MATCH,
                        evidence_detail=f"String present, import absent: {api_name}",
                        confidence=0.85,
                    ))

        # 4. Behavioral: GetProcAddress + multiple hidden dangerous APIs
        if uses_dynamic_resolution and len(dynamically_resolved) >= 3:
            # Categorize the resolved APIs
            injection_apis = [a for a in dynamically_resolved
                              if a in {"VirtualAllocEx", "WriteProcessMemory",
                                       "CreateRemoteThread", "NtCreateThreadEx",
                                       "NtWriteVirtualMemory", "QueueUserAPC",
                                       "RtlCreateUserThread"}]
            network_apis = [a for a in dynamically_resolved
                            if a in {"URLDownloadToFileA", "URLDownloadToFileW",
                                     "InternetOpenA", "InternetOpenW",
                                     "WinHttpOpen", "HttpOpenRequestA"}]
            crypto_apis = [a for a in dynamically_resolved
                           if a in {"CryptEncrypt", "CryptDecrypt",
                                    "CryptAcquireContextA", "CryptGenKey"}]

            detail_parts = []
            if injection_apis:
                detail_parts.append(f"process injection ({', '.join(injection_apis)})")
            if network_apis:
                detail_parts.append(f"network ({', '.join(network_apis)})")
            if crypto_apis:
                detail_parts.append(f"cryptography ({', '.join(crypto_apis)})")

            findings.append(Finding(
                indicator=f"Behavioral: {len(dynamically_resolved)} APIs dynamically resolved",
                description=(
                    f"File dynamically resolves {len(dynamically_resolved)} suspicious APIs "
                    f"via GetProcAddress — hidden capabilities: {'; '.join(detail_parts) if detail_parts else 'various dangerous APIs'}"
                ),
                severity=Severity.CRITICAL,
                evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                confidence=0.9,
            ))

        # 5. Statistical: very low import count = suspicious
        total_imports = len(pe_data.imported_functions)
        if total_imports < 10 and uses_dynamic_resolution:
            findings.append(Finding(
                indicator=f"Statistical: Only {total_imports} static imports",
                description=(
                    f"File has only {total_imports} static imports combined with "
                    "dynamic API resolution — abnormally low import count suggests "
                    "most functionality is hidden via runtime resolution"
                ),
                severity=Severity.HIGH,
                evidence_type=EvidenceType.STATISTICAL,
                confidence=0.75,
            ))

        # 6. Check for API hashing (common obfuscation technique)
        # Look for strings suggesting hash-based API resolution
        hash_indicators = ["ROR13", "ror13", "api_hash", "hash_api",
                           "djb2", "crc32", "FNV", "fnv1a"]
        hash_findings = self._check_strings(pe_data, hash_indicators)
        for f in hash_findings:
            f.severity = Severity.HIGH
            f.confidence = 0.8
            f.description = f"API hashing indicator — {f.indicator} — suggests hash-based import resolution"
        findings.extend(hash_findings)

        risk_score = self._calculate_risk_score(findings)
        severity = self._determine_severity(risk_score)

        return DetectionResult(
            category=self.CATEGORY,
            description=self.DESCRIPTION,
            findings=findings,
            risk_score=risk_score,
            severity=severity,
        )
