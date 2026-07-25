"""
detectors/domain_env_check.py — Domain & Environment Check Detector

Detects environment fingerprinting techniques:
- Active Directory domain membership verification
- Username checks (sandbox default names)
- Computer name and network configuration queries
- Network adapter / MAC address inspection
- Environment variable queries
"""

from .base_detector import BaseDetector, DetectionResult, Finding, Severity, EvidenceType
from signatures import (
    DOMAIN_ENV_CHECK_APIS,
    DOMAIN_ENV_STRINGS,
    VM_MAC_PREFIXES,
)


class DomainEnvCheckDetector(BaseDetector):

    CATEGORY = "Domain / Environment Check"
    DESCRIPTION = (
        "Detects environment fingerprinting — Active Directory domain checks, "
        "username/computer name queries, and network adapter inspection used to "
        "verify the machine is a real enterprise target, not a sandbox."
    )

    def analyze(self, pe_data) -> DetectionResult:
        findings = []

        # 1. Check imports for domain/environment APIs
        findings.extend(self._check_imports(pe_data, DOMAIN_ENV_CHECK_APIS))

        # 2. Check strings for sandbox usernames, env vars, domain terms
        findings.extend(self._check_strings(pe_data, DOMAIN_ENV_STRINGS))

        # 3. Key indicator: NetGetJoinInformation = AD domain check
        if "NetGetJoinInformation" in pe_data.imported_functions:
            for f in findings:
                if "NetGetJoinInformation" in f.indicator:
                    f.severity = Severity.HIGH
                    f.confidence = 0.85
                    f.description = (
                        "NetGetJoinInformation — checks if machine is domain-joined. "
                        "Malware targeting enterprises won't execute on standalone machines (sandboxes)"
                    )

        # 4. Behavioral: username check + domain check = environment validation
        username_apis = {"GetUserNameA", "GetUserNameW", "GetUserNameExA", "GetUserNameExW"}
        computer_apis = {"GetComputerNameA", "GetComputerNameW",
                         "GetComputerNameExA", "GetComputerNameExW"}
        domain_apis = {"NetGetJoinInformation", "DsGetDcNameA", "DsGetDcNameW",
                       "NetWkstaGetInfo"}

        found_username = username_apis.intersection(set(pe_data.imported_functions))
        found_computer = computer_apis.intersection(set(pe_data.imported_functions))
        found_domain = domain_apis.intersection(set(pe_data.imported_functions))

        if found_username and found_domain:
            findings.append(Finding(
                indicator="Behavioral: Username + Domain membership check",
                description=(
                    f"File checks username ({', '.join(found_username)}) AND "
                    f"domain membership ({', '.join(found_domain)}) — "
                    "validates target environment before executing payload"
                ),
                severity=Severity.HIGH,
                evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                confidence=0.85,
            ))

        if found_computer and found_domain:
            findings.append(Finding(
                indicator="Behavioral: Computer name + Domain validation",
                description=(
                    f"File queries computer name and validates domain membership — "
                    "enterprise environment fingerprinting"
                ),
                severity=Severity.MEDIUM,
                evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                confidence=0.7,
            ))

        # 5. Network adapter inspection for VM detection
        has_adapter_api = any(
            api in pe_data.imported_functions
            for api in ["GetAdaptersInfo", "GetAdaptersAddresses"]
        )
        has_mac_strings = any(
            mac.lower().replace(":", "") in s.lower().replace(":", "").replace("-", "")
            for mac in VM_MAC_PREFIXES
            for s in pe_data.all_strings
        )

        if has_adapter_api:
            severity = Severity.HIGH if has_mac_strings else Severity.MEDIUM
            findings.append(Finding(
                indicator="Behavioral: Network adapter inspection",
                description=(
                    "File queries network adapter information — "
                    + ("combined with VM MAC address prefixes, likely checks for virtual NICs"
                       if has_mac_strings
                       else "may inspect MAC addresses to detect VM network adapters")
                ),
                severity=severity,
                evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                confidence=0.7 if not has_mac_strings else 0.85,
            ))

        # 6. Sandbox username detection strings
        sandbox_usernames = ["sandbox", "malware", "virus", "sample", "analyst"]
        sandbox_name_hits = []
        for username in sandbox_usernames:
            for s in pe_data.all_strings:
                if username.lower() == s.lower().strip():
                    sandbox_name_hits.append(username)
                    break

        if sandbox_name_hits and found_username:
            findings.append(Finding(
                indicator=f"Behavioral: Sandbox username strings ({', '.join(sandbox_name_hits)})",
                description=(
                    f"File contains known sandbox usernames ({', '.join(sandbox_name_hits)}) "
                    "combined with username query APIs — checks if running under sandbox user"
                ),
                severity=Severity.HIGH,
                evidence_type=EvidenceType.BEHAVIORAL_PATTERN,
                confidence=0.85,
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
