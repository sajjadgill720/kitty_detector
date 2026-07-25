"""
scoring.py — Scoring Engine for Kitty Detector

Aggregates findings from all detection modules, applies weighted scoring,
and produces a final threat classification.

Classification tiers:
  - SAFE:       0 - 25   (Green)
  - SUSPICIOUS: 26 - 60  (Yellow/Orange)
  - MALICIOUS:  61 - 100 (Red)
"""

import math
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class ThreatAssessment:
    """Final threat assessment combining all detector results."""

    # Overall classification
    classification: str = "SAFE"          # SAFE / SUSPICIOUS / MALICIOUS
    threat_score: float = 0.0             # 0 to 100
    confidence: float = 0.0               # 0.0 to 1.0

    # Category breakdown
    category_scores: dict = field(default_factory=dict)   # {category: score}
    top_threats: list = field(default_factory=list)        # Top N most concerning categories
    total_findings: int = 0
    total_categories_triggered: int = 0

    # Executive summary for LLM
    executive_summary: str = ""

    # Risk factors
    highest_severity: str = "INFO"
    critical_findings: int = 0
    high_findings: int = 0


# Category weights — some evasion techniques are more indicative than others
CATEGORY_WEIGHTS = {
    "Hardware Check":              1.0,
    "Artifact Check":              1.3,   # Strong VM detection
    "Screen Resolution":           0.8,   # Weaker signal
    "Sleep / Stalling":            1.1,
    "Mouse / Keyboard Tracking":   1.0,
    "User Prompt":                 0.9,
    "Dynamic API Resolution":      1.4,   # Very suspicious
    "Direct Syscalls":             1.5,   # Most advanced evasion
    "Domain / Environment Check":  1.1,
    "Dynamic Analysis":            1.6,   # Runtime confirmed behavior carries highest weight
}

# Cross-category synergy bonuses — certain combinations are especially dangerous
SYNERGY_RULES = [
    {
        "name": "Full Evasion Suite",
        "categories": ["Hardware Check", "Artifact Check", "Screen Resolution"],
        "min_score": 15,
        "bonus": 15,
        "description": "Multiple VM/sandbox detection techniques combined",
    },
    {
        "name": "Advanced Hook Bypass",
        "categories": ["Dynamic API Resolution", "Direct Syscalls"],
        "min_score": 20,
        "bonus": 20,
        "description": "Dynamic API resolution combined with direct syscalls — advanced EDR evasion",
    },
    {
        "name": "Time-Based Evasion + Interaction Check",
        "categories": ["Sleep / Stalling", "Mouse / Keyboard Tracking"],
        "min_score": 15,
        "bonus": 10,
        "description": "Combines time delays with human interaction verification",
    },
    {
        "name": "Environment-Targeted Payload",
        "categories": ["Domain / Environment Check", "Dynamic API Resolution"],
        "min_score": 15,
        "bonus": 12,
        "description": "Validates target environment before deploying hidden capabilities",
    },
    {
        "name": "User Deception + Sandbox Detection",
        "categories": ["User Prompt", "Artifact Check"],
        "min_score": 15,
        "bonus": 10,
        "description": "Fake prompts combined with sandbox artifact checking",
    },
]


def calculate_threat_assessment(detection_results: list) -> ThreatAssessment:
    """
    Calculate the final threat assessment from all detector results.

    Args:
        detection_results: List of DetectionResult from all detectors

    Returns:
        ThreatAssessment with classification, score, and summary
    """
    assessment = ThreatAssessment()

    # Gather category scores
    weighted_scores = []
    all_findings = []
    severity_counts = {"INFO": 0, "LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}

    for result in detection_results:
        weight = CATEGORY_WEIGHTS.get(result.category, 1.0)
        weighted_score = result.risk_score * weight
        assessment.category_scores[result.category] = round(result.risk_score, 1)

        if result.risk_score > 0:
            weighted_scores.append(weighted_score)
            assessment.total_categories_triggered += 1

        for finding in result.findings:
            all_findings.append(finding)
            severity_counts[finding.severity.value] += 1

    assessment.total_findings = len(all_findings)
    assessment.critical_findings = severity_counts["CRITICAL"]
    assessment.high_findings = severity_counts["HIGH"]

    # Determine highest severity
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        if severity_counts[sev] > 0:
            assessment.highest_severity = sev
            break

    # Calculate base score: weighted average with boost for multiple categories
    if weighted_scores:
        # Use a combination of average and max to reward breadth and depth
        avg_score = sum(weighted_scores) / len(weighted_scores)
        max_score = max(weighted_scores)

        # Base: 60% weighted average + 40% max category
        base_score = (0.6 * avg_score) + (0.4 * max_score)

        # Breadth bonus: more triggered categories = more suspicious
        breadth_multiplier = 1.0 + (0.05 * (assessment.total_categories_triggered - 1))
        base_score *= breadth_multiplier

    else:
        base_score = 0.0

    # Apply synergy bonuses
    synergy_bonus = 0
    triggered_synergies = []

    for rule in SYNERGY_RULES:
        qualifying = all(
            assessment.category_scores.get(cat, 0) >= rule["min_score"]
            for cat in rule["categories"]
        )
        if qualifying:
            synergy_bonus += rule["bonus"]
            triggered_synergies.append(rule["name"])

    # Final score (capped at 100)
    final_score = min(base_score + synergy_bonus, 100.0)
    assessment.threat_score = round(final_score, 1)

    # Classification
    if final_score >= 61:
        assessment.classification = "MALICIOUS"
    elif final_score >= 26:
        assessment.classification = "SUSPICIOUS"
    else:
        assessment.classification = "SAFE"

    # Confidence based on evidence quality
    if assessment.total_findings == 0:
        assessment.confidence = 0.9  # High confidence it's safe
    else:
        # Higher confidence with more findings and higher severities
        evidence_quality = (
            severity_counts["CRITICAL"] * 0.3 +
            severity_counts["HIGH"] * 0.2 +
            severity_counts["MEDIUM"] * 0.1 +
            severity_counts["LOW"] * 0.05 +
            severity_counts["INFO"] * 0.02
        )
        assessment.confidence = round(min(0.5 + evidence_quality, 0.99), 2)

    # Top threats (sorted by score)
    sorted_categories = sorted(
        assessment.category_scores.items(),
        key=lambda x: x[1],
        reverse=True,
    )
    assessment.top_threats = [
        {"category": cat, "score": score}
        for cat, score in sorted_categories
        if score > 0
    ][:5]

    # Generate executive summary
    assessment.executive_summary = _generate_executive_summary(
        assessment, detection_results, triggered_synergies
    )

    return assessment


def _generate_executive_summary(assessment: ThreatAssessment,
                                 detection_results: list,
                                 triggered_synergies: list) -> str:
    """Generate a human-readable executive summary."""

    if assessment.classification == "SAFE":
        summary = (
            f"This PE file appears SAFE with a threat score of {assessment.threat_score}/100. "
            f"Analysis of 9 evasion categories found {assessment.total_findings} indicator(s) "
            f"across {assessment.total_categories_triggered} categories. "
        )
        if assessment.total_findings == 0:
            summary += "No anti-sandbox, anti-analysis, or evasion techniques were detected."
        else:
            summary += (
                "Minor indicators were found but are consistent with legitimate software behavior."
            )

    elif assessment.classification == "SUSPICIOUS":
        top_cats = [t["category"] for t in assessment.top_threats[:3]]
        summary = (
            f"This PE file is SUSPICIOUS with a threat score of {assessment.threat_score}/100. "
            f"Analysis found {assessment.total_findings} indicator(s) across "
            f"{assessment.total_categories_triggered} evasion categories. "
            f"Primary concerns: {', '.join(top_cats)}. "
            f"The file exhibits behaviors that could indicate anti-sandbox techniques, "
            f"but some indicators may also appear in legitimate software. "
            f"Further manual analysis or dynamic execution in a controlled environment is recommended."
        )

    else:  # MALICIOUS
        top_cats = [t["category"] for t in assessment.top_threats[:3]]
        summary = (
            f"This PE file is classified as MALICIOUS with a threat score of "
            f"{assessment.threat_score}/100 (confidence: {assessment.confidence}). "
            f"Analysis found {assessment.total_findings} indicator(s) across "
            f"{assessment.total_categories_triggered} evasion categories, including "
            f"{assessment.critical_findings} CRITICAL and {assessment.high_findings} HIGH severity findings. "
            f"Primary threat categories: {', '.join(top_cats)}. "
        )
        if triggered_synergies:
            summary += f"Synergy patterns detected: {', '.join(triggered_synergies)}. "
        summary += (
            "The combination and density of anti-analysis techniques strongly suggests "
            "this file is designed to evade sandbox detection and behavioral monitoring."
        )

    return summary
