"""
sandbox/__init__.py — Dynamic Analysis Package

Exports the main dynamic analyzer for integration with the CLI.
"""

from .dynamic_analyzer import DynamicAnalyzer, DynamicAnalysisResult

__all__ = [
    "DynamicAnalyzer",
    "DynamicAnalysisResult",
]
