"""
detectors/__init__.py — Detection Module Package

Exports all detector classes for easy import.
"""

from .hardware_check import HardwareCheckDetector
from .artifact_check import ArtifactCheckDetector
from .screen_resolution import ScreenResolutionDetector
from .sleep_stalling import SleepStallingDetector
from .mouse_keyboard import MouseKeyboardDetector
from .user_prompt import UserPromptDetector
from .dynamic_api import DynamicAPIDetector
from .direct_syscall import DirectSyscallDetector
from .domain_env_check import DomainEnvCheckDetector

# All detectors in analysis order
ALL_DETECTORS = [
    HardwareCheckDetector,
    ArtifactCheckDetector,
    ScreenResolutionDetector,
    SleepStallingDetector,
    MouseKeyboardDetector,
    UserPromptDetector,
    DynamicAPIDetector,
    DirectSyscallDetector,
    DomainEnvCheckDetector,
]

__all__ = [
    "HardwareCheckDetector",
    "ArtifactCheckDetector",
    "ScreenResolutionDetector",
    "SleepStallingDetector",
    "MouseKeyboardDetector",
    "UserPromptDetector",
    "DynamicAPIDetector",
    "DirectSyscallDetector",
    "DomainEnvCheckDetector",
    "ALL_DETECTORS",
]
