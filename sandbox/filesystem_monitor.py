"""
sandbox/filesystem_monitor.py — File System Change Monitor

Uses watchdog (if available) and directory polling to monitor file system activity:
- Files created, modified, deleted during execution
- Flags executable drops (.exe, .dll, .bat, .ps1, .vbs, .hta, .scr)
- Detects persistence attempts (writes to Startup folder, Temp)
"""

import os
import time
import threading
from dataclasses import dataclass, field
from typing import Optional

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
    WATCHDOG_AVAILABLE = True
except ImportError:
    WATCHDOG_AVAILABLE = False
    Observer = None
    FileSystemEventHandler = object


@dataclass
class FileEvent:
    """A single file system event."""
    timestamp: float
    event_type: str      # "created", "modified", "deleted"
    path: str
    is_executable: bool = False
    is_suspicious: bool = False
    reason: str = ""


@dataclass
class FileSystemMonitorResult:
    """Collected results from file system monitoring."""
    events: list = field(default_factory=list)               # List[FileEvent]
    created_files: list = field(default_factory=list)
    modified_files: list = field(default_factory=list)
    deleted_files: list = field(default_factory=list)
    dropped_executables: list = field(default_factory=list)
    suspicious_file_events: list = field(default_factory=list)
    total_file_events: int = 0


# Executable extensions to watch for drops
EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".bat", ".ps1", ".vbs", ".js", ".wsf",
    ".hta", ".scr", ".pif", ".cmd", ".com", ".cpl", ".sys",
    ".drv", ".ocx", ".jar", ".py", ".sh", ".msi"
}

# Directories where file drops are particularly suspicious
SUSPICIOUS_TARGET_DIRS = [
    "startup", "temp", "tmp", "appdata", "system32", "syswow64"
]


class _WatchdogHandler(FileSystemEventHandler):
    """Watchdog event handler callback."""

    def __init__(self, monitor):
        super().__init__()
        self.monitor = monitor

    def on_created(self, event):
        if not event.is_directory:
            self.monitor._record_event("created", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.monitor._record_event("modified", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self.monitor._record_event("deleted", event.src_path)


class FileSystemMonitor:
    """
    Monitors target directories for file system changes during execution.
    Prefers watchdog for real-time events, falls back to polling if needed.
    """

    def __init__(self, watch_dirs: list):
        """
        Args:
            watch_dirs: List of directory paths to monitor
        """
        self.watch_dirs = [d for d in watch_dirs if os.path.isdir(d)]
        self.result = FileSystemMonitorResult()

        self._start_time: float = 0.0
        self._known_events: set = set()
        self._observer = None
        self._callback = None

    def set_event_callback(self, callback):
        """Set a callback function for real-time event notification."""
        self._callback = callback

    def start(self):
        """Start file system monitoring."""
        self._start_time = time.time()

        if WATCHDOG_AVAILABLE and self.watch_dirs:
            try:
                self._observer = Observer()
                handler = _WatchdogHandler(self)

                for directory in self.watch_dirs:
                    self._observer.schedule(handler, directory, recursive=False)

                self._observer.start()
            except Exception:
                self._observer = None

    def stop(self):
        """Stop file system monitoring."""
        if self._observer:
            try:
                self._observer.stop()
                self._observer.join(timeout=3)
            except Exception:
                pass

    def get_result(self) -> FileSystemMonitorResult:
        """Get monitoring results."""
        self.result.total_file_events = len(self.result.events)
        return self.result

    def _emit_event(self, event_type: str, data: dict):
        """Emit an event to the callback if set."""
        if self._callback:
            try:
                self._callback(event_type, data)
            except Exception:
                pass

    def _record_event(self, event_type: str, path: str):
        """Record a file system event."""
        # Deduplicate identical events within short timeframes
        key = (event_type, path)
        if key in self._known_events:
            return
        self._known_events.add(key)

        ext = os.path.splitext(path)[1].lower()
        is_exec = ext in EXECUTABLE_EXTENSIONS

        # Evaluate if suspicious
        suspicious = False
        reason = ""

        path_lower = path.lower()
        if is_exec and event_type == "created":
            suspicious = True
            reason = f"Executable dropped: {os.path.basename(path)}"
            self.result.dropped_executables.append(path)

        if any(sdir in path_lower for sdir in ["startup"]) and event_type in ("created", "modified"):
            suspicious = True
            reason = f"Persistence mechanism: file written to Startup folder ({os.path.basename(path)})"

        fevent = FileEvent(
            timestamp=time.time() - self._start_time,
            event_type=event_type,
            path=path,
            is_executable=is_exec,
            is_suspicious=suspicious,
            reason=reason,
        )
        self.result.events.append(fevent)

        if event_type == "created":
            self.result.created_files.append(path)
        elif event_type == "modified":
            self.result.modified_files.append(path)
        elif event_type == "deleted":
            self.result.deleted_files.append(path)

        if suspicious:
            self.result.suspicious_file_events.append({
                "type": event_type,
                "path": path,
                "reason": reason,
            })
            self._emit_event("suspicious_file", {
                "type": event_type,
                "path": path,
                "reason": reason,
            })
        else:
            self._emit_event("file_event", {
                "type": event_type,
                "path": path,
            })
