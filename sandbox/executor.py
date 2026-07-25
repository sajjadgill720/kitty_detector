"""
sandbox/executor.py — Subprocess Execution & Lifecycle Manager

Launches the target PE file in a managed subprocess:
- Enforces execution timeouts with automatic process tree termination
- Coordinates process, network, and file system monitors
- Captures stdout / stderr output
- Guarantees clean cleanup even if target attempts to persist or spawn child processes
"""

import os
import sys
import time
import subprocess
import psutil
from dataclasses import dataclass, field
from typing import Optional

from .process_monitor import ProcessMonitor
from .network_monitor import NetworkMonitor
from .filesystem_monitor import FileSystemMonitor
from .system_snapshot import get_watched_directories, take_snapshot, diff_snapshots


@dataclass
class ExecutionResult:
    """Complete results from managing process execution."""
    filepath: str = ""
    pid: Optional[int] = None
    started_successfully: bool = False
    exit_code: Optional[int] = None
    timed_out: bool = False
    duration: float = 0.0

    stdout: str = ""
    stderr: str = ""

    # Monitor results
    process_result: Optional[object] = None
    network_result: Optional[object] = None
    filesystem_result: Optional[object] = None
    snapshot_diff: Optional[dict] = None
    error_message: str = ""


class ProcessExecutor:
    """
    Manages controlled execution of target binaries.
    Coordinates monitoring threads and handles forced process termination.
    """

    def __init__(self, filepath: str, timeout: int = 30):
        """
        Args:
            filepath: Path to PE file to execute
            timeout: Maximum execution time in seconds before auto-killing
        """
        self.filepath = os.path.abspath(filepath)
        self.timeout = timeout
        self.result = ExecutionResult(filepath=self.filepath)

        self._proc: Optional[subprocess.Popen] = None
        self._event_callback = None

    def set_event_callback(self, callback):
        """Set callback function for real-time monitoring events."""
        self._event_callback = callback

    def execute(self) -> ExecutionResult:
        """
        Execute the target file and monitor its behavior until completion or timeout.
        Returns ExecutionResult with full metrics.
        """
        start_time = time.time()

        # Step 1: Initial system snapshot
        before_snapshot = take_snapshot()

        # Step 2: Initialize monitors
        watch_dirs = get_watched_directories()
        fs_monitor = FileSystemMonitor(watch_dirs)
        if self._event_callback:
            fs_monitor.set_event_callback(self._event_callback)
        fs_monitor.start()

        # Step 3: Launch process (support non-exe files via cmd /c start or shell)
        try:
            creationflags = 0
            if sys.platform == "win32":
                creationflags = subprocess.CREATE_NEW_PROCESS_GROUP

            ext = os.path.splitext(self.filepath)[1].lower()
            if ext not in [".exe", ".bat", ".cmd", ".com"]:
                # Non-executable file (PDF, doc, ps1, etc.) -> launch with system shell handler
                cmd = ["cmd.exe", "/c", "start", "", self.filepath]
            else:
                cmd = [self.filepath]

            self._proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=os.path.dirname(self.filepath) or None,
                creationflags=creationflags,
            )
            self.result.pid = self._proc.pid
            self.result.started_successfully = True
        except Exception as e:
            self.result.started_successfully = False
            self.result.error_message = f"Failed to launch process: {e}"
            fs_monitor.stop()
            return self.result

        # Step 4: Start process and network monitors with PID
        proc_monitor = ProcessMonitor(self.result.pid)
        net_monitor = NetworkMonitor(self.result.pid)

        if self._event_callback:
            proc_monitor.set_event_callback(self._event_callback)
            net_monitor.set_event_callback(self._event_callback)

        proc_monitor.start()
        net_monitor.start()

        # Step 5: Wait for process completion or timeout
        try:
            stdout_bytes, stderr_bytes = self._proc.communicate(timeout=self.timeout)
            self.result.stdout = stdout_bytes.decode("utf-8", errors="ignore")
            self.result.stderr = stderr_bytes.decode("utf-8", errors="ignore")
            self.result.exit_code = self._proc.returncode
            self.result.timed_out = False
        except subprocess.TimeoutExpired:
            self.result.timed_out = True
            self._kill_process_tree(self.result.pid)
            try:
                stdout_bytes, stderr_bytes = self._proc.communicate(timeout=2)
                self.result.stdout = stdout_bytes.decode("utf-8", errors="ignore")
                self.result.stderr = stderr_bytes.decode("utf-8", errors="ignore")
            except Exception:
                pass

        self.result.duration = round(time.time() - start_time, 2)

        # Step 6: Stop monitors
        proc_monitor.stop()
        net_monitor.stop()
        fs_monitor.stop()

        self.result.process_result = proc_monitor.get_result()
        self.result.network_result = net_monitor.get_result()
        self.result.filesystem_result = fs_monitor.get_result()

        # Step 7: Take final snapshot and diff
        after_snapshot = take_snapshot()
        self.result.snapshot_diff = diff_snapshots(before_snapshot, after_snapshot)

        return self.result

    def _kill_process_tree(self, pid: int):
        """Recursively terminate process tree to prevent orphan processes."""
        if not pid:
            return
        try:
            parent = psutil.Process(pid)
            children = parent.children(recursive=True)
            for child in children:
                try:
                    child.kill()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            parent.kill()
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            pass
