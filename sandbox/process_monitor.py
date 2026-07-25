"""
sandbox/process_monitor.py — Process Monitor

Monitors the target process and its children using psutil:
- CPU and memory usage over time
- Child process spawning
- DLL/memory map tracking
- Thread count changes
- Process exit detection
"""

import time
import threading
import psutil
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class ChildProcessEvent:
    """Record of a child process being spawned."""
    timestamp: float
    pid: int
    name: str
    exe: str = ""
    cmdline: str = ""


@dataclass
class DLLLoadEvent:
    """Record of a new DLL being loaded."""
    timestamp: float
    path: str
    rss: int = 0  # Memory usage


@dataclass
class ResourceSample:
    """Point-in-time resource usage sample."""
    timestamp: float
    cpu_percent: float = 0.0
    memory_rss: int = 0       # Resident set size in bytes
    memory_vms: int = 0       # Virtual memory size in bytes
    thread_count: int = 0
    handle_count: int = 0


@dataclass
class ProcessMonitorResult:
    """Collected results from process monitoring."""
    # Process info
    target_pid: int = 0
    target_name: str = ""
    target_exe: str = ""
    exit_code: Optional[int] = None
    ran_duration: float = 0.0

    # Events
    child_processes: list = field(default_factory=list)    # List[ChildProcessEvent]
    dll_loads: list = field(default_factory=list)          # List[DLLLoadEvent]
    resource_samples: list = field(default_factory=list)   # List[ResourceSample]

    # Summary stats
    peak_memory_rss: int = 0
    peak_cpu_percent: float = 0.0
    max_thread_count: int = 0
    total_children_spawned: int = 0

    # Suspicious indicators
    suspicious_children: list = field(default_factory=list)  # Child names that are suspicious
    suspicious_dlls: list = field(default_factory=list)       # DLLs loaded that seem unusual


# Processes that are suspicious when spawned as children
SUSPICIOUS_CHILD_PROCESSES = {
    "cmd.exe": "Command prompt — may execute shell commands",
    "powershell.exe": "PowerShell — common for living-off-the-land attacks",
    "pwsh.exe": "PowerShell Core — alternative PowerShell",
    "wscript.exe": "Windows Script Host — runs VBS/JS scripts",
    "cscript.exe": "Console Script Host — runs VBS/JS scripts",
    "mshta.exe": "Microsoft HTML Application Host — runs HTA files",
    "regsvr32.exe": "Register Server — can execute DLLs/scriptlets",
    "rundll32.exe": "Run DLL — executes exported DLL functions",
    "certutil.exe": "Certificate utility — often abused for downloading",
    "bitsadmin.exe": "BITS transfer — can download files",
    "msiexec.exe": "MSI installer — can install/execute packages",
    "schtasks.exe": "Task scheduler — creates persistence",
    "at.exe": "AT scheduler — legacy task scheduling",
    "reg.exe": "Registry editor — modifies registry",
    "net.exe": "Network utility — user/share enumeration",
    "net1.exe": "Network utility (actual binary)",
    "sc.exe": "Service control — creates/modifies services",
    "wmic.exe": "WMI command line — system info/execution",
    "vssadmin.exe": "Volume shadow copy — ransomware deletes shadows",
    "bcdedit.exe": "Boot config — ransomware disables recovery",
    "attrib.exe": "File attributes — hides files",
    "icacls.exe": "Permission changes — modifies ACLs",
    "whoami.exe": "User info — reconnaissance",
    "systeminfo.exe": "System info — reconnaissance",
    "tasklist.exe": "Process listing — reconnaissance",
    "ipconfig.exe": "Network config — reconnaissance",
    "netstat.exe": "Network stats — reconnaissance",
    "curl.exe": "HTTP client — can download payloads",
    "wget.exe": "HTTP client — can download payloads",
}


class ProcessMonitor:
    """
    Monitors a target process and its children using psutil.
    Runs in a background thread, polling at regular intervals.
    """

    def __init__(self, pid: int, poll_interval: float = 0.5):
        """
        Args:
            pid: PID of the target process to monitor
            poll_interval: How often to poll (seconds)
        """
        self.pid = pid
        self.poll_interval = poll_interval
        self.result = ProcessMonitorResult(target_pid=pid)

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._known_children: set = set()
        self._known_dlls: set = set()
        self._start_time: float = 0.0
        self._callback = None  # Optional callback for events

    def set_event_callback(self, callback):
        """Set a callback function that receives (event_type, event_data) tuples."""
        self._callback = callback

    def start(self):
        """Start monitoring in a background thread."""
        self._start_time = time.time()
        self._thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self._thread.start()

    def stop(self):
        """Stop the monitoring thread."""
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=5)

    def get_result(self) -> ProcessMonitorResult:
        """Get the monitoring results."""
        self.result.ran_duration = time.time() - self._start_time if self._start_time else 0
        self.result.total_children_spawned = len(self.result.child_processes)
        return self.result

    def _emit_event(self, event_type: str, data: dict):
        """Emit an event to the callback if set."""
        if self._callback:
            try:
                self._callback(event_type, data)
            except Exception:
                pass

    def _monitor_loop(self):
        """Main monitoring loop — polls process state at regular intervals."""
        try:
            proc = psutil.Process(self.pid)
            self.result.target_name = proc.name()
            try:
                self.result.target_exe = proc.exe()
            except (psutil.AccessDenied, OSError):
                self.result.target_exe = ""
        except psutil.NoSuchProcess:
            return

        while not self._stop_event.is_set():
            try:
                if not proc.is_running():
                    try:
                        self.result.exit_code = proc.wait(timeout=0)
                    except Exception:
                        pass
                    break

                # Sample resource usage
                self._sample_resources(proc)

                # Check for new child processes
                self._check_children(proc)

                # Check for new DLL loads
                self._check_dlls(proc)

            except psutil.NoSuchProcess:
                break
            except psutil.AccessDenied:
                pass
            except Exception:
                pass

            self._stop_event.wait(self.poll_interval)

    def _sample_resources(self, proc: psutil.Process):
        """Take a resource usage sample."""
        try:
            cpu = proc.cpu_percent(interval=0)
            mem = proc.memory_info()
            thread_count = proc.num_threads()

            sample = ResourceSample(
                timestamp=time.time() - self._start_time,
                cpu_percent=cpu,
                memory_rss=mem.rss,
                memory_vms=mem.vms,
                thread_count=thread_count,
            )

            try:
                sample.handle_count = proc.num_handles()
            except (AttributeError, psutil.AccessDenied):
                pass

            self.result.resource_samples.append(sample)

            # Update peaks
            if mem.rss > self.result.peak_memory_rss:
                self.result.peak_memory_rss = mem.rss
            if cpu > self.result.peak_cpu_percent:
                self.result.peak_cpu_percent = cpu
            if thread_count > self.result.max_thread_count:
                self.result.max_thread_count = thread_count

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    def _check_children(self, proc: psutil.Process):
        """Check for new child processes."""
        try:
            children = proc.children(recursive=True)
            for child in children:
                if child.pid not in self._known_children:
                    self._known_children.add(child.pid)

                    try:
                        child_name = child.name()
                        child_exe = ""
                        child_cmdline = ""
                        try:
                            child_exe = child.exe()
                        except (psutil.AccessDenied, OSError):
                            pass
                        try:
                            cl = child.cmdline()
                            child_cmdline = ' '.join(cl) if cl else ''
                        except (psutil.AccessDenied, OSError):
                            pass

                        event = ChildProcessEvent(
                            timestamp=time.time() - self._start_time,
                            pid=child.pid,
                            name=child_name,
                            exe=child_exe,
                            cmdline=child_cmdline,
                        )
                        self.result.child_processes.append(event)

                        # Check if suspicious
                        name_lower = child_name.lower()
                        if name_lower in SUSPICIOUS_CHILD_PROCESSES:
                            desc = SUSPICIOUS_CHILD_PROCESSES[name_lower]
                            self.result.suspicious_children.append({
                                "name": child_name,
                                "pid": child.pid,
                                "cmdline": child_cmdline,
                                "reason": desc,
                            })
                            self._emit_event("suspicious_child", {
                                "name": child_name,
                                "pid": child.pid,
                                "reason": desc,
                            })
                        else:
                            self._emit_event("child_process", {
                                "name": child_name,
                                "pid": child.pid,
                            })

                    except psutil.NoSuchProcess:
                        continue
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    def _check_dlls(self, proc: psutil.Process):
        """Check for newly loaded DLLs/memory mapped files."""
        try:
            maps = proc.memory_maps(grouped=False)
            for mmap in maps:
                path = mmap.path
                if path and path not in self._known_dlls:
                    self._known_dlls.add(path)

                    # Only report DLLs (not all memory mappings)
                    if path.lower().endswith(('.dll', '.ocx', '.drv', '.sys')):
                        event = DLLLoadEvent(
                            timestamp=time.time() - self._start_time,
                            path=path,
                            rss=mmap.rss,
                        )
                        self.result.dll_loads.append(event)
                        self._emit_event("dll_load", {"path": path})

        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            pass
