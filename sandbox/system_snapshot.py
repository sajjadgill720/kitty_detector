"""
sandbox/system_snapshot.py — System State Snapshot Utility

Takes before/after snapshots of the system state:
- Running processes
- Open network connections
- Files in watched directories
Used for diffing to detect changes caused by the executed file.
"""

import os
import hashlib
import psutil
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class ProcessInfo:
    """Snapshot of a single process."""
    pid: int
    name: str
    exe: str = ""
    cmdline: str = ""
    username: str = ""
    create_time: float = 0.0


@dataclass
class ConnectionInfo:
    """Snapshot of a single network connection."""
    fd: int = -1
    family: str = ""
    type: str = ""
    local_addr: str = ""
    local_port: int = 0
    remote_addr: str = ""
    remote_port: int = 0
    status: str = ""
    pid: int = 0


@dataclass
class FileInfo:
    """Snapshot of a file."""
    path: str
    size: int = 0
    modified_time: float = 0.0


@dataclass
class SystemSnapshot:
    """Complete system state snapshot."""
    timestamp: float = 0.0
    processes: dict = field(default_factory=dict)         # {pid: ProcessInfo}
    connections: list = field(default_factory=list)        # List[ConnectionInfo]
    watched_files: dict = field(default_factory=dict)      # {path: FileInfo}
    listening_ports: set = field(default_factory=set)      # Set of local ports


def get_watched_directories() -> list:
    """Get the list of directories to watch for file changes."""
    dirs = []

    # User temp directory
    temp = os.environ.get("TEMP", os.environ.get("TMP", ""))
    if temp and os.path.isdir(temp):
        dirs.append(temp)

    # AppData directories
    appdata = os.environ.get("APPDATA", "")
    if appdata and os.path.isdir(appdata):
        dirs.append(appdata)

    local_appdata = os.environ.get("LOCALAPPDATA", "")
    if local_appdata and os.path.isdir(local_appdata):
        dirs.append(local_appdata)

    # User profile (Desktop, Documents)
    userprofile = os.environ.get("USERPROFILE", "")
    if userprofile:
        for subdir in ["Desktop", "Documents", "Downloads"]:
            path = os.path.join(userprofile, subdir)
            if os.path.isdir(path):
                dirs.append(path)

        # Startup folder (persistence mechanism)
        startup = os.path.join(
            appdata,
            "Microsoft", "Windows", "Start Menu", "Programs", "Startup"
        )
        if os.path.isdir(startup):
            dirs.append(startup)

    return dirs


def take_snapshot() -> SystemSnapshot:
    """
    Take a snapshot of the current system state.
    Captures running processes, network connections, and file listings.
    """
    import time
    snapshot = SystemSnapshot()
    snapshot.timestamp = time.time()

    # === Capture running processes ===
    for proc in psutil.process_iter(['pid', 'name']):
        try:
            info = proc.info
            pinfo = ProcessInfo(
                pid=info['pid'],
                name=info.get('name', '') or '',
            )
            # Try to get extra info (may fail for system processes)
            try:
                pinfo.exe = proc.exe() or ''
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                pass
            try:
                cmdline = proc.cmdline()
                pinfo.cmdline = ' '.join(cmdline) if cmdline else ''
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                pass
            try:
                pinfo.create_time = proc.create_time()
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                pass

            snapshot.processes[pinfo.pid] = pinfo
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    # === Capture network connections ===
    try:
        for conn in psutil.net_connections(kind='all'):
            conn_info = ConnectionInfo(
                fd=conn.fd if conn.fd else -1,
                family=str(conn.family.name) if hasattr(conn.family, 'name') else str(conn.family),
                type=str(conn.type.name) if hasattr(conn.type, 'name') else str(conn.type),
                local_addr=conn.laddr.ip if conn.laddr else "",
                local_port=conn.laddr.port if conn.laddr else 0,
                remote_addr=conn.raddr.ip if conn.raddr else "",
                remote_port=conn.raddr.port if conn.raddr else 0,
                status=conn.status if conn.status else "",
                pid=conn.pid if conn.pid else 0,
            )
            snapshot.connections.append(conn_info)

            # Track listening ports
            if conn.status == "LISTEN" and conn.laddr:
                snapshot.listening_ports.add(conn.laddr.port)

    except (psutil.AccessDenied, OSError):
        pass

    # === Capture watched directory file listings ===
    for watch_dir in get_watched_directories():
        try:
            # Only scan top-level files (not recursive — too slow)
            for entry in os.scandir(watch_dir):
                if entry.is_file():
                    try:
                        stat = entry.stat()
                        snapshot.watched_files[entry.path] = FileInfo(
                            path=entry.path,
                            size=stat.st_size,
                            modified_time=stat.st_mtime,
                        )
                    except (OSError, PermissionError):
                        pass
        except (OSError, PermissionError):
            continue

    return snapshot


def diff_snapshots(before: SystemSnapshot, after: SystemSnapshot) -> dict:
    """
    Compare two system snapshots and return the differences.

    Returns:
        Dict with keys: new_processes, terminated_processes,
        new_connections, new_files, modified_files, deleted_files,
        new_listening_ports
    """
    diff = {
        "new_processes": [],
        "terminated_processes": [],
        "new_connections": [],
        "new_files": [],
        "modified_files": [],
        "deleted_files": [],
        "new_listening_ports": [],
    }

    # Process diffs
    before_pids = set(before.processes.keys())
    after_pids = set(after.processes.keys())

    for pid in after_pids - before_pids:
        proc = after.processes[pid]
        diff["new_processes"].append({
            "pid": proc.pid,
            "name": proc.name,
            "exe": proc.exe,
            "cmdline": proc.cmdline,
        })

    for pid in before_pids - after_pids:
        proc = before.processes[pid]
        diff["terminated_processes"].append({
            "pid": proc.pid,
            "name": proc.name,
        })

    # Connection diffs (compare by remote endpoint)
    before_remotes = set()
    for c in before.connections:
        if c.remote_addr:
            before_remotes.add((c.remote_addr, c.remote_port))

    for c in after.connections:
        if c.remote_addr:
            key = (c.remote_addr, c.remote_port)
            if key not in before_remotes:
                diff["new_connections"].append({
                    "remote_addr": c.remote_addr,
                    "remote_port": c.remote_port,
                    "local_port": c.local_port,
                    "status": c.status,
                    "pid": c.pid,
                })

    # File diffs
    before_files = set(before.watched_files.keys())
    after_files = set(after.watched_files.keys())

    for path in after_files - before_files:
        finfo = after.watched_files[path]
        diff["new_files"].append({
            "path": finfo.path,
            "size": finfo.size,
        })

    for path in before_files - after_files:
        diff["deleted_files"].append({
            "path": path,
        })

    for path in before_files & after_files:
        bf = before.watched_files[path]
        af = after.watched_files[path]
        if bf.modified_time != af.modified_time or bf.size != af.size:
            diff["modified_files"].append({
                "path": af.path,
                "old_size": bf.size,
                "new_size": af.size,
            })

    # Listening port diffs
    new_ports = after.listening_ports - before.listening_ports
    for port in new_ports:
        diff["new_listening_ports"].append(port)

    return diff
