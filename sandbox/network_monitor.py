"""
sandbox/network_monitor.py — Network Connection Monitor

Monitors network activity of the target process:
- Polls process connections at regular intervals
- Records new outbound connections
- Flags connections to suspicious ports
- Tracks connection state changes
"""

import time
import threading
import psutil
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class NetworkEvent:
    """A single network connection event."""
    timestamp: float
    local_addr: str = ""
    local_port: int = 0
    remote_addr: str = ""
    remote_port: int = 0
    status: str = ""
    direction: str = ""       # "outbound" or "listening"
    suspicious: bool = False
    reason: str = ""


@dataclass
class NetworkMonitorResult:
    """Collected results from network monitoring."""
    events: list = field(default_factory=list)             # List[NetworkEvent]
    unique_remote_ips: set = field(default_factory=set)
    unique_remote_ports: set = field(default_factory=set)
    listening_ports: set = field(default_factory=set)
    suspicious_connections: list = field(default_factory=list)
    total_connections: int = 0
    has_outbound: bool = False


# Ports commonly used by malware
SUSPICIOUS_PORTS = {
    4444: "Metasploit default handler port",
    5555: "Common reverse shell port",
    8080: "Alternative HTTP — common C2 port",
    8443: "Alternative HTTPS — common C2 port",
    1234: "Generic test/backdoor port",
    1337: "Common hacker port",
    31337: "Back Orifice / elite port",
    6666: "IRC — used for botnet C2",
    6667: "IRC — used for botnet C2",
    6697: "IRC over TLS — botnet C2",
    9001: "Tor default port",
    9050: "Tor SOCKS proxy",
    9150: "Tor Browser SOCKS",
    3389: "RDP — lateral movement",
    5900: "VNC — remote access",
    5985: "WinRM HTTP — lateral movement",
    5986: "WinRM HTTPS — lateral movement",
    445: "SMB — lateral movement / worm",
    135: "RPC — lateral movement",
    1080: "SOCKS proxy",
    8888: "Common proxy/C2 port",
    12345: "NetBus trojan / common backdoor",
}

# Known suspicious IP ranges (examples — simplified)
SUSPICIOUS_IP_PREFIXES = [
    "10.10.10.",     # Common CTF/lab ranges
    "192.168.56.",   # VirtualBox host-only
    "0.0.0.0",      # Listening on all interfaces
]


class NetworkMonitor:
    """
    Monitors network connections of a target process.
    Polls psutil at regular intervals to capture connection events.
    """

    def __init__(self, pid: int, poll_interval: float = 1.0):
        """
        Args:
            pid: PID of the target process to monitor
            poll_interval: How often to poll (seconds)
        """
        self.pid = pid
        self.poll_interval = poll_interval
        self.result = NetworkMonitorResult()

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._known_connections: set = set()
        self._start_time: float = 0.0
        self._callback = None

    def set_event_callback(self, callback):
        """Set a callback function for real-time event notification."""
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

    def get_result(self) -> NetworkMonitorResult:
        """Get the monitoring results."""
        self.result.total_connections = len(self.result.events)
        return self.result

    def _emit_event(self, event_type: str, data: dict):
        """Emit an event to the callback if set."""
        if self._callback:
            try:
                self._callback(event_type, data)
            except Exception:
                pass

    def _monitor_loop(self):
        """Main monitoring loop."""
        while not self._stop_event.is_set():
            try:
                proc = psutil.Process(self.pid)
                if not proc.is_running():
                    break

                connections = proc.connections(kind='all')

                for conn in connections:
                    # Create a unique key for this connection
                    remote = (
                        (conn.raddr.ip if conn.raddr else ""),
                        (conn.raddr.port if conn.raddr else 0),
                    )
                    local_port = conn.laddr.port if conn.laddr else 0
                    conn_key = (local_port, remote[0], remote[1], conn.status)

                    if conn_key not in self._known_connections:
                        self._known_connections.add(conn_key)
                        self._record_connection(conn)

            except psutil.NoSuchProcess:
                break
            except (psutil.AccessDenied, OSError):
                pass

            self._stop_event.wait(self.poll_interval)

    def _record_connection(self, conn):
        """Record a new connection event."""
        remote_addr = conn.raddr.ip if conn.raddr else ""
        remote_port = conn.raddr.port if conn.raddr else 0
        local_addr = conn.laddr.ip if conn.laddr else ""
        local_port = conn.laddr.port if conn.laddr else 0

        # Determine direction
        if conn.status == "LISTEN":
            direction = "listening"
        elif remote_addr:
            direction = "outbound"
            self.result.has_outbound = True
        else:
            direction = "unknown"

        # Check if suspicious
        suspicious = False
        reason = ""

        if remote_port in SUSPICIOUS_PORTS:
            suspicious = True
            reason = f"Port {remote_port}: {SUSPICIOUS_PORTS[remote_port]}"

        if any(remote_addr.startswith(prefix) for prefix in SUSPICIOUS_IP_PREFIXES):
            suspicious = True
            reason = f"Suspicious IP range: {remote_addr}"

        event = NetworkEvent(
            timestamp=time.time() - self._start_time,
            local_addr=local_addr,
            local_port=local_port,
            remote_addr=remote_addr,
            remote_port=remote_port,
            status=conn.status,
            direction=direction,
            suspicious=suspicious,
            reason=reason,
        )
        self.result.events.append(event)

        if remote_addr:
            self.result.unique_remote_ips.add(remote_addr)
        if remote_port:
            self.result.unique_remote_ports.add(remote_port)
        if conn.status == "LISTEN":
            self.result.listening_ports.add(local_port)

        if suspicious:
            self.result.suspicious_connections.append({
                "remote": f"{remote_addr}:{remote_port}",
                "status": conn.status,
                "reason": reason,
            })
            self._emit_event("suspicious_network", {
                "remote": f"{remote_addr}:{remote_port}",
                "reason": reason,
            })
        elif direction == "outbound":
            self._emit_event("network_connection", {
                "remote": f"{remote_addr}:{remote_port}",
                "status": conn.status,
            })
        elif direction == "listening":
            self._emit_event("network_listen", {
                "port": local_port,
            })
