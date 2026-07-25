"""
signatures.py — Central Signature Database for Kitty Detector

Contains all detection signatures organized by category:
- API names (imports to look for)
- String patterns (file paths, registry keys, driver names)
- Byte patterns (syscall opcodes)
- Known VM/sandbox product indicators
"""

# =============================================================================
# 1. HARDWARE CHECK SIGNATURES
# =============================================================================

HARDWARE_CHECK_APIS = {
    # RAM checks
    "GlobalMemoryStatusEx": "Queries total/available RAM — used to detect low-memory sandbox VMs",
    "GlobalMemoryStatus": "Legacy RAM query — used to detect low-memory sandbox VMs",
    "GetPhysicallyInstalledSystemMemory": "Queries physically installed RAM — sandbox VMs typically have < 4GB",

    # CPU checks
    "GetSystemInfo": "Retrieves CPU core count and processor architecture — sandboxes often have 1-2 cores",
    "GetNativeSystemInfo": "Retrieves native system info — used to check CPU core count",
    "IsProcessorFeaturePresent": "Checks for specific CPU features — may detect VM hypervisor",
    "__cpuid": "CPUID intrinsic — can reveal hypervisor presence via leaf 0x1 and 0x40000000",

    # Disk checks
    "GetDiskFreeSpaceExA": "Queries disk capacity — sandbox VMs often have small drives (< 60GB)",
    "GetDiskFreeSpaceExW": "Queries disk capacity (Unicode) — sandbox VMs often have small drives",
    "GetDiskFreeSpaceA": "Queries disk space — sandbox detection via small drive size",
    "GetDiskFreeSpaceW": "Queries disk space (Unicode) — sandbox detection via small drive size",
    "DeviceIoControl": "Direct disk I/O control — can query raw disk geometry to detect VM disks",
}

HARDWARE_CHECK_STRINGS = [
    # CPUID-related strings
    "cpuid",
    "hypervisor",
    "KVMKVMKVM",
    "Microsoft Hv",
    "prl hyperv",        # Parallels
    "VBoxVBoxVBox",
    "VMwareVMware",
    "XenVMMXenVMM",

    # WMI queries for hardware
    "Win32_ComputerSystem",
    "Win32_Processor",
    "Win32_PhysicalMemory",
    "Win32_DiskDrive",
    "Win32_BIOS",
    "NumberOfCores",
    "TotalPhysicalMemory",
    "SELECT * FROM",
    "root\\cimv2",
]

# =============================================================================
# 2. ARTIFACT CHECK SIGNATURES (VM/Sandbox files, registry, drivers)
# =============================================================================

ARTIFACT_CHECK_APIS = {
    "RegOpenKeyExA": "Opens registry key — may check for VM-related registry entries",
    "RegOpenKeyExW": "Opens registry key (Unicode) — may check for VM-related registry entries",
    "RegQueryValueExA": "Queries registry value — may read VM/sandbox indicators",
    "RegQueryValueExW": "Queries registry value (Unicode) — may read VM/sandbox indicators",
    "FindFirstFileA": "Searches for files — may look for VM-related files/drivers",
    "FindFirstFileW": "Searches for files (Unicode) — may look for VM-related files/drivers",
    "GetFileAttributesA": "Checks file existence — may probe for VM artifacts",
    "GetFileAttributesW": "Checks file existence (Unicode) — may probe for VM artifacts",
    "CreateToolhelp32Snapshot": "Enumerates processes — may look for sandbox monitoring processes",
    "Process32First": "Iterates processes — sandbox detection via process enumeration",
    "Process32Next": "Iterates processes — sandbox detection via process enumeration",
    "EnumServicesStatusExA": "Enumerates services — may check for VM guest services",
    "EnumServicesStatusExW": "Enumerates services (Unicode) — may check for VM guest services",
}

# VM-specific file artifacts
VM_FILE_ARTIFACTS = [
    # VMware
    "vmware",
    "vmtoolsd.exe",
    "vmwaretray.exe",
    "vmwareuser.exe",
    "vmhgfs.sys",
    "vmmouse.sys",
    "vmci.sys",
    "vmusbmouse.sys",
    "vmx_svga.sys",
    "vmxnet.sys",
    "VMToolsHook.dll",
    "vmGuestLib.dll",
    "vm3dgl.dll",
    "vmhgfs",

    # VirtualBox
    "vbox",
    "virtualbox",
    "VBoxMouse.sys",
    "VBoxGuest.sys",
    "VBoxSF.sys",
    "VBoxVideo.sys",
    "VBoxDisp.dll",
    "VBoxHook.dll",
    "VBoxMRXNP.dll",
    "VBoxOGL.dll",
    "VBoxTray.exe",
    "VBoxService.exe",
    "VBoxControl.exe",

    # QEMU
    "qemu",
    "qemu-ga.exe",
    "BOCHS",

    # Hyper-V
    "vmbus.sys",
    "vmbkmcl.sys",
    "vmswitch.sys",

    # Parallels
    "prl_tools",
    "prl_cc.exe",
    "prl_tools.exe",
    "prleth.sys",
    "prlfs.sys",
    "prlmouse.sys",
    "prlvideo.sys",

    # Sandbox products
    "SbieDll.dll",           # Sandboxie
    "SbieDll",
    "SbieCtrl.exe",
    "snxhk.dll",             # Avast sandbox
    "cmdvrt32.dll",          # Comodo sandbox
    "cmdvrt64.dll",
    "cuckoomon.dll",         # Cuckoo Sandbox
    "cuckoo",
    "agent.py",              # Cuckoo agent
    "analyzer.py",
    "dbghelp.dll",           # Debugging tools
    "wireshark",
    "Wireshark.exe",
    "procmon.exe",
    "procmon64.exe",
    "Procmon.exe",
    "ollydbg.exe",
    "x64dbg.exe",
    "x32dbg.exe",
    "idaq.exe",              # IDA Pro
    "idaq64.exe",
    "Fiddler.exe",
]

# VM-related registry keys
VM_REGISTRY_KEYS = [
    "SOFTWARE\\VMware, Inc.\\VMware Tools",
    "SOFTWARE\\Oracle\\VirtualBox Guest Additions",
    "HARDWARE\\DEVICEMAP\\Scsi\\Scsi Port 0\\Scsi Bus 0\\Target Id 0\\Logical Unit Id 0",
    "HARDWARE\\Description\\System",
    "SYSTEM\\ControlSet001\\Services\\VBoxGuest",
    "SYSTEM\\ControlSet001\\Services\\VBoxMouse",
    "SYSTEM\\ControlSet001\\Services\\VBoxSF",
    "SYSTEM\\ControlSet001\\Services\\VBoxVideo",
    "SYSTEM\\ControlSet001\\Services\\vmci",
    "SYSTEM\\ControlSet001\\Services\\vmhgfs",
    "SYSTEM\\ControlSet001\\Services\\vmmouse",
    "SYSTEM\\ControlSet001\\Services\\VMTools",
    "SYSTEM\\CurrentControlSet\\Enum\\PCI",
    "SOFTWARE\\Microsoft\\Virtual Machine\\Guest\\Parameters",
    "HARDWARE\\ACPI\\DSDT\\VBOX__",
    "HARDWARE\\ACPI\\FADT\\VBOX__",
    "HARDWARE\\ACPI\\RSDT\\VBOX__",
    "SystemBiosVersion",
    "VideoBiosVersion",
    "SystemManufacturer",
    "SystemProductName",
]

# MAC address prefixes associated with VMs
VM_MAC_PREFIXES = [
    "00:05:69",   # VMware
    "00:0C:29",   # VMware
    "00:1C:14",   # VMware
    "00:50:56",   # VMware
    "08:00:27",   # VirtualBox
    "00:16:3E",   # Xen
    "00:1C:42",   # Parallels
    "00:15:5D",   # Hyper-V
]

# =============================================================================
# 3. SCREEN RESOLUTION SIGNATURES
# =============================================================================

SCREEN_RESOLUTION_APIS = {
    "GetSystemMetrics": "Retrieves screen dimensions — sandboxes often use 800x600 or 1024x768",
    "EnumDisplaySettingsA": "Enumerates display modes — checks for artificial resolutions",
    "EnumDisplaySettingsW": "Enumerates display modes (Unicode) — checks for artificial resolutions",
    "EnumDisplayMonitors": "Enumerates monitors — sandboxes typically have 1 monitor",
    "GetMonitorInfoA": "Gets monitor info — checks for single/low-res monitor setup",
    "GetMonitorInfoW": "Gets monitor info (Unicode) — checks for single/low-res monitor setup",
    "GetDesktopWindow": "Gets desktop window handle — used with GetWindowRect for resolution check",
    "GetWindowRect": "Gets window dimensions — used to check desktop resolution",
    "GetDeviceCaps": "Queries display capabilities — checks color depth and resolution",
}

SCREEN_RESOLUTION_STRINGS = [
    "SM_CXSCREEN",
    "SM_CYSCREEN",
    "SM_CMONITORS",
    "800x600",
    "1024x768",
    "DEVMODE",
    "HORZRES",
    "VERTRES",
    "GetSystemMetrics",
]

# =============================================================================
# 4. SLEEP / STALLING SIGNATURES
# =============================================================================

SLEEP_STALLING_APIS = {
    "Sleep": "Pauses execution — extended sleeps (>10s) used to outlast sandbox timeouts",
    "SleepEx": "Alertable sleep — may be used for extended delays",
    "NtDelayExecution": "Native API sleep — used to bypass hooked Sleep()",
    "WaitForSingleObject": "Waits on object — can be abused with INFINITE timeout for stalling",
    "WaitForSingleObjectEx": "Extended wait — can be used for stalling with alertable waits",
    "WaitForMultipleObjects": "Multi-object wait — can stall execution across multiple handles",
    "WaitForMultipleObjectsEx": "Extended multi-wait — stalling technique",
    "SetTimer": "Sets a timer — delayed execution to evade sandbox time limits",
    "SetWaitableTimer": "Sets waitable timer — precise delayed execution for evasion",
    "CreateTimerQueueTimer": "Queue timer — delayed/periodic execution",
    "timeGetTime": "Gets system time — used in stalling loops to measure elapsed time",
    "GetTickCount": "Gets tick count — timing checks to detect sandbox fast-forwarding",
    "GetTickCount64": "Gets 64-bit tick count — timing checks",
    "QueryPerformanceCounter": "High-res timing — detects sandbox time acceleration",
    "QueryPerformanceFrequency": "Timer frequency — used with QPC for timing checks",
    "GetLocalTime": "Gets local time — timing-based evasion",
    "GetSystemTime": "Gets system time — timing-based evasion",
    "NtQuerySystemTime": "Native time query — timing-based evasion",
}

SLEEP_STALLING_STRINGS = [
    "ping",
    "ping -n",
    "ping 127.0.0.1",
    "ping localhost",
    "ping 1.1.1.1",
    "timeout /t",
    "choice /d",
    "w]n32_OperatingSystem",     # Obfuscated WMI
    "powershell",
    "Start-Sleep",
    "sleep",
]

# =============================================================================
# 5. MOUSE / KEYBOARD TRACKING SIGNATURES
# =============================================================================

MOUSE_KEYBOARD_APIS = {
    "GetCursorPos": "Gets cursor position — tracks mouse to detect automated/static cursor",
    "SetCursorPos": "Sets cursor position — may test if cursor can be moved (sandbox detection)",
    "GetAsyncKeyState": "Checks key state — waits for keypress to confirm human presence",
    "GetKeyState": "Gets key state — checks for keyboard activity",
    "GetLastInputInfo": "Gets last input time — detects lack of user interaction in sandbox",
    "SetWindowsHookExA": "Installs hook — may hook mouse/keyboard to track activity",
    "SetWindowsHookExW": "Installs hook (Unicode) — may hook mouse/keyboard to track activity",
    "mouse_event": "Simulates mouse event — tests if mouse simulation is blocked (sandbox)",
    "SendInput": "Sends input events — tests input simulation capability",
    "GetForegroundWindow": "Gets active window — checks if any window is in focus (human activity)",
    "RegisterRawInputDevices": "Registers raw input — low-level input monitoring",
    "GetRawInputData": "Gets raw input data — low-level mouse/keyboard tracking",
    "BlockInput": "Blocks user input — prevents interference during malicious activity",
}

MOUSE_KEYBOARD_STRINGS = [
    "WH_MOUSE_LL",
    "WH_KEYBOARD_LL",
    "WH_MOUSE",
    "WH_KEYBOARD",
    "MOUSEINPUT",
    "KEYBDINPUT",
    "cursor",
    "POINT",
    "LASTINPUTINFO",
]

# =============================================================================
# 6. USER PROMPT SIGNATURES
# =============================================================================

USER_PROMPT_APIS = {
    "MessageBoxA": "Shows message box — fake error prompts stall automated sandboxes",
    "MessageBoxW": "Shows message box (Unicode) — fake error prompts stall automated sandboxes",
    "MessageBoxExA": "Extended message box — fake prompts for sandbox evasion",
    "MessageBoxExW": "Extended message box (Unicode) — fake prompts for sandbox evasion",
    "DialogBoxParamA": "Creates dialog box — custom dialog to require user interaction",
    "DialogBoxParamW": "Creates dialog box (Unicode) — custom dialog to require user interaction",
    "DialogBoxIndirectParamA": "Creates indirect dialog — custom dialog for sandbox evasion",
    "DialogBoxIndirectParamW": "Creates indirect dialog (Unicode) — custom dialog for sandbox evasion",
    "CreateWindowExA": "Creates window — may create fake UI requiring interaction",
    "CreateWindowExW": "Creates window (Unicode) — may create fake UI requiring interaction",
    "ShellExecuteA": "Executes/opens file — may open decoy document",
    "ShellExecuteW": "Executes/opens file (Unicode) — may open decoy document",
    "ShellExecuteExA": "Extended shell execute — may open decoy document",
    "ShellExecuteExW": "Extended shell execute (Unicode) — may open decoy document",
}

USER_PROMPT_STRINGS = [
    "corrupted",
    "file is corrupted",
    "Click OK",
    "press OK",
    "error occurred",
    "An error has occurred",
    "incompatible",
    "not compatible",
    "This file is damaged",
    "file damaged",
    "Cannot open",
    "failed to initialize",
    "runtime error",
    "missing component",
    "install .NET",
    "requires administrator",
    "MB_OK",
    "MB_ICONERROR",
    "MB_ICONWARNING",
    "IDOK",
    "IDCANCEL",
    "Click to continue",
    "Press any key",
]

# =============================================================================
# 7. DYNAMIC API RESOLUTION SIGNATURES
# =============================================================================

DYNAMIC_API_RESOLUTION_APIS = {
    "GetProcAddress": "Resolves API at runtime — hides imports from static analysis",
    "LoadLibraryA": "Loads DLL at runtime — dynamic library loading to hide dependencies",
    "LoadLibraryW": "Loads DLL at runtime (Unicode) — dynamic library loading",
    "LoadLibraryExA": "Extended DLL loading — dynamic dependency resolution",
    "LoadLibraryExW": "Extended DLL loading (Unicode) — dynamic dependency resolution",
    "GetModuleHandleA": "Gets loaded module handle — used with GetProcAddress for dynamic API resolution",
    "GetModuleHandleW": "Gets loaded module handle (Unicode) — dynamic API resolution",
    "GetModuleHandleExA": "Extended module handle — dynamic API resolution",
    "GetModuleHandleExW": "Extended module handle (Unicode) — dynamic API resolution",
    "LdrGetProcedureAddress": "Ntdll API resolution — lower-level dynamic import resolution",
    "LdrLoadDll": "Ntdll DLL loading — lower-level dynamic library loading",
    "LdrGetDllHandle": "Gets DLL handle via ntdll — stealthy module resolution",
}

# Suspicious APIs that malware typically resolves dynamically
DYNAMICALLY_RESOLVED_SUSPICIOUS_APIS = [
    # Process injection
    "VirtualAllocEx",
    "VirtualProtectEx",
    "WriteProcessMemory",
    "NtWriteVirtualMemory",
    "CreateRemoteThread",
    "NtCreateThreadEx",
    "RtlCreateUserThread",
    "QueueUserAPC",

    # Code execution
    "WinExec",
    "CreateProcessA",
    "CreateProcessW",
    "ShellExecuteA",
    "ShellExecuteW",

    # Privilege escalation
    "AdjustTokenPrivileges",
    "OpenProcessToken",

    # Network
    "URLDownloadToFileA",
    "URLDownloadToFileW",
    "InternetOpenA",
    "InternetOpenW",
    "HttpOpenRequestA",
    "HttpSendRequestA",
    "WinHttpOpen",

    # Crypto (ransomware)
    "CryptEncrypt",
    "CryptDecrypt",
    "CryptAcquireContextA",
    "CryptGenKey",
    "CryptImportKey",

    # Evasion
    "NtUnmapViewOfSection",
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "NtSetInformationThread",
]

# =============================================================================
# 8. DIRECT SYSCALL SIGNATURES
# =============================================================================

DIRECT_SYSCALL_APIS = {
    # If these Nt/Zw functions appear as STRINGS but NOT as imports from ntdll,
    # it suggests the malware is resolving syscall numbers manually.
    "NtAllocateVirtualMemory": "Native memory allocation — direct syscall bypasses user-mode hooks",
    "NtWriteVirtualMemory": "Native memory write — direct syscall for process injection",
    "NtCreateThreadEx": "Native thread creation — direct syscall for remote thread injection",
    "NtProtectVirtualMemory": "Native memory protection — changes page permissions via syscall",
    "NtCreateSection": "Native section creation — used in process hollowing",
    "NtMapViewOfSection": "Maps section view — used in process hollowing via syscall",
    "NtUnmapViewOfSection": "Unmaps section — used in process hollowing",
    "NtQueueApcThread": "Queues APC — APC injection via direct syscall",
    "NtOpenProcess": "Opens process handle — direct syscall bypasses hook detection",
    "NtClose": "Closes handle — direct syscall",
    "NtQueryInformationProcess": "Queries process info — anti-debug via direct syscall",
    "NtSetInformationThread": "Sets thread info — hides thread from debugger",
    "NtCreateFile": "Creates/opens file — direct syscall file operations",
    "NtReadFile": "Reads file — direct syscall bypasses file monitoring",
    "NtWriteFile": "Writes file — direct syscall bypasses file monitoring",
    "NtDeviceIoControlFile": "Device I/O control — direct syscall",
    "ZwAllocateVirtualMemory": "Kernel-mode memory allocation alias",
    "ZwWriteVirtualMemory": "Kernel-mode memory write alias",
    "ZwCreateThreadEx": "Kernel-mode thread creation alias",
    "ZwProtectVirtualMemory": "Kernel-mode memory protection alias",
    "ZwMapViewOfSection": "Kernel-mode section mapping alias",
}

# Byte patterns for syscall instructions
SYSCALL_BYTE_PATTERNS = {
    "syscall": b"\x0F\x05",         # syscall instruction (x64)
    "sysenter": b"\x0F\x34",        # sysenter instruction (x86)
    "int 2Eh": b"\xCD\x2E",         # int 0x2E — legacy Windows syscall
}

# Typical syscall stub pattern: mov eax, <SSN>; syscall
# Pattern: B8 XX XX 00 00 0F 05 (mov eax, imm32; syscall)
SYSCALL_STUB_PATTERN_REGEX = rb"\xB8[\x00-\xFF]{2}\x00\x00.{0,20}\x0F\x05"

# Hell's Gate / Halo's Gate patterns — reading syscall numbers from ntdll
HELLS_GATE_STRINGS = [
    "Hell's Gate",
    "Halo's Gate",
    "Tartarus Gate",
    "SysWhispers",
    "GetSyscallNumber",
    "syscall_number",
    "ssn",
]

# =============================================================================
# 9. DOMAIN / ENVIRONMENT CHECK SIGNATURES
# =============================================================================

DOMAIN_ENV_CHECK_APIS = {
    "NetGetJoinInformation": "Checks domain membership — verifies machine is in AD domain (not sandbox)",
    "DsGetDcNameA": "Finds domain controller — confirms Active Directory environment",
    "DsGetDcNameW": "Finds domain controller (Unicode) — confirms AD environment",
    "LookupAccountSidA": "Looks up account SID — environment fingerprinting",
    "LookupAccountSidW": "Looks up account SID (Unicode) — environment fingerprinting",
    "GetComputerNameExA": "Gets extended computer name — checks domain/DNS name",
    "GetComputerNameExW": "Gets extended computer name (Unicode) — checks domain name",
    "GetComputerNameA": "Gets computer name — environment fingerprinting",
    "GetComputerNameW": "Gets computer name (Unicode) — environment fingerprinting",
    "GetUserNameA": "Gets username — checks for sandbox default users (e.g., 'sandbox', 'malware')",
    "GetUserNameW": "Gets username (Unicode) — checks for sandbox default users",
    "GetUserNameExA": "Gets extended username — checks domain\\user format",
    "GetUserNameExW": "Gets extended username (Unicode) — checks domain\\user format",
    "NetWkstaGetInfo": "Gets workstation info — checks domain membership and OS version",
    "NetUserEnum": "Enumerates users — checks for realistic user accounts",
    "GetAdaptersInfo": "Gets network adapter info — checks MAC addresses for VM prefixes",
    "GetAdaptersAddresses": "Gets adapter addresses — checks MAC and network config",
    "gethostbyname": "Resolves hostname — checks network connectivity and DNS",
    "GetEnvironmentVariableA": "Reads env variable — checks for sandbox-specific variables",
    "GetEnvironmentVariableW": "Reads env variable (Unicode) — checks for sandbox-specific variables",
}

DOMAIN_ENV_STRINGS = [
    # Sandbox default usernames
    "sandbox",
    "malware",
    "virus",
    "sample",
    "test",
    "admin",
    "user",
    "analyst",
    "CurrentUser",
    "John",
    "Peter",
    "DESKTOP-",

    # Environment checks
    "COMPUTERNAME",
    "USERNAME",
    "USERDOMAIN",
    "LOGONSERVER",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_IDENTIFIER",
    "TEMP",
    "SystemRoot",

    # Domain-related
    "WORKGROUP",
    "DOMAIN",
    "NetSetupDomainName",
    "NetSetupWorkgroupName",
    "DnsDomainName",
    "DomainController",

    # AV product names (process/service checks)
    "avast",
    "avg",
    "kaspersky",
    "norton",
    "mcafee",
    "bitdefender",
    "malwarebytes",
    "eset",
    "sophos",
    "trend micro",
    "windows defender",
    "MsMpEng.exe",
]

# =============================================================================
# COMBINED: All suspicious API categories
# =============================================================================

ALL_SUSPICIOUS_API_CATEGORIES = {
    "Hardware Check": HARDWARE_CHECK_APIS,
    "Artifact Check": ARTIFACT_CHECK_APIS,
    "Screen Resolution": SCREEN_RESOLUTION_APIS,
    "Sleep / Stalling": SLEEP_STALLING_APIS,
    "Mouse / Keyboard Tracking": MOUSE_KEYBOARD_APIS,
    "User Prompt": USER_PROMPT_APIS,
    "Dynamic API Resolution": DYNAMIC_API_RESOLUTION_APIS,
    "Direct Syscall": DIRECT_SYSCALL_APIS,
    "Domain / Environment Check": DOMAIN_ENV_CHECK_APIS,
}
