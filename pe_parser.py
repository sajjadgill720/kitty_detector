"""
pe_parser.py — PE File Parser Wrapper for Kitty Detector

Wraps the pefile library to extract:
- Import table (DLLs and function names)
- Export table
- Strings (ASCII + Unicode, minimum 4 chars)
- Section headers and raw section data
- PE header metadata (timestamps, entry point, subsystem)
- File hashes (MD5, SHA1, SHA256)
"""

import hashlib
import os
import re
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

try:
    import pefile
except ImportError:
    print("[!] ERROR: 'pefile' library is required. Install with: pip install pefile")
    raise


@dataclass
class ImportEntry:
    """Represents a single imported function."""
    dll_name: str
    function_name: str
    ordinal: Optional[int] = None


@dataclass
class ExportEntry:
    """Represents a single exported function."""
    function_name: str
    ordinal: int
    address: int


@dataclass
class SectionInfo:
    """Represents a PE section."""
    name: str
    virtual_address: int
    virtual_size: int
    raw_size: int
    entropy: float
    characteristics: int
    characteristics_flags: list = field(default_factory=list)


@dataclass
class PEData:
    """Container for all parsed PE file data."""

    # File metadata
    filename: str = ""
    filepath: str = ""
    file_size: int = 0
    md5: str = ""
    sha1: str = ""
    sha256: str = ""

    # PE header info
    is_valid_pe: bool = False
    pe_type: str = ""             # PE32 or PE32+
    machine_type: str = ""
    compile_timestamp: str = ""
    entry_point: int = 0
    subsystem: str = ""
    image_base: int = 0
    is_dll: bool = False
    is_exe: bool = False

    # Imports / Exports
    imports: list = field(default_factory=list)           # List[ImportEntry]
    imported_dlls: list = field(default_factory=list)     # List[str]
    imported_functions: list = field(default_factory=list) # List[str] — flat list of function names
    exports: list = field(default_factory=list)            # List[ExportEntry]

    # Sections
    sections: list = field(default_factory=list)           # List[SectionInfo]

    # Strings
    ascii_strings: list = field(default_factory=list)      # List[str]
    unicode_strings: list = field(default_factory=list)    # List[str]
    all_strings: list = field(default_factory=list)        # Combined

    # Raw data
    raw_bytes: bytes = b""
    section_data: dict = field(default_factory=dict)       # {section_name: bytes}

    # PE object reference
    pe_obj: object = None

    # Parse errors
    parse_warnings: list = field(default_factory=list)


def compute_hashes(filepath: str) -> tuple:
    """Compute MD5, SHA1, and SHA256 hashes of a file."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()

    with open(filepath, "rb") as f:
        while True:
            chunk = f.read(8192)
            if not chunk:
                break
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)

    return md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest()


def extract_strings(data: bytes, min_length: int = 4) -> tuple:
    """
    Extract ASCII and Unicode strings from raw binary data.
    Returns (ascii_strings, unicode_strings).
    """
    # ASCII strings: sequences of printable ASCII chars
    ascii_pattern = rb"[\x20-\x7E]{%d,}" % min_length
    ascii_strings = [s.decode("ascii", errors="ignore")
                     for s in re.findall(ascii_pattern, data)]

    # Unicode (UTF-16LE) strings: printable chars with \x00 interleaving
    unicode_pattern = rb"(?:[\x20-\x7E]\x00){%d,}" % min_length
    unicode_matches = re.findall(unicode_pattern, data)
    unicode_strings = [s.decode("utf-16le", errors="ignore")
                       for s in unicode_matches]

    return ascii_strings, unicode_strings


def get_machine_type(machine: int) -> str:
    """Convert PE machine type constant to human-readable string."""
    machine_types = {
        0x0: "Unknown",
        0x14C: "x86 (i386)",
        0x8664: "x64 (AMD64)",
        0x1C0: "ARM",
        0xAA64: "ARM64",
        0x200: "Intel Itanium",
    }
    return machine_types.get(machine, f"Unknown (0x{machine:X})")


def get_subsystem(subsystem: int) -> str:
    """Convert PE subsystem constant to human-readable string."""
    subsystems = {
        0: "Unknown",
        1: "Native",
        2: "Windows GUI",
        3: "Windows Console (CUI)",
        5: "OS/2 Console",
        7: "POSIX Console",
        9: "Windows CE",
        10: "EFI Application",
        11: "EFI Boot Service Driver",
        12: "EFI Runtime Driver",
        13: "EFI ROM",
        14: "Xbox",
        16: "Windows Boot Application",
    }
    return subsystems.get(subsystem, f"Unknown ({subsystem})")


def parse_pe(filepath: str) -> PEData:
    """
    Parse a PE file and extract all relevant data for analysis.
    Returns a PEData object containing all extracted information.
    """
    pe_data = PEData()
    pe_data.filepath = os.path.abspath(filepath)
    pe_data.filename = os.path.basename(filepath)
    pe_data.file_size = os.path.getsize(filepath)

    # Compute file hashes
    pe_data.md5, pe_data.sha1, pe_data.sha256 = compute_hashes(filepath)

    # Read raw bytes
    with open(filepath, "rb") as f:
        pe_data.raw_bytes = f.read()

    # Parse PE structure
    try:
        pe = pefile.PE(filepath, fast_load=False)
        pe_data.pe_obj = pe
        pe_data.is_valid_pe = True
    except pefile.PEFormatError as e:
        pe_data.is_valid_pe = False
        pe_data.parse_warnings.append(f"PE parse error: {e}")
        return pe_data
    except Exception as e:
        pe_data.is_valid_pe = False
        pe_data.parse_warnings.append(f"Unexpected parse error: {e}")
        return pe_data

    # PE type (32-bit or 64-bit)
    if pe.OPTIONAL_HEADER.Magic == 0x10B:
        pe_data.pe_type = "PE32"
    elif pe.OPTIONAL_HEADER.Magic == 0x20B:
        pe_data.pe_type = "PE32+ (64-bit)"
    else:
        pe_data.pe_type = f"Unknown (0x{pe.OPTIONAL_HEADER.Magic:X})"

    # Machine type
    pe_data.machine_type = get_machine_type(pe.FILE_HEADER.Machine)

    # Compile timestamp
    try:
        timestamp = pe.FILE_HEADER.TimeDateStamp
        dt = datetime.fromtimestamp(timestamp, tz=timezone.utc)
        pe_data.compile_timestamp = dt.isoformat()
    except (ValueError, OSError, OverflowError):
        pe_data.compile_timestamp = f"Invalid (raw: {pe.FILE_HEADER.TimeDateStamp})"

    # Entry point and image base
    pe_data.entry_point = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    pe_data.image_base = pe.OPTIONAL_HEADER.ImageBase
    pe_data.subsystem = get_subsystem(pe.OPTIONAL_HEADER.Subsystem)

    # DLL vs EXE
    pe_data.is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
    pe_data.is_exe = not pe_data.is_dll

    # === IMPORTS ===
    try:
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode("utf-8", errors="ignore") if entry.dll else "Unknown"
                pe_data.imported_dlls.append(dll_name.lower())

                for imp in entry.imports:
                    func_name = imp.name.decode("utf-8", errors="ignore") if imp.name else None
                    import_entry = ImportEntry(
                        dll_name=dll_name,
                        function_name=func_name or f"Ordinal_{imp.ordinal}",
                        ordinal=imp.ordinal,
                    )
                    pe_data.imports.append(import_entry)

                    if func_name:
                        pe_data.imported_functions.append(func_name)
    except Exception as e:
        pe_data.parse_warnings.append(f"Import parse warning: {e}")

    # === EXPORTS ===
    try:
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                func_name = exp.name.decode("utf-8", errors="ignore") if exp.name else f"Ordinal_{exp.ordinal}"
                export_entry = ExportEntry(
                    function_name=func_name,
                    ordinal=exp.ordinal or 0,
                    address=exp.address or 0,
                )
                pe_data.exports.append(export_entry)
    except Exception as e:
        pe_data.parse_warnings.append(f"Export parse warning: {e}")

    # === SECTIONS ===
    try:
        for section in pe.sections:
            section_name = section.Name.decode("utf-8", errors="ignore").rstrip("\x00")
            entropy = section.get_entropy()

            # Parse section characteristics flags
            char_flags = []
            chars = section.Characteristics
            if chars & 0x00000020:
                char_flags.append("CODE")
            if chars & 0x00000040:
                char_flags.append("INITIALIZED_DATA")
            if chars & 0x00000080:
                char_flags.append("UNINITIALIZED_DATA")
            if chars & 0x20000000:
                char_flags.append("EXECUTE")
            if chars & 0x40000000:
                char_flags.append("READ")
            if chars & 0x80000000:
                char_flags.append("WRITE")

            sec_info = SectionInfo(
                name=section_name,
                virtual_address=section.VirtualAddress,
                virtual_size=section.Misc_VirtualSize,
                raw_size=section.SizeOfRawData,
                entropy=round(entropy, 4),
                characteristics=chars,
                characteristics_flags=char_flags,
            )
            pe_data.sections.append(sec_info)

            # Store raw section data
            pe_data.section_data[section_name] = section.get_data()

    except Exception as e:
        pe_data.parse_warnings.append(f"Section parse warning: {e}")

    # === STRINGS ===
    pe_data.ascii_strings, pe_data.unicode_strings = extract_strings(pe_data.raw_bytes)
    pe_data.all_strings = list(set(pe_data.ascii_strings + pe_data.unicode_strings))

    return pe_data
