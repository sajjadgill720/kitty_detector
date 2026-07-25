"""
pdf_parser.py — Generic File & Document Parser for Kitty Detector

Parses non-PE files (PDF, Scripts, Office docs, generic binaries) into unified data structure:
- Extracts strings, hashes, file entropy, and metadata
- Performs structural analysis on PDF files for malicious indicators (/JS, /OpenAction, /EmbeddedFile, etc.)
- Supports generic script files (.ps1, .vbs, .bat, .js)
"""

import os
import re
import hashlib
import math
from dataclasses import dataclass, field
from typing import Optional, List, Tuple


@dataclass
class PDFObjectFinding:
    name: str
    count: int
    description: str
    risk_level: str


@dataclass
class GenericFileData:
    filename: str = ""
    filepath: str = ""
    file_size: int = 0
    file_type: str = "UNKNOWN"       # PDF, SCRIPT, BINARY, DOCUMENT
    extension: str = ""
    md5: str = ""
    sha1: str = ""
    sha256: str = ""

    entropy: float = 0.0
    is_valid_pe: bool = False       # Flag indicating non-PE file

    # Extracted Strings
    ascii_strings: List[str] = field(default_factory=list)
    unicode_strings: List[str] = field(default_factory=list)
    all_strings: List[str] = field(default_factory=list)

    # PDF specific structural elements
    pdf_indicators: List[PDFObjectFinding] = field(default_factory=list)
    pdf_javascript_snippets: List[str] = field(default_factory=list)

    # Simulated imports/functions for generic detector compatibility
    imported_functions: List[str] = field(default_factory=list)
    imported_dlls: List[str] = field(default_factory=list)
    sections: List[object] = field(default_factory=list)
    parse_warnings: List[str] = field(default_factory=list)
    raw_bytes: bytes = b""


# Suspicious PDF elements and their descriptions
SUSPICIOUS_PDF_KEYWORDS = {
    r"/JS\b": ("JavaScript Code", "PDF contains embedded JavaScript which can trigger exploits", "HIGH"),
    r"/JavaScript\b": ("JavaScript Block", "PDF contains JavaScript execution block", "HIGH"),
    r"/OpenAction\b": ("Automatic Open Action", "PDF executes an action automatically when opened", "CRITICAL"),
    r"/AA\b": ("Additional Action", "PDF contains triggered automatic actions (mouse over, focus)", "HIGH"),
    r"/EmbeddedFile\b": ("Embedded File Attachment", "PDF contains an embedded file payload", "HIGH"),
    r"/Launch\b": ("Launch Executable Action", "PDF attempts to launch an external application/command", "CRITICAL"),
    r"/URI\b": ("Hyperlink URI", "PDF contains outbound web URL links", "MEDIUM"),
    r"/SubmitForm\b": ("Form Submission", "PDF sends form data over network", "HIGH"),
    r"/RichMedia\b": ("Flash / Rich Media Component", "PDF embeds Flash or multimedia objects", "HIGH"),
    r"/XFA\b": ("XML Forms Architecture", "PDF uses dynamic XFA forms (frequently exploited)", "HIGH"),
    r"/ObjStm\b": ("Object Stream", "Compressed object stream used to hide PDF structure", "MEDIUM"),
}


def calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of binary data."""
    if not data:
        return 0.0
    entropy = 0
    for x in range(256):
        p_x = float(data.count(bytes([x]))) / len(data)
        if p_x > 0:
            entropy += - p_x * math.log2(p_x)
    return round(entropy, 4)


def extract_strings(data: bytes, min_length: int = 4) -> Tuple[List[str], List[str]]:
    """Extract ASCII and Unicode strings."""
    ascii_pattern = rb"[\x20-\x7E]{%d,}" % min_length
    ascii_strings = [s.decode("ascii", errors="ignore") for s in re.findall(ascii_pattern, data)]

    unicode_pattern = rb"(?:[\x20-\x7E]\x00){%d,}" % min_length
    unicode_strings = [s.decode("utf-16le", errors="ignore") for s in re.findall(unicode_pattern, data)]

    return ascii_strings, unicode_strings


def compute_hashes(filepath: str) -> Tuple[str, str, str]:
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


def parse_generic_file(filepath: str) -> GenericFileData:
    """
    Parses any non-PE file (PDF, script, office document, binary)
    and extracts metadata and security indicators.
    """
    gdata = GenericFileData()
    gdata.filepath = os.path.abspath(filepath)
    gdata.filename = os.path.basename(filepath)
    gdata.file_size = os.path.getsize(filepath)

    ext = os.path.splitext(filepath)[1].lower()
    gdata.extension = ext

    # Determine file type
    if ext == ".pdf":
        gdata.file_type = "PDF"
    elif ext in [".ps1", ".vbs", ".bat", ".cmd", ".js", ".py", ".sh"]:
        gdata.file_type = "SCRIPT"
    elif ext in [".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx"]:
        gdata.file_type = "DOCUMENT"
    else:
        gdata.file_type = "BINARY"

    # Compute Hashes
    gdata.md5, gdata.sha1, gdata.sha256 = compute_hashes(filepath)

    # Read Raw Bytes
    with open(filepath, "rb") as f:
        gdata.raw_bytes = f.read()

    gdata.entropy = calculate_entropy(gdata.raw_bytes)
    gdata.ascii_strings, gdata.unicode_strings = extract_strings(gdata.raw_bytes)
    gdata.all_strings = list(set(gdata.ascii_strings + gdata.unicode_strings))

    # PDF Specific Parsing
    if gdata.file_type == "PDF" or gdata.raw_bytes.startswith(b"%PDF"):
        gdata.file_type = "PDF"
        _parse_pdf_structure(gdata)

    return gdata


def _parse_pdf_structure(gdata: GenericFileData):
    """Performs static structural inspection on PDF contents."""
    content = gdata.raw_bytes

    for pattern, (title, desc, risk) in SUSPICIOUS_PDF_KEYWORDS.items():
        matches = len(re.findall(pattern.encode("utf-8"), content, re.IGNORECASE))
        if matches > 0:
            finding = PDFObjectFinding(
                name=title,
                count=matches,
                description=desc,
                risk_level=risk,
            )
            gdata.pdf_indicators.append(finding)

    # Extract potential embedded JS snippets
    js_matches = re.findall(rb"/JS\s*\(.*?\)|/JavaScript\s*<<.*?>>", content, re.DOTALL)
    for m in js_matches[:5]:
        gdata.pdf_javascript_snippets.append(m.decode("ascii", errors="ignore"))
