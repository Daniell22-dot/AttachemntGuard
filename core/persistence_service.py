import re
from pathlib import Path

DEFAULT_MAX_PERSISTENCE_BYTES = 25 * 1024 * 1024

PATTERNS = [
    (re.compile(r"schtasks", re.I), "uses schtasks"),
    (re.compile(r"/create", re.I), "creates scheduled task"),
    (re.compile(r"/sc\s+onlogon", re.I), "logon trigger"),
    (re.compile(r"Environment\.ProcessPath", re.I), "self-launch via ProcessPath (same executable)"),
    (re.compile(r"%~f0", re.I), "self-launch via batch/script (%~f0)"),
    (re.compile(r'"[^"]*"\s+--run-agent', re.I), "launches agent with run flag"),
    (re.compile(r"SENTINEL-Agent", re.I), "named task SENTINEL-Agent"),
]


def scan_text(content: str) -> list:
    hits = []
    for pattern, description in PATTERNS:
        if pattern.search(content):
            hits.append(description)
    if re.search(r"/sc\s+onlogon", content, re.I) and re.search(r"Environment\.ProcessPath|%~f0", content, re.I):
        hits.append("self-referential logon persistence (task launches same executable)")
    if re.search(r"/create", content, re.I) and re.search(r"/sc\s+onlogon", content, re.I) and re.search(r"/tr", content, re.I):
        hits.append("scheduled task persistence at user logon")
    return list(dict.fromkeys(hits))


def scan_file_text(path) -> list:
    try:
        data = _read_bounded_file(path, DEFAULT_MAX_PERSISTENCE_BYTES)
        if data is None:
            return []
        return scan_text(data.decode("utf-8", errors="ignore"))
    except (PermissionError, OSError, UnicodeError):
        return []


def scan_file_binary_strings(path) -> list:
    try:
        data = _read_bounded_file(path, DEFAULT_MAX_PERSISTENCE_BYTES)
    except (PermissionError, OSError):
        return []
    if data is None:
        return []
    return _scan_binary_strings(data)


def scan_file_persistence(
    path: str | Path,
    *,
    max_bytes: int,
    size_bytes: int,
) -> tuple[list[str], bool]:
    """Scan a bounded file for persistence indicators and report size-based skips."""
    path = Path(path)
    if size_bytes > max_bytes:
        return [], True

    with path.open("rb") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        return [], True

    text = data.decode("utf-8", errors="ignore")
    return list(dict.fromkeys(scan_text(text) + _scan_binary_strings(data))), False


def _read_bounded_file(path: str | Path, max_bytes: int) -> bytes | None:
    path = Path(path)
    if path.stat().st_size > max_bytes:
        return None
    with path.open("rb") as handle:
        data = handle.read(max_bytes + 1)
    return None if len(data) > max_bytes else data


def _scan_binary_strings(data: bytes) -> list:
    strings = re.findall(rb"[ -~]{4,}", data)
    return scan_text(b"\n".join(strings).decode("latin-1", errors="ignore"))
