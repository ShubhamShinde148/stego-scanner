import json
import math
import os
import re
import shutil
import subprocess
from collections import Counter
from pathlib import Path
from typing import Iterable, List, Sequence, Tuple

DEFAULT_IOC_PATTERNS = [
    r"flag\{[^\n\r\}]{0,200}\}",
    r"ctf\{[^\n\r\}]{0,200}\}",
    r"hack\{[^\n\r\}]{0,200}\}",
    r"AKIA[0-9A-Z]{16}",
    r"ghp_[A-Za-z0-9]{20,}",
    r"\b[A-Fa-f0-9]{32}\b",
]

SUSPICIOUS_SIGNATURES = {
    "zip": b"PK\x03\x04",
    "rar": b"Rar!\x1A\x07",
    "7z": b"7z\xBC\xAF\x27\x1C",
    "pdf": b"%PDF",
    "id3": b"ID3",
    "ogg": b"OggS",
}


def compile_patterns(patterns: Iterable[str] | None = None) -> List[re.Pattern]:
    source = list(patterns) if patterns else DEFAULT_IOC_PATTERNS
    return [re.compile(pattern, re.IGNORECASE) for pattern in source]


def find_iocs(text: str, compiled_patterns: Sequence[re.Pattern] | None = None) -> List[str]:
    patterns = compiled_patterns or compile_patterns()
    matches: list[str] = []
    for pattern in patterns:
        for match in pattern.findall(text):
            matches.append(match if isinstance(match, str) else str(match))
    return dedupe_preserve_order(matches)


def important_lines(text: str, compiled_patterns: Sequence[re.Pattern] | None = None) -> List[str]:
    patterns = compiled_patterns or compile_patterns()
    selected: list[str] = []
    for line in text.splitlines():
        if any(pattern.search(line) for pattern in patterns):
            selected.append(line.strip())
    return dedupe_preserve_order(selected)


def dedupe_preserve_order(values: Iterable[str]) -> List[str]:
    seen = set()
    ordered: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            ordered.append(value)
    return ordered


def ensure_dir(path: str | os.PathLike[str]) -> Path:
    target = Path(path)
    target.mkdir(parents=True, exist_ok=True)
    return target


def safe_run_command(args: Sequence[str], timeout: int = 25) -> dict:
    binary = args[0]
    if shutil.which(binary) is None:
        return {
            "status": "missing",
            "output": f"Tool '{binary}' is not installed or not available in PATH.",
            "returncode": None,
            "timed_out": False,
        }

    try:
        completed = subprocess.run(
            list(args),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        output = (completed.stdout or "")
        if completed.stderr:
            output = f"{output}\n{completed.stderr}".strip()
        return {
            "status": "success" if completed.returncode == 0 else "failed",
            "output": output.strip() or "(no output)",
            "returncode": completed.returncode,
            "timed_out": False,
        }
    except subprocess.TimeoutExpired:
        return {
            "status": "timeout",
            "output": f"Command timed out after {timeout}s.",
            "returncode": None,
            "timed_out": True,
        }
    except Exception as exc:  # pragma: no cover - defensive fallback
        return {
            "status": "error",
            "output": f"Error running '{binary}': {exc}",
            "returncode": None,
            "timed_out": False,
        }


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def analyze_entropy_chunks(
    file_path: str,
    chunk_size: int = 1024,
    high_threshold: float = 7.5,
    low_threshold: float = 1.0,
    max_findings: int = 200,
) -> List[dict]:
    findings: list[dict] = []
    with open(file_path, "rb") as handle:
        offset = 0
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            score = shannon_entropy(chunk)
            if score >= high_threshold or score <= low_threshold:
                findings.append(
                    {
                        "offset": offset,
                        "size": len(chunk),
                        "entropy": round(score, 4),
                        "reason": "high" if score >= high_threshold else "low",
                    }
                )
                if len(findings) >= max_findings:
                    break
            offset += len(chunk)
            if len(findings) >= max_findings:
                break
    return findings


def detect_suspicious_offsets(file_path: str) -> List[dict]:
    with open(file_path, "rb") as handle:
        data = handle.read()

    findings: list[dict] = []
    for signature_name, signature in SUSPICIOUS_SIGNATURES.items():
        start = 0
        while True:
            idx = data.find(signature, start)
            if idx == -1:
                break
            if idx > 0:
                findings.append({"offset": idx, "signature": signature_name})
            start = idx + 1
    return findings


def collapse_output(text: str, max_lines: int = 120) -> str:
    lines = text.splitlines()
    if len(lines) <= max_lines:
        return text
    visible = lines[:max_lines]
    hidden_count = len(lines) - max_lines
    visible.append(f"... ({hidden_count} more lines hidden)")
    return "\n".join(visible)


def save_json(data: dict, path: str) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
