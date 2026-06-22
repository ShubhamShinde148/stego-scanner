from __future__ import annotations

import datetime as dt
import os
import uuid
from pathlib import Path
from typing import Callable

from PIL import Image

from utils import (
    analyze_entropy_chunks,
    collapse_output,
    compile_patterns,
    dedupe_preserve_order,
    detect_suspicious_offsets,
    ensure_dir,
    find_iocs,
    important_lines,
    safe_run_command,
)

SUPPORTED_FILE_TYPES = {".png", ".jpg", ".jpeg", ".bmp", ".wav"}


def _tool_steps(file_path: str, artifact_dir: Path, extension: str) -> list[dict]:
    steps: list[dict] = [
        {
            "name": "Strings Scan",
            "tool": "strings",
            "run": ["strings", file_path],
            "extensions": SUPPORTED_FILE_TYPES,
        },
        {
            "name": "EXIF Metadata",
            "tool": "exiftool",
            "run": ["exiftool", file_path],
            "extensions": {".png", ".jpg", ".jpeg", ".bmp", ".wav"},
        },
        {
            "name": "Binwalk Scan",
            "tool": "binwalk",
            "run": ["binwalk", "-e", "--directory", str(artifact_dir / "binwalk"), file_path],
            "extensions": SUPPORTED_FILE_TYPES,
        },
        {
            "name": "Zsteg Scan",
            "tool": "zsteg",
            "run": ["zsteg", "-a", file_path],
            "extensions": {".png", ".bmp"},
        },
        {
            "name": "Steghide Extract",
            "tool": "steghide",
            "run": [
                "steghide",
                "extract",
                "-sf",
                file_path,
                "-xf",
                str(artifact_dir / "steghide_extracted.bin"),
                "-p",
                "",
                "-f",
            ],
            "extensions": {".jpg", ".jpeg", ".bmp", ".wav", ".png"},
        },
        {
            "name": "Foremost Carving",
            "tool": "foremost",
            "run": ["foremost", "-i", file_path, "-o", str(artifact_dir / "foremost")],
            "extensions": SUPPORTED_FILE_TYPES,
        },
        {
            "name": "Hex Dump",
            "tool": "xxd",
            "run": ["xxd", "-g", "1", "-l", "4096", file_path],
            "extensions": SUPPORTED_FILE_TYPES,
        },
    ]

    return [step for step in steps if extension in step["extensions"]]


def required_tools_for_extension(extension: str) -> list[str]:
    root = Path(".")
    fake = str(root / "dummy")
    steps = _tool_steps(fake, root, extension)
    return dedupe_preserve_order(step["tool"] for step in steps)


def _split_rgb(image_path: str, artifact_dir: Path) -> dict:
    if Path(image_path).suffix.lower() not in {".png", ".jpg", ".jpeg", ".bmp"}:
        return {"name": "RGB Analysis", "status": "skipped", "output": "RGB analysis not applicable."}

    try:
        img = Image.open(image_path).convert("RGB")
        r, g, b = img.split()
        rgb_dir = ensure_dir(artifact_dir / "rgb")
        r.save(rgb_dir / "R.png")
        g.save(rgb_dir / "G.png")
        b.save(rgb_dir / "B.png")
        return {
            "name": "RGB Analysis",
            "status": "success",
            "output": f"Saved RGB channels in {rgb_dir}",
        }
    except Exception as exc:
        return {"name": "RGB Analysis", "status": "error", "output": f"RGB split failed: {exc}"}


def _count_carved_files(root: Path) -> int:
    if not root.exists():
        return 0
    count = 0
    for _dirpath, _dirnames, files in os.walk(root):
        count += len([name for name in files if name not in {"audit.txt"}])
    return count


def _count_carved_files_in_dirs(directories: list[Path]) -> int:
    total = 0
    for directory in directories:
        total += _count_carved_files(directory)
    return total


def scan_file(
    file_path: str,
    output_root: str = "results",
    timeout: int = 25,
    progress_callback: Callable[[str, str, int, int], None] | None = None,
    regex_patterns: list[str] | None = None,
) -> dict:
    extension = Path(file_path).suffix.lower()
    if extension not in SUPPORTED_FILE_TYPES:
        raise ValueError(f"Unsupported file type: {extension}")

    stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%d_%H%M%S_%f")
    unique_suffix = uuid.uuid4().hex[:8]
    artifact_dir = ensure_dir(Path(output_root) / f"scan_{Path(file_path).stem}_{stamp}_{unique_suffix}")

    compiled_patterns = compile_patterns(regex_patterns)
    steps = _tool_steps(file_path, artifact_dir, extension)
    total_steps = len(steps) + 3

    step_results: list[dict] = []
    indicators: list[str] = []

    for idx, step in enumerate(steps, start=1):
        if progress_callback:
            progress_callback(step["name"], "running", idx, total_steps)

        result = safe_run_command(step["run"], timeout=timeout)
        output = result["output"]
        important = important_lines(output, compiled_patterns)
        found = find_iocs(output, compiled_patterns)
        indicators.extend(found)

        step_result = {
            "name": step["name"],
            "tool": step["tool"],
            "status": result["status"],
            "returncode": result["returncode"],
            "important_lines": important,
            "iocs": found,
            "raw_output": output,
            "collapsed_output": collapse_output(output),
        }
        step_results.append(step_result)

        if progress_callback:
            progress_callback(step["name"], step_result["status"], idx, total_steps)

    entropy_index = len(step_results) + 1
    if progress_callback:
        progress_callback("Entropy Analysis", "running", entropy_index, total_steps)
    entropy_findings = analyze_entropy_chunks(file_path)
    if progress_callback:
        progress_callback("Entropy Analysis", "success", entropy_index, total_steps)

    offset_index = entropy_index + 1
    if progress_callback:
        progress_callback("Suspicious Offset Analysis", "running", offset_index, total_steps)
    offset_findings = detect_suspicious_offsets(file_path)
    if progress_callback:
        progress_callback("Suspicious Offset Analysis", "success", offset_index, total_steps)

    rgb_index = offset_index + 1
    if progress_callback:
        progress_callback("RGB Analysis", "running", rgb_index, total_steps)
    rgb_result = _split_rgb(file_path, artifact_dir)
    step_results.append(
        {
            "name": rgb_result["name"],
            "tool": "internal",
            "status": rgb_result["status"],
            "returncode": 0 if rgb_result["status"] == "success" else None,
            "important_lines": [rgb_result["output"]],
            "iocs": [],
            "raw_output": rgb_result["output"],
            "collapsed_output": rgb_result["output"],
        }
    )
    if progress_callback:
        progress_callback("RGB Analysis", rgb_result["status"], rgb_index, total_steps)

    suspicious_metadata_count = 0
    for step in step_results:
        if step["name"] == "EXIF Metadata":
            suspicious_metadata_count = len(step.get("important_lines", []))
            break

    indicators = dedupe_preserve_order(indicators)
    carved_files_count = _count_carved_files_in_dirs([artifact_dir / "foremost", artifact_dir / "binwalk"])

    summary = {
        "ioc_count": len(indicators),
        "suspicious_metadata_count": suspicious_metadata_count,
        "carved_files_count": carved_files_count,
    }

    return {
        "target_file": str(Path(file_path).resolve()),
        "output_directory": str(artifact_dir.resolve()),
        "summary": summary,
        "indicators": indicators,
        "entropy_findings": entropy_findings,
        "offset_findings": offset_findings,
        "steps": step_results,
    }
