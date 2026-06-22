from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def format_summary(report: dict[str, Any]) -> str:
    summary = report.get("summary", {})
    return (
        f"Findings: {summary.get('ioc_count', 0)} IOC(s) | "
        f"Suspicious metadata: {summary.get('suspicious_metadata_count', 0)} | "
        f"Carved files: {summary.get('carved_files_count', 0)}"
    )


def report_to_text(report: dict[str, Any]) -> str:
    lines = ["=== Stego Scanner Report ===", format_summary(report), ""]

    findings = report.get("indicators", [])
    lines.append("Indicators:")
    if findings:
        lines.extend(f"- {finding}" for finding in findings)
    else:
        lines.append("- None")

    lines.append("")
    lines.append("Steps:")
    for step in report.get("steps", []):
        lines.append(f"- {step['name']}: {step['status']}")
        important = step.get("important_lines", [])
        if important:
            lines.extend(f"  * {line}" for line in important[:10])

    entropy_findings = report.get("entropy_findings", [])
    lines.append("")
    lines.append(f"Entropy anomalies: {len(entropy_findings)}")
    for item in entropy_findings[:10]:
        lines.append(
            f"- offset={item['offset']} size={item['size']} entropy={item['entropy']} ({item['reason']})"
        )

    offset_findings = report.get("offset_findings", [])
    lines.append(f"Suspicious offsets: {len(offset_findings)}")
    for item in offset_findings[:10]:
        lines.append(f"- offset={item['offset']} signature={item['signature']}")

    return "\n".join(lines)


def save_text_report(report: dict[str, Any], path: str) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(report_to_text(report), encoding="utf-8")
    return destination


def save_json_report(report: dict[str, Any], path: str) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return destination
