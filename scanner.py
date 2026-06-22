import argparse
import json
import shutil
from pathlib import Path

from reporting import report_to_text, save_json_report, save_text_report
from scanners import SUPPORTED_FILE_TYPES, required_tools_for_extension, scan_file


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Stego Scanner")
    parser.add_argument("--file", help="Path to input file for CLI scan")
    parser.add_argument("--output", default="results", help="Output directory for artifacts")
    parser.add_argument("--timeout", type=int, default=25, help="Timeout per external command")
    parser.add_argument("--txt-report", help="Write text report to path")
    parser.add_argument("--json-report", help="Write JSON report to path")
    parser.add_argument("--check-tools", action="store_true", help="Show required tools for selected file type")
    return parser.parse_args()


def check_tools(extension: str) -> dict:
    tools = required_tools_for_extension(extension)
    missing = [tool for tool in tools if shutil.which(tool) is None]
    return {"required": tools, "missing": missing}


def run_cli(args: argparse.Namespace) -> int:
    file_path = Path(args.file).expanduser().resolve()
    extension = file_path.suffix.lower()
    if extension not in SUPPORTED_FILE_TYPES:
        print(f"Unsupported file type: {extension}. Supported: {sorted(SUPPORTED_FILE_TYPES)}")
        return 1

    tool_status = check_tools(extension)
    print(json.dumps(tool_status, indent=2))

    report = scan_file(str(file_path), output_root=args.output, timeout=args.timeout)
    print(report_to_text(report))

    if args.txt_report:
        save_text_report(report, args.txt_report)
        print(f"Saved TXT report: {args.txt_report}")

    if args.json_report:
        save_json_report(report, args.json_report)
        print(f"Saved JSON report: {args.json_report}")

    return 0


def main() -> int:
    args = parse_args()
    if args.file:
        return run_cli(args)

    if args.check_tools:
        print("Use --file <path> with --check-tools to validate dependencies for a specific file type.")
        return 0

    from ui import run_ui

    run_ui()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
