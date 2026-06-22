# 🔥 Stego Scanner

A Python steganography triage tool with GUI + CLI modes for scanning media files and surfacing high-signal indicators.

## 🚀 Features

- Safe subprocess execution (no shell command string building)
- Per-tool dependency checks with clear missing-tool messages
- Timeout-protected command execution and robust error handling
- Multi-format support: PNG, JPG/JPEG, BMP, WAV
- IOC/flag detection using configurable regex patterns
- Entropy chunk analysis + suspicious signature offset detection
- Deduplicated findings summary (IOCs, suspicious metadata, carved files)
- Background-thread GUI scanning with progress + per-step status
- Report export to TXT and JSON
- Structured artifact output directory per scan
- CLI mode for automation/headless usage

## 🛠 Requirements

Install system tools:

```bash
sudo apt install steghide exiftool binwalk foremost xxd
gem install zsteg
```

Note: on some distributions `xxd` is provided by `vim-common`.

Install Python dependency:

```bash
pip install -r requirements.txt
```

## ▶️ Run

GUI mode:

```bash
python3 scanner.py
```

CLI mode:

```bash
python3 scanner.py --file /path/to/image.png --output /path/to/results
```

Export reports:

```bash
python3 scanner.py \
  --file /path/to/image.png \
  --txt-report /path/to/report.txt \
  --json-report /path/to/report.json
```

## 🧪 Tests

```bash
python3 -m unittest discover -s tests
```

## ⚠️ Disclaimer

For educational and CTF use only.
