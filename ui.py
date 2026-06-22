from __future__ import annotations

import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, scrolledtext, ttk

from reporting import format_summary, save_json_report, save_text_report
from scanners import scan_file


class StegoScannerUI:
    IMPORTANT_LINE_LIMIT = 10

    def __init__(self) -> None:
        self.root = tk.Tk()
        self.root.title("Stego Scanner")
        self.root.geometry("1000x700")

        self.selected_file: str | None = None
        self.current_report: dict | None = None
        self.events: queue.Queue = queue.Queue()
        self.scan_thread: threading.Thread | None = None

        self.file_label = tk.Label(self.root, text="No file selected")
        self.file_label.pack(pady=5)

        controls = tk.Frame(self.root)
        controls.pack(pady=5)

        tk.Button(controls, text="Select File", command=self.choose_file).grid(row=0, column=0, padx=4)
        self.scan_button = tk.Button(controls, text="Start Scan", command=self.start_scan)
        self.scan_button.grid(row=0, column=1, padx=4)

        self.save_txt_btn = tk.Button(controls, text="Save TXT Report", command=self.save_txt, state=tk.DISABLED)
        self.save_txt_btn.grid(row=0, column=2, padx=4)

        self.save_json_btn = tk.Button(controls, text="Save JSON Report", command=self.save_json, state=tk.DISABLED)
        self.save_json_btn.grid(row=0, column=3, padx=4)

        self.progress_var = tk.IntVar(value=0)
        self.progress = ttk.Progressbar(self.root, maximum=100, variable=self.progress_var)
        self.progress.pack(fill="x", padx=10, pady=5)

        self.status_label = tk.Label(self.root, text="Idle")
        self.status_label.pack()

        self.output = scrolledtext.ScrolledText(self.root, width=120, height=35)
        self.output.pack(padx=10, pady=10, fill="both", expand=True)
        self.output.tag_config("important", foreground="red")

        self.root.after(100, self.poll_events)

    def choose_file(self) -> None:
        file_path = filedialog.askopenfilename(
            filetypes=[
                ("Supported files", "*.png *.jpg *.jpeg *.bmp *.wav"),
                ("All files", "*.*"),
            ]
        )
        if file_path:
            self.selected_file = file_path
            self.file_label.config(text=f"Selected: {file_path}")

    def start_scan(self) -> None:
        if not self.selected_file:
            self.output.insert(tk.END, "Please select a file first.\n")
            return

        if self.scan_thread and self.scan_thread.is_alive():
            return

        self.current_report = None
        self.output.delete("1.0", tk.END)
        self.scan_button.config(state=tk.DISABLED)
        self.save_txt_btn.config(state=tk.DISABLED)
        self.save_json_btn.config(state=tk.DISABLED)
        self.progress_var.set(0)
        self.status_label.config(text="Scanning...")

        self.scan_thread = threading.Thread(target=self._run_scan, daemon=True)
        self.scan_thread.start()

    def _progress_callback(self, step_name: str, status: str, current: int, total: int) -> None:
        self.events.put(("progress", step_name, status, current, total))

    def _run_scan(self) -> None:
        try:
            report = scan_file(
                self.selected_file,
                output_root="results",
                timeout=25,
                progress_callback=self._progress_callback,
            )
            self.events.put(("done", report))
        except Exception as exc:
            self.events.put(("error", str(exc)))

    def poll_events(self) -> None:
        while not self.events.empty():
            event = self.events.get_nowait()
            kind = event[0]
            if kind == "progress":
                _, step_name, status, current, total = event
                if total <= 0:
                    pct = 0
                else:
                    pct = min(100, int((current / total) * 100))
                self.progress_var.set(pct)
                self.status_label.config(text=f"{step_name}: {status}")
            elif kind == "done":
                _, report = event
                self.current_report = report
                self.render_report(report)
                self.scan_button.config(state=tk.NORMAL)
                self.save_txt_btn.config(state=tk.NORMAL)
                self.save_json_btn.config(state=tk.NORMAL)
                self.status_label.config(text="Scan complete")
                self.progress_var.set(100)
            elif kind == "error":
                _, message = event
                self.output.insert(tk.END, f"Scan failed: {message}\n")
                self.scan_button.config(state=tk.NORMAL)
                self.status_label.config(text="Error")

        self.root.after(100, self.poll_events)

    def render_report(self, report: dict) -> None:
        self.output.delete("1.0", tk.END)
        self.output.insert(tk.END, format_summary(report) + "\n\n")

        if report.get("indicators"):
            self.output.insert(tk.END, "Indicators:\n", "important")
            for indicator in report["indicators"]:
                self.output.insert(tk.END, f"- {indicator}\n", "important")
            self.output.insert(tk.END, "\n")

        self.output.insert(tk.END, "Step Results:\n")
        for step in report.get("steps", []):
            self.output.insert(tk.END, f"[{step['status']}] {step['name']}\n")
            important = step.get("important_lines", [])
            if important:
                self.output.insert(tk.END, "  Important lines:\n")
                for line in important[: self.IMPORTANT_LINE_LIMIT]:
                    self.output.insert(tk.END, f"    - {line}\n", "important")
            self.output.insert(tk.END, "  Output:\n")
            self.output.insert(tk.END, step.get("collapsed_output", "") + "\n\n")

        output_dir = report.get("output_directory", "results")
        self.output.insert(tk.END, f"Artifacts saved in: {output_dir}\n")

    def save_txt(self) -> None:
        if not self.current_report:
            return
        destination = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text", "*.txt")])
        if destination:
            save_text_report(self.current_report, destination)
            self.output.insert(tk.END, f"TXT report saved: {destination}\n")

    def save_json(self) -> None:
        if not self.current_report:
            return
        destination = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON", "*.json")])
        if destination:
            save_json_report(self.current_report, destination)
            self.output.insert(tk.END, f"JSON report saved: {destination}\n")

    def run(self) -> None:
        self.root.mainloop()


def run_ui() -> None:
    app = StegoScannerUI()
    app.run()
