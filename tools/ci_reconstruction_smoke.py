#!/usr/bin/env python3
"""Run a bounded, reproducible REA engine test with a generated ELF.

No user-provided executable, private database or recovered game source is loaded.
Only a small synthetic JSON summary may be uploaded to public CI artifacts.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = r'''
__attribute__((noinline)) unsigned long mulplus(unsigned long a) {
    return a * 3u + 5u;
}
int main(void) {
    return mulplus(7) == 26 ? 0 : 1;
}
'''


def checked(*args: str) -> None:
    subprocess.run(args, cwd=ROOT, check=True, timeout=120)


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="rea-ci-") as scratch:
        base = Path(scratch)
        source = base / "fixture.c"
        binary = base / "fixture.elf"
        project = base / "evidence"
        source.write_text(FIXTURE, encoding="utf-8")
        checked("clang", "-O0", "-fno-pie", "-no-pie", "-fno-omit-frame-pointer",
                "-Wl,--eh-frame-hdr", str(source), "-o", str(binary))
        if subprocess.run([str(binary)], timeout=10, check=False).returncode != 0:
            raise RuntimeError("Synthetic fixture did not execute correctly")
        engine = str(ROOT / "engine" / "reverse_forge.py")
        checked(sys.executable, engine, "init", "--binary", str(binary), "--project", str(project))
        checked(sys.executable, engine, "analyze", "--binary", str(binary),
                "--project", str(project), "--limit", "16", "--range-cap", "2048",
                "--max-instructions", "128")
        checked(sys.executable, engine, "report", "--project", str(project))
        report = json.loads((project / "validation" / "coverage_report.json").read_text())
        if report["functions_indexed"] < 1 or report["decoded_instruction_records"] < 1:
            raise AssertionError("Engine did not recover any function or instruction evidence")
        if report.get("behavioral_equivalence") != "UNVERIFIED":
            raise AssertionError("Engine must not assert behavioral equivalence")
        public_summary = {
            "fixture": "self-generated sample ELF64 (not a game binary)",
            "functions_indexed": report["functions_indexed"],
            "instructions_recorded": report["decoded_instruction_records"],
            "edges_recorded": report["observed_call_or_cfg_edges"],
            "function_states": report["indexed_function_states"],
            "behavioral_equivalence": report["behavioral_equivalence"],
            "ghidra_program_database_updated": report["ghidra_program_database_updated"],
            "live_console_tested": report["live_console_tested"],
        }
        destination = Path(os.environ.get("REA_CI_REPORT_DIR", str(ROOT / "ci-out")))
        destination.mkdir(parents=True, exist_ok=True)
        (destination / "synthetic-reconstruction-summary.json").write_text(
            json.dumps(public_summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("REA synthetic ELF reconstruction smoke test passed.")
        print(json.dumps(public_summary, indent=2))


if __name__ == "__main__":
    main()
