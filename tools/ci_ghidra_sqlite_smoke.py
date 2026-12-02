#!/usr/bin/env python3
"""Verify Ghidra import/reopen and persisted SQLite evidence for a synthetic ELF.

No user uploads, proprietary binaries or private reconstruction database enter CI.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = r'''
__attribute__((noinline)) unsigned long calc(unsigned long x) {
    if (x & 1u) return x * 3u + 5u;
    return x + 11u;
}
int main(void) { return calc(7) == 26 ? 0 : 1; }
'''


def run(*args: str, timeout: int = 180) -> None:
    subprocess.run(args, check=True, timeout=timeout, cwd=ROOT)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument('--ghidra', required=True, type=Path, help='Path to official analyzeHeadless executable')
    p.add_argument('--report-dir', required=True, type=Path)
    args = p.parse_args()
    headless = args.ghidra.resolve()
    if not headless.is_file():
        raise SystemExit('Ghidra headless launcher not found: ' + str(headless))
    scripts = ROOT / 'ghidra_scripts'
    with tempfile.TemporaryDirectory(prefix='rea-synthetic-') as d:
        temp = Path(d)
        source = temp / 'fixture.c'
        binary = temp / 'fixture.elf'
        project = temp / 'engine-project'
        workspace = temp / 'ghidra'
        workspace.mkdir()
        initial = temp / 'ghidra-import.json'
        reopened = temp / 'ghidra-reopen.json'
        source.write_text(FIXTURE)
        run('clang', '-O0', '-g', '-no-pie', '-fno-omit-frame-pointer', '-Wl,--eh-frame-hdr', str(source), '-o', str(binary))
        run(str(binary))
        sha = hashlib.sha256(binary.read_bytes()).hexdigest()

        # Python reconstruction backed by on-disk SQLite.
        engine = ROOT / 'engine' / 'reverse_forge.py'
        run(sys.executable, str(engine), 'init', '--binary', str(binary), '--project', str(project))
        run(sys.executable, str(engine), 'analyze', '--binary', str(binary), '--project', str(project),
            '--limit', '16', '--range-cap', '4096', '--max-instructions', '256')
        run(sys.executable, str(engine), 'report', '--project', str(project))
        sqlite_path = project / 'analysis' / 'functions.sqlite'
        with sqlite3.connect(sqlite_path) as con:
            integrity = con.execute('PRAGMA integrity_check').fetchone()[0]
            functions = con.execute('SELECT COUNT(*) FROM functions').fetchone()[0]
            instructions = con.execute('SELECT COUNT(*) FROM instructions').fetchone()[0]
            stored_sha = con.execute('SELECT sha256 FROM modules WHERE id=?', ('eboot.bin',)).fetchone()[0]
        if integrity != 'ok' or functions < 1 or instructions < 1 or stored_sha != sha:
            raise AssertionError('SQLite persistence/identity check failed')

        # Two distinct Ghidra headless processes sharing one saved Ghidra project.
        # This validates actual Ghidra import, saved program, and successful reopening.
        run(str(headless), str(workspace), 'REA_Smoke', '-import', str(binary),
            '-scriptPath', str(scripts), '-postScript', 'REASmoke.java', 'import', str(initial),
            '-analysisTimeoutPerFile', '120', timeout=360)
        run(str(headless), str(workspace), 'REA_Smoke', '-process', binary.name,
            '-scriptPath', str(scripts), '-postScript', 'REASmoke.java', 'reopen', str(reopened),
            '-analysisTimeoutPerFile', '120', timeout=360)

        first = json.loads(initial.read_text())
        second = json.loads(reopened.read_text())
        if first['function_count'] < 1 or second['function_count'] < 1:
            raise AssertionError('Ghidra function recovery was empty')
        if first['image_base'] != second['image_base']:
            raise AssertionError('Ghidra persisted image base changed after reopen')
        if first['function_count'] != second['function_count']:
            raise AssertionError('Ghidra recovered function count changed after reopen')
        if first['memory_block_count'] != second['memory_block_count']:
            raise AssertionError('Ghidra memory mapping changed after reopen')
        for record in (first, second):
            if record['executable_sha256'] and record['executable_sha256'].lower() != sha:
                raise AssertionError('Ghidra executable hash differs from synthetic fixture')

        summary = {
            'fixture': 'generated ELF64 test fixture only',
            'python_engine': 'executed',
            'sqlite_integrity': integrity,
            'sqlite_functions': functions,
            'sqlite_instructions': instructions,
            'ghidra_headless': 'imported_saved_reopened',
            'ghidra_functions_after_reopen': second['function_count'],
            'ghidra_memory_blocks_after_reopen': second['memory_block_count'],
            'ghidra_image_base_consistent': True,
            'ghidra_reference_repairs': 'not_tested',
            'game_binary_analyzed': False,
            'game_source_reconstructed': False,
            'behavioral_equivalence': 'UNVERIFIED',
        }
        args.report_dir.mkdir(parents=True, exist_ok=True)
        report = args.report_dir / 'rea-toolchain-synthetic-summary.json'
        report.write_text(json.dumps(summary, indent=2, sort_keys=True) + '\n')
        print('REA Python/SQLite/Ghidra integration smoke test PASSED')
        print(json.dumps(summary, indent=2))

if __name__ == '__main__':
    main()