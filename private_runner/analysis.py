#!/usr/bin/env python3
"""REA private-asset evidence worker; never uploads or executes binary content.

Only handles authenticated assets from this private repository; output summary is
stored in a private workflow artifact. Browser UI must never use public repo.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
import urllib.request

MAX_SIZE = 1024 * 1024 * 1024
SHA = re.compile(r'^[0-9a-f]{64}$')
JOB = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
NAME = re.compile(r'^[a-zA-Z0-9_.-]{1,96}$')
REPO = re.compile(r'^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$')


def validate_inputs(job, name, sha, asset_id, size, repository):
    if not JOB.fullmatch(job): raise ValueError('Invalid job UUID')
    if not NAME.fullmatch(name) or name in ('.', '..'): raise ValueError('Invalid filename')
    if not SHA.fullmatch(sha): raise ValueError('Invalid SHA-256')
    if not str(asset_id).isdigit() or int(asset_id) <= 0: raise ValueError('Invalid asset ID')
    if not isinstance(size, int) or not 1 <= size <= MAX_SIZE: raise ValueError('File size exceeds budget')
    if not REPO.fullmatch(repository): raise ValueError('Invalid private repository')


def download_private_asset(repository, asset_id, target, sha256, expected_size, token, opener=None):
    if not token: raise ValueError('Missing private repository token')
    url = f'https://api.github.com/repos/{repository}/releases/assets/{asset_id}'
    request = urllib.request.Request(url, headers={
        'Authorization': 'Bearer ' + token,
        'Accept': 'application/octet-stream',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'REA-private-analysis/0.4.2',
    })
    opener = opener or urllib.request.urlopen
    digest = hashlib.sha256()
    count = 0
    # HTTPS endpoint is fixed by repo validation. urllib follows Github asset redirects.
    with opener(request, timeout=45) as response, open(target, 'wb') as out:
        if response.headers.get('Content-Type', '').lower().startswith('application/json'):
            raise ValueError('GitHub returned JSON metadata instead of binary bytes')
        while True:
            part = response.read(1024 * 1024)
            if not part: break
            count += len(part)
            if count > MAX_SIZE or count > expected_size:
                raise ValueError('Actual upload exceeds declared size')
            digest.update(part)
            out.write(part)
    if count != expected_size: raise ValueError('Uploaded file size mismatch')
    if digest.hexdigest() != sha256: raise ValueError('Uploaded file SHA-256 mismatch')
    return count


def checked(command, timeout, root):
    result = subprocess.run([str(p) for p in command], cwd=root, capture_output=True,
                            text=True, timeout=timeout, check=False)
    if result.returncode: raise RuntimeError(f'Command exited {result.returncode}: ' + result.stdout[-300:] + result.stderr[-300:])
    return result


def analyze(binary, root, ghidra, work, sha):
    evidence = {'python':'not_run','sqlite':'not_run','ghidra':'not_run', 'functions':0,
                'instructions':0,'ghidra_functions':None,'ghidra_memory_blocks':None}
    engine = root / 'engine' / 'reverse_forge.py'
    project = work / 'project'
    try:
        checked([sys.executable, engine, 'init','--binary',binary,'--project',project], 150, root)
        checked([sys.executable, engine, 'analyze','--binary',binary,'--project',project,
                 '--limit','1500','--range-cap','2048','--max-instructions','256'], 420, root)
        checked([sys.executable, engine, 'report', '--project', project], 45, root)
        with sqlite3.connect(f'file:{project / "analysis/functions.sqlite"}?mode=ro', uri=True) as db:
            integrity = db.execute('PRAGMA integrity_check').fetchone()[0]
            db_sha = db.execute("SELECT sha256 FROM modules WHERE id='eboot.bin'").fetchone()[0]
            if integrity != 'ok' or db_sha != sha: raise RuntimeError('SQLite integrity or binary identity mismatch')
            evidence['functions'] = db.execute('SELECT count(*) FROM functions').fetchone()[0]
            evidence['instructions'] = db.execute('SELECT count(*) FROM instructions').fetchone()[0]
        evidence['python'] = 'executed'
        evidence['sqlite'] = 'ok'
    except Exception as exc:
        evidence['python'] = 'failed: ' + type(exc).__name__
        evidence['sqlite'] = 'unverified'
    if ghidra and Path(ghidra).is_file():
        ghidra_workspace = work / 'ghidra'; ghidra_workspace.mkdir()
        before = work / 'ghidra-before.json'; after = work / 'ghidra-after.json'
        scripts = root / 'ghidra_scripts'
        try:
            checked([ghidra,ghidra_workspace,'REA_Private_Evidence','-import',binary,
                     '-scriptPath',scripts,'-postScript','REASmoke.java','import',before,
                     '-analysisTimeoutPerFile','120'], 280, root)
            checked([ghidra,ghidra_workspace,'REA_Private_Evidence','-process',binary.name,
                     '-scriptPath',scripts,'-postScript','REASmoke.java','reopen',after,
                     '-analysisTimeoutPerFile','120'], 280, root)
            first = json.loads(before.read_text()); second = json.loads(after.read_text())
            keys = ['function_count','memory_block_count','image_base']
            if any(first[k] != second[k] for k in keys): raise RuntimeError('Ghidra save/reopen evidence mismatch')
            evidence['ghidra'] = 'imported_saved_reopened'
            evidence['ghidra_functions'] = second['function_count']
            evidence['ghidra_memory_blocks'] = second['memory_block_count']
        except Exception as exc: evidence['ghidra'] = 'failed: ' + type(exc).__name__
    return evidence


def run_job(args, token, opener=None):
    validate_inputs(args.job_id,args.filename,args.sha256,args.asset_id,args.size,args.repository)
    report = {'schema':'rea_private_large_analysis_v1','job_id':args.job_id,
              'filename':args.filename,'sha256':args.sha256,'bytes':args.size,
              'private_repository':True,'python':'not_run','sqlite':'not_run','ghidra':'not_run',
              'full_source_reconstructed':False,'ps4_execution_verified':False,
              'behavioral_equivalence':'UNVERIFIED'}
    with tempfile.TemporaryDirectory(prefix='rea-private-') as temp:
        work = Path(temp); binary=work/args.filename
        download_private_asset(args.repository,args.asset_id,binary,args.sha256,args.size,token,opener=opener)
        with binary.open('rb') as f: header=f.read(20)
        if not (header[:6] == b'\x7fELF\x02\x01' and len(header) >= 20 and int.from_bytes(header[18:20],'little') == 62):
            report['status']='unsupported_format'
            report['reason']='Current engine requires unencrypted x86-64 ELF64. Protected SELF and other formats are not decompiled.'
        else:
            root=Path(__file__).resolve().parents[1]
            report.update(analyze(binary,root,args.ghidra,work,args.sha256))
            report['status']='success' if report['python']=='executed' and report['sqlite']=='ok' and report['ghidra']=='imported_saved_reopened' else 'partial'
    return report


def main():
    p=argparse.ArgumentParser()
    for name in ('job-id','filename','sha256','asset-id','size','repository','output'):p.add_argument('--'+name,required=True)
    p.add_argument('--ghidra',default='')
    a=p.parse_args();a.asset_id=int(a.asset_id);a.size=int(a.size)
    out=Path(a.output);out.parent.mkdir(parents=True,exist_ok=True)
    try: report=run_job(a,os.environ.get('GITHUB_TOKEN',''))
    except Exception as exc:
        report={'schema':'rea_private_large_analysis_v1','job_id':a.job_id,'status':'failed',
                'reason':type(exc).__name__,'full_source_reconstructed':False,
                'ps4_execution_verified':False,'behavioral_equivalence':'UNVERIFIED'}
    out.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print('REA private job status:',report['status'])
    if report['status']=='failed':sys.exit(1)

if __name__=='__main__':main()