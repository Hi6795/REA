#!/usr/bin/env python3
"""One bounded public sample job for REA's browser -> GitHub Actions flow.

Submitted samples are PUBLIC workflow inputs. Never treat this as a private upload
service. No arbitrary user binary is executed. Only ELF64 x86-64 is analyzed.
"""
from __future__ import annotations
import argparse
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
MAX_BYTES=24*1024
ID_RE=re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
NAME_RE=re.compile(r'^[A-Za-z0-9_.-]{1,96}$')


def safe_job_id(value):
    if not ID_RE.fullmatch(value): raise ValueError('Invalid job UUID')
    return value


def read_binary(value, declared_sha):
    if len(value)>4*((MAX_BYTES+2)//3)+4:
        raise ValueError('Sample exceeds public dispatch size limit')
    try: raw=base64.b64decode(value,validate=True)
    except (ValueError,binascii.Error) as exc: raise ValueError('Invalid sample encoding') from exc
    if not raw or len(raw)>MAX_BYTES: raise ValueError('Sample must be 1 to 24576 bytes')
    sha=hashlib.sha256(raw).hexdigest()
    if declared_sha!=sha: raise ValueError('SHA-256 mismatch')
    return raw,sha


def is_supported(raw):
    # PS4 PRX/SPRX may be ELF variants; the present engine requires unencrypted ELF64.
    return len(raw)>=64 and raw[:6]==b'\x7fELF\x02\x01' and int.from_bytes(raw[18:20],'little')==62


def run(args,timeout=120):
    p=subprocess.run([str(x) for x in args],cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                     text=True,timeout=timeout,check=False)
    if p.returncode: raise RuntimeError('Stage failed (exit '+str(p.returncode)+'): '+p.stdout[-1200:])
    return p.stdout


def sample_fixture(path):
    c=path.with_suffix('.c')
    c.write_text('__attribute__((noinline)) unsigned long calc(unsigned long x){return x*3u+5u;}\nint main(void){return calc(7)==26?0:1;}\n')
    run(['clang','-Os','-fno-pie','-no-pie','-Wl,--eh-frame-hdr',str(c),'-o',str(path)])
    if path.stat().st_size>MAX_BYTES:raise RuntimeError('Selftest executable too large')
    return path.read_bytes()


def inspect(raw,sha,name,job_id,ghidra,base):
    out={'schema':'rea_cloud_public_sample_v1','job_id':job_id,'file_name':name,'sha256':sha,
         'bytes':len(raw),'format':'ELF64/x86-64' if is_supported(raw) else 'unsupported',
         'scope':'public test sample; source binary provided via GitHub Actions dispatch inputs',
         'python':{'status':'not_run'},'sqlite':{'status':'not_run'},'ghidra':{'status':'not_run'},
         'cpp_reconstructed':False,'ghidra_switch_repair_tested':False,
         'ps4_execution_verified':False,'behavioral_equivalence':'UNVERIFIED'}
    if not is_supported(raw):
        out['status']='unsupported_format';out['reason']='Requires unencrypted x86-64 little-endian ELF64; extension alone is not enough'
        return out
    binary=base/name
    binary.write_bytes(raw)
    proj=base/'engine-project'
    engine=ROOT/'engine'/'reverse_forge.py'
    try:
        run([sys.executable,engine,'init','--binary',binary,'--project',proj],timeout=60)
        run([sys.executable,engine,'analyze','--binary',binary,'--project',proj,'--limit','32',
             '--range-cap','4096','--max-instructions','256'],timeout=90)
        run([sys.executable,engine,'report','--project',proj],timeout=30)
        with sqlite3.connect(proj/'analysis/functions.sqlite') as conn:
            integrity=conn.execute('PRAGMA integrity_check').fetchone()[0]
            funcs=conn.execute('select count(*) from functions').fetchone()[0]
            ins=conn.execute('select count(*) from instructions').fetchone()[0]
            h=conn.execute('select sha256 from modules where id=?',('eboot.bin',)).fetchone()[0]
        if integrity!='ok' or h!=sha:raise RuntimeError('SQLite integrity or executable SHA mismatch')
        out['python']={'status':'executed','engine':'bounded ELF analysis'}
        out['sqlite']={'status':'ok','functions':funcs,'instructions':ins,'integrity':integrity}
    except Exception as exc:
        out['python']={'status':'failed','reason':str(exc)[:400]}
        out['sqlite']={'status':'not_verified'}
    if ghidra and Path(ghidra).is_file():
        # Separate OS processes prove Ghidra saved/reopened its own project.
        script=ROOT/'ghidra_scripts'
        first=base/'first.json';second=base/'second.json';workspace=base/'ghidra';workspace.mkdir(exist_ok=True)
        try:
            run([ghidra,workspace,'REA_Public_Sample','-import',binary,
                 '-scriptPath',script,'-postScript','REASmoke.java','import',first,
                 '-analysisTimeoutPerFile','45'],timeout=150)
            run([ghidra,workspace,'REA_Public_Sample','-process',name,
                 '-scriptPath',script,'-postScript','REASmoke.java','reopen',second,
                 '-analysisTimeoutPerFile','45'],timeout=150)
            a=json.loads(first.read_text());b=json.loads(second.read_text())
            if a['function_count']!=b['function_count'] or a['memory_block_count']!=b['memory_block_count'] or a['image_base']!=b['image_base']:
                raise RuntimeError('Ghidra project changed across reopen')
            out['ghidra']={'status':'imported_saved_reopened','functions':b['function_count'],
                           'memory_blocks':b['memory_block_count']}
        except Exception as exc:
            out['ghidra']={'status':'failed','reason':str(exc)[:400]}
    else:
        out['ghidra']={'status':'not_installed'}
    out['status']='success' if out['python']['status']=='executed' and out['ghidra']['status']=='imported_saved_reopened' else 'partial'
    return out


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--ghidra',default='')
    p.add_argument('--self-test',action='store_true')
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='rea-public-') as d:
        base=Path(d)
        try:
            if a.self_test:
                name='rea-synthetic.elf'; raw=sample_fixture(base/'fixture.elf')
                job_id='00000000-0000-4000-8000-000000000001'
                sha=hashlib.sha256(raw).hexdigest()
            else:
                name=os.environ.get('REA_SAMPLE_NAME','')
                job_id=safe_job_id(os.environ.get('REA_CLOUD_JOB_ID',''))
                if not NAME_RE.fullmatch(name):raise ValueError('Invalid filename')
                raw,sha=read_binary(os.environ.get('REA_SAMPLE_B64',''),os.environ.get('REA_SAMPLE_SHA',''))
            output=inspect(raw,sha,name,job_id,a.ghidra,base)
        except Exception as exc:
            output={'schema':'rea_cloud_public_sample_v1','status':'rejected',
                    'reason':str(exc)[:500], 'job_id':os.environ.get('REA_CLOUD_JOB_ID','')[:64],
                    'cpp_reconstructed':False,'ps4_execution_verified':False}
    a.output.write_text(json.dumps(output,indent=2,sort_keys=True)+'\n')
    print('REA_PUBLIC_JOB_SUMMARY '+json.dumps({k:output.get(k) for k in ('job_id','status','python','sqlite','ghidra')}))
    if a.self_test and output['status']!='success':raise SystemExit('Cloud selftest failed')

if __name__=='__main__':main()