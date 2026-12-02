#!/usr/bin/env python3
"""Compile and execute ONLY bounded proven-memory-free, acyclic, direct-flow functions.
The reference binary executes original machine bytes in an isolated subprocess;
this is host-only differential evidence, NOT full binary or PS4 equivalence.
"""
from __future__ import annotations
import argparse, ctypes, json, os, random, shutil, sqlite3, subprocess, sys, time
from pathlib import Path


def compile_project(project):
    con=sqlite3.connect(project/'analysis/functions.sqlite')
    rows=con.execute('SELECT function_rva,path FROM advanced_source_artifacts WHERE module="eboot.bin" ORDER BY function_rva').fetchall()
    con.close()
    if not rows:return dict(status='no_generated_sources')
    build=project/'build';build.mkdir(parents=True,exist_ok=True)
    compiled=build/'aggregate_advanced.cpp';compiled.write_text('\n'.join((project/path).read_text() for rva,path in rows))
    compiler=shutil.which('clang++') or shutil.which('g++')
    assert compiler,'no native C++ compiler available'
    args=[compiler,'-std=c++20','-O2','-shared','-fPIC','-Wall','-Wextra','-Werror','-Wno-unused-parameter',
          '-Wno-unused-label',str(compiled),'-o',str(build/'libadvanced.so')]
    compile_run=subprocess.run(args,capture_output=True,text=True,timeout=120)
    compilation=dict(compiler=compiler,units=len(rows),compile_exit_code=compile_run.returncode,
                     compiler_stderr=compile_run.stderr[-10000:],linked_shared_library=compile_run.returncode==0)
    (project/'validation/advanced_compilation.json').write_text(json.dumps(compilation,indent=2)+'\n')
    if compile_run.returncode:return compilation
    con=sqlite3.connect(project/'analysis/functions.sqlite')
    asm=['.intel_syntax noprefix','.text']
    for rva,_ in rows:
        asm+=['.p2align 4',f'.globl rf_reference_{rva:08X}',f'.type rf_reference_{rva:08X}, @function',f'rf_reference_{rva:08X}:']
        for hexbytes, in con.execute('SELECT encoding FROM instructions WHERE module="eboot.bin" AND function_rva=? ORDER BY rva',(rva,)):
            asm.append('  .byte '+', '.join('0x'+hexbytes[n:n+2] for n in range(0,len(hexbytes),2)))
        asm.append(f'.size rf_reference_{rva:08X}, .-rf_reference_{rva:08X}')
    asm+=['.section .note.GNU-stack,"",@progbits']
    (build/'native_advanced_references.S').write_text('\n'.join(asm)+'\n')
    assembly_compile=subprocess.run([compiler,'-O2','-shared','-fPIC',str(build/'native_advanced_references.S'),
                                      '-o',str(build/'libadvanced_references.so')],capture_output=True,text=True,timeout=90)
    compilation['reference_compile_exit_code']=assembly_compile.returncode
    compilation['reference_compile_stderr']=assembly_compile.stderr[-10000:]
    (project/'validation/advanced_compilation.json').write_text(json.dumps(compilation,indent=2)+'\n')
    con.close()
    return compilation


def test_worker(project):
    con=sqlite3.connect(project/'analysis/functions.sqlite');rows=[x[0] for x in con.execute('SELECT function_rva FROM advanced_source_artifacts ORDER BY function_rva')];con.close()
    a=ctypes.CDLL(str(project/'build/libadvanced.so'));b=ctypes.CDLL(str(project/'build/libadvanced_references.so'))
    rng=random.Random(0x20261201)
    failures=[];cases=0;passed=0
    for rva in rows:
        src=getattr(a,f'rf_cfg_{rva:08X}');ref=getattr(b,f'rf_reference_{rva:08X}')
        src.argtypes=ref.argtypes=[ctypes.c_uint64]*6;src.restype=ref.restype=ctypes.c_uint64
        vectors=[]
        extremes=(0,1,2,3,4,5,7,31,255,256,0x7fffffff,0x80000000,0xffffffff,0x100000000,
                  0x7fffffffffffffff,0x8000000000000000,0xffffffffffffffff)
        for aidx in range(6):
            for x in extremes:
                values=[0]*6;values[aidx]=x;vectors.append(values)
        vectors+= [[rng.getrandbits(64) for _ in range(6)] for _ in range(64)]
        for args in vectors:
            cases+=1
            expected=ref(*args);actual=src(*args)
            if actual != expected:
                failures.append(dict(rva=f'0x{rva:08X}',inputs=args,reference=expected,source=actual))
                break
        else:passed+=1
    output=dict(test_platform='Linux x86-64, not PS4',test_kind='bounded host differential, 6 uint64 hypothesis inputs',
                case_count=cases,function_count=len(rows),passed_functions=passed,failed_functions=len(failures),
                failures=failures[:30],scope='no memory, no calls, direct branches, acyclic, fully mapped FDE byte ranges')
    (project/'validation/advanced_differential.json').write_text(json.dumps(output,indent=2)+'\n')
    return len(failures)==0


def main():
    ap=argparse.ArgumentParser();ap.add_argument('--project',required=True);ap.add_argument('--worker',action='store_true')
    args=ap.parse_args();project=Path(args.project).resolve()
    if args.worker:sys.exit(0 if test_worker(project) else 1)
    compilation=compile_project(project)
    if compilation.get('compile_exit_code')!=0 or compilation.get('reference_compile_exit_code')!=0:
        print(json.dumps(compilation,indent=2));sys.exit(1)
    worker=subprocess.run([sys.executable,__file__,'--worker','--project',str(project)],capture_output=True,text=True,timeout=90)
    report=project/'validation/advanced_differential.json'
    if worker.returncode:
        diagnostic=dict(worker_exit=worker.returncode,stderr=worker.stderr[-3000:])
        if report.exists():diagnostic['last_report']=json.loads(report.read_text())
        print(json.dumps(diagnostic,indent=2));sys.exit(1)
    print(report.read_text())
if __name__=='__main__':main()