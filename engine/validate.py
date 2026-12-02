#!/usr/bin/env python3
"""Compile and native differential-test ONLY the whitelisted straight-line functions.
Executing untrusted bytes is intentionally restricted by whitelist and must only
run in a disposable, authorized local test environment.
"""
import argparse,ctypes,hashlib,json,os,random,re,shutil,sqlite3,subprocess,tempfile
from pathlib import Path

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--project',required=True);ap.add_argument('--skip-runtime',action='store_true')
    opts=ap.parse_args();project=Path(opts.project)
    db=sqlite3.connect(project/'analysis/functions.sqlite')
    items=db.execute('SELECT s.function_rva,s.path,s.signature,s.evidence FROM source_artifacts s ORDER BY s.function_rva').fetchall()
    files=[str(project/i[1]) for i in items]
    pval=project/'validation';pval.mkdir(parents=True,exist_ok=True)
    out=project/'build';out.mkdir(exist_ok=True)
    cxx=shutil.which('clang++') or shutil.which('g++')
    if not cxx:raise RuntimeError('no C++ compiler')
    # One translation unit avoids thousands of separate compiler invocations.
    combined=out/'aggregate_recovered.cpp'
    combined.write_text('\n'.join(Path(f).read_text() for f in files))
    args=[cxx,'-std=c++20','-fPIC','-shared','-O1','-Wall','-Wextra','-Werror','-Wno-unused-parameter',
          str(combined),'-o',str(out/'libreconstructed.so')]
    compile_result=subprocess.run(args,capture_output=True,text=True)
    compilation=dict(compiler=cxx,generated_units=len(items),compiler_exit_code=compile_result.returncode,
                     stderr=compile_result.stderr[-10000:],shared_library_created=compile_result.returncode==0)
    (pval/'compilation_report.json').write_text(json.dumps(compilation,indent=2)+'\n')
    print('compile',len(items),'units:',compile_result.returncode,flush=True)
    if compile_result.returncode:return
    if opts.skip_runtime:return
    # Use reference assembly assembled with host toolchain. Only instructions previously
    # accepted by the conservative register-only source generator may be invoked.
    # This test DOES NOT establish PS4-specific calling conventions or full equivalence.
    assembly=['.intel_syntax noprefix','.text']
    accepted=[]
    for rva,path,sig,evidence in items:
        e=json.loads(evidence)
        ins=e['instructions']
        if len(ins)>32 or any(i['mnemonic'] not in ('mov','movabs','xor','add','sub','and','or','nop','endbr64','ret') for i in ins):
            continue
        if any(('[' in i['asm'] or 'ptr' in i['asm']) for i in ins):continue
        ref=f'reference_{rva:08X}'
        assembly.extend([f'.globl {ref}',f'.type {ref}, @function',f'{ref}:'])
        for i in ins:
            bb=bytes.fromhex(i['encoding']);assembly.append('  .byte '+', '.join(f'0x{b:02x}' for b in bb))
        assembly.append(f'.size {ref}, .-{ref}')
        accepted.append((rva,sig))
    assembly.append('.section .note.GNU-stack,"",@progbits')
    asm_path=out/'native_references.S';asm_path.write_text('\n'.join(assembly)+'\n')
    res=subprocess.run([cxx,'-shared','-fPIC',str(asm_path),'-o',str(out/'libreferences.so')],capture_output=True,text=True)
    if res.returncode:
        (pval/'differential_report.json').write_text(json.dumps(dict(failure=res.stderr,compilation_exit_code=res.returncode),indent=2));return
    original=ctypes.CDLL(str(out/'libreferences.so'));recovered=ctypes.CDLL(str(out/'libreconstructed.so'))
    rng=random.Random(0x52F0A3E);failed=[];sample_count=0;success=0
    for rva,sig in accepted:
        params=sig.split('(',1)[1].split(')',1)[0]
        nargs=params.count('uint64_t')
        a=getattr(original,f'reference_{rva:08X}');b=getattr(recovered,f'recovered_{rva:08X}')
        a.restype=ctypes.c_uint64;b.restype=ctypes.c_uint64
        a.argtypes=[ctypes.c_uint64]*nargs;b.argtypes=[ctypes.c_uint64]*nargs
        values=[[0]*nargs,[1]*nargs,[(1<<64)-1]*nargs]
        values.extend([[rng.getrandbits(64) for _ in range(nargs)] for _ in range(25)])
        for v in values:
            sample_count+=1
            got=a(*v);want=b(*v)
            if got!=want:
                failed.append(dict(rva=hex(rva),args=v,machine_return=got,generated_return=want))
                break
        else:success+=1
    result=dict(test_platform='Linux x86-64 host (NOT PlayStation 4)',test_kind='function return-value differential',
                whitelist='only straight-line, bounded, memory-free register operations and ret',
                tested_functions=len(accepted),passed_functions=success,failed_functions=len(failed),
                passed_input_cases=sample_count-len(failed),first_failures=failed[:15],
                behavioral_equivalence='only for tested functions and input cases on host')
    (pval/'differential_report.json').write_text(json.dumps(result,indent=2)+'\n')
    print('native host differential',success,'/',len(accepted),'functions;',sample_count,'test cases',flush=True)

if __name__=='__main__':main()