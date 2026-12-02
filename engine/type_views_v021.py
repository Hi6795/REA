#!/usr/bin/env python3
"""Generate conservative offset-layout C++ views from revised semantic evidence.

Writes a *new* header. Never replaces v0.2 headers or treats observed offsets
as proven class layouts, object sizes, signedness, or ABI signatures.
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import shutil
import sqlite3
import subprocess
from pathlib import Path

try:
    from type_recovery import inspect_layout, generate_layout_view
except ImportError:
    from engine.type_recovery import inspect_layout, generate_layout_view


def emit(project, max_views=2000):
    project=Path(project)
    overlay=project/'analysis'/'semantic_revisions_v021.sqlite'
    if not overlay.is_file():
        raise FileNotFoundError('Run engine/semantic_refresh.py first')
    with sqlite3.connect(f'file:{overlay.resolve()}?mode=ro',uri=True) as con:
        rows=con.execute('''SELECT function_rva,subject,candidate,instruction_rva
         FROM type_revisions WHERE module='eboot.bin'
         ORDER BY function_rva,subject,instruction_rva''').fetchall()
    groups=collections.defaultdict(list)
    for fn,subject,candidate,pc in rows:
        groups[fn].append((subject,candidate,pc))
    views=[];skips=collections.Counter()
    for fn,records in groups.items():
        args=sorted({int(m.group(1)) for sub,_,_ in records
                     if (m:=re.fullmatch(r'arg(\d+)\.field_0x[0-9A-F]+',sub))})
        for arg in args:
            layout,reason=inspect_layout(records,fn,arg)
            if reason:skips[reason]+=1;continue
            views.append((fn,arg,layout))
            if len(views)>=max_views:break
        if len(views)>=max_views:break
    head=project/'reconstructed/include/recovered_type_layout_views_v021.hpp'
    head.parent.mkdir(parents=True,exist_ok=True)
    head.write_text('#pragma once\n#include <cstddef>\n#include <cstdint>\n'
                    '// Inferred observation layouts from semantic revision v0.2.1; NOT verified original classes.\n\n'
                    + '\n'.join(generate_layout_view(fn,arg,layout) for fn,arg,layout in views))
    source=project/'build'/'compile_type_views_v021.cpp'
    source.parent.mkdir(parents=True,exist_ok=True)
    source.write_text('#include "../reconstructed/include/recovered_type_layout_views_v021.hpp"\nint main(){return 0;}\n')
    compiler=shutil.which('clang++') or shutil.which('g++')
    if compiler:
        test=subprocess.run([compiler,'-std=c++20','-Wall','-Wextra','-Werror','-pedantic',
                             '-fsyntax-only',str(source)],capture_output=True,text=True,timeout=90)
        compilation=dict(compiler=compiler,exit_code=test.returncode,stderr=test.stderr[-2000:])
    else:
        compilation=dict(compiler=None,exit_code=None,error='compiler unavailable; no compilation claim')
    report=dict(version='0.2.1-semantic-safety',input='semantic_revisions_v021.sqlite/type_revisions',
                observed_field_accesses=len(rows),function_ranges_with_field_accesses=len(groups),
                views_generated=len(views),rejected_by_reason=dict(skips),
                header='reconstructed/include/recovered_type_layout_views_v021.hpp',
                compilation=compilation,
                layout_identity_verified=False,PS4_ABI_verified=False)
    path=project/'validation'/'type_views_v021.json'
    path.write_text(json.dumps(report,indent=2)+'\n')
    return report


def main():
    a=argparse.ArgumentParser()
    a.add_argument('--project',required=True)
    a.add_argument('--max-views',type=int,default=2000)
    ns=a.parse_args()
    if ns.max_views<1:a.error('--max-views must be >=1')
    print(json.dumps(emit(ns.project,ns.max_views),indent=2))

if __name__=='__main__':main()