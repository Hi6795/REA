#!/usr/bin/env python3
"""Conservative ABI-unproven type layout views and call-site constraint propagation.

Raw access widths and offsets are facts; pointer identities and argument mappings
are hypotheses. Avoid deriving original class names, inheritance, exact sizeof,
field signedness or function prototypes not supported by executable evidence.
"""
from __future__ import annotations
import argparse, collections, json, re, shutil, sqlite3, subprocess
from pathlib import Path
from advanced_recovery import make_cfg, lift_ssa, ARG_REGS

SCHEMA='''
CREATE TABLE IF NOT EXISTS advanced_type_propagation(module TEXT,caller_rva INTEGER,call_rva INTEGER,
 callee_rva INTEGER,caller_subject TEXT,callee_subject TEXT,candidate TEXT,
 evidence_json TEXT,confidence TEXT,PRIMARY KEY(module,caller_rva,call_rva,callee_rva,caller_subject,callee_subject,candidate));
'''

def inspect_layout(rows,fn,arg):
    fields=collections.defaultdict(set)
    for subject,type_name,pc in rows:
        m=re.fullmatch(r'arg(\d+)\.field_0x([0-9A-F]+)',subject)
        if not m or int(m.group(1))!=arg:continue
        width=int(type_name.removeprefix('uint').removesuffix('_t'))
        fields[int(m.group(2),16)].add(width)
    if not fields:return None,'no_fields'
    intervals=[]
    for off,widths in sorted(fields.items()):
        if len(widths)!=1:return None,'conflicting_access_widths'
        width=next(iter(widths))
        if width not in (8,16,32,64):return None,'unsupported_field_width'
        intervals.append((off,off+width//8,width))
    if any(x[1]>y[0] for x,y in zip(intervals,intervals[1:])):return None,'overlapping_field_accesses'
    if intervals[-1][1]>4096:return None,'layout_max_extent_over_4096'
    if len(intervals)<2:return None,'insufficient_fields_for_struct_view'
    return intervals,None


def generate_layout_view(fn,arg,intervals):
    name=f'RF_evidence_{fn:08X}_arg{arg}'
    out=[f'// eboot.bin RVA 0x{fn:X}, arg{arg}: observed non-overlapping access widths only.',
          '// This is a packed VIEW of observed bytes, not the original class or ABI size.',
          '#pragma pack(push, 1)',f'struct {name} {{']
    last=0
    for start,end,width in intervals:
        if start>last:out.append(f'  std::byte unknown_0x{last:X}[{start-last}];')
        out.append(f'  std::uint{width}_t field_0x{start:X};')
        last=end
    out.append('};')
    out.append('#pragma pack(pop)')
    for start,end,width in intervals:
        out.append(f'static_assert(offsetof({name}, field_0x{start:X}) == {start});')
    out.append(f'static_assert(sizeof({name}) >= {last});')
    return '\n'.join(out)+'\n'


def propagate(con,max_calls=5000):
    records=con.execute('''SELECT DISTINCT e.function_rva,e.src_rva,e.dst_rva,t.subject,t.candidate FROM edges e
      JOIN advanced_type_evidence t ON t.module=e.module AND t.function_rva=e.dst_rva
      WHERE e.module='eboot.bin' AND e.kind='call'
      ORDER BY e.function_rva,e.src_rva LIMIT ?''',(max_calls,)).fetchall()
    bycaller=collections.defaultdict(list)
    for record in records:bycaller[record[0]].append(record)
    total=0
    for caller,calls in bycaller.items():
        f=con.execute('SELECT size FROM functions WHERE module=? AND rva=?',('eboot.bin',caller)).fetchone()
        if not f:continue
        ins=[dict(rva=a,size=b,encoding=c,asm=d,mnemonic=e) for a,b,c,d,e in con.execute(
            'SELECT rva,size,encoding,asm,mnemonic FROM instructions WHERE module="eboot.bin" AND function_rva=? ORDER BY rva',(caller,))]
        if not ins:continue
        ir=lift_ssa(make_cfg(caller,f[0],ins))
        node_by_pc={x['rva']:x for x in ir['nodes']}
        for c,callpc,callee,subject,width in calls:
            m=re.match(r'arg([0-5])\.field_0x([A-Fa-f0-9]+)',subject)
            if not m:continue
            arg_num=int(m.group(1))
            node=node_by_pc.get(callpc)
            if not node:continue
            effect=next((x for x in node['effects'] if x['kind']=='call'),None)
            if not effect or effect.get('target')!=callee:continue
            regs=effect.get('argument_ssa',{})
            passed=regs.get(ARG_REGS[arg_num])
            if not passed or not passed.startswith('%entry_'):continue
            inputreg=passed[len('%entry_'):]
            if inputreg not in ARG_REGS:continue
            caller_index=ARG_REGS.index(inputreg)
            inherited=f'arg{caller_index}.field_0x{m.group(2)}'
            ev=dict(proven_call_target=callee,call_pc=callpc,
                    observed_callee_field=subject,abi_hypothesis='integer register convention not verified on PS4',
                    passed_ssa=passed,context='must preserve ABI hypothesis, not a verified structure identity')
            con.execute('INSERT OR IGNORE INTO advanced_type_propagation VALUES (?,?,?,?,?,?,?,?,?)',
                        ('eboot.bin',caller,callpc,callee,inherited,subject,width,json.dumps(ev,sort_keys=True),
                         'ABI_hypothesis_only'))
            total+=1
    return dict(candidate_call_records=len(records),propagation_attempts=total)


def emit(project,max_views=2000):
    project=Path(project);con=sqlite3.connect(project/'analysis/functions.sqlite');con.executescript(SCHEMA)
    raw=con.execute('SELECT function_rva,subject,candidate,instruction_rva FROM advanced_type_evidence WHERE module="eboot.bin" ORDER BY function_rva,subject').fetchall()
    groups=collections.defaultdict(list)
    for fn,subject,candidate,pc in raw:groups[fn].append((subject,candidate,pc))
    views=[];failures=collections.Counter()
    for fn,records in groups.items():
        args=sorted({int(m.group(1)) for sub,_,__ in records if (m:=re.match(r'arg(\d+)\.',sub))})
        for arg in args:
            intervals,reason=inspect_layout(records,fn,arg)
            if reason:failures[reason]+=1;continue
            views.append((fn,arg,intervals))
            if len(views)>=max_views:break
        if len(views)>=max_views:break
    out=project/'reconstructed'/'include'/'recovered_type_layout_views.hpp'
    out.parent.mkdir(parents=True,exist_ok=True)
    header='#pragma once\n#include <cstddef>\n#include <cstdint>\n\n'
    out.write_text(header+'\n'.join(generate_layout_view(fn,arg,layout) for fn,arg,layout in views))
    compiler=shutil.which('clang++') or shutil.which('g++')
    source=project/'build'/'compile_type_views.cpp'
    source.parent.mkdir(parents=True,exist_ok=True)
    source.write_text('#include "../reconstructed/include/recovered_type_layout_views.hpp"\nint main(){return 0;}\n')
    cmd=[compiler,'-std=c++20','-Wall','-Wextra','-Werror','-pedantic','-fsyntax-only',str(source)]
    result=subprocess.run(cmd,capture_output=True,text=True,timeout=120)
    with con:prop=propagate(con)
    all_count=con.execute('select count(*) from advanced_type_propagation').fetchone()[0]
    out_summary=dict(observed_evidence_records=len(raw),function_ranges_with_observed_fields=len(groups),
                     evidence_views_generated=len(views),header=str(out.relative_to(project)),
                     compilation=dict(compiler=compiler,exit_code=result.returncode,stderr=result.stderr[-5000:]),
                     skipped_views_by_reason=dict(failures),call_site_propagation=prop,
                     propagated_candidate_records=all_count,
                     status='Raw field access constraints and minimally sized packed views only. Original C++ class/type identity not established.')
    (project/'validation'/'type_recovery_report.json').write_text(json.dumps(out_summary,indent=2)+'\n')
    con.close();return out_summary


def main():
    ap=argparse.ArgumentParser();ap.add_argument('--project',required=True);ap.add_argument('--max-views',type=int,default=2000)
    a=ap.parse_args();print(json.dumps(emit(a.project,a.max_views),indent=2))
if __name__=='__main__':main()