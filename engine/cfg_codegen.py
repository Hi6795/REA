#!/usr/bin/env python3
"""Strict memory-free multi-block x86-64 -> compilable C++20 lowering.

Uses only verifiable instruction semantics with complete byte coverage and
must-defined register/flag dataflow. Unsupported bodies remain unresolved.
This intentionally does not claim original function prototypes or PS4 ABI.
"""
from __future__ import annotations
import argparse, collections, json, re, shutil, sqlite3, subprocess, time
from pathlib import Path
from advanced_recovery import ARG_REGS, REG_SIZES, CONDITIONS, make_cfg, parse_parts, lift_ssa
from reverse_forge import branch_target

ALLOWED={'mov','movabs','movsxd','xor','and','or','add','sub','cmp','test',
         'nop','endbr64','ret','jmp','jmpq'} | set(CONDITIONS)
CFLAGS=('cf','zf','sf','of','pf')
CALLER_SAVED={'rax','rcx','rdx','rsi','rdi','r8','r9','r10','r11'}
CONDITION_CPP={
    'je':'zf','jz':'zf','jne':'!zf','jnz':'!zf',
    'ja':'!cf && !zf','jnbe':'!cf && !zf','jae':'!cf','jnb':'!cf','jnc':'!cf',
    'jb':'cf','jc':'cf','jnae':'cf','jbe':'cf || zf','jna':'cf || zf',
    'jg':'!zf && (sf == of)','jnle':'!zf && (sf == of)',
    'jge':'sf == of','jnl':'sf == of','jl':'sf != of','jnge':'sf != of',
    'jle':'zf || (sf != of)','jng':'zf || (sf != of)',
    'js':'sf','jns':'!sf','jo':'of','jno':'!of',
    'jp':'pf','jpe':'pf','jnp':'!pf','jpo':'!pf',
}

def reg_info(s):
    return REG_SIZES.get(s)

def get_read_write(ins):
    """Return must-defined dataflow (inputs, outputs) or reason to reject."""
    m=ins['mnemonic'];parts=parse_parts(ins['asm'])
    if m not in ALLOWED:return None,'opcode_not_supported'
    if m in ('nop','endbr64'):return (set(),set()),None
    if m=='ret':return ({'rax'},set()),None
    if m in ('jmp','jmpq'):return (set(),set()),None
    if m in CONDITION_CPP:
        return (set(CONDITIONS[m]),set()),None
    if len(parts)!=2:return None,'operand_count'
    dst,src=parts
    if any(x in dst+src for x in ('[',']','ptr','xmm','ymm','zmm','fs:','gs:')):return None,'memory_or_vector_operand'
    d=reg_info(dst)
    if d is None or d[1] not in (32,64):return None,'destination_register_width'
    if d[0] not in CALLER_SAVED:return None,'callee_saved_write_not_proven'
    s=reg_info(src)
    if s:
        if s[1] not in (32,64):return None,'source_register_width'
        if m not in ('mov','movabs','movsxd') and d[1]!=s[1]:return None,'operand_width_mismatch'
    else:
        try:int(src,0)
        except ValueError:return None,'source_not_register_or_integer'
    read=set()
    if s and not (m in ('xor',) and src==dst):read.add(s[0])
    if m not in ('mov','movabs','movsxd') and not (m=='xor' and dst==src):read.add(d[0])
    write=set() if m in ('cmp','test') else {d[0]}
    if m in ('add','sub','cmp','test','xor','and','or'):write.update(CFLAGS)
    return (read,write),None


def must_defined(cfg):
    blocks={b['start']:b for b in cfg['blocks']}
    if not blocks:return False,'no_cfg',None
    entry=cfg['blocks'][0]['start'];reachable={entry};q=[entry]
    while q:
        a=q.pop()
        for s in blocks[a]['successors']:
            if s not in reachable:reachable.add(s);q.append(s)
    if len(reachable)!=len(blocks):return False,'unreachable_decoded_block',None
    universe=set(CALLER_SAVED)|set(CFLAGS)
    in_def={b:universe.copy() for b in blocks};out_def={b:universe.copy() for b in blocks}
    in_def[entry]=set(ARG_REGS)
    for _ in range(100):
        changed=False
        for start,b in blocks.items():
            if start==entry:incoming=set(ARG_REGS)
            else:
                if not b['predecessors']:return False,'no_predecessor',None
                incoming=set.intersection(*(out_def[p] for p in b['predecessors']))
            state=set(incoming)
            for ins in b['instructions']:
                use,why=get_read_write(ins)
                if why:return False,why,None
                state|=use[1]
            if incoming!=in_def[start] or state!=out_def[start]:
                in_def[start]=incoming;out_def[start]=state;changed=True
        if not changed:break
    else:return False,'must_def_fixpoint_budget',None
    for start,b in blocks.items():
        have=set(in_def[start])
        for ins in b['instructions']:
            sets,why=get_read_write(ins)
            if why:return False,why,None
            rd,wr=sets
            if rd-have:return False,'uninitialized_'+','.join(sorted(rd-have)),None
            have|=wr
    return True,None,dict(in_def=in_def,out_def=out_def)


def expr(s):
    r=reg_info(s)
    if r:
        root,width=r
        return ('uint32_t('+root+')' if width==32 else root),width
    try:return 'uint64_t('+str(int(s,0))+')',None
    except ValueError:raise ValueError('unsupported expr '+s)


def generate_function(module,rva,size,insns):
    """Generate only with complete contiguous decoded coverage and verified branch targets."""
    if not insns:return None,'no_instructions'
    start=rva;end=rva+size
    sorted_ins=sorted(insns,key=lambda x:x['rva'])
    current=start
    for i in sorted_ins:
        if i['rva']!=current:return None,'non_contiguous_bytes'
        current+=i['size']
    if current!=end:return None,'incomplete_function_range'
    if sorted_ins[-1]['mnemonic']!='ret':return None,'function_tail_not_ret'
    if len(insns)>80:return None,'instruction_count_budget'
    cfg=make_cfg(rva,size,sorted_ins)
    if cfg['issues']:return None,'cfg_issues_'+cfg['issues'][0]['reason']
    if lift_ssa(cfg)['support']!='complete_for_modeled_instructions':return None,'IR_semantics_unresolved'
    # Avoid executing possibly non-terminating loops in the differential harness.
    byblock={b['start']:b for b in cfg['blocks']}
    color={}
    def cyclic(pc):
        if color.get(pc)==1:return True
        if color.get(pc)==2:return False
        color[pc]=1
        for dst in byblock[pc]['successors']:
            if cyclic(dst):return True
        color[pc]=2
        return False
    if cyclic(cfg['blocks'][0]['start']):return None,'backedge_requires_loop_proof'
    ok,reason,info=must_defined(cfg)
    if not ok:return None,reason
    generated=[]
    for i in sorted_ins:
        m=i['mnemonic'];parts=parse_parts(i['asm']);pc=i['rva']
        generated.append(f'  L_{pc:X}: ; // {pc:08X}: {i["encoding"]} | {i["asm"]}')
        if m in ('nop','endbr64'):continue
        if m=='ret':generated.append('  return rax;');continue
        if m in ('jmp','jmpq') or m in CONDITION_CPP:
            target=branch_target(bytes.fromhex(i['encoding']),pc)
            if target is None:return None,'unresolved_jump'
            if m in ('jmp','jmpq'):generated.append(f'  goto L_{target:X};')
            else:generated.append(f'  if ({CONDITION_CPP[m]}) goto L_{target:X};')
            continue
        dst,src=parts;root,width=reg_info(dst)
        val,srcwidth=expr(src)
        if m in ('mov','movabs'):
            generated.append(f'  {root} = '+(f'uint32_t({val});' if width==32 else f'uint64_t({val});'))
            continue
        if m=='movsxd':
            if width!=64 or srcwidth!=32:return None,'movsxd_width'
            generated.append(f'  {root} = uint64_t(int64_t(int32_t({val})));')
            continue
        # Explicit width-truncated intermediates prevent signed overflow UB.
        mask='UINT64_C(0xFFFFFFFF)' if width==32 else 'UINT64_MAX'
        sign='UINT64_C(0x80000000)' if width==32 else 'UINT64_C(0x8000000000000000)'
        generated.extend([f'  _mask = {mask}; _sign = {sign};',f'  _a = ({root}) & _mask;',
                          f'  _b = ({val}) & _mask;'])
        if m=='xor' and dst==src:
            generated[-2]='  _a = 0;' # does not read uninitialized destination
            generated[-1]='  _b = 0;' # xor reg,reg also does not read the source
        if m in ('add','sub','cmp','test','xor','and','or'):
            opname={'add':'+','sub':'-','cmp':'-','test':'&','xor':'^','and':'&','or':'|'}[m]
            generated.append(f'  _r = (_a {opname} _b) & _mask;')
            if m in ('sub','cmp'):
                generated+=['  cf = _a < _b;', '  of = (((_a ^ _b) & (_a ^ _r) & _sign) != 0);']
            elif m=='add':
                generated+=['  cf = _r < _a;', '  of = (((~(_a ^ _b)) & (_a ^ _r) & _sign) != 0);']
            else:generated+=['  cf = false;', '  of = false;']
            generated+=['  zf = (_r == 0);','  sf = (_r & _sign) != 0;',
                        '  pf = (__builtin_parity(unsigned(_r & 255)) == 0);']
            if m not in ('cmp','test'):generated.append(f'  {root} = _r;')
            continue
        return None,'unexpected_codegen_opcode'
    signature=', '.join('uint64_t arg'+str(k) for k in range(6))
    variable_decls=['[[maybe_unused]] uint64_t '+root+';' for root in sorted(CALLER_SAVED)]
    variable_decls += ['[[maybe_unused]] bool '+f+';' for f in CFLAGS]
    init=['  '+reg+' = arg'+str(k)+';' for k,reg in enumerate(ARG_REGS)]
    code=(f'// Verified encoding and CFG: {module} RVA 0x{rva:X}, FDE range 0x{size:X}.\n'
          f'// Signature is a host testing hypothesis, NOT original PS4 ABI/type proof.\n'
          '#include <cstdint>\n'
          f'extern "C" uint64_t rf_cfg_{rva:08X}({signature}) {{\n'
          + '\n'.join('  '+s for s in variable_decls)+'\n'
          +''.join('  [[maybe_unused]] uint64_t '+v+';\n' for v in ('_a','_b','_r','_mask','_sign'))
          +'\n'.join(init)+'\n'
          +'\n'.join(generated)+'\n}\n')
    return code,None


def generate_batch(project,limit=1000,max_size=160,scan=20000):
    project=Path(project);con=sqlite3.connect(project/'analysis/functions.sqlite')
    con.execute('''CREATE TABLE IF NOT EXISTS advanced_source_artifacts(
      module TEXT,function_rva INTEGER,path TEXT,signature TEXT,method TEXT,validation TEXT,evidence_json TEXT,
      PRIMARY KEY(module,function_rva))''')
    rows=con.execute('''SELECT f.rva,f.size FROM functions f WHERE f.module='eboot.bin' AND f.state='fully_decoded'
      AND f.size<=? AND f.size>5 AND f.insn_count BETWEEN 2 AND 80
      AND NOT EXISTS (SELECT 1 FROM source_artifacts s WHERE s.module=f.module AND s.function_rva=f.rva)
      AND NOT EXISTS (SELECT 1 FROM advanced_source_artifacts x WHERE x.module=f.module AND x.function_rva=f.rva)
      ORDER BY f.rva LIMIT ?''',(max_size,scan)).fetchall()
    stats=collections.Counter();items=[]
    for rva,size in rows:
        ins=[dict(rva=a,size=b,encoding=c,asm=d,mnemonic=e) for a,b,c,d,e in
             con.execute('SELECT rva,size,encoding,asm,mnemonic FROM instructions WHERE module=? AND function_rva=? ORDER BY rva',('eboot.bin',rva))]
        code,reason=generate_function('eboot.bin',rva,size,ins)
        if code is None:stats[reason]+=1;continue
        path=project/'reconstructed'/'cfg_register_only'/f'rf_cfg_{rva:08X}.cpp'
        path.parent.mkdir(parents=True,exist_ok=True);path.write_text(code)
        items.append((rva,size,str(path.relative_to(project)),ins))
        stats['generated']+=1
        if len(items)>=limit:break
    for rva,size,path,ins in items:
        con.execute('INSERT OR IGNORE INTO advanced_source_artifacts VALUES (?,?,?,?,?,?,?)',
                    ('eboot.bin',rva,path,f'uint64_t rf_cfg_{rva:08X}(uint64_t arg0, uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4, uint64_t arg5)',
                     'strict_register_cfg_codegen','not_yet_differential_tested',json.dumps({'rva':rva,'size':size,'bytes':[i['encoding'] for i in ins]})))
    con.commit();con.close()
    out=dict(candidate_ranges_scanned=len(rows),generated=len(items),rejected_by_reason=dict(stats),
             original_artifacts_preserved=True,behavior_equivalence='unverified_pending_tests')
    (project/'validation'/'cfg_codegen_pass.json').write_text(json.dumps(out,indent=2)+'\n')
    return out


def main():
    ap=argparse.ArgumentParser();ap.add_argument('--project',required=True);ap.add_argument('--limit',type=int,default=1000)
    ap.add_argument('--max-size',type=int,default=160);ap.add_argument('--scan',type=int,default=20000)
    a=ap.parse_args();print(json.dumps(generate_batch(a.project,a.limit,a.max_size,a.scan),indent=2))
if __name__=='__main__':main()