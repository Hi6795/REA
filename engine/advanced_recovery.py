#!/usr/bin/env python3
"""Incremental evidence-preserving CFG, SSA IR, and conservative type constraints.

Extension of reverse_forge.py; NEVER resets or replaces original tables. Assumptions
are recorded, and a decoded instruction is not equivalent to verified behavior.
"""
from __future__ import annotations
import argparse, collections, hashlib, json, re, sqlite3, struct, sys, time
from pathlib import Path

try:
    from reverse_forge import branch_target, elf_parse, va_to_file, filehash
except ImportError:
    from engine.reverse_forge import branch_target, elf_parse, va_to_file, filehash

EXTENSION_SCHEMA = '''
CREATE TABLE IF NOT EXISTS advanced_runs(
  id INTEGER PRIMARY KEY AUTOINCREMENT, version TEXT NOT NULL, started TEXT DEFAULT CURRENT_TIMESTAMP,
  finish TEXT, binary_sha256 TEXT NOT NULL, parameter_json TEXT, metrics_json TEXT);
CREATE TABLE IF NOT EXISTS advanced_cfg_blocks(
  module TEXT NOT NULL, function_rva INTEGER NOT NULL, block_rva INTEGER NOT NULL,
  end_rva INTEGER NOT NULL, exit_kind TEXT NOT NULL, predecessor_json TEXT NOT NULL,
  successor_json TEXT NOT NULL, confidence TEXT NOT NULL, run_id INTEGER,
  PRIMARY KEY(module,function_rva,block_rva));
CREATE TABLE IF NOT EXISTS advanced_ir(
  module TEXT NOT NULL, function_rva INTEGER NOT NULL, instruction_rva INTEGER NOT NULL,
  ir_json TEXT NOT NULL, semantics_state TEXT NOT NULL, run_id INTEGER,
  PRIMARY KEY(module,function_rva,instruction_rva));
CREATE TABLE IF NOT EXISTS advanced_ssa_phi(
  module TEXT NOT NULL, function_rva INTEGER NOT NULL, block_rva INTEGER NOT NULL,
  variable TEXT NOT NULL, inputs_json TEXT NOT NULL, output TEXT NOT NULL, run_id INTEGER,
  PRIMARY KEY(module,function_rva,block_rva,variable));
CREATE TABLE IF NOT EXISTS advanced_type_evidence(
  module TEXT NOT NULL, function_rva INTEGER NOT NULL, subject TEXT NOT NULL,
  instruction_rva INTEGER NOT NULL, candidate TEXT NOT NULL, evidence_json TEXT NOT NULL, run_id INTEGER,
  PRIMARY KEY(module,function_rva,subject,instruction_rva,candidate));
CREATE TABLE IF NOT EXISTS advanced_repair_audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT, run_id INTEGER, module TEXT NOT NULL,
  function_rva INTEGER NOT NULL, source_rva INTEGER NOT NULL, target_rva INTEGER,
  repair_kind TEXT NOT NULL, decision TEXT NOT NULL, evidence_json TEXT NOT NULL,
  UNIQUE(module,function_rva,source_rva,target_rva,repair_kind));
CREATE TABLE IF NOT EXISTS advanced_issues(
  module TEXT NOT NULL, function_rva INTEGER NOT NULL, instruction_rva INTEGER NOT NULL,
  stage TEXT NOT NULL, problem TEXT NOT NULL, details_json TEXT NOT NULL,
  PRIMARY KEY(module,function_rva,instruction_rva,stage,problem));
CREATE INDEX IF NOT EXISTS advanced_idx_issue_stage ON advanced_issues(stage);
CREATE INDEX IF NOT EXISTS advanced_idx_type_subject ON advanced_type_evidence(subject);
'''
VERSION='0.2.0-evidence'
REG_SIZES={}
for root, aliases in {
 'rax':('rax','eax','ax','al'), 'rbx':('rbx','ebx','bx','bl'),
 'rcx':('rcx','ecx','cx','cl'), 'rdx':('rdx','edx','dx','dl'),
 'rsi':('rsi','esi','si','sil'), 'rdi':('rdi','edi','di','dil'),
 'rbp':('rbp','ebp','bp','bpl'), 'rsp':('rsp','esp','sp','spl'),
 'r8':('r8','r8d','r8w','r8b'), 'r9':('r9','r9d','r9w','r9b'),
 'r10':('r10','r10d','r10w','r10b'), 'r11':('r11','r11d','r11w','r11b'),
 'r12':('r12','r12d','r12w','r12b'), 'r13':('r13','r13d','r13w','r13b'),
 'r14':('r14','r14d','r14w','r14b'), 'r15':('r15','r15d','r15w','r15b'),
}.items():
 for width,name in zip((64,32,16,8),aliases):REG_SIZES[name]=(root,width)
ARG_REGS=('rdi','rsi','rdx','rcx','r8','r9')
GPRS=tuple(dict.fromkeys(base for base,width in REG_SIZES.values()))
FLAGS=('cf','zf','sf','of','pf')
STATE_VARS=GPRS+FLAGS+('mem',)
IR_SUPPORTED={'mov','movabs','lea','movzx','movsx','movsxd','add','sub','xor','and','or','cmp','test','inc','dec',
              'not','neg','shl','shr','sar','push','pop','nop','endbr64','ret','retq', 'call','callq','jmp','jmpq',
              'ud2','int3','hlt'}
CONDITIONS={'je':('zf',), 'jz':('zf',), 'jne':('zf',),'jnz':('zf',),
 'ja':('cf','zf'), 'jnbe':('cf','zf'), 'jbe':('cf','zf'), 'jna':('cf','zf'),
 'jb':('cf',),'jc':('cf',),'jnae':('cf',),'jae':('cf',),'jnb':('cf',),'jnc':('cf',),
 'jg':('zf','sf','of'), 'jnle':('zf','sf','of'), 'jge':('sf','of'), 'jnl':('sf','of'),
 'jl':('sf','of'), 'jnge':('sf','of'), 'jle':('zf','sf','of'), 'jng':('zf','sf','of'),
 'js':('sf',), 'jns':('sf',), 'jo':('of',), 'jno':('of',), 'jp':('pf',),'jpe':('pf',),'jnp':('pf',),'jpo':('pf',)}


def parse_parts(asm):
    """Split Intel operands while respecting bracket nesting."""
    if ' ' not in asm:return []
    operands=asm.split(' ',1)[1].strip(); parts=[];buf='';depth=0
    for char in operands:
        if char=='[':depth+=1
        if char==']':depth-=1
        if char==',' and depth==0:
            parts.append(buf.strip());buf=''
        else:buf+=char
    if buf:parts.append(buf.strip())
    return parts


def parse_memory(s):
    m=re.fullmatch(r'(?:(byte|word|dword|qword|xmmword|ymmword) ptr )?(?:(fs|gs):)?\[([^]]+)\]',s.strip().lower())
    if not m:return None
    width={'byte':8,'word':16,'dword':32,'qword':64,'xmmword':128,'ymmword':256}.get(m.group(1))
    expr=m.group(3).strip()
    terms=re.findall(r'[+-]?\s*[^+-]+',expr)
    base=None;index=None;scale=1;displacement=0;unknown=[]
    for t in terms:
        t=t.replace(' ','');sign=-1 if t.startswith('-') else 1; t=t.lstrip('+-')
        if t in REG_SIZES or t=='rip':
            if base is None and sign==1:base=t
            else:unknown.append(('-' if sign<0 else '')+t)
        elif '*' in t:
            a,b=t.split('*',1)
            if a.isdigit():a,b=b,a
            if a in REG_SIZES and b.isdigit() and int(b) in (1,2,4,8) and sign==1:
                index=a;scale=int(b)
            else:unknown.append(t)
        else:
            try:displacement+=sign*int(t,0)
            except ValueError:unknown.append(t)
    return dict(width=width,segment=m.group(2),base=base,index=index,scale=scale,displacement=displacement,unknown=unknown,original=s)


def is_conditional(m):return m in CONDITIONS or m.startswith('loop') or m in ('jrcxz','jecxz')


def make_cfg(function_rva,size,insns):
    """Rebuild exact basic blocks from recorded instructions, without inventing targets.
    An FDE boundary is an *upper bound*, not proof of a single function body.
    """
    records={x['rva']:x for x in insns}; starts=set(records)
    if not records:return dict(blocks=[],issues=[dict(stage='cfg',rva=function_rva,reason='no_instructions')],edges=[])
    boundaries={function_rva};edge_set=set(); issues=[];end=function_rva+size
    sorted_ins=sorted(records)
    for pc in sorted_ins:
        i=records[pc];m=i['mnemonic'];nextpc=pc+i['size'];raw=bytes.fromhex(i['encoding'])
        if is_conditional(m) or m in ('jmp','jmpq'):
            target=branch_target(raw,pc)
            if target is None:
                if m in ('jmp','jmpq'):
                    issues.append(dict(stage='cfg',rva=pc,reason='unresolved_indirect_jump',asm=i['asm']))
                else:issues.append(dict(stage='cfg',rva=pc,reason='unresolved_condition',asm=i['asm']))
            else:
                if target in starts:
                    edge_set.add((pc,target,'conditional_true' if is_conditional(m) else 'jump'))
                    boundaries.add(target)
                else:
                    issues.append(dict(stage='cfg',rva=pc,reason='unverified_branch_target',target=target))
            if is_conditional(m):
                if nextpc in starts:
                    boundaries.add(nextpc);edge_set.add((pc,nextpc,'conditional_false'))
                else:issues.append(dict(stage='cfg',rva=pc,reason='missing_conditional_fallthrough'))
            elif nextpc in starts:boundaries.add(nextpc) # disconnected code fragment, not a fallthrough
        elif m in ('ret','retq','ud2','int3','hlt','iret','iretq'):
            if nextpc in starts:boundaries.add(nextpc)
        elif nextpc in starts:
            # Calls still fall through unless an independently proven nonreturn is present.
            if m.startswith('call'):
                target=branch_target(raw,pc)
                if target is not None:edge_set.add((pc,target,'call'))
                else:issues.append(dict(stage='cfg',rva=pc,reason='unresolved_indirect_call'))
    all_bounds=sorted(boundaries & starts)
    blocks=[]
    for n,start in enumerate(all_bounds):
        limit=all_bounds[n+1] if n+1<len(all_bounds) else end
        block_ins=[records[pc] for pc in sorted_ins if start<=pc<limit]
        if not block_ins:continue
        last=block_ins[-1];nextpc=last['rva']+last['size'];m=last['mnemonic']
        if m in ('ret','retq'):kind='return'
        elif m in ('ud2','int3','hlt'):kind='trap'
        elif m in ('jmp','jmpq'):kind='jump' if branch_target(bytes.fromhex(last['encoding']),last['rva']) is not None else 'indirect_jump'
        elif is_conditional(m):kind='condition'
        elif nextpc in starts:kind='fallthrough';edge_set.add((last['rva'],nextpc,'fallthrough'))
        else:kind='unknown_exit';issues.append(dict(stage='cfg',rva=last['rva'],reason='unterminated_block'))
        blocks.append(dict(start=start,end=nextpc,exit_kind=kind,instructions=block_ins))
    block_for_pc={i['rva']:b['start'] for b in blocks for i in b['instructions']}
    pred=collections.defaultdict(set);succ=collections.defaultdict(set)
    for src,dst,kind in edge_set:
        if kind=='call':continue
        a=block_for_pc.get(src);b=block_for_pc.get(dst)
        if a is not None and b is not None:
            pred[b].add(a);succ[a].add(b)
    for b in blocks:
        b['predecessors']=sorted(pred[b['start']]);b['successors']=sorted(succ[b['start']])
    # Every recovered basic block and edge is tied to actual decoded instruction boundaries.
    return dict(blocks=blocks,issues=issues,edges=sorted(edge_set))


def resolve_rip_indirect(blob,segments,pc,encoding,known_insns,fn_start,fn_end):
    """Resolve FF 25 disp32 only if the 8-byte pointer is present in file-backed data
    and resolves to a known instruction start within this particular unwind range."""
    raw=bytes.fromhex(encoding)
    if len(raw)!=6 or raw[:2]!=b'\xff\x25':return None
    displ=struct.unpack_from('<i',raw,2)[0];ptr_va=pc+6+displ
    off=va_to_file(ptr_va,segments)
    if off is None or off+8>len(blob):return None
    target=struct.unpack_from('<Q',blob,off)[0]
    if not (fn_start<=target<fn_end and target in known_insns):return None
    return dict(target=target,pointer_va=ptr_va,pointer_bytes=bytes(blob[off:off+8]).hex(),pattern='x86_64_ff25_rip_pointer')


def bounded_relative_table(blob,segments,base,entry_count,function_start,function_end,known_insns):
    """Verify bounded x86-64 signed 32-bit relative target table. Never scan to infer length."""
    if not (1<=entry_count<=256):return None
    off=va_to_file(base,segments)
    if off is None or off+4*entry_count>len(blob):return None
    offsets=struct.unpack_from('<'+'i'*entry_count,blob,off)
    targets=[base+x for x in offsets]
    if any(t not in known_insns or not function_start<=t<function_end for t in targets):return None
    return dict(base=base,count=entry_count,targets=sorted(set(targets)),raw_offsets=list(offsets),
                evidence='all bounded relative offsets land on previously decoded instruction starts')


def read_op(s,state,pc,issues):
    s=s.strip().lower()
    if s in REG_SIZES:
        root,width=REG_SIZES[s]
        return dict(kind='register',reg=root,width=width,ssa=state.get(root,'%uninitialized_'+root),original=s)
    try:
        val=int(s,0)
        return dict(kind='immediate',value=val,width=None)
    except ValueError:pass
    mem=parse_memory(s)
    if mem:
        # An unresolved address term is not a valid symbolic memory location.
        # Never publish an apparently exact load/store or offset-based type from it.
        if mem['unknown']:
            issues.append(dict(rva=pc,stage='ir',reason='unresolved_address_expression',operand=s,
                               terms=mem['unknown']))
            return dict(kind='opaque',original=s)
        addr=dict(segment=mem['segment'],base=mem['base'],index=mem['index'],scale=mem['scale'],offset=mem['displacement'],
                  base_ssa=state.get(REG_SIZES[mem['base']][0]) if mem['base'] in REG_SIZES else None,
                  index_ssa=state.get(REG_SIZES[mem['index']][0]) if mem['index'] in REG_SIZES else None,
                  ip_relative=mem['base']=='rip',instruction_end=None,unknown=mem['unknown'])
        return dict(kind='memory',width=mem['width'],address=addr,mem_version=state.get('mem'),original=s)
    issues.append(dict(rva=pc,stage='ir',reason='operand_not_decoded',operand=s))
    return dict(kind='opaque',original=s)


def transfer(insn,inst_state):
    """Explicit instruction effects. Unsupported opcodes invalidate analytical state.
    Per-location memory SSA is not claimed; a single conservative memory token models
    possible aliasing. Flag operations are recorded by operator+width, not silently ignored.
    """
    pc=insn['rva'];m=insn['mnemonic'];parts=parse_parts(insn['asm']);state=dict(inst_state);issues=[]
    inp=[read_op(p,state,pc,issues) for p in parts]
    node=dict(rva=pc,asm=insn['asm'],encoding=insn['encoding'],opcode=m,inputs=inp,outputs=[],effects=[],support='modeled')
    def write_reg(dst,expr):
        name=dst.get('original','');pair=REG_SIZES.get(name)
        if not pair:return False
        root,width=pair
        if width not in (32,64):
            issues.append(dict(rva=pc,stage='ir',reason='partial_register_write',register=name))
            state[root]=f'%unknown_{root}_{pc:x}';return False
        result=f'%{root}_{pc:x}';state[root]=result
        node['outputs'].append(dict(ssa=result,width=width,root=root,extension='zero_extend_to_64' if width==32 else 'identity',expression=expr))
        return True
    def write_mem(dst,src):
        if dst['kind']!='memory' or dst.get('width') is None:return False
        prior=state['mem'];new=f'%mem_{pc:x}';state['mem']=new
        node['effects'].append(dict(kind='store',address=dst['address'],width=dst['width'],value=src,mem_before=prior,mem_after=new,alias='conservative_any_memory'))
        return True
    def read_mem(op):
        if op['kind']!='memory' or op.get('width') is None:return False
        op['address']['instruction_end']=pc+insn['size']
        node['effects'].append(dict(kind='load',memory=op,mem_before=state['mem'],
                                    alias='conservative_any_memory'))
        return True
    def flags(op,width,a,b,carry_preserved=False):
        # INC/DEC preserve x86 CF even though they update the other arithmetic flags.
        for flag in FLAGS:
            if carry_preserved and flag=='cf':continue
            ident=f'%{flag}_{pc:x}';state[flag]=ident
            node['outputs'].append(dict(ssa=ident,root=flag,expression=dict(operation=op,width=width,operands=[a,b],
                  note='PF computed over low byte; CF/OF for logical ops cleared' if op in ('test','and','or','xor') else 'signed/unsigned arithmetic flag semantics')))
    def opaque(reason):
        node['support']='unresolved';issues.append(dict(rva=pc,stage='ir',reason=reason,asm=insn['asm']))
        for var in STATE_VARS:state[var]=f'%unknown_{var}_{pc:x}'
        node['effects'].append(dict(kind='unknown_side_effects',reason=reason))
    if m in ('nop','endbr64'):pass
    elif m in ('mov','movabs','movzx','movsx','movsxd','lea') and len(inp)==2:
        dst,src=inp
        if src['kind']=='opaque' or dst['kind']=='opaque':opaque('unmodeled_move_operand')
        elif m=='lea':
            if dst['kind']!='register' or src['kind']!='memory' or src['address'].get('segment'):
                opaque('unsupported_lea_address')
            elif not write_reg(dst,dict(op='effective_address',address=src['address'],
                                         width=dst.get('width'))):
                opaque('partial_register_write')
            # LEA computes an address: it does NOT dereference source memory.
        else:
            if src['kind']=='memory' and not read_mem(src):opaque('unresolved_load_width')
            elif dst['kind']=='register':
                if m in ('movzx','movsx','movsxd') and (
                    src.get('width') not in (8,16,32) or
                    (m=='movsxd' and (dst.get('width')!=64 or src.get('width')!=32)) or
                    (m in ('movzx','movsx') and (dst.get('width') not in (16,32,64) or
                        src['width']>=dst['width']))):
                    opaque('unsupported_extension_width')
                elif not write_reg(dst,dict(op=m,argument=src,source_width=src.get('width'))):
                    opaque('partial_register_write')
            elif dst['kind']=='memory' and m=='mov' and src['kind']!='memory':
                if not write_mem(dst,src):opaque('store_width_unknown')
            else:opaque('unmodeled_move')
    elif m in ('shl','shr','sar'):
        # Count masking, count=0 flag preservation and undefined OF/AF need a
        # full count-sensitive flags model. Mark unsupported instead of guessing.
        opaque('shift_flag_semantics_not_implemented')
    elif m in ('add','sub','xor','and','or','cmp','test','inc','dec','not','neg') and len(inp) in (1,2):
        if any(x['kind']=='opaque' for x in inp):opaque('unmodeled_operand')
        elif inp[0]['kind'] in ('register','memory'):
            width=inp[0].get('width')
            if width not in (32,64):opaque('unsupported_arithmetic_width')
            elif len(inp)!= (1 if m in ('inc','dec','not','neg') else 2):
                opaque('wrong_arithmetic_operand_count')
            elif len(inp)==2 and inp[1].get('width') is not None and inp[1]['width']!=width:
                opaque('arithmetic_operand_width_mismatch')
            else:
                rhs=inp[1] if len(inp)>1 else dict(kind='immediate',value=1 if m in ('inc','dec') else 0)
                if inp[0]['kind']=='memory' and not read_mem(inp[0]):
                    opaque('arithmetic_memory_width_unknown')
                elif len(inp)>1 and inp[1]['kind']=='memory' and not read_mem(inp[1]):
                    opaque('arithmetic_memory_width_unknown')
                else:
                    # XOR reg,reg is a zero idiom: no dependency on prior reg value.
                    if m=='xor' and len(inp)==2 and all(x['kind']=='register' for x in inp) and                         inp[0]['original']==inp[1]['original']:
                        inp[:]=[dict(kind='zero_idiom',width=width,value=0)]*2
                    op_expr=dict(op=m,width=width,left=inp[0],right=rhs if m!='xor' or inp[0]['kind']!='zero_idiom' else inp[1])
                    if m not in ('cmp','test'):
                        if inp[0]['kind'] in ('register','zero_idiom'):
                            # A zero-idiom destination is still the original register.
                            dst=read_op(parts[0],inst_state,pc,issues) if inp[0]['kind']=='zero_idiom' else inp[0]
                            if not write_reg(dst,op_expr):opaque('partial_register_write')
                        elif inp[0]['kind']=='memory' and not write_mem(inp[0],op_expr):
                            opaque('arithmetic_store_width_unknown')
                    if node['support']=='modeled' and m!='not':
                        flags(m,width,inp[0],rhs,carry_preserved=m in ('inc','dec'))
        else:opaque('bad_arithmetic_destination')
    elif m in ('push','pop') and len(inp)==1:
        # Memory-destination POP and partial-register targets require additional
        # address/stack-ordering semantics and cannot yet be safely represented.
        if inp[0]['kind']=='opaque' or (m=='pop' and inp[0]['kind']!='register'):
            opaque('unmodeled_stack_operand')
        elif m=='pop' and inp[0]['width']!=64:
            opaque('unsupported_pop_register_width')
        else:
            if inp[0]['kind']=='memory' and not read_mem(inp[0]):opaque('stack_load_width_unknown')
            if node['support']=='modeled':
                rsp=state['rsp'];state['rsp']=f'%rsp_{pc:x}';oldmem=state['mem'];state['mem']=f'%mem_{pc:x}'
                node['effects'].append(dict(kind='stack_'+m,argument=inp[0],old_rsp=rsp,new_rsp=state['rsp'],old_mem=oldmem,new_mem=state['mem'],slot_size=8))
                if m=='pop' and not write_reg(inp[0],dict(op='stack_pop_load',mem=oldmem,rsp=rsp)):
                    opaque('unsupported_pop_register_width')
    elif is_conditional(m):
        used=CONDITIONS.get(m)
        if used:
            node['effects'].append(dict(kind='conditional_branch',reads={f:state.get(f) for f in used},
                                        target=branch_target(bytes.fromhex(insn['encoding']),pc)))
        else:opaque('unsupported_condition')
    elif m in ('jmp','jmpq'):
        target=branch_target(bytes.fromhex(insn['encoding']),pc)
        node['effects'].append(dict(kind='jump',target=target))
        if target is None:opaque('unresolved_indirect_jump')
    elif m in ('ret','retq'):
        node['effects'].append(dict(kind='return',value=state.get('rax'),stack=state.get('rsp')))
    elif m in ('ud2','int3','hlt'):
        node['effects'].append(dict(kind='trap',kind_detail=m))
    elif m in ('call','callq'):
        node['effects'].append(dict(kind='call',target=branch_target(bytes.fromhex(insn['encoding']),pc),
                                  argument_ssa={r:state.get(r) for r in ARG_REGS},
                                  memory='unknown_aliases',abi='unverified_PS4_x86_64'))
        for r in ('rax','rcx','rdx','rdi','rsi','r8','r9','r10','r11')+FLAGS+('mem',):
            state[r]=f'%call_clobber_{r}_{pc:x}'
    else:opaque('unsupported_opcode')
    return node,state,issues


def lift_ssa(cfg):
    """Fixed-point SSA across basic blocks, including backedge PHIs, with bounded iterations.
    Fixed output IDs are based on instruction RVAs to ensure deterministic convergence.
    """
    blocks=cfg['blocks']
    if not blocks:return dict(nodes=[],phis=[],issues=cfg['issues'])
    by_start={b['start']:b for b in blocks};entry=blocks[0]['start']
    seed={var:'%entry_'+var for var in STATE_VARS}
    outs={};nodes_by_block={};in_states={};phis_by_block={};issues=list(cfg['issues'])
    for pass_no in range(40):
        changed=False
        for b in blocks:
            at=b['start'];preds=b['predecessors']
            if at==entry:incoming=dict(seed)
            elif len(preds)==1 and preds[0] in outs:incoming=dict(outs[preds[0]])
            elif len(preds)>0:
                incoming={}
                for v in STATE_VARS:
                    vals=[outs[p][v] for p in preds if p in outs]
                    if not vals:incoming[v]=f'%pending_{v}_{at:x}'
                    elif len(set(vals))==1 and len(vals)==len(preds):incoming[v]=vals[0]
                    else:incoming[v]=f'%phi_{v}_{at:x}'
            else:incoming={v:f'%unreachable_{v}_{at:x}' for v in STATE_VARS}
            state=incoming;local=[];local_issues=[]
            for i in b['instructions']:
                node,state,err=transfer(i,state);local.append(node);local_issues.extend(err)
            if outs.get(at)!=state:
                outs[at]=state;changed=True
            in_states[at]=incoming;nodes_by_block[at]=local
        if not changed:break
    else:issues.append(dict(stage='ssa',rva=entry,reason='fixed_point_budget_exhausted'))
    phis=[]
    for b in blocks:
        at=b['start'];pred=b['predecessors']
        if len(pred)>1 or (pred and pred[0]==at):
            for v in STATE_VARS:
                if in_states[at][v].startswith('%phi_'):
                    phis.append(dict(block=at,variable=v,output=in_states[at][v],inputs={str(p):outs[p][v] for p in pred if p in outs}))
    nodes=[node for b in blocks for node in nodes_by_block[b['start']]]
    issues.extend(err for node in nodes if node['support']=='unresolved' for err in
                  [dict(stage='ir',rva=node['rva'],reason='instruction_semantics_unresolved',asm=node['asm'])])
    return dict(nodes=nodes,phis=phis,issues=issues,entry=entry,
                support='complete_for_modeled_instructions' if not issues and
                not any(x['support']=='unresolved' for x in nodes) else 'partial')


def infer_types(ir, function_rva, call_arg_constraints=None):
    """Observational constraints only; do not claim true original C++ signatures.
    Recognizes ABI-assumed register arguments when *unmodified* at memory access.
    """
    evidence=[];problems=[]
    for node in ir['nodes']:
        # Infer accessed fields only from actual dereferences. An LEA memory-form
        # operand computes an address and does not prove the pointed-to field's
        # data type or even that the location is accessible.
        accesses=[]
        for effect in node['effects']:
            if effect.get('kind')=='load':accesses.append(effect['memory'])
            elif effect.get('kind')=='store':
                accesses.append(dict(kind='memory',width=effect['width'],address=effect['address']))
        for op in accesses:
            addr=op['address'];base=addr.get('base');width=op.get('width')
            if base not in ARG_REGS or addr['index'] is not None or addr['unknown'] or addr.get('segment'):continue
            if addr.get('base_ssa')!='%entry_'+base:continue
            offset=addr['offset']
            if not (0<=offset<=0x10000) or width not in (8,16,32,64):continue
            aidx=ARG_REGS.index(base)
            observed=dict(subject=f'arg{aidx}.field_0x{offset:X}',candidate=f'uint{width}_t',instruction_rva=node['rva'],
                          evidence={'base_register':base,'base_ssa':'%entry_'+base,'offset':offset,'access_width_bits':width,
                                    'note':'pointer-and-field observation, not proof of class identity or signedness'})
            evidence.append(observed)
    # Global conflicts are retained, not arbitrarily unified.
    per_field=collections.defaultdict(set)
    for e in evidence:per_field[e['subject']].add(e['candidate'])
    for key,observed in per_field.items():
        if len(observed)>1:problems.append(dict(stage='type',reason='conflicting_field_access_width',subject=key,candidates=sorted(observed)))
    return evidence,problems


def verify_and_repair(con,blob,segments,module,fn_start,size,insns,cfg,run_id):
    """Augment *only* independently supported indirect edges. Originals remain unchanged.
    No speculative Ghidra updates are exported from tentative edges.
    """
    starts={i['rva'] for i in insns};records={i['rva']:i for i in insns};repairs=[]
    for ins in insns:
        if ins['mnemonic'] not in ('jmp','jmpq'):continue
        if branch_target(bytes.fromhex(ins['encoding']),ins['rva']) is not None:continue
        evidence=resolve_rip_indirect(blob,segments,ins['rva'],ins['encoding'],starts,fn_start,fn_start+size)
        if not evidence:continue
        target=evidence['target'];pc=ins['rva']
        # A target within the same unwind range is still only static pointer evidence.
        # Record as audited high-confidence *candidate*; do not overwrite Ghidra yet.
        decision='verified_static_pointer_candidate'
        con.execute('INSERT OR IGNORE INTO advanced_repair_audit(run_id,module,function_rva,source_rva,target_rva,repair_kind,decision,evidence_json) VALUES (?,?,?,?,?,?,?,?)',
                    (run_id,module,fn_start,pc,target,'indirect_rip_pointer',decision,json.dumps(evidence,sort_keys=True)))
        repairs.append(dict(source=pc,target=target,kind='indirect_rip_pointer',decision=decision,evidence=evidence))
    return repairs


def ensure_tables(con):con.executescript(EXTENSION_SCHEMA)


def process_one(con,blob,segments,module,rva,size,run_id):
    insns=[dict(rva=row[0],size=row[1],encoding=row[2],asm=row[3],mnemonic=row[4]) for row in
           con.execute('SELECT rva,size,encoding,asm,mnemonic FROM instructions WHERE module=? AND function_rva=? ORDER BY rva', (module,rva))]
    if not insns:return dict(rva=rva,state='no_instructions')
    cfg=make_cfg(rva,size,insns);ir=lift_ssa(cfg);type_ev,type_issues=infer_types(ir,rva)
    repairs=verify_and_repair(con,blob,segments,module,rva,size,insns,cfg,run_id)
    for b in cfg['blocks']:
        con.execute('INSERT OR REPLACE INTO advanced_cfg_blocks VALUES (?,?,?,?,?,?,?,?,?)',
                    (module,rva,b['start'],b['end'],b['exit_kind'],json.dumps(b['predecessors']),json.dumps(b['successors']),
                     'exact_instruction_targets; no implicit CFG repair',run_id))
    for node in ir['nodes']:
        con.execute('INSERT OR REPLACE INTO advanced_ir VALUES (?,?,?,?,?,?)',
                    (module,rva,node['rva'],json.dumps(node,sort_keys=True),node['support'],run_id))
    for p in ir['phis']:
        con.execute('INSERT OR REPLACE INTO advanced_ssa_phi VALUES (?,?,?,?,?,?,?)',
                    (module,rva,p['block'],p['variable'],json.dumps(p['inputs'],sort_keys=True),p['output'],run_id))
    for item in type_ev:
        con.execute('INSERT OR REPLACE INTO advanced_type_evidence VALUES (?,?,?,?,?,?,?)',
                    (module,rva,item['subject'],item['instruction_rva'],item['candidate'],json.dumps(item['evidence']),run_id))
    for i in ir['issues']+type_issues:
        con.execute('INSERT OR REPLACE INTO advanced_issues VALUES (?,?,?,?,?,?)',
                    (module,rva,i.get('rva',rva),i.get('stage','advanced'),i['reason'],json.dumps(i,sort_keys=True)))
    return dict(rva=rva,state=ir['support'],blocks=len(cfg['blocks']),instructions=len(ir['nodes']),
                phis=len(ir['phis']),type_constraints=len(type_ev),repairs=len(repairs),issues=len(ir['issues'])+len(type_issues))


def run(project,binary,limit=500,selection='small',max_size=512,offset=0):
    project=Path(project);db=project/'analysis/functions.sqlite';con=sqlite3.connect(db)
    con.execute('PRAGMA foreign_keys=ON');ensure_tables(con)
    module='eboot.bin';fingerprint=con.execute('SELECT sha256 FROM modules WHERE id=?',(module,)).fetchone()
    if not fingerprint:raise ValueError('original module record is missing')
    if filehash(binary)!=fingerprint[0]:raise ValueError('executable SHA-256 mismatch')
    blob=Path(binary).read_bytes();seg=elf_parse(blob)['segments']
    selection_sort={'small':'f.size ASC,f.rva ASC','rva':'f.rva ASC', 'complex':'f.unresolved_edges DESC,f.rva ASC'}[selection]
    rows=con.execute(f'''SELECT f.rva,f.size FROM functions f WHERE f.module=? AND f.insn_count>0 AND f.size<=?
      AND NOT EXISTS (SELECT 1 FROM advanced_ir a WHERE a.module=f.module AND a.function_rva=f.rva)
      ORDER BY {selection_sort} LIMIT ? OFFSET ?''',(module,max_size,limit,offset)).fetchall()
    params=dict(selection=selection,limit=limit,max_size=max_size,offset=offset)
    with con:
        cur=con.execute('INSERT INTO advanced_runs(version,binary_sha256,parameter_json) VALUES (?,?,?)',
                        (VERSION,fingerprint[0],json.dumps(params)))
        run_id=cur.lastrowid
    metrics=collections.Counter();start=time.monotonic();sample=[]
    for n,(rva,size) in enumerate(rows):
        try:
            with con:
                info=process_one(con,blob,seg,module,rva,size,run_id)
            metrics['functions_processed']+=1
            for field in ('blocks','instructions','phis','type_constraints','repairs','issues'):metrics[field]+=info.get(field,0)
            metrics[info['state']]+=1
            if len(sample)<20:sample.append(info)
        except Exception as ex:
            metrics['failed_functions']+=1
            with con:con.execute('INSERT OR REPLACE INTO advanced_issues VALUES (?,?,?,?,?,?)',
              (module,rva,rva,'pipeline','unexpected_exception',json.dumps({'type':type(ex).__name__,'message':str(ex)})))
    result=dict(version=VERSION,elapsed_seconds=round(time.monotonic()-start,3),source_sha256=fingerprint[0],
                examined=len(rows),counters=dict(metrics),examples=sample,
                ghidra_database_updated=False,ps4_runtime_equivalence='UNVERIFIED',
                original_tables_preserved=True)
    with con:con.execute('UPDATE advanced_runs SET finish=CURRENT_TIMESTAMP,metrics_json=? WHERE id=?', (json.dumps(result),run_id))
    report=project/'validation'/'advanced_recovery_report.json';report.write_text(json.dumps(result,indent=2)+'\n')
    con.close();return result


def main():
    ap=argparse.ArgumentParser();ap.add_argument('--project',required=True);ap.add_argument('--binary',required=True)
    ap.add_argument('--limit',type=int,default=500);ap.add_argument('--max-size',type=int,default=512)
    ap.add_argument('--selection',choices=('small','rva','complex'),default='small');ap.add_argument('--offset',type=int,default=0)
    a=ap.parse_args();print(json.dumps(run(a.project,a.binary,a.limit,a.selection,a.max_size,a.offset),indent=2))
if __name__=='__main__':main()