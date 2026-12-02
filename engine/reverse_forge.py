#!/usr/bin/env python3
"""REVERSE FORGE research-grade evidence-preserving, incremental ELF/x86-64 engine.

No unsupported instructions are translated to source. Only narrowly proven linear
register operations are source-lifted. No claim of PS4 runtime equivalence.

Usage: python engine/reverse_forge.py init --binary /path/eboot.bin --offsets /path/offsets.zip --project /path/project
       python engine/reverse_forge.py analyze --binary /path/eboot.bin --project /path/project --limit 3000
       python engine/reverse_forge.py report --project /path/project
"""
from __future__ import annotations
import argparse, collections, ctypes, ctypes.util, csv, hashlib, io, json, os, re, sqlite3, struct, time, zipfile
from pathlib import Path

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS modules(id TEXT PRIMARY KEY, sha256 TEXT NOT NULL, size INT NOT NULL, format TEXT, entry_rva INT);
CREATE TABLE IF NOT EXISTS segments(module TEXT, type INTEGER, file_offset INTEGER, virtual_address INTEGER, file_size INTEGER, memory_size INTEGER, flags INTEGER, alignment INTEGER,
  PRIMARY KEY(module,type,file_offset,virtual_address,flags));
CREATE TABLE IF NOT EXISTS functions(module TEXT NOT NULL, rva INTEGER NOT NULL, size INTEGER, fde_rva INTEGER, evidence TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'unwind_range', source_state TEXT NOT NULL DEFAULT 'not_attempted',
  confidence TEXT NOT NULL DEFAULT 'unwind_boundary_only', failure TEXT, insn_count INT DEFAULT 0, block_count INT DEFAULT 0, unresolved_edges INT DEFAULT 0,
  PRIMARY KEY(module,rva));
CREATE TABLE IF NOT EXISTS instructions(module TEXT, function_rva INT, rva INT, size INT, encoding TEXT, asm TEXT, mnemonic TEXT, PRIMARY KEY(module,function_rva,rva));
CREATE TABLE IF NOT EXISTS edges(module TEXT, function_rva INT, src_rva INT, dst_rva INT, kind TEXT, confidence TEXT, PRIMARY KEY(module,function_rva,src_rva,dst_rva,kind));
CREATE TABLE IF NOT EXISTS source_artifacts(module TEXT, function_rva INT, path TEXT, signature TEXT, confidence TEXT, evidence TEXT,
  PRIMARY KEY(module,function_rva));
CREATE TABLE IF NOT EXISTS symbols(module TEXT, name TEXT, value INT, size INT, metadata TEXT);
CREATE TABLE IF NOT EXISTS strings(module TEXT, rva INT, value TEXT, metadata TEXT);
CREATE TABLE IF NOT EXISTS findings(module TEXT, category TEXT, key TEXT, payload TEXT, PRIMARY KEY(module,category,key));
CREATE INDEX IF NOT EXISTS idx_func_state ON functions(state);
CREATE INDEX IF NOT EXISTS idx_edge_dst ON edges(dst_rva);
CREATE INDEX IF NOT EXISTS idx_strings_rva ON strings(rva);
"""

def filehash(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        while b:=f.read(2**20):h.update(b)
    return h.hexdigest()

def jsonwrite(p, obj):
    p=Path(p);p.parent.mkdir(parents=True,exist_ok=True)
    p.write_text(json.dumps(obj,indent=2,sort_keys=True)+'\n')

def elf_parse(data):
    if bytes(data[:4])!=b'\x7fELF' or data[4]!=2 or data[5]!=1:
        raise ValueError('requires unencrypted little-endian ELF64; never decode protected SELF as code')
    typ,mach,version,entry,phoff,shoff,flags,ehsize,phentsize,phnum,shentsize,shnum,shstrndx=struct.unpack_from('<HHIQQQIHHHHHH', data,16)
    if mach!=62 or phentsize!=56 or phnum>65535:
        raise ValueError('unsupported ELF machine/header')
    segments=[]
    for i in range(phnum):
        off=phoff+i*phentsize
        if off+56>len(data):raise ValueError('truncated program headers')
        t,fl,fo,va,pa,fs,ms,align=struct.unpack_from('<IIQQQQQQ',data,off)
        if fo+fs>len(data):raise ValueError('segment exceeds file length')
        segments.append(dict(type=t,flags=fl,file_offset=fo,virtual_address=va,file_size=fs,memory_size=ms,alignment=align))
    return dict(format='PS4 ELF64' if typ==0xfe10 else 'ELF64', e_type=typ, machine=mach, entry_rva=entry,
                sections=shnum,segments=segments)

def va_to_file(va, segments):
    for s in segments:
        if s['type']==1 and s['virtual_address']<=va<s['virtual_address']+s['file_size']:
            return s['file_offset']+va-s['virtual_address']
    return None

def file_to_va(off,segments):
    for s in segments:
        if s['type']==1 and s['file_offset']<=off<s['file_offset']+s['file_size']:
            return s['virtual_address']+off-s['file_offset']
    return None

def eh_frames(data,seg):
    """Parse real DW_EH_PE_datarel|sdata4 .eh_frame_hdr and FDE ranges."""
    if bytes(data[seg['file_offset']:seg['file_offset']+4])!=bytes.fromhex('011b033b'):
        raise ValueError('unsupported .eh_frame_hdr encoding')
    off=seg['file_offset'];base=seg['virtual_address']
    count=struct.unpack_from('<I',data,off+8)[0]
    if off+12+count*8>len(data):raise ValueError('truncated EH index')
    entries=[];bad=[]
    for i in range(count):
        ent_off=off+12+8*i
        start_rel,fde_rel=struct.unpack_from('<ii',data,ent_off)
        start=base+start_rel;fde=base+fde_rel
        foff=va_to_file(fde,GLOBAL_SEGMENTS)
        if foff is None or foff+16>len(data):bad.append((start,'unmapped FDE'));continue
        length,cie,initial_rel,range_size=struct.unpack_from('<IIiI',data,foff)
        # This ELF's FDE encoding uses signed pcrel 4-byte initial_location.
        decoded_start=fde+8+initial_rel
        if decoded_start!=start or not (16<=length<=65536) or not (0<range_size<2**24):
            bad.append((start,f'FDE mismatch; size={range_size}'));continue
        file_off=va_to_file(start,GLOBAL_SEGMENTS)
        if file_off is None or file_off+range_size>len(data):
            bad.append((start,'FDE range unmapped'));continue
        entries.append((start,range_size,fde))
    return entries,bad,count

GLOBAL_SEGMENTS=[]

def connect(project):
    p=Path(project)/'analysis'/'functions.sqlite';p.parent.mkdir(parents=True,exist_ok=True)
    con=sqlite3.connect(p);con.executescript(SCHEMA);return con

def initialize(binary,offsets,project):
    project=Path(project);project.mkdir(parents=True,exist_ok=True)
    blob=Path(binary).read_bytes()
    info=elf_parse(blob)
    global GLOBAL_SEGMENTS
    GLOBAL_SEGMENTS=info['segments']
    h=filehash(binary)
    eh_segment=next((s for s in info['segments'] if s['type']==0x6474e550),None)
    if not eh_segment:raise ValueError('no GNU_EH_FRAME segment')
    entries,bad,count=eh_frames(blob,eh_segment)
    con=connect(project)
    con.execute('INSERT OR REPLACE INTO modules VALUES (?,?,?,?,?)',('eboot.bin',h,len(blob),info['format'],info['entry_rva']))
    for s in info['segments']:
        con.execute('INSERT OR REPLACE INTO segments VALUES (?,?,?,?,?,?,?,?)',('eboot.bin',s['type'],s['file_offset'],s['virtual_address'],s['file_size'],s['memory_size'],s['flags'],s['alignment']))
    con.executemany('INSERT OR IGNORE INTO functions(module,rva,size,fde_rva,evidence) VALUES (?,?,?,?,?)',
                    (('eboot.bin',va,sz,fde,'eh_frame_hdr_index+FDE_record') for va,sz,fde in entries))
    checked=0;mismatch=0;sha_matched=None;strings_count=0;imports=[]
    if offsets:
        with zipfile.ZipFile(offsets) as z:
            names=z.namelist()
            if 'gtav/manifest.json' in names:
                manifest=json.loads(z.read('gtav/manifest.json'))
                sha_matched=manifest.get('sha256')==h
            lookup={e[0] for e in entries}
            if 'gtav/function_starts.csv' in names:
                for row in csv.DictReader(io.StringIO(z.read('gtav/function_starts.csv').decode('utf-8-sig'))):
                    checked+=1
                    if int(row['function_start_rva'],16) not in lookup:mismatch+=1
            if 'gtav/dynamic_symbols.csv' in names:
                symbols=csv.DictReader(io.StringIO(z.read('gtav/dynamic_symbols.csv').decode('utf-8-sig')))
                con.executemany('INSERT INTO symbols VALUES (?,?,?,?,?)',
                   (('eboot.bin',row['encoded_symbol_name'],int(row['symbol_value_rva'],16),int(row['symbol_size']),json.dumps(row)) for row in symbols))
            if 'gtav/keyword_anchors.csv' in names:
                rows=csv.DictReader(io.StringIO(z.read('gtav/keyword_anchors.csv').decode('utf-8-sig')))
                batch=[]
                for row in rows:
                    strings_count+=1
                    batch.append(('eboot.bin',int(row['string_rva'],16),row['ascii_string'],json.dumps(row)))
                con.executemany('INSERT INTO strings VALUES (?,?,?,?)',batch)
            if 'gtav/dependent_libraries.txt' in names:
                imports=z.read('gtav/dependent_libraries.txt').decode('utf-8').splitlines()
    con.commit();con.close()
    result=dict(module='eboot.bin',sha256=h,source_archive_manifest_hash_match=sha_matched,source_archive_start_count=checked,
                source_archive_unwind_start_mismatches=mismatch,unwind_index_entries=count,validated_fde_ranges=len(entries),
                rejected_fde_records=len(bad),sample_rejections=bad[:15],keyword_strings_indexed=strings_count,
                dependency_library_names=imports,binary=info)
    jsonwrite(project/'input_manifest'/'binary_manifest.json',result)
    print('init:',len(entries),'FDE ranges',len(bad),'rejected; archive hash match:',sha_matched,flush=True)
    return result

class LLVMDecoder:
    def __init__(self):
        self.lib=ctypes.CDLL(ctypes.util.find_library('LLVM-19') or '/usr/lib/x86_64-linux-gnu/libLLVM-19.so')
        for k in ['LLVMInitializeX86TargetInfo','LLVMInitializeX86Target','LLVMInitializeX86TargetMC','LLVMInitializeX86Disassembler']:
            getattr(self.lib,k)()
        l=self.lib
        l.LLVMCreateDisasm.argtypes=[ctypes.c_char_p,ctypes.c_void_p,ctypes.c_int,ctypes.c_void_p,ctypes.c_void_p]
        l.LLVMCreateDisasm.restype=ctypes.c_void_p
        l.LLVMDisasmInstruction.argtypes=[ctypes.c_void_p,ctypes.POINTER(ctypes.c_uint8),ctypes.c_uint64,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_size_t]
        l.LLVMDisasmInstruction.restype=ctypes.c_size_t
        l.LLVMDisasmDispose.argtypes=[ctypes.c_void_p]
        l.LLVMSetDisasmOptions.argtypes=[ctypes.c_void_p,ctypes.c_uint64]
        self.ctx=l.LLVMCreateDisasm(b'x86_64-pc-linux-gnu',None,0,None,None)
        if not self.ctx:raise RuntimeError('LLVM disassembler unavailable')
        l.LLVMSetDisasmOptions(self.ctx,4) # Intel syntax
        self.output=ctypes.create_string_buffer(512)
    def decode(self,raw,address):
        arr=(ctypes.c_ubyte*len(raw)).from_buffer_copy(raw)
        count=self.lib.LLVMDisasmInstruction(self.ctx,arr,len(raw),address,self.output,512)
        if not count:return None
        asm=self.output.value.decode('utf-8','replace').strip().replace('\t',' ')
        # strip LLVM trailing comments
        asm=asm.split(' # ')[0].strip()
        return count,asm
    def __del__(self):
        if getattr(self,'ctx',None):self.lib.LLVMDisasmDispose(self.ctx);self.ctx=None

# Decode relative transfer independently from LLVM's rendered operands, which can be offsets.
def branch_target(raw,rva):
    if not raw:return None
    i=0
    while i<len(raw) and raw[i] in (0x66,0x67,0xf2,0xf3):i+=1
    if i<len(raw) and 0x40<=raw[i]<=0x4f:i+=1
    if i>=len(raw):return None
    opcode=raw[i];size=len(raw)
    if opcode in (0xe8,0xe9) and i+5==size:return rva+size+struct.unpack_from('<i',raw,i+1)[0]
    if (opcode==0xeb or 0x70<=opcode<=0x7f or opcode in (0xe0,0xe1,0xe2,0xe3)) and i+2==size:
        return rva+size+struct.unpack_from('<b',raw,i+1)[0]
    if opcode==0x0f and i+6==size and 0x80<=raw[i+1]<=0x8f:
        return rva+size+struct.unpack_from('<i',raw,i+2)[0]
    return None

REG64={'rax':'rax','eax':'rax','ax':'rax','al':'rax','rdi':'rdi','edi':'rdi','rsi':'rsi','esi':'rsi',
       'rdx':'rdx','edx':'rdx','rcx':'rcx','ecx':'rcx','r8':'r8','r8d':'r8','r9':'r9','r9d':'r9',
       'r10':'r10','r10d':'r10','r11':'r11','r11d':'r11'}
ARG_REGS={'rdi':'arg0','rsi':'arg1','rdx':'arg2','rcx':'arg3','r8':'arg4','r9':'arg5'}

def lift_linear(insns):
    """Conservative register-only symbolic lift. Reject *all* implicit memory/flags ops.
    The signature is deliberately uint64_t based; no original prototype is claimed.
    """
    if not insns or insns[-1]['asm']!='ret' or len(insns)>32:return None
    reg=dict(ARG_REGS);used=set()
    def expr_reg(r):
        if r not in REG64:return None
        k=REG64[r]
        if k not in reg:return None
        return reg[k]
    for insn in insns[:-1]:
        op=insn['mnemonic']; operands=insn['asm'].split(' ',1)[1].strip() if ' ' in insn['asm'] else ''
        if '[' in operands or 'ptr' in operands or ';' in operands:return None
        if op=='nop' or op=='endbr64':continue
        parts=[x.strip() for x in operands.split(',')]
        if len(parts)!=2:return None
        dest,src=parts
        if dest not in REG64 or dest not in ('rax','eax','rdi','edi','rsi','esi','rdx','edx','rcx','ecx','r8','r8d','r9','r9d','r10','r10d','r11','r11d'):
            return None
        width=32 if dest.endswith('d') or dest.startswith('e') else 64
        if op=='xor' and src==dest:
            rhs='UINT64_C(0)'
        elif src in REG64:
            rhs=expr_reg(src)
            if rhs is None:return None
            if src in ARG_REGS:used.add(ARG_REGS[src])
            if src in ('edi','esi','edx','ecx','eax','r8d','r9d','r10d','r11d'):
                rhs=f'uint32_t({rhs})'
        else:
            try:
                immediate=int(src,0)
                if immediate<0 or immediate>=1<<64:return None
                rhs=f'UINT64_C({immediate})'
            except ValueError:return None
        old=expr_reg(dest)
        if op in ('mov','movabs'):
            val=rhs
        elif op=='xor' and src==dest:
            val='UINT64_C(0)'
        elif op in ('add','sub','xor','and','or') and old is not None:
            sign={'add':'+','sub':'-','xor':'^','and':'&','or':'|'}[op]
            val=f'({old} {sign} {rhs})'
        else:return None
        if width==32:val=f'uint64_t(uint32_t({val}))'
        reg[REG64[dest]]=val
    ret=reg.get('rax')
    if ret is None:return None
    # Only arguments that the return expression actually reads; preserve original register positions in signature.
    ref_args=set(re.findall(r'arg[0-5]',ret));last=max((int(x[3:]) for x in ref_args),default=-1)
    args=', '.join('uint64_t arg'+str(i) for i in range(last+1))
    return args,ret

def analyze_function(blob,segments,rva,range_size,decoder,max_instructions=512):
    filebase=va_to_file(rva,segments)
    if filebase is None:return None,'range unmapped'
    queue=collections.deque([rva]);seen={};edge=set();blocks=[];problems=[];linear=[]
    function_end=rva+range_size
    while queue:
        pc=queue.popleft()
        if pc in seen:continue
        if pc<rva or pc>=function_end:
            problems.append(dict(rva=pc,type='outside_FDE_boundary'));continue
        blockstart=pc;start_pc=pc
        while pc<function_end:
            if pc in seen:
                break
            if len(seen)>=max_instructions:
                problems.append(dict(rva=pc,type='per_function_instruction_budget'))
                break
            off=filebase+(pc-rva);available=min(15,function_end-pc)
            result=decoder.decode(blob[off:off+available],pc)
            if not result:
                problems.append(dict(rva=pc,type='invalid_or_truncated_instruction'));break
            n,asm=result;raw=blob[off:off+n];mnemonic=asm.split(' ',1)[0].lower()
            seen[pc]=dict(rva=pc,size=n,encoding=raw.hex(),asm=asm,mnemonic=mnemonic)
            nxt=pc+n
            if mnemonic in ('ret','retq','iret','iretq','ud2','hlt','int3','syscall'):
                break
            if mnemonic in ('jmp','jmpq'):
                target=branch_target(raw,pc)
                if target is None:problems.append(dict(rva=pc,type='unresolved_indirect_jump',asm=asm))
                else:
                    edge.add((pc,target,'jump'))
                    if rva<=target<function_end:queue.append(target)
                    else:problems.append(dict(rva=pc,type='out_of_range_jump_or_tailcall',target=target))
                break
            if mnemonic.startswith('j') or mnemonic.startswith('loop'):
                target=branch_target(raw,pc)
                if target is None:problems.append(dict(rva=pc,type='unresolved_conditional_branch'))
                else:
                    edge.add((pc,target,'conditional_true'))
                    if rva<=target<function_end:queue.append(target)
                    else:problems.append(dict(rva=pc,type='outside_conditional_target',target=target))
                edge.add((pc,nxt,'conditional_false'));queue.append(nxt)
                break
            if mnemonic.startswith('call'):
                target=branch_target(raw,pc)
                if target is None:problems.append(dict(rva=pc,type='unresolved_indirect_call',asm=asm))
                else:edge.add((pc,target,'call'))
            # NOTE: fallthrough after call is tentative until no-return propagation.
            pc=nxt
        blocks.append(dict(start=blockstart,end=pc if pc in seen else min(pc,function_end)))
    instrs=sorted(seen.values(),key=lambda x:x['rva'])
    # Linear source recovery requires exact byte coverage, fallthrough without branches/calls and ending with ret.
    exact=bool(instrs and instrs[0]['rva']==rva and sum(x['size'] for x in instrs)==range_size)
    straight=exact and not problems and len(blocks)==1 and not edge and all(x['mnemonic'] not in ('call','callq','jmp','jmpq') and not x['mnemonic'].startswith('j') for x in instrs)
    lifted=lift_linear(instrs) if straight else None
    return dict(instructions=instrs,edges=sorted(edge),problems=problems,blocks=blocks,linear=straight,lifted=lifted,exact=exact),None

def analyze(binary,project,limit,range_cap,max_instructions):
    project=Path(project);con=connect(project);row=con.execute('SELECT sha256 FROM modules WHERE id=?',('eboot.bin',)).fetchone()
    if not row:raise ValueError('run init first')
    if filehash(binary)!=row[0]:raise ValueError('binary hash changed; refusing to merge evidence across builds')
    blob=Path(binary).read_bytes();info=elf_parse(blob)
    records=con.execute("SELECT rva,size,fde_rva FROM functions WHERE state='unwind_range' AND size<=? ORDER BY rva LIMIT ?",(range_cap,limit)).fetchall()
    dec=LLVMDecoder();stats=collections.Counter();failures=collections.Counter()
    created=[];t=time.monotonic()
    for idx,(rva,sz,fde) in enumerate(records):
        if sz>range_cap:
            stats['deferred_long_range']+=1
            # long range remains pending for future higher-budget resume
            continue
        record,err=analyze_function(blob,info['segments'],rva,sz,dec,max_instructions)
        if err:failures[err]+=1;continue
        insns=record['instructions'];edges=record['edges'];issues=record['problems'];lifted=record['lifted']
        con.executemany('INSERT OR REPLACE INTO instructions VALUES (?,?,?,?,?,?,?)',
          (('eboot.bin',rva,i['rva'],i['size'],i['encoding'],i['asm'],i['mnemonic']) for i in insns))
        con.executemany('INSERT OR REPLACE INTO edges VALUES (?,?,?,?,?,?)',
          (('eboot.bin',rva,a,b,k,'direct_encoding' if k!='merge' else 'structural') for a,b,k in edges))
        state='fully_decoded' if record['exact'] and not issues else 'partially_decoded'
        confidence='bounded_direct_CFG' if record['exact'] and not issues else 'unresolved_CFG'
        code_state='not_reconstructable_from_supported_IR'
        if lifted:
            args,expression=lifted
            func=f'recovered_{rva:08X}'
            code=f'''// Evidence: eboot.bin RVA 0x{rva:X}, FDE 0x{fde:X}, range 0x{sz:X}\n// Generated from a constrained, register-only x86-64 interpretation.\n// NOT an original symbol or verified PS4 runtime implementation.\n#include <cstdint>\nextern "C" uint64_t {func}({args}) {{\n    return {expression};\n}}\n'''
            path=project/'reconstructed'/'linear_register_only'/f'{func}.cpp'
            path.parent.mkdir(parents=True,exist_ok=True);path.write_text(code)
            con.execute('INSERT OR REPLACE INTO source_artifacts VALUES (?,?,?,?,?,?)',
              ('eboot.bin',rva,str(path.relative_to(project)),f'uint64_t {func}({args})','static_ir_only',
               json.dumps({'rva':rva,'size':sz,'instructions':insns})))
            created.append(path);code_state='source_generated_unverified_behavior'
            stats['source_generated']+=1
        if issues:
            for p in issues:failures[p['type']]+=1
        stats[state]+=1;stats['instructions']+=len(insns)
        con.execute('UPDATE functions SET state=?, source_state=?,confidence=?,failure=?,insn_count=?,block_count=?,unresolved_edges=? WHERE module=? AND rva=?',
              (state,code_state,confidence,json.dumps(issues) if issues else None,len(insns),len(record['blocks']),len(issues),'eboot.bin',rva))
        if idx%500==0:con.commit()
    con.commit();con.close()
    info={'elapsed_seconds':round(time.monotonic()-t,2),'requested_pending_rows':limit,'records_selected':len(records),
          'max_range_bytes':range_cap,'max_instructions_per_function':max_instructions,
          'stats':dict(stats),'failure_classes':dict(failures),'created_sources':len(created)}
    jsonwrite(project/'validation'/'analysis_pass.json',info)
    print('analyze:',json.dumps(info,indent=2),flush=True)
    return info

def report(project):
    project=Path(project);con=connect(project)
    states=dict(con.execute('SELECT state,COUNT(*) FROM functions GROUP BY state'))
    source_states=dict(con.execute('SELECT source_state,COUNT(*) FROM functions GROUP BY source_state'))
    numins=con.execute('SELECT count(*) FROM instructions').fetchone()[0]
    numedges=con.execute('SELECT count(*) FROM edges').fetchone()[0]
    computed=con.execute('SELECT COUNT(*),SUM(size) FROM functions').fetchone()
    mapped=sum(s['file_size'] for s in json.loads((project/'input_manifest'/'binary_manifest.json').read_text())['binary']['segments'] if s['type']==1 and s['flags']&1)
    # Coverage measures are function FDE ranges; they are not a guarantee every byte is code.
    result=dict(functions_indexed=computed[0],unwind_covered_range_bytes=computed[1],total_executable_segment_bytes=mapped,
                indexed_function_states=states,source_states=source_states,decoded_instruction_records=numins,
                observed_call_or_cfg_edges=numedges,behavioral_equivalence='UNVERIFIED',
                ghidra_program_database_updated=False,live_console_tested=False,
                statement='Resumable bounded analysis. Source files cover only safe straight-line register operations; all other functions are pending or unresolved.')
    jsonwrite(project/'validation'/'coverage_report.json',result)
    print(json.dumps(result,indent=2));con.close()
    return result

def main():
    ap=argparse.ArgumentParser();sub=ap.add_subparsers(dest='command',required=True)
    a=sub.add_parser('init');a.add_argument('--binary',required=True);a.add_argument('--offsets');a.add_argument('--project',required=True)
    a=sub.add_parser('analyze');a.add_argument('--binary',required=True);a.add_argument('--project',required=True)
    a.add_argument('--limit',type=int,default=3000);a.add_argument('--range-cap',type=int,default=1024)
    a.add_argument('--max-instructions',type=int,default=512)
    a=sub.add_parser('report');a.add_argument('--project',required=True)
    args=ap.parse_args()
    if args.command=='init':initialize(args.binary,args.offsets,args.project)
    elif args.command=='analyze':analyze(args.binary,args.project,args.limit,args.range_cap,args.max_instructions)
    else:report(args.project)
if __name__=='__main__':main()