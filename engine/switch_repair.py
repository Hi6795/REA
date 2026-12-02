#!/usr/bin/env python3
"""Evidence-gated PS4 x86-64 relative switch-table CFG repair.

Recognizes guarded: cmp index,N / ja default / lea base,[rip+disp] /
movsxd target,[base+4*index] / add target,base / jmp target.
Only accepts a table with explicit 0..N guard and decoded in-range case starts.
Stores additive results in separate tables, never replaces prior edges/instructions.
"""
from __future__ import annotations
import argparse, collections, json, re, sqlite3, time
from pathlib import Path
from reverse_forge import LLVMDecoder, branch_target, elf_parse, va_to_file, filehash
from advanced_recovery import parse_parts, parse_memory, REG_SIZES, bounded_relative_table

SCHEMA='''
CREATE TABLE IF NOT EXISTS advanced_switch_tables(module TEXT,function_rva INT,jump_rva INT,
 table_rva INT,table_entries INT,selector_register TEXT,guard_rva INT,default_rva INT,
 evidence_json TEXT NOT NULL,PRIMARY KEY(module,function_rva,jump_rva));
CREATE TABLE IF NOT EXISTS advanced_switch_targets(module TEXT,function_rva INT,jump_rva INT,
 entry_index INT,target_rva INT,encoding TEXT,PRIMARY KEY(module,function_rva,jump_rva,entry_index));
CREATE TABLE IF NOT EXISTS advanced_discovered_instructions(module TEXT,function_rva INT,rva INT,
 size INT,encoding TEXT,asm TEXT,mnemonic TEXT,source_jump_rva INT,PRIMARY KEY(module,function_rva,rva));
CREATE TABLE IF NOT EXISTS advanced_switch_errors(module TEXT,function_rva INT,jump_rva INT,
 problem TEXT,evidence_json TEXT,PRIMARY KEY(module,function_rva,jump_rva,problem));
'''

def regroot(x):return REG_SIZES.get(x, (None,0))[0]


def detect_pattern(instructions,jump):
    """Return bounded table geometry from straight-line dependency chain; no guesses."""
    sorted_ins=sorted([i for i in instructions if i['rva']<=jump],key=lambda x:x['rva'])
    if not sorted_ins or sorted_ins[-1]['rva']!=jump:return None
    last=sorted_ins[-1]
    if last['mnemonic'] not in ('jmp','jmpq') or not last['encoding'].startswith('ff'):return None
    jump_parts=parse_parts(last['asm'])
    if len(jump_parts)!=1 or regroot(jump_parts[0]) is None:return None
    targetreg=regroot(jump_parts[0]);prior=sorted_ins[-2:]
    if len(prior)<2:return None
    add=prior[0] # immediately preceding jmp
    if add['mnemonic']!='add':return None
    addargs=parse_parts(add['asm'])
    if len(addargs)!=2 or regroot(addargs[0])!=targetreg:return None
    base=regroot(addargs[1]);
    if base is None or base==targetreg:return None
    prior=sorted_ins[-3]
    if prior['mnemonic'] not in ('movsxd','movsx'):return None
    arg=parse_parts(prior['asm'])
    if len(arg)!=2 or regroot(arg[0])!=targetreg:return None
    mem=parse_memory(arg[1])
    if not mem or mem['width']!=32 or mem['displacement']!=0 or mem['unknown'] or mem['segment']:return None
    if regroot(mem['base'])!=base or regroot(mem['index'])!=targetreg or mem['scale']!=4:return None
    # LEA base must precede indexed load, without any intervening write to the base.
    before=sorted_ins[:-3]
    lea_candidates=[i for i in before[-12:] if i['mnemonic']=='lea' and len(parse_parts(i['asm']))==2
      and regroot(parse_parts(i['asm'])[0])==base]
    if not lea_candidates:return None
    lea=lea_candidates[-1];lm=parse_memory(parse_parts(lea['asm'])[1])
    if not lm or lm['base']!='rip' or lm['index'] or lm['unknown']:return None
    tablebase=lea['rva']+lea['size']+lm['displacement']
    intervening=[i for i in before if lea['rva']<i['rva']<jump]
    if any(i['mnemonic'] not in ('lea',) and len(parse_parts(i['asm'])) and
           regroot(parse_parts(i['asm'])[0])==base for i in intervening):return None
    # Guard ja or jnbe is obligatory; not merely a nearby coincidental cmp.
    guards=[(x,y) for x,y in zip(before,before[1:])
            if x['mnemonic']=='cmp' and y['mnemonic'] in ('ja','jnbe') and y['rva']<prior['rva']]
    if not guards:return None
    cmp,guard=guards[-1];cargs=parse_parts(cmp['asm'])
    if len(cargs)!=2:return None
    try:maximum=int(cargs[1],0)
    except ValueError:return None
    if not 0<=maximum<=255:return None
    selector=regroot(cargs[0]);
    if selector is None:return None
    # Check the index register derives from that guarded selector and is not modified afterward.
    between=[i for i in sorted_ins if guard['rva']<i['rva']<prior['rva']]
    assignments=[i for i in between if i['mnemonic']=='mov' and len(parse_parts(i['asm']))==2
                 and regroot(parse_parts(i['asm'])[0])==targetreg and regroot(parse_parts(i['asm'])[1])==selector]
    if selector!=targetreg:
        if len(assignments)!=1:return None
        copy=assignments[-1]
    else:copy=guard
    # Reject another mutation of the index after the verified copy.
    if any(i['rva']>copy['rva'] and i['mnemonic'] not in ('cmp','test','nop','lea','movsxd') and
           len(parse_parts(i['asm'])) and regroot(parse_parts(i['asm'])[0])==targetreg
           for i in between):return None
    default=branch_target(bytes.fromhex(guard['encoding']),guard['rva'])
    if default is None:return None
    return dict(jump_rva=jump,table_base=tablebase,table_entries=maximum+1,
                selector=selector,guard_rva=guard['rva'],default_rva=default,
                lea_rva=lea['rva'],move_rva=prior['rva'],add_rva=add['rva'],
                evidence='bounded_unsigned_cmp+ja+RIP_lea+scaled_signed_dword+relative_add+indirect_jump')


def decode_case_entry(blob,seg,pc,fn_start,fn_end,decoder,preexisting,data_region):
    if not fn_start<=pc<fn_end or data_region[0]<=pc<data_region[1]:return None,'target_outside_code_range'
    if pc in preexisting:
        return preexisting[pc],None
    off=va_to_file(pc,seg)
    if off is None:return None,'target_unmapped'
    avail=min(15,fn_end-pc)
    decoded=decoder.decode(blob[off:off+avail],pc)
    if not decoded:return None,'case_entry_invalid_instruction'
    n,asm=decoded
    if pc+n>data_region[0] and pc<data_region[1]:return None,'case_instruction_overlaps_table'
    if any(existing_pc<pc+n and pc<existing_pc+item['size'] for existing_pc,item in preexisting.items()):
        return None,'overlaps_previously_decoded_instruction'
    return dict(rva=pc,size=n,encoding=blob[off:off+n].hex(),asm=asm,mnemonic=asm.split(' ',1)[0]),None


def recover_one(blob,seg,fn_start,fn_size,instructions,decoder):
    last_jumps=[i for i in instructions if i['mnemonic'] in ('jmp','jmpq') and i['encoding'].startswith('ff')]
    original={i['rva']:i for i in instructions};out=[];issues=[]
    for j in last_jumps:
        pat=detect_pattern(instructions,j['rva'])
        if pat is None:continue
        base=pat['table_base'];count=pat['table_entries']
        off=va_to_file(base,seg)
        if off is None or off+count*4>len(blob):
            issues.append(dict(jump=j['rva'],reason='table_file_mapping_invalid'));continue
        import struct
        offsets=struct.unpack_from('<'+'i'*count,blob,off)
        targets=[base+v for v in offsets]
        end=fn_start+fn_size;data_region=(base,base+count*4)
        if pat['default_rva']<fn_start or pat['default_rva']>=end:
            issues.append(dict(jump=j['rva'],reason='default_target_outside_FDE'));continue
        if not all(fn_start<=t<end and not(data_region[0]<=t<data_region[1]) for t in targets):
            issues.append(dict(jump=j['rva'],reason='table_target_invalid_or_points_to_data'));continue
        # Reject if any table bytes overlap known instructions (code/data conflict).
        if any(a<base+count*4 and base<a+x['size'] for a,x in original.items()):
            issues.append(dict(jump=j['rva'],reason='table_overlaps_recorded_code'));continue
        decoded=[];problem=None;newbyaddr=dict(original)
        for t in sorted(set(targets)):
            item,err=decode_case_entry(blob,seg,t,fn_start,end,decoder,newbyaddr,data_region)
            if err:problem=err;break
            decoded.append(item);newbyaddr[t]=item
        if problem:
            issues.append(dict(jump=j['rva'],reason=problem));continue
        out.append(dict(pattern=pat,entries=[dict(index=i,offset=x,target=t,
                                                     initial_encoding=newbyaddr[t]['encoding']) for i,(x,t) in enumerate(zip(offsets,targets))],
                        new_instructions=[d for d in decoded if d['rva'] not in original]))
    return out,issues


def run(project,binary,limit=4000):
    project=Path(project);con=sqlite3.connect(project/'analysis/functions.sqlite')
    con.executescript(SCHEMA)
    h=filehash(binary);db_hash=con.execute('SELECT sha256 FROM modules WHERE id="eboot.bin"').fetchone()[0]
    if h!=db_hash:raise ValueError('binary SHA-256 does not match original analysis')
    blob=Path(binary).read_bytes();segs=elf_parse(blob)['segments'];decoder=LLVMDecoder()
    rows=con.execute('''SELECT DISTINCT i.function_rva,f.size FROM instructions i JOIN functions f
     ON f.module=i.module AND f.rva=i.function_rva
     WHERE i.module='eboot.bin' AND i.mnemonic IN ('jmp','jmpq') AND i.encoding LIKE 'ff%'
       AND NOT EXISTS(SELECT 1 FROM advanced_switch_tables s WHERE s.module=i.module AND s.function_rva=i.function_rva)
     ORDER BY i.function_rva LIMIT ?''',(limit,)).fetchall()
    counters=collections.Counter();found=[];t0=time.monotonic()
    for fn,size in rows:
        insns=[dict(rva=a,size=b,encoding=c,asm=d,mnemonic=e) for a,b,c,d,e in con.execute(
            'SELECT rva,size,encoding,asm,mnemonic FROM instructions WHERE module=? AND function_rva=? ORDER BY rva',('eboot.bin',fn))]
        items,issues=recover_one(blob,segs,fn,size,insns,decoder)
        with con:
            for issue in issues:
                con.execute('INSERT OR IGNORE INTO advanced_switch_errors VALUES (?,?,?,?,?)',
                            ('eboot.bin',fn,issue['jump'],issue['reason'],json.dumps(issue)))
                counters['rejected']+=1
            for item in items:
                pat=item['pattern'];jmp=pat['jump_rva'];evidence={**pat,'original_jmp_encoding':next(i['encoding'] for i in insns if i['rva']==jmp),
                            'target_starts_decoded':True,'all_targets_within_FDE':True,
                            'table_bytes_not_previously_classified_as_code':True}
                con.execute('INSERT OR IGNORE INTO advanced_switch_tables VALUES (?,?,?,?,?,?,?,?,?)',
                            ('eboot.bin',fn,jmp,pat['table_base'],pat['table_entries'],pat['selector'],pat['guard_rva'],pat['default_rva'],json.dumps(evidence,sort_keys=True)))
                con.executemany('INSERT OR IGNORE INTO advanced_switch_targets VALUES (?,?,?,?,?,?)',
                                (('eboot.bin',fn,jmp,x['index'],x['target'],x['initial_encoding']) for x in item['entries']))
                con.executemany('INSERT OR IGNORE INTO advanced_discovered_instructions VALUES (?,?,?,?,?,?,?,?)',
                                (('eboot.bin',fn,x['rva'],x['size'],x['encoding'],x['asm'],x['mnemonic'],jmp) for x in item['new_instructions']))
                for target in sorted(set(x['target'] for x in item['entries'])):
                    con.execute('''INSERT OR IGNORE INTO advanced_repair_audit(run_id,module,function_rva,source_rva,target_rva,repair_kind,decision,evidence_json)
                                   VALUES (NULL,?,?,?,?,?,?,?)''',
                                ('eboot.bin',fn,jmp,target,'bounded_relative_switch','accepted_verified_target',json.dumps(evidence,sort_keys=True)))
                counters['tables']+=1;counters['targets_total']+=len(item['entries']);counters['targets_unique']+=len(set(x['target'] for x in item['entries']))
                counters['decoded_entry_instructions']+=len(item['new_instructions'])
                found.append({'function_rva':hex(fn),'jump_rva':hex(jmp),'table_rva':hex(pat['table_base']),
                              'entries':pat['table_entries'],'unique_targets':len(set(x['target'] for x in item['entries']))})
        counters['functions_examined']+=1
    summary=dict(binary_sha256=h,elapsed_seconds=round(time.monotonic()-t0,2),selected=len(rows),
                 measurements=dict(counters),samples=found[:100],
                 note='Switch targets are bounded by an explicit unsigned compare, validated via decoding. Function bodies and complete CFG remain unresolved.',
                 gdra_program_updated=False)
    (project/'validation/switch_repair_report.json').write_text(json.dumps(summary,indent=2)+'\n')
    con.close();return summary


def main():
    ap=argparse.ArgumentParser();ap.add_argument('--project',required=True);ap.add_argument('--binary',required=True)
    ap.add_argument('--limit',type=int,default=4000)
    a=ap.parse_args();print(json.dumps(run(a.project,a.binary,a.limit),indent=2))
if __name__=='__main__':main()