#!/usr/bin/env python3
"""Binary-verified PS4 PT_SCE_DYNLIBDATA, NID symbol and RELA parser.

Uses the OpenOrbis ELF specification. PS4 dynamic offsets are relative to the
PT_SCE_DYNLIBDATA file segment, not PT_LOAD addresses. Imported NIDs retain
encoded names. Never invent a callee implementation when a dependency is absent.
"""
from __future__ import annotations
import argparse, collections, json, sqlite3, struct
from pathlib import Path
from reverse_forge import elf_parse, filehash

PT_SCE_DYNLIBDATA=0x61000000
DYNAMIC_TAGS={
 0x61000007:'DT_SCE_FINGERPRINT',0x61000009:'DT_SCE_FILENAME',0x6100000d:'DT_SCE_MODULE_INFO',
 0x6100000f:'DT_SCE_NEEDED_MODULE',0x61000011:'DT_SCE_MODULE_ATTR',
 0x61000013:'DT_SCE_EXPORT_LIB',0x61000015:'DT_SCE_IMPORT_LIB',
 0x61000017:'DT_SCE_EXPORT_LIB_ATTR',0x61000019:'DT_SCE_IMPORT_LIB_ATTR',
 0x61000025:'DT_SCE_HASH',0x61000027:'DT_SCE_PLTGOT',0x61000029:'DT_SCE_JMPREL',
 0x6100002b:'DT_SCE_PLTREL',0x6100002d:'DT_SCE_PLTRELSZ',
 0x6100002f:'DT_SCE_RELA',0x61000031:'DT_SCE_RELASZ',0x61000033:'DT_SCE_RELAENT',
 0x61000035:'DT_SCE_STRTAB',0x61000037:'DT_SCE_STRSZ',0x61000039:'DT_SCE_SYMTAB',
 0x6100003b:'DT_SCE_SYMENT',0x6100003d:'DT_SCE_HASHSZ',0x6100003f:'DT_SCE_SYMTABSZ',
 1:'DT_NEEDED',12:'DT_INIT',13:'DT_FINI',25:'DT_INIT_ARRAY',26:'DT_FINI_ARRAY',27:'DT_INIT_ARRAYSZ',28:'DT_FINI_ARRAYSZ',
 0:'DT_NULL'}
R_X86_64={1:'R_X86_64_64',2:'R_X86_64_PC32',5:'R_X86_64_COPY',6:'R_X86_64_GLOB_DAT',
          7:'R_X86_64_JUMP_SLOT',8:'R_X86_64_RELATIVE',10:'R_X86_64_32',11:'R_X86_64_32S',37:'R_X86_64_IRELATIVE'}
INDEX_ALPHABET='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-'
SCHEMA='''
CREATE TABLE IF NOT EXISTS ps4_dynamic_tags(module TEXT NOT NULL, ordinal INTEGER NOT NULL,
 tag INTEGER NOT NULL,value INTEGER NOT NULL,tag_name TEXT NOT NULL,PRIMARY KEY(module,ordinal));
CREATE TABLE IF NOT EXISTS ps4_needed_libraries(module TEXT NOT NULL,ordinal INTEGER NOT NULL,
 library TEXT NOT NULL,str_offset INTEGER NOT NULL,PRIMARY KEY(module,ordinal));
CREATE TABLE IF NOT EXISTS ps4_dynamic_symbols(module TEXT NOT NULL,idx INTEGER NOT NULL,
 name TEXT NOT NULL,name_offset INTEGER,kind INTEGER,bind INTEGER,shndx INTEGER,value INTEGER,size INTEGER,
 library_name TEXT,module_name TEXT,external INTEGER NOT NULL,PRIMARY KEY(module,idx));
CREATE TABLE IF NOT EXISTS ps4_relocations(module TEXT NOT NULL,table_kind TEXT NOT NULL,idx INTEGER NOT NULL,
 target_rva INTEGER NOT NULL,relocation_type INTEGER NOT NULL,symbol_idx INTEGER NOT NULL,addend INTEGER NOT NULL,
 mapped_to_load_segment INTEGER NOT NULL, PRIMARY KEY(module,table_kind,idx));
CREATE INDEX IF NOT EXISTS ps4_reloc_type_idx ON ps4_relocations(relocation_type);
CREATE INDEX IF NOT EXISTS ps4_reloc_symbol_idx ON ps4_relocations(symbol_idx);
'''

def name_at(table,index):
    if index<0 or index>=len(table):return None
    end=table.find(b'\0',index)
    if end<0:return None
    return table[index:end].decode('utf-8','replace')


def table_slice(blob,seg,offset,length):
    """All PS4 DT_SCE_* table offsets are validated against the dynlib segment."""
    if not (0<=offset<=seg['file_size'] and 0<=length<=seg['file_size']-offset):
        raise ValueError(f'dynlib table out of bounds: {offset:x}+{length:x} > {seg["file_size"]:x}')
    start=seg['file_offset']+offset
    return blob[start:start+length]


def parse_ps4(blob):
    meta=elf_parse(blob);segs=meta['segments']
    dyn=next((s for s in segs if s['type']==2),None)
    lib=next((s for s in segs if s['type']==PT_SCE_DYNLIBDATA),None)
    if dyn is None or lib is None:raise ValueError('requires PT_DYNAMIC and PT_SCE_DYNLIBDATA')
    if dyn['file_size']%16:raise ValueError('malformed dynamic table length')
    tags=[];tag_map=collections.defaultdict(list)
    for idx in range(dyn['file_size']//16):
        tag,value=struct.unpack_from('<QQ',blob,dyn['file_offset']+16*idx)
        tags.append(dict(ordinal=idx,tag=tag,name=DYNAMIC_TAGS.get(tag,hex(tag)),value=value))
        tag_map[tag].append(value)
        if tag==0:break
    if not tags or tags[-1]['tag']!=0:raise ValueError('unterminated dynamic array')
    def require(tag):
        vals=tag_map.get(tag)
        if not vals or len(vals)!=1:raise ValueError('missing or ambiguous tag '+DYNAMIC_TAGS.get(tag,hex(tag)))
        return vals[0]
    string_table=table_slice(blob,lib,require(0x61000035),require(0x61000037))
    symbol_size=require(0x6100003f);symbol_ent=require(0x6100003b)
    if symbol_ent!=24 or symbol_size%symbol_ent:raise ValueError('invalid PS4 ELF64 symbol table geometry')
    raw_symtab=table_slice(blob,lib,require(0x61000039),symbol_size)
    required=[]
    for idx,off in enumerate(tag_map[1]):
        name=name_at(string_table,off)
        if not name:raise ValueError('invalid DT_NEEDED string offset '+hex(off))
        required.append(dict(ordinal=idx,name=name,offset=off))
    libs={};modules={};reported=[]
    for t in tags:
        if t['tag'] not in (0x61000015,0x61000013,0x6100000f):continue
        upper=(t['value']>>32)&0xffffffff;ind=upper>>16;lower=t['value']&0xffffffff
        name=name_at(string_table,lower)
        info=dict(kind=t['name'],raw=hex(t['value']),index=ind,name=name,offset=lower)
        reported.append(info)
        if t['tag'] in (0x61000015,0x61000013) and name:libs[ind]=name
        if t['tag']==0x6100000f and name:modules[ind]=name
    syms=[]
    for idx in range(symbol_size//symbol_ent):
        name_offset,st_info,st_other,shndx,value,size=struct.unpack_from('<IBBHQQ',raw_symtab,idx*24)
        name=name_at(string_table,name_offset)
        if name is None:raise ValueError(f'invalid dynsym name offset at idx {idx}')
        libname=None;modname=None
        parts=name.split('#')
        if len(parts)==3 and len(parts[1])==len(parts[2])==1:
            code1=INDEX_ALPHABET.find(parts[1]);code2=INDEX_ALPHABET.find(parts[2])
            libname=libs.get(code1);modname=modules.get(code2)
        syms.append(dict(index=idx,name=name,name_offset=name_offset,kind=st_info&0xf,bind=st_info>>4,
                         shndx=shndx,value=value,size=size,library_name=libname,module_name=modname,
                         external=int(shndx==0)))
    relocs=[];reloc_types=collections.Counter();outside=0
    for kind,offset_tag,length_tag in [('jmprel',0x61000029,0x6100002d),('rela',0x6100002f,0x61000031)]:
        tablelen=require(length_tag);entsize=require(0x61000033)
        if entsize!=24 or tablelen%entsize:raise ValueError(f'invalid {kind} RELA geometry')
        raw=table_slice(blob,lib,require(offset_tag),tablelen)
        for idx in range(tablelen//entsize):
            target,info,addend=struct.unpack_from('<QQq',raw,idx*24)
            symidx=info>>32;reltype=info&0xffffffff
            if symidx>=len(syms):raise ValueError(f'{kind}: relocation symbol index exceeds dynsym at {idx}')
            mapped=any(s['type']==1 and s['virtual_address']<=target<s['virtual_address']+s['memory_size'] for s in segs)
            if not mapped:outside+=1
            relocs.append(dict(table=kind,idx=idx,target_rva=target,type=reltype,symbol_idx=symidx,addend=addend,mapped=int(mapped)))
            reloc_types[(kind,R_X86_64.get(reltype,'UNKNOWN_'+hex(reltype)))]+=1
    return dict(tags=tags,needed=required,libs=reported,symbols=syms,relocs=relocs,relocation_types={f'{k}:{t}':v for (k,t),v in reloc_types.items()},
                relocs_outside_load_segments=outside,init=tag_map.get(12),fini=tag_map.get(13),module_name=[name_at(string_table,v&0xffffffff) for v in tag_map.get(0x6100000d,[])],
                fingerprint=table_slice(blob,lib,0,24).hex())


def apply(project,binary):
    project=Path(project);con=sqlite3.connect(project/'analysis/functions.sqlite');con.executescript(SCHEMA)
    expected=con.execute('select sha256 from modules where id="eboot.bin"').fetchone()
    if not expected or filehash(binary)!=expected[0]:raise ValueError('binary SHA-256 mismatch')
    results=parse_ps4(Path(binary).read_bytes())
    with con:
        # Updates this extension's OWN tables only; the old symbol/offset evidence is untouched.
        con.executemany('INSERT OR REPLACE INTO ps4_dynamic_tags VALUES (?,?,?,?,?)',
                        (('eboot.bin',x['ordinal'],x['tag'],x['value'],x['name']) for x in results['tags']))
        con.executemany('INSERT OR REPLACE INTO ps4_needed_libraries VALUES (?,?,?,?)',
                        (('eboot.bin',x['ordinal'],x['name'],x['offset']) for x in results['needed']))
        con.executemany('INSERT OR REPLACE INTO ps4_dynamic_symbols VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                        (('eboot.bin',x['index'],x['name'],x['name_offset'],x['kind'],x['bind'],x['shndx'],x['value'],x['size'],
                          x['library_name'],x['module_name'],x['external']) for x in results['symbols']))
        con.executemany('INSERT OR REPLACE INTO ps4_relocations VALUES (?,?,?,?,?,?,?,?)',
                        (('eboot.bin',x['table'],x['idx'],x['target_rva'],x['type'],x['symbol_idx'],x['addend'],x['mapped']) for x in results['relocs']))
    summary=dict(binary_hash=expected[0],dynamic_tag_count=len(results['tags']),needed_libraries=len(results['needed']),
                 dynamic_symbols=len(results['symbols']),imports=sum(x['external'] for x in results['symbols']),
                 exported_or_defined_symbols=sum(not x['external'] for x in results['symbols']),
                 relocations=len(results['relocs']),relocations_outside_load_segments=results['relocs_outside_load_segments'],
                 relocation_types=results['relocation_types'],
                 module_name=results['module_name'],needed_names=[x['name'] for x in results['needed']],
                 import_export_library_names=results['libs'],
                 cross_module_implementation_links='NOT VERIFIED - no PRX/SPRX input available',
                 notes='Tags/strings/relocations parsed directly from matching eboot.bin, not copied from offsets ZIP')
    (project/'analysis'/'ps4_dynamic_summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    con.close();return summary


def main():
    ap=argparse.ArgumentParser();ap.add_argument('--project',required=True);ap.add_argument('--binary',required=True)
    a=ap.parse_args();print(json.dumps(apply(a.project,a.binary),indent=2))
if __name__=='__main__':main()