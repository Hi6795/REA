#!/usr/bin/env python3
"""Cross-module PS4 ELF/NID links, only for supplied verified ELF modules.

Does not require user to provide proprietary dependencies to produce an honest
unresolved report. Uses module-specific RVA spaces and conservative NID matching.
No external library implementations are generated from imported symbol names.
"""
from __future__ import annotations
import argparse, collections, json, sqlite3
from pathlib import Path
from reverse_forge import filehash, elf_parse
from ps4_linker import parse_ps4, SCHEMA as PS4_SCHEMA

SCHEMA='''
CREATE TABLE IF NOT EXISTS ps4_module_links(
  importing_module TEXT NOT NULL,import_symbol_idx INTEGER NOT NULL,
  exporting_module TEXT,export_symbol_idx INTEGER,
  nid_hash TEXT NOT NULL,required_library TEXT,
  decision TEXT NOT NULL,evidence_json TEXT NOT NULL,
  PRIMARY KEY(importing_module,import_symbol_idx));
'''


def nid_hash(name):
    parts=name.split('#')
    return parts[0] if len(parts)==3 and len(parts[0])==11 else None


def link_symbols(imports,exports):
    """Match NID + asserted library name, not full name (module-local suffix IDs differ).
    Report ambiguous/insufficient evidence instead of selecting a random provider.
    """
    output=[]
    index=collections.defaultdict(list)
    for provider,x in exports:
        key=nid_hash(x['name'])
        if key and x['external']==0 and x['value'] and x.get('library_name'):
            index[(key,x['library_name'])].append((provider,x))
    for consumer,x in imports:
        if not x['external']:continue
        key=nid_hash(x['name']);lib=x.get('library_name')
        candidates=index.get((key,lib),[]) if key and lib else []
        if len(candidates)==1:
            p,d=candidates[0];decision='unique_NID_and_library_match'
            evidence=dict(method='exact_encoded_NID_hash_and_named_library',import_name=x['name'],export_name=d['name'],
                          import_module=consumer,export_module=p,export_rva=d['value'],
                          export_symbol_index=d['index'],required_library=lib)
            output.append(dict(consumer=consumer,import_idx=x['index'],provider=p,export_idx=d['index'],
                               nid=key or '',library=lib,decision=decision,evidence=evidence))
        else:
            decision='ambiguous_matches' if candidates else 'unresolved_missing_provider_or_library_evidence'
            output.append(dict(consumer=consumer,import_idx=x['index'],provider=None,export_idx=None,
                               nid=key or x['name'],library=lib,decision=decision,
                               evidence=dict(import_name=x['name'],candidate_count=len(candidates))))
    return output


def append_module(project,name,path):
    """Reads independently supplied and authorized decoded ELF64, no SELF decryption."""
    project=Path(project);name=Path(name).name
    if not name or name=='eboot.bin':raise ValueError('module name cannot be eboot.bin or blank')
    if not name.lower().endswith(('.prx','.sprx','.elf')):raise ValueError('module name needs .prx, .sprx, .elf')
    data=Path(path).read_bytes();binary=elf_parse(data)
    if binary['machine']!=62:raise ValueError('unsupported module CPU')
    dynamic=parse_ps4(data);digest=filehash(path)
    con=sqlite3.connect(project/'analysis/functions.sqlite');con.executescript(PS4_SCHEMA)
    old=con.execute('SELECT sha256 FROM modules WHERE id=?',(name,)).fetchone()
    if old and old[0]!=digest:raise ValueError('existing module name has different binary hash')
    with con:
        con.execute('INSERT OR IGNORE INTO modules VALUES (?,?,?,?,?)',(name,digest,len(data),binary['format'],binary['entry_rva']))
        con.executemany('INSERT OR IGNORE INTO segments VALUES (?,?,?,?,?,?,?,?)',
            ((name,s['type'],s['file_offset'],s['virtual_address'],s['file_size'],s['memory_size'],s['flags'],s['alignment']) for s in binary['segments']))
        con.executemany('INSERT OR REPLACE INTO ps4_dynamic_symbols VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
            ((name,x['index'],x['name'],x['name_offset'],x['kind'],x['bind'],x['shndx'],x['value'],x['size'],
              x['library_name'],x['module_name'],x['external']) for x in dynamic['symbols']))
        con.executemany('INSERT OR REPLACE INTO ps4_needed_libraries VALUES (?,?,?,?)',
            ((name,x['ordinal'],x['name'],x['offset']) for x in dynamic['needed']))
        con.executemany('INSERT OR REPLACE INTO ps4_relocations VALUES (?,?,?,?,?,?,?,?)',
            ((name,x['table'],x['idx'],x['target_rva'],x['type'],x['symbol_idx'],x['addend'],x['mapped']) for x in dynamic['relocs']))
    con.close()
    return dict(module=name,sha256=digest,symbols=len(dynamic['symbols']),relocations=len(dynamic['relocs']),
                analysis_state='dynamically_linked_metadata_only; code reconstruction not automatically started')


def resolve(project):
    project=Path(project);con=sqlite3.connect(project/'analysis/functions.sqlite')
    con.executescript(SCHEMA)
    db=con.execute('SELECT module,idx,name,value,library_name,external FROM ps4_dynamic_symbols').fetchall()
    imports=[];exports=[]
    for module,idx,name,value,library,external in db:
        record=dict(index=idx,name=name,value=value,library_name=library,external=external)
        if external:imports.append((module,record))
        else:exports.append((module,record))
    # Exports from the same module are never a substitute for an external library.
    links=[]
    for x in link_symbols(imports,exports):
        if x['provider']==x['consumer']:
            x['provider']=None;x['export_idx']=None;x['decision']='unresolved_same_module_not_external_library'
        links.append(x)
    with con:
        con.executemany('INSERT OR REPLACE INTO ps4_module_links VALUES (?,?,?,?,?,?,?,?)',
            ((x['consumer'],x['import_idx'],x['provider'],x['export_idx'],x['nid'],x['library'],x['decision'],
              json.dumps(x['evidence'],sort_keys=True)) for x in links))
    metrics=collections.Counter(x['decision'] for x in links)
    included_modules=[x[0] for x in con.execute('SELECT id FROM modules ORDER BY id')]
    result=dict(module_names=included_modules,supplied_binary_module_count=len(included_modules),
                link_records=len(links),decisions=dict(metrics),
                note='Unresolved means a corresponding encoded NID+library export was not verified in provided modules; no implementation fabricated.')
    (project/'analysis'/'ps4_cross_module_report.json').write_text(json.dumps(result,indent=2)+'\n')
    con.close();return result


def main():
    ap=argparse.ArgumentParser();ap.add_argument('--project',required=True)
    ap.add_argument('--module',action='append',default=[],help='additional module NAME=PATH, independent RVA space')
    a=ap.parse_args();loaded=[]
    for item in a.module:
        if '=' not in item:raise ValueError('must supply NAME=PATH')
        name,path=item.split('=',1);loaded.append(append_module(a.project,name,path))
    print(json.dumps(dict(added=loaded,resolution=resolve(a.project)),indent=2))
if __name__=='__main__':main()