#!/usr/bin/env python3
"""Additive semantic reanalysis of previously decoded functions.

Reads the original function DB in SQLite read-only mode and writes a separately
versioned overlay DB. Original instructions, CFG records, exported C++, prior
IR rows, SHA-256 transport member and validation claims are untouched.

This is static reinterpretation of stored disassembly; without the original
binary bytes, it cannot independently revalidate decoding or runtime behavior.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import sqlite3
from pathlib import Path

try:
    from advanced_recovery import make_cfg, lift_ssa, infer_types
except ImportError:
    from engine.advanced_recovery import make_cfg, lift_ssa, infer_types

VERSION = '0.2.1-semantic-safety'
SCHEMA = '''
CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS function_revisions(
 module TEXT NOT NULL, function_rva INTEGER NOT NULL, version TEXT NOT NULL,
 cfg_block_count INTEGER NOT NULL, ir_instruction_count INTEGER NOT NULL,
 phi_count INTEGER NOT NULL, type_observation_count INTEGER NOT NULL,
 issue_count INTEGER NOT NULL, state TEXT NOT NULL, source_sha256 TEXT NOT NULL,
 PRIMARY KEY(module,function_rva,version));
CREATE TABLE IF NOT EXISTS ir_revisions(
 module TEXT NOT NULL,function_rva INTEGER NOT NULL,instruction_rva INTEGER NOT NULL,
 version TEXT NOT NULL,ir_json TEXT NOT NULL,state TEXT NOT NULL,
 PRIMARY KEY(module,function_rva,instruction_rva,version));
CREATE TABLE IF NOT EXISTS phi_revisions(
 module TEXT NOT NULL,function_rva INTEGER NOT NULL,block_rva INTEGER NOT NULL,
 variable TEXT NOT NULL,version TEXT NOT NULL,inputs_json TEXT NOT NULL,output TEXT NOT NULL,
 PRIMARY KEY(module,function_rva,block_rva,variable,version));
CREATE TABLE IF NOT EXISTS type_revisions(
 module TEXT NOT NULL,function_rva INTEGER NOT NULL,subject TEXT NOT NULL,
 instruction_rva INTEGER NOT NULL,candidate TEXT NOT NULL,version TEXT NOT NULL,
 evidence_json TEXT NOT NULL,
 PRIMARY KEY(module,function_rva,subject,instruction_rva,candidate,version));
CREATE TABLE IF NOT EXISTS issue_revisions(
 module TEXT NOT NULL,function_rva INTEGER NOT NULL,instruction_rva INTEGER NOT NULL,
 stage TEXT NOT NULL,reason TEXT NOT NULL,version TEXT NOT NULL,details_json TEXT NOT NULL,
 PRIMARY KEY(module,function_rva,instruction_rva,stage,reason,version));
'''


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'))


def require_identity(db, key, value):
    old = db.execute('SELECT value FROM metadata WHERE key=?', (key,)).fetchone()
    if old and old[0] != value:
        raise ValueError(f'Overlay identity mismatch for {key}: refusing to mix sources')
    if not old:
        db.execute('INSERT INTO metadata(key,value) VALUES (?,?)', (key, value))


def insert_unchanged(db, table, columns, values, unique_values):
    """Never replace prior evidence, even after a rerun at the same version."""
    where = ' AND '.join(f'{col}=?' for col in unique_values)
    key = tuple(values[columns.index(col)] for col in unique_values)
    existing = db.execute(f'SELECT {",".join(columns)} FROM {table} WHERE {where}', key).fetchone()
    if existing is not None:
        if tuple(existing) != tuple(values):
            raise ValueError(f'Conflicting {table} evidence at {key!r}; refusing overwrite')
        return False
    db.execute(f'INSERT INTO {table} ({",".join(columns)}) VALUES ({",".join("?" for _ in columns)})', values)
    return True


def reanalyze(project, limit=250, offset=0, overlay_path=None):
    project = Path(project)
    original = project / 'analysis' / 'functions.sqlite'
    if not original.is_file():
        raise FileNotFoundError('Restore analysis/functions.sqlite with engine/restore_database.py first')
    overlay = Path(overlay_path) if overlay_path else project / 'analysis' / 'semantic_revisions_v021.sqlite'
    if overlay.resolve() == original.resolve():
        raise ValueError('Refusing to write to the original analysis database')
    overlay.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(f'file:{original.resolve()}?mode=ro', uri=True) as src:
        fingerprint = src.execute("SELECT sha256 FROM modules WHERE id='eboot.bin'").fetchone()
        if fingerprint is None:
            raise ValueError('Original module hash missing')
        sha256 = fingerprint[0]
        # These must come from previously processed functions, not speculative discoveries.
        records = src.execute('''SELECT function_rva, MIN(instruction_rva) AS first_rva
          FROM advanced_ir WHERE module='eboot.bin' GROUP BY function_rva
          ORDER BY function_rva LIMIT ? OFFSET ?''', (limit, offset)).fetchall()
        with sqlite3.connect(overlay) as dst:
            dst.executescript(SCHEMA)
            with dst:
                require_identity(dst, 'source_binary_sha256', sha256)
                require_identity(dst, 'schema_family', 'reverse_forge_semantic_overlay_v1')
                require_identity(dst, 'source_database', 'analysis/functions.sqlite (read-only)')
                summary = collections.Counter()
                for rva, _ in records:
                    size_row = src.execute('''SELECT size FROM functions
                      WHERE module='eboot.bin' AND rva=?''', (rva,)).fetchone()
                    if size_row is None:
                        raise ValueError(f'Missing original function at 0x{rva:x}')
                    size = size_row[0]
                    ins = [dict(rva=r[0],size=r[1],encoding=r[2],asm=r[3],mnemonic=r[4])
                           for r in src.execute('''SELECT rva,size,encoding,asm,mnemonic
                             FROM instructions WHERE module='eboot.bin' AND function_rva=?
                             ORDER BY rva''', (rva,))]
                    cfg=make_cfg(rva,size,ins)
                    ir=lift_ssa(cfg)
                    types, type_issues=infer_types(ir,rva)
                    issues=ir['issues']+type_issues
                    # Hash the exact recorded instruction evidence for this function.
                    evidence_sha = hashlib.sha256(canonical(ins).encode()).hexdigest()
                    values=('eboot.bin',rva,VERSION,len(cfg['blocks']),len(ir['nodes']),len(ir['phis']),
                            len(types),len(issues),ir['support'],evidence_sha)
                    inserted=insert_unchanged(dst,'function_revisions',
                      ('module','function_rva','version','cfg_block_count','ir_instruction_count',
                       'phi_count','type_observation_count','issue_count','state','source_sha256'),
                      values,('module','function_rva','version'))
                    summary['new_function_revisions' if inserted else 'existing_function_revisions']+=1
                    summary['instructions_reinterpreted']+=len(ir['nodes'])
                    summary[ir['support']]+=1
                    for node in ir['nodes']:
                        insert_unchanged(dst,'ir_revisions',
                          ('module','function_rva','instruction_rva','version','ir_json','state'),
                          ('eboot.bin',rva,node['rva'],VERSION,canonical(node),node['support']),
                          ('module','function_rva','instruction_rva','version'))
                    for phi in ir['phis']:
                        insert_unchanged(dst,'phi_revisions',
                          ('module','function_rva','block_rva','variable','version','inputs_json','output'),
                          ('eboot.bin',rva,phi['block'],phi['variable'],VERSION,canonical(phi['inputs']),phi['output']),
                          ('module','function_rva','block_rva','variable','version'))
                    for ev in types:
                        insert_unchanged(dst,'type_revisions',
                          ('module','function_rva','subject','instruction_rva','candidate','version','evidence_json'),
                          ('eboot.bin',rva,ev['subject'],ev['instruction_rva'],ev['candidate'],VERSION,canonical(ev['evidence'])),
                          ('module','function_rva','subject','instruction_rva','candidate','version'))
                    for issue in issues:
                        insert_unchanged(dst,'issue_revisions',
                          ('module','function_rva','instruction_rva','stage','reason','version','details_json'),
                          ('eboot.bin',rva,issue.get('rva',rva),issue.get('stage','type'),issue['reason'],VERSION,canonical(issue)),
                          ('module','function_rva','instruction_rva','stage','reason','version'))
                    summary['issues']+=len(issues)
                    summary['type_observations']+=len(types)
    return dict(version=VERSION,source_binary_sha256=sha256,offset=offset,limit=limit,
                overlay=str(overlay),results=dict(summary),
                original_db_mutated=False,original_IR_preserved=True,
                binary_byte_revalidation='not_performed_original_eboot_not_supplied',
                dynamic_equivalence='unverified')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project',required=True)
    parser.add_argument('--limit',type=int,default=250)
    parser.add_argument('--offset',type=int,default=0)
    parser.add_argument('--overlay',default=None)
    args=parser.parse_args()
    if args.limit < 1 or args.offset < 0:
        parser.error('limit must be >=1 and offset >=0')
    print(json.dumps(reanalyze(args.project,args.limit,args.offset,args.overlay),indent=2))

if __name__=='__main__':main()