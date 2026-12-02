#!/usr/bin/env python3
"""Transactional append-only promotion of independently checked switch-case edges.
No previously recorded edge or function state is deleted or overwritten.
"""
import argparse, json, sqlite3
from pathlib import Path
from reverse_forge import filehash, elf_parse, va_to_file


def commit(project,binary):
    project=Path(project);con=sqlite3.connect(project/'analysis/functions.sqlite')
    sha=con.execute('select sha256 from modules where id="eboot.bin"').fetchone()[0]
    if filehash(binary)!=sha:raise ValueError('binary does not match original indexed executable')
    data=Path(binary).read_bytes();segs=elf_parse(data)['segments']
    records=con.execute('''SELECT DISTINCT a.function_rva,a.source_rva,a.target_rva,i.encoding,
                         COALESCE(d.encoding,t.encoding)
                         FROM advanced_repair_audit a
                         JOIN instructions i ON i.module=a.module AND i.function_rva=a.function_rva AND i.rva=a.source_rva
                         LEFT JOIN advanced_discovered_instructions d ON d.module=a.module AND d.function_rva=a.function_rva AND d.rva=a.target_rva
                         LEFT JOIN instructions t ON t.module=a.module AND t.function_rva=a.function_rva AND t.rva=a.target_rva
                         WHERE a.module='eboot.bin' AND a.repair_kind='bounded_relative_switch'
                         AND a.decision='accepted_verified_target'
                         ORDER BY a.function_rva,a.source_rva,a.target_rva''').fetchall()
    checked=[]
    for fn,src,dst,src_hex,dst_hex in records:
        if not src_hex or not dst_hex:raise ValueError(f'missing source/target instruction at {src:x}/{dst:x}')
        sf=va_to_file(src,segs);df=va_to_file(dst,segs)
        if sf is None or df is None:raise ValueError('unmapped switch source/target')
        if data[sf:sf+len(src_hex)//2].hex()!=src_hex or data[df:df+len(dst_hex)//2].hex()!=dst_hex:
            raise ValueError('source/target original byte mismatch; refusing repair')
        checked.append(('eboot.bin',fn,src,dst,'switch_case','bounded_guard+relative_table+decoded_case_start'))
    before=con.execute('select count(*) from edges').fetchone()[0]
    with con:
        con.executemany('INSERT OR IGNORE INTO edges VALUES (?,?,?,?,?,?)',checked)
    after=con.execute('select count(*) from edges').fetchone()[0]
    result=dict(executable_sha256=sha,independently_checked_records=len(records),
                committed_new_switch_case_edges=after-before,total_edges=after,
                other_edge_kinds_unchanged=True,source_artifacts_unchanged=True,
                no_original_edge_replacements=True,ghidra_program_updated=False,
                warning='Added case targets do not prove complete CFGs or high-level source for the enclosing functions')
    (project/'validation'/'graph_repair_application.json').write_text(json.dumps(result,indent=2)+'\n')
    con.close();return result


def main():
    p=argparse.ArgumentParser();p.add_argument('--project',required=True);p.add_argument('--binary',required=True)
    a=p.parse_args();print(json.dumps(commit(a.project,a.binary),indent=2))
if __name__=='__main__':main()