#!/usr/bin/env python3
"""Export the SQLite-backed reconstruction and integrity-test a self-contained ZIP.
The original copyrighted eboot is not redistributed in this ZIP.
"""
import argparse,csv,datetime,hashlib,json,os,sqlite3,zipfile
from pathlib import Path

def dump_jsonl(con,sql,path,columns):
    path.parent.mkdir(parents=True,exist_ok=True)
    cur=con.execute(sql)
    count=0
    with path.open('w',encoding='utf-8') as f:
        for row in cur:
            doc=dict(zip(columns,row))
            f.write(json.dumps(doc,ensure_ascii=False,separators=(',',':'))+'\n');count+=1
    return count

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--project',required=True);ap.add_argument('--zip',required=True);ap.add_argument('--compact',action='store_true')
    a=ap.parse_args();project=Path(a.project).resolve();archive=Path(a.zip).resolve()
    con=sqlite3.connect(project/'analysis/functions.sqlite');con.execute('PRAGMA wal_checkpoint(TRUNCATE)')
    manifest=json.loads((project/'input_manifest/binary_manifest.json').read_text())
    export_counts={}
    def emit(key,sql,names,path):
        export_counts[key]=dump_jsonl(con,sql,project/path,names)
    emit('functions', 'SELECT module,rva,size,fde_rva,evidence,state,source_state,confidence,failure,insn_count,block_count,unresolved_edges FROM functions ORDER BY rva',
         ['module','rva','size','fde_rva','evidence','state','source_state','confidence','failure','insn_count','block_count','unresolved_edges'], 'analysis/functions.jsonl')
    emit('direct_calls','SELECT module,function_rva,src_rva,dst_rva,confidence FROM edges WHERE kind="call" ORDER BY function_rva,src_rva',
         ['module','caller_function_rva','instruction_rva','target_rva','confidence'], 'analysis/callgraph.jsonl')
    emit('cfg_edges','SELECT module,function_rva,src_rva,dst_rva,kind,confidence FROM edges WHERE kind!="call" ORDER BY function_rva,src_rva',
         ['module','function_rva','source_rva','target_rva','kind','confidence'], 'analysis/control_flow/direct_edges.jsonl')
    emit('recovered_source_map','SELECT module,function_rva,path,signature,confidence FROM source_artifacts ORDER BY function_rva',
         ['module','function_rva','path','inferred_signature','confidence'], 'analysis/source_map.jsonl')
    emit('source_archive_symbols','SELECT module,name,value,size,metadata FROM symbols',
         ['module','source_archive_symbol','rva','size','metadata'], 'analysis/symbols.jsonl')
    emit('source_archive_keyword_strings','SELECT module,rva,value,metadata FROM strings',
         ['module','rva','value','source_archive_metadata'], 'analysis/source_archive_keyword_strings.jsonl')
    hdr=project/'reconstructed/include/recovered_functions.hpp';hdr.parent.mkdir(parents=True,exist_ok=True)
    with hdr.open('w') as f:
        f.write('#pragma once\n#include <cstdint>\n// Mechanically inferred C signatures; original types/ABI unverified.\nextern "C" {\n')
        for sig, in con.execute('SELECT signature FROM source_artifacts ORDER BY function_rva'):
            f.write('    '+sig+';\n')
        f.write('}\n')
    json_dump=lambda p,o:(project/p).write_text(json.dumps(o,indent=2)+'\n')
    # Continuation data is additive; the original 5,799 function map remains immutable.
    emit('advanced_source_map',
        'SELECT module,function_rva,path,signature,method,validation,evidence_json FROM advanced_source_artifacts ORDER BY function_rva',
        ['module','function_rva','path','inferred_signature','generator','validation','evidence'],
        'analysis/source_map_advanced.jsonl')
    emit('ps4_relocations',
        'SELECT module,table_kind,idx,target_rva,relocation_type,symbol_idx,addend,mapped_to_load_segment FROM ps4_relocations ORDER BY table_kind,idx',
        ['module','table_kind','index','target_rva','relocation_type','symbol_index','addend','mapped_to_load_segment'],
        'analysis/relocations.jsonl')
    emit('ps4_dynamic_symbols',
        'SELECT module,idx,name,name_offset,kind,bind,shndx,value,size,library_name,module_name,external FROM ps4_dynamic_symbols ORDER BY idx',
        ['module','index','name','string_offset','kind','bind','section_index','value','size','library_name','module_name','external'],
        'analysis/ps4_symbols.jsonl')
    emit('type_propagations',
        'SELECT module,caller_rva,call_rva,callee_rva,caller_subject,callee_subject,candidate,evidence_json,confidence FROM advanced_type_propagation ORDER BY caller_rva,call_rva',
        ['module','caller_rva','call_rva','callee_rva','caller_subject','callee_subject','candidate','evidence','confidence'],
        'analysis/type_hypotheses.jsonl')
    emit('unresolved_advanced_semantics',
        'SELECT module,function_rva,instruction_rva,stage,problem,details_json FROM advanced_issues ORDER BY function_rva,instruction_rva',
        ['module','function_rva','instruction_rva','stage','problem','details'],
        'analysis/unresolved_advanced_semantics.jsonl')
    emit('switch_repair_rejections',
        'SELECT module,function_rva,jump_rva,problem,evidence_json FROM advanced_switch_errors ORDER BY function_rva,jump_rva',
        ['module','function_rva','jump_rva','problem','evidence'],
        'analysis/control_flow/switch_repair_rejections.jsonl')
    emit('switch_tables',
        'SELECT module,function_rva,jump_rva,table_rva,table_entries,selector_register,guard_rva,default_rva,evidence_json FROM advanced_switch_tables ORDER BY function_rva,jump_rva',
        ['module','function_rva','jump_rva','table_rva','table_entries','selector_register','guard_rva','default_rva','evidence'],
        'analysis/control_flow/recovered_switch_tables.jsonl')
    emit('switch_repair_audit',
        'SELECT module,function_rva,source_rva,target_rva,repair_kind,decision,evidence_json FROM advanced_repair_audit ORDER BY source_rva,target_rva',
        ['module','function_rva','source_rva','target_rva','repair_kind','decision','evidence'],
        'analysis/control_flow/switch_repair_audit.jsonl')
    module_report=json.loads((project/'analysis/ps4_cross_module_report.json').read_text())
    json_dump('analysis/module_dependencies.json',dict(module=manifest['module'],
        ps4_dynamic_library_dependencies=[r[0] for r in con.execute('SELECT library FROM ps4_needed_libraries ORDER BY ordinal')],
        confidence='independently parsed PS4 dynamic metadata; imports remain unresolved without implementation modules',
        resolution_report=module_report))
    relocations={r[0]:r[1] for r in con.execute('SELECT relocation_type,COUNT(*) FROM ps4_relocations GROUP BY relocation_type')}
    json_dump('analysis/relocations.json',dict(status='DECODED_PS4_RELOCATION_RECORDS',
        total=export_counts['ps4_relocations'],counts_by_type=relocations,
        details='analysis/relocations.jsonl',
        caveat='Records describe runtime fixups; linked PRX/SPRX implementations were not supplied'))
    type_report=json.loads((project/'validation/type_recovery_report.json').read_text())
    json_dump('analysis/type_recovery.json',dict(status='PARTIAL_EVIDENCE_BASED_LAYOUTS',
        report=type_report,views_header='reconstructed/include/recovered_type_layout_views.hpp',
        type_hypothesis_records=export_counts['type_propagations'],
        caveat='No verified original classes, inheritance, heap aliases or complete ABI prototypes'))
    coverage=json.loads((project/'validation/coverage_report.json').read_text())
    differential=json.loads((project/'validation/differential_report.json').read_text())
    compilation=json.loads((project/'validation/compilation_report.json').read_text())
    def count(t):
        return con.execute('SELECT COUNT(*) FROM '+t).fetchone()[0]
    state_counts={k:n for k,n in con.execute('SELECT state,COUNT(*) FROM functions GROUP BY state')}
    diff_new=json.loads((project/'validation/advanced_differential.json').read_text())
    comp_new=json.loads((project/'validation/advanced_compilation.json').read_text())
    advanced_complete=con.execute('SELECT COUNT(DISTINCT function_rva) FROM advanced_ir WHERE semantics_state="supported"').fetchone()[0]
    total_edges=count('edges')
    original_edges=total_edges-count('advanced_repair_audit')
    summary=f'''# REVERSE FORGE — Continuation Reconstruction Report

**Executable:** `{manifest['module']}` (SHA-256 `{manifest['sha256']}`)  
**Release type:** Evidence-grounded incremental research build, **not** a complete GTA V source reconstruction.  
**Preservation:** Original SQLite engine tables, 5,799 source files, instructions, and test records retained. New analysis is additive.

## Database and executable coverage

| Metric | Count |
|---|---:|
| Unwind-indexed function ranges | {count('functions'):,} |
| Fully decoded under original bounded direct-flow conditions | {state_counts.get('fully_decoded',0):,} |
| Partially decoded | {state_counts.get('partially_decoded',0):,} |
| Deferred ranges | {state_counts.get('unwind_range',0):,} |
| Original instruction records | {count('instructions'):,} |
| Original call and CFG edge records | {original_edges:,} |
| New audited switch-case edges committed | {count('advanced_repair_audit'):,} |
| Total persisted edge records | {total_edges:,} |
| Persisted instruction-level IR facts | {count('advanced_ir'):,} |
| SSA merge records | {count('advanced_ssa_phi'):,} |
| New CFG block records | {count('advanced_cfg_blocks'):,} |
| Type observations | {count('advanced_type_evidence'):,} |\n| Unresolved advanced semantic issues | {count('advanced_issues'):,} |
| Tentative interprocedural type relationships | {count('advanced_type_propagation'):,} |
| Guarded recovered relative jump tables | {count('advanced_switch_tables'):,} |
| Switch-table entry records | {count('advanced_switch_targets'):,} |
| Independently decoded PS4 relocation records | {count('ps4_relocations'):,} |
| PS4 dynamic symbol entries | {count('ps4_dynamic_symbols'):,} |
| Needed PS4 libraries | {count('ps4_needed_libraries'):,} |
| Original generated C++ functions | {count('source_artifacts'):,} |
| Newly generated CFG-aware C++ functions | {count('advanced_source_artifacts'):,} |
| Total recovered C++ functions | {count('source_artifacts')+count('advanced_source_artifacts'):,} |

## What the new passes actually established

- **IR/SSA:** Persisted explicit register, flag, memory, call and branch effects, SSA merge nodes and unresolved-instruction issues for bounded subsets. Instruction-level coverage and safety classifications are in the database, not a completed general-purpose x86-64 or heap alias analysis.
- **Control flow:** {count('advanced_switch_tables'):,} guarded signed-relative switch tables yielded {count('advanced_repair_audit'):,} original-byte-checked, accepted source-to-target repairs. These were added transactionally to `edges`; original edges were not replaced. Switch case entry evidence does not prove the full function CFG.
- **Types:** {type_report['evidence_views_generated']:,} compiler-checked packed *layout views*, representing observed offsets and widths rather than original classes. {count('advanced_type_propagation'):,} interprocedural constraints remain ABI hypotheses.
- **PS4 linking:** {count('ps4_dynamic_symbols'):,} dynamic symbols and {count('ps4_relocations'):,} relocation records recovered from PS4 ELF metadata, and NID/name matching is implemented for separately supplied, supported PRX/SPRX. Only `eboot.bin` was supplied this turn, so external module implementations are **unresolved**.
- **Ghidra:** A hash-bound repair manifest and transactional Jython script exist. **Ghidra runtime was not available**, so successful write-back and preservation upon reopening a Ghidra project **have not been verified**.
- **Generation:** Added {count('advanced_source_artifacts'):,} acyclic, direct-branch, register-only C++ bodies; source maps point to recovered RVAs and exact original instructions. Unsupported memory/indirect-flow behavior is not fabricated.

## Verification results

- Original C++ compilation: **{'PASS' if compilation['compiler_exit_code']==0 else 'FAIL'}** for {compilation['generated_units']:,} generated units; prior host differential: {differential['passed_functions']:,}/{differential['tested_functions']:,} functions / {differential['passed_input_cases']:,} test comparisons.
- Additional C++ aggregate compile/link: **{'PASS' if comp_new['compile_exit_code']==0 else 'FAIL'}** for {comp_new['units']:,} new functions.
- Additional native Linux x86-64 differential check: **{diff_new['passed_functions']:,}/{diff_new['function_count']:,} functions**, **{diff_new['case_count']:,} test comparisons**, {diff_new['failed_functions']} observed mismatches.
- Recovered type views compile in Clang C++20: **{'PASS' if type_report['compilation']['exit_code']==0 else 'FAIL'}**.
- Ghidra project reload, PS4 toolchain load, PS4 console execution, application execution and overall behavioral equivalence: **NOT TESTED / UNVERIFIED**.

## Open limitations

Full semantic lifting of SIMD/complex memory and indirect calls, robust heap aliasing, decompilation of all 162,857 identified ranges, comprehensive non-return propagation, original ABI/type recovery, general indirect branches, class hierarchy reconstruction, PRX/SPRX implementations, and PS4 runtime validation remain incomplete. `fully_decoded` never means fully reconstructed. Test vectors exercised bounded host register-only behavior; no path-completeness or game-wide equivalence is claimed.

For reproducibility run the project tests, `engine/validate_advanced.py`, and `engine/ghidra_sync.py` with the exact original-hash binary where required. Review `README.md`, `analysis/source_map_advanced.jsonl`, `analysis/ghidra_repair_manifest.json` and `validation/*.json` for the evidence and limitations.
'''
    (project/'reconstruction_report.md').write_text(summary)
    con.close()
    integrity={'expected_database_rows':export_counts,'original_binary_included':False,
               'reference_validation_platform':'Linux x86-64 host only',
               'compression_note':('SQLite is included as a full-byte-preserving .sqlite.xz member; use python3 engine/restore_database.py --project .' if a.compact else 'ZIP_LZMA for SQLite database; ZIP_DEFLATED for other files'),
               'binary_fingerprint':manifest['sha256'],'archive_entry_count':0}
    # This file describes file-level verification without a self-referential ZIP hash.
    archive.parent.mkdir(parents=True,exist_ok=True)
    members=[]
    if a.compact:
        dbxz=project/'analysis/functions.sqlite.xz'
        if not dbxz.exists() or not dbxz.stat().st_size:raise RuntimeError('compact export requires completed functions.sqlite.xz')
        import hashlib
        h=hashlib.sha256()
        with (project/'analysis/functions.sqlite').open('rb') as f:
            for chunk in iter(lambda:f.read(8*1024*1024),b''):h.update(chunk)
        (project/'analysis/functions.sqlite.sha256').write_text(h.hexdigest()+'  functions.sqlite\n')
    for p in sorted(project.rglob('*')):
        if not p.is_file():continue
        relative=p.relative_to(project).as_posix()
        if any(x in relative for x in ('__pycache__/','.pyc')):continue
        if relative.startswith('cmake_build/'):continue
        if a.compact and relative=='analysis/functions.sqlite':continue
        if not a.compact and relative in ('analysis/functions.sqlite.xz','analysis/functions.sqlite.sha256'):continue
        if relative.startswith('build/') and Path(relative).suffix in ('.so','.o','.a'):continue
        if relative.startswith('build/') and Path(relative).name in ('aggregate_advanced.cpp','native_advanced_references.S'):continue
        if relative in ('build/libreconstructed.so','build/libreferences.so','build/aggregate_recovered.cpp','validation/export_integrity.json'):continue
        if relative.endswith(('-wal','-shm')):continue
        if relative.startswith('.git/'):continue
        members.append((p,relative))
    integrity['archive_entry_count']=len(members)+1
    json_dump('validation/export_integrity.json',integrity)
    members.append((project/'validation/export_integrity.json','validation/export_integrity.json'))
    with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=1,allowZip64=True) as z:
        for p,name in members:
            method=zipfile.ZIP_LZMA if name=='analysis/functions.sqlite' else zipfile.ZIP_DEFLATED
            z.write(p,arcname=f'REVERSE_FORGE_RECONSTRUCTION/{name}',compress_type=method)
    with zipfile.ZipFile(archive,'r') as z:
        error=z.testzip()
        if error:raise RuntimeError('corrupt ZIP member: '+error)
        count=len(z.infolist())
        assert count==len(members),f'ZIP member count {count} != {len(members)}'
        dbmember='analysis/functions.sqlite.xz' if a.compact else 'analysis/functions.sqlite'
        assert any(x.filename.endswith(dbmember) for x in z.infolist())
    print(json.dumps(dict(zip_path=str(archive),zip_bytes=archive.stat().st_size,integrity='PASS',members=count,
                          exported=export_counts),indent=2))
if __name__=='__main__':main()