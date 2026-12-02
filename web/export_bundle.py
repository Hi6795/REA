"""Deterministic project/source exports with ZIP validation and database snapshots."""
from __future__ import annotations
import hashlib
import json
import lzma
import os
import shutil
import sqlite3
import tempfile
import zipfile
from datetime import datetime, timezone
from contextlib import closing
from pathlib import Path

PREFIX = 'REA_RECONSTRUCTION/'
LEGACY_PREFIX = 'REVERSE_FORGE_RECONSTRUCTION/'

def allowed(rel, full):
    rel=rel.replace('\\','/')
    if rel.startswith(('web/runtime/','web/__pycache__/','.git/','cmake_build/')) or '/__pycache__/' in rel:
        return False
    if rel.endswith(('.pyc','-shm','-wal')):return False
    if rel in ('analysis/functions.sqlite', 'analysis/functions.sqlite.xz', 'analysis/functions.sqlite.sha256'):
        return False
    if full:return True
    return rel.startswith(('reconstructed/','validation/','input_manifest/')) or rel in (
        'README.md','reconstruction_report.md','CMakeLists.txt','analysis/source_map.jsonl',
        'analysis/source_map_advanced.jsonl','analysis/ghidra_repair_manifest.json',
        'analysis/type_recovery.json','analysis/module_dependencies.json')

def create_export(project, output, full=False, archive=None, engine_root=None, log=None):
    project=Path(project).resolve();output=Path(output).resolve()
    output.parent.mkdir(parents=True,exist_ok=True)
    if not (project/'analysis/functions.sqlite').is_file():
        raise RuntimeError('Cannot export: reconstruction SQLite database is not restored')
    partial=output.with_suffix('.partial');partial.unlink(missing_ok=True)
    written=set(); entries=0; source_count=0
    tmp_db=None;tmp_xz=None
    try:
        with zipfile.ZipFile(partial,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=3,allowZip64=True) as zout:
            # Prefer current workspace files over original archive entries.
            local_paths={p.relative_to(project).as_posix():p for p in project.rglob('*') if p.is_file() and allowed(p.relative_to(project).as_posix(),full)}
            if archive and Path(archive).is_file():
                with zipfile.ZipFile(archive,'r') as original:
                    for member in original.infolist():
                        if member.is_dir():continue
                        original_prefix = next((prefix for prefix in (PREFIX, LEGACY_PREFIX) if member.filename.startswith(prefix)), None)
                        if original_prefix is None:continue
                        rel=member.filename[len(original_prefix):]
                        if rel in local_paths or rel in written or not allowed(rel,full):continue
                        # Never inflate unknown unbounded archive members.
                        if member.file_size > 512*1024*1024:continue
                        with original.open(member) as src, zout.open(PREFIX+rel,'w',force_zip64=True) as dst:
                            shutil.copyfileobj(src,dst,1024*1024)
                        written.add(rel);entries+=1
                        if rel.endswith(('.c','.cpp')) and rel.startswith('reconstructed/'):source_count+=1
            for rel,p in sorted(local_paths.items()):
                zout.write(p, PREFIX+rel)
                written.add(rel);entries+=1
                if rel.endswith(('.c','.cpp')) and rel.startswith('reconstructed/'):source_count+=1
            # If exporting a new project, include engine sources so it's independently usable.
            if full and engine_root and project != engine_root:
                for p in sorted((Path(engine_root)/'engine').glob('*.py')):
                    rel='engine/'+p.name
                    if rel not in written:
                        zout.write(p,PREFIX+rel);entries+=1;written.add(rel)
            if full:
                # Backup is a transactionally coherent snapshot, not an unchecked stale .xz file.
                with tempfile.NamedTemporaryFile(prefix='rf_snapshot_',suffix='.sqlite',dir=output.parent,delete=False) as f:tmp_db=Path(f.name)
                with closing(sqlite3.connect(f'file:{project/"analysis/functions.sqlite"}?mode=ro',uri=True)) as src:
                    with closing(sqlite3.connect(tmp_db)) as dst:src.backup(dst,pages=512,sleep=.05)
                hashval=hashlib.sha256()
                with tmp_db.open('rb') as f:
                    for chunk in iter(lambda:f.read(4*1024*1024),b''):hashval.update(chunk)
                tmp_xz=tmp_db.with_suffix('.xz')
                with tmp_db.open('rb') as src, lzma.open(tmp_xz,'wb',preset=3) as dst:
                    shutil.copyfileobj(src,dst,4*1024*1024)
                zout.write(tmp_xz,PREFIX+'analysis/functions.sqlite.xz')
                zout.writestr(PREFIX+'analysis/functions.sqlite.sha256',hashval.hexdigest()+'  functions.sqlite\n')
                entries+=2
            manifest={'product':'REA','kind':'full_project' if full else 'reconstructed_source',
                      'generated_at':datetime.now(timezone.utc).isoformat(), 'source_files':source_count,
                      'content_members':entries,'has_restorable_database':bool(full),
                      'behavioral_equivalence':'unverified',
                      'notes':'Source is evidence-based reconstruction, not the original complete game code. '+
                              ('Restore SQLite using engine/restore_database.py.' if full else 'Source-only archive omits the large SQLite database.')}
            zout.writestr(PREFIX+'web_export_manifest.json',json.dumps(manifest,indent=2))
        with zipfile.ZipFile(partial) as z:
            bad=z.testzip()
            if bad:raise RuntimeError('Archive integrity failed at '+bad)
        os.replace(partial,output)
        return {'archive':str(output),'bytes':output.stat().st_size,**manifest,'integrity':'passed'}
    finally:
        partial.unlink(missing_ok=True)
        if tmp_db:tmp_db.unlink(missing_ok=True)
        if tmp_xz:tmp_xz.unlink(missing_ok=True)