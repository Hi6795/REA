#!/usr/bin/env python3
"""Prepare an explicit, hash-bound Ghidra program repair plan.

Plan creation does not modify a Ghidra program. ApplyReverseForgeRepairs.py
performs transactional writes and VerifyReverseForgeRepairs.py/read mode verifies.
"""
from __future__ import annotations
import argparse, hashlib, json, sqlite3
from pathlib import Path


def plan_digest(plan):
    parts=[plan['binary_sha256'],plan['module'],str(plan['expected_image_base'])]
    for p in plan['patches']:
        parts.append(f"{p['source_rva']:016x}:{p['target_rva']:016x}:{p['source_bytes']}:{p['target_bytes']}")
    return hashlib.sha256('\n'.join(parts).encode('ascii')).hexdigest()


def build_plan(project,image_base=0):
    project=Path(project);con=sqlite3.connect(project/'analysis/functions.sqlite')
    sha,=con.execute('select sha256 from modules where id="eboot.bin"').fetchone()
    rows=con.execute('''SELECT a.function_rva,a.source_rva,a.target_rva,a.evidence_json,i.encoding,
       COALESCE(d.encoding,t.encoding)
       FROM advanced_repair_audit a
       JOIN instructions i ON i.module=a.module AND i.function_rva=a.function_rva AND i.rva=a.source_rva
       LEFT JOIN advanced_discovered_instructions d ON d.module=a.module AND d.function_rva=a.function_rva AND d.rva=a.target_rva
       LEFT JOIN instructions t ON t.module=a.module AND t.function_rva=a.function_rva AND t.rva=a.target_rva
       WHERE a.module='eboot.bin' AND a.decision='accepted_verified_target' AND a.repair_kind='bounded_relative_switch'
       ORDER BY a.source_rva,a.target_rva''').fetchall()
    patches=[];excluded=0
    for fn,source,target,evidence,source_bytes,target_bytes in rows:
        if not source_bytes or not target_bytes:excluded+=1;continue
        ev=json.loads(evidence)
        patches.append(dict(module='eboot.bin',function_rva=fn,source_rva=source,target_rva=target,
                            source_bytes=source_bytes,target_bytes=target_bytes,kind='computed_jump',
                            evidence='guarded_relative_switch+decoded_case_entry',
                            guard_rva=ev['guard_rva'],table_rva=ev['table_base'],
                            status='accepted_verified_target',
                            warning='Static target and first instruction validated; full target-path semantics not proved'))
    plan=dict(schema='reverse_forge_ghidra_plan_v1',binary_sha256=sha,module='eboot.bin',
              expected_image_base=image_base,patches=patches,
              description='Ghidra COMPUTED_JUMP references for validated bounded switch targets only',
              capabilities=['verified_indirect_jump_references'],
              not_claimed=['function_boundaries','types','complete_CFG','noreturn','PS4_equivalence'],
              missing_encodings=excluded)
    plan['plan_sha256']=plan_digest(plan)
    path=project/'analysis'/'ghidra_repair_manifest.json'
    path.write_text(json.dumps(plan,indent=2,sort_keys=True)+'\n')
    con.close()
    return dict(path=str(path),patches=len(patches),excluded_missing_bytes=excluded,
                distinct_jump_sites=len(set(p['source_rva'] for p in patches)),sha256=plan['plan_sha256'],
                target_db_updated=False,ghidra_runtime_validation='not_run')


def check_plan(plan):
    assert plan.get('schema')=='reverse_forge_ghidra_plan_v1'
    assert len(plan['binary_sha256'])==64
    assert plan['plan_sha256']==plan_digest(plan)
    pairs=set()
    for p in plan['patches']:
        pair=p['source_rva'],p['target_rva']
        assert pair not in pairs
        pairs.add(pair)
        assert p['source_rva']>=0 and p['target_rva']>=0
        assert p['status']=='accepted_verified_target'
        assert p['kind']=='computed_jump'
        assert len(bytes.fromhex(p['source_bytes']))>=2
        assert len(bytes.fromhex(p['target_bytes']))>=1
    return True


def main():
    p=argparse.ArgumentParser();p.add_argument('--project',required=True);p.add_argument('--image-base',required=True,
      help='Ghidra Program image base hex, explicitly supplied for the active program')
    a=p.parse_args();result=build_plan(a.project,int(a.image_base,0))
    check_plan(json.loads(Path(result['path']).read_text()))
    print(json.dumps(result,indent=2))
if __name__=='__main__':main()