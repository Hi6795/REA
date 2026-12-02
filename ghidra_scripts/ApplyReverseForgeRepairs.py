# ApplyReverseForgeRepairs.py - Ghidra Jython GhidraScript
# @category ReverseForge
# Example: -postScript ApplyReverseForgeRepairs.py /abs/path/ghidra_repair_manifest.json check /abs/path/result.json
# Modes: check (no mutations), apply (transactional), verify (read-only, after reopen).
# Requires a loaded authorized binary with a matching SHA-256 and EXACT image base.
import json
import hashlib
import traceback
from ghidra.program.model.symbol import RefType, SourceType


def digest(plan):
    fields=[plan['binary_sha256'],plan['module'],str(plan['expected_image_base'])]
    for e in plan['patches']:
        fields.append('%016x:%016x:%s:%s' % (e['source_rva'],e['target_rva'],e['source_bytes'],e['target_bytes']))
    return hashlib.sha256('\n'.join(fields).encode('ascii')).hexdigest()


def memory_hex(addr,count):
    mem=currentProgram.getMemory()
    return ''.join('%02x' % (int(mem.getByte(addr.add(i))) & 0xff) for i in range(count))


def verify_bytes(address,expected_hex):
    return memory_hex(address,len(expected_hex)//2).lower()==expected_hex.lower()


def address(rva,imagebase):
    return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(imagebase+rva)


def verify_patch(p,base,mode):
    src=address(p['source_rva'],base)
    dst=address(p['target_rva'],base)
    listing=currentProgram.getListing()
    if not verify_bytes(src,p['source_bytes']):return 'source_bytes_mismatch'
    if not verify_bytes(dst,p['target_bytes']):return 'target_bytes_mismatch'
    inst=listing.getInstructionAt(src)
    if inst is None or inst.getMnemonicString().upper() not in ('JMP',):return 'source_not_decoded_indirect_jump'
    # Disassembly is never forced in read-only check/verify mode. Applying may
    # disassemble an evidence-verified case entry; a transaction will rollback on failure.
    toinst=listing.getInstructionAt(dst)
    if toinst is None and mode=='apply':
        existing=listing.getDefinedDataAt(dst)
        if existing is not None:return 'target_conflicts_defined_data'
        if not disassemble(dst):return 'target_disassemble_failed'
        toinst=listing.getInstructionAt(dst)
    if toinst is None:return 'target_instruction_not_present'
    refs=currentProgram.getReferenceManager().getReferencesFrom(src)
    for ref in refs:
        if ref.getToAddress()==dst and ref.getReferenceType().isJump():
            return 'already_present'
    if mode=='verify':return 'missing_after_reopen'
    if mode=='check':return 'would_add_reference'
    currentProgram.getReferenceManager().addMemoryReference(src,dst,RefType.COMPUTED_JUMP,SourceType.USER_DEFINED,0)
    return 'inserted'


def main():
    args=getScriptArgs()
    if len(args)!=3:
        raise Exception('Expected <manifest.json> <check|apply|verify> <report.json>')
    manifest_path,mode,report_path=args
    if mode not in ('check','apply','verify'):raise Exception('Unsupported mode')
    plan=json.load(open(manifest_path,'r'))
    if plan.get('schema')!='reverse_forge_ghidra_plan_v1':raise Exception('Bad plan schema')
    if plan.get('plan_sha256')!=digest(plan):raise Exception('Plan digest mismatch')
    knownsha=currentProgram.getExecutableSHA256()
    if not knownsha or str(knownsha).lower()!=plan['binary_sha256'].lower():
        raise Exception('Ghidra imported executable hash missing or different; refusing to modify project')
    imagebase=int(currentProgram.getImageBase().getOffset())
    if imagebase!=plan['expected_image_base']:
        raise Exception('Ghidra program image base mismatch: %x != %x' % (imagebase,plan['expected_image_base']))
    outcomes=[];tid=None;commit=False
    try:
        if mode=='apply':tid=currentProgram.startTransaction('ReverseForge evidence-grounded switch targets')
        for p in plan['patches']:
            if p['status']!='accepted_verified_target' or p['kind']!='computed_jump':
                raise Exception('Manifest contains unapproved repair')
            outcome=verify_patch(p,imagebase,mode)
            outcomes.append({'src':p['source_rva'],'dst':p['target_rva'],'outcome':outcome})
            if outcome not in ('inserted','already_present','would_add_reference'):
                raise Exception('Repair blocked at source 0x%x: %s' % (p['source_rva'],outcome))
        commit=(mode=='apply')
    finally:
        if tid is not None:currentProgram.endTransaction(tid,commit)
        output={'mode':mode,'committed':commit,'target_program_sha256':str(knownsha),
                'plan_sha256':plan['plan_sha256'],'count':len(outcomes),
                'outcome_counts':dict((kind,sum(1 for x in outcomes if x['outcome']==kind)) for kind in set(x['outcome'] for x in outcomes)),
                'outcomes':outcomes}
        open(report_path,'w').write(json.dumps(output,indent=2)+'\n')
        print('ReverseForge: wrote %s, committed=%s' % (report_path,commit))

main()