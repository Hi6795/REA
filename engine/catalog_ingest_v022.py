#!/usr/bin/env python3
"""Hash-bound, read-only reconciliation of PhantomNET catalog and a REVERSE FORGE project.

Evidence grades must not be conflated:
- catalog_candidate: external heuristic, not decoded/verified control flow
- opcode_pattern: file bytes are a compatible RIP-relative LEA that resolves to target
- instruction_confirmed: opcode pattern AND a matching existing decoded instruction boundary

An isolated SQLite overlay stores all evidence. The original functions.sqlite is never written.
This is NOT a mod offset verifier, source reconstruction, or proof of execution.
"""
from __future__ import annotations

import argparse
import bisect
import csv
import hashlib
import io
import json
import mmap
import os
from pathlib import Path
import sqlite3
import struct
import zipfile

SCHEMA = '''
PRAGMA foreign_keys=ON;
CREATE TABLE provenance (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE function_checks (
  rva INTEGER PRIMARY KEY, file_offset INTEGER NOT NULL, fde_rva INTEGER NOT NULL,
  byte_status TEXT NOT NULL, db_status TEXT NOT NULL, first_12_bytes TEXT NOT NULL);
CREATE TABLE string_checks (
  rva INTEGER, file_offset INTEGER, value TEXT, byte_status TEXT NOT NULL,
  PRIMARY KEY(rva,file_offset,value));
CREATE TABLE symbol_catalog (
  symbol_index INTEGER PRIMARY KEY, encoded_name TEXT NOT NULL, value_rva INTEGER,
  size INTEGER, info TEXT, section TEXT);
CREATE TABLE keyword_anchors (
  string_rva INTEGER PRIMARY KEY, file_offset INTEGER, value TEXT,
  matched_terms TEXT, ref_count INTEGER, possible_callers TEXT);
CREATE TABLE lea_checks (
  ordinal INTEGER PRIMARY KEY, instruction_rva INTEGER NOT NULL, string_rva INTEGER NOT NULL,
  catalog_caller_rva INTEGER, actual_function_rva INTEGER, value TEXT NOT NULL,
  decoded_target_rva INTEGER, byte_status TEXT NOT NULL, db_status TEXT NOT NULL,
  reason TEXT NOT NULL, verified_instruction_bytes TEXT);
CREATE INDEX idx_lea_target ON lea_checks(string_rva);
CREATE INDEX idx_lea_confidence ON lea_checks(db_status,byte_status);
'''


def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda: f.read(4 * 1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def catalog_rows(archive, member):
    with archive.open(member) as data:
        yield from csv.DictReader(io.TextIOWrapper(data, encoding='utf-8', newline=''))


def parse_int(x):
    return int(x, 0)


def elf_segments(data):
    if data[:6] != b'\x7fELF\x02\x01':
        raise ValueError('Expected little-endian ELF64; protected SELF is not supported')
    mach = struct.unpack_from('<H', data, 18)[0]
    if mach != 62:
        raise ValueError('Expected x86-64 ELF')
    phoff = struct.unpack_from('<Q', data, 32)[0]
    phentsize, phnum = struct.unpack_from('<HH', data, 54)
    if phentsize != 56 or phoff + phnum * phentsize > len(data):
        raise ValueError('Invalid program header table')
    segments = []
    for index in range(phnum):
        t, flags, off, va, paddr, sz, mem, align = struct.unpack_from(
            '<IIQQQQQQ', data, phoff + index * phentsize)
        if off + sz > len(data):
            raise ValueError('Segment exceeds file')
        if t == 1:
            segments.append((va, va + sz, off))
    return segments


def map_file(va, segments):
    for low, high, off in segments:
        if low <= va < high:
            return off + va - low
    return None


def decode_rip_lea(data, pc, segments):
    """Conservative byte pattern only, not a replacement for a real decoder.

    Recognizes optional one REX prefix followed by LEA with ModRM mod=00 rm=101;
    rejects instruction prefixes and address-size overrides for which this formula differs.
    """
    off = map_file(pc, segments)
    if off is None or off + 6 > len(data):
        return None
    pos = off
    if 0x40 <= data[pos] <= 0x4f:
        pos += 1
    if pos + 6 > len(data) or data[pos] != 0x8d:
        return None
    modrm = data[pos+1]
    if (modrm & 0xc7) != 0x05:
        return None
    disp = struct.unpack_from('<i', data, pos+2)[0]
    length = pos + 6 - off
    return pc + length + disp, bytes(data[off:off+length]).hex()


def run(binary, offsets, project, output, report):
    binary, offsets, project, output, report = map(Path,(binary,offsets,project,output,report))
    db = project / 'analysis' / 'functions.sqlite'
    if not db.is_file():
        raise FileNotFoundError('Original functions.sqlite must be restored before running')
    manifest_path = project / 'input_manifest' / 'binary_manifest.json'
    expected = json.loads(manifest_path.read_text())['sha256']
    binary_hash = digest(binary)
    if binary_hash != expected:
        raise ValueError(f'Input eboot SHA-256 does not match project: {binary_hash} != {expected}')
    db_expected_path = project / 'analysis' / 'functions.sqlite.sha256'
    db_expected = db_expected_path.read_text().split()[0]
    # Verifying the original DB on every ingestion avoids trusting an altered local copy.
    actual_db_hash = digest(db)
    if actual_db_hash != db_expected:
        raise ValueError('Original SQLite SHA-256 mismatch; refusing to import')
    catalog_hash = digest(offsets)
    if output.resolve() == db.resolve():
        raise ValueError('Refusing to overwrite original database')
    if output.exists():
        raise FileExistsError('Existing overlay preserved; choose a new output location')
    output.parent.mkdir(parents=True, exist_ok=True)
    report.parent.mkdir(parents=True, exist_ok=True)
    tmp = output.with_suffix('.building.sqlite')
    if tmp.exists():
        raise FileExistsError(f'Leftover partial overlay preserved: {tmp}')
    counts = {}
    try:
        with zipfile.ZipFile(offsets) as cat, binary.open('rb') as source, \
                mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as raw, \
                sqlite3.connect(f'file:{db.resolve()}?mode=ro&immutable=1', uri=True) as original, \
                sqlite3.connect(tmp) as evidence:
            manifest = json.loads(cat.read('gtav/manifest.json'))
            if manifest.get('sha256') != binary_hash or manifest.get('size') != len(raw):
                raise ValueError('Catalog manifest does not match eboot bytes')
            db_module = original.execute("SELECT sha256, size FROM modules WHERE id='eboot.bin'").fetchone()
            if db_module != (binary_hash, len(raw)):
                raise ValueError('Original database module identity differs')
            segments = elf_segments(raw)
            evidence.executescript(SCHEMA)
            provenance = {
                'schema': 'reverse_forge_catalog_v022', 'binary_sha256': binary_hash,
                'catalog_sha256': catalog_hash, 'original_sqlite_sha256': db_expected,
                'source_catalog': 'gtav/* (hash-bound PhantomNET zip)',
                'safety': 'offsets and string references are not verified mod/patch addresses',
            }
            evidence.executemany('INSERT INTO provenance VALUES (?,?)', sorted(provenance.items()))
            functions = list(original.execute('''SELECT rva,size,fde_rva FROM functions
                   WHERE module='eboot.bin' ORDER BY rva'''))
            start_to_row = {row[0]: row for row in functions}
            starts = [row[0] for row in functions]
            seen_fns = set()
            fc = dict(entries=0, exact_db=0, exact_bytes=0, mismatches=0)
            for r in catalog_rows(cat, 'gtav/function_starts.csv'):
                va = parse_int(r['function_start_rva'])
                off = parse_int(r['eboot_file_offset'])
                fde = parse_int(r['fde_rva'])
                data = bytes.fromhex(r['first_12_bytes'])
                actual_off = map_file(va, segments)
                byte_ok = actual_off == off and off+len(data) <= len(raw) and raw[off:off+len(data)] == data
                saved = start_to_row.get(va)
                db_ok = saved is not None and saved[2] == fde
                fc['entries'] += 1
                fc['exact_bytes'] += int(byte_ok)
                fc['exact_db'] += int(db_ok)
                fc['mismatches'] += int(not(byte_ok and db_ok))
                if va in seen_fns:
                    raise ValueError(f'Duplicate catalog function RVA 0x{va:x}')
                seen_fns.add(va)
                evidence.execute('INSERT INTO function_checks VALUES (?,?,?,?,?,?)',
                    (va,off,fde,'exact' if byte_ok else 'mismatch',
                     'matching_fde' if db_ok else 'mismatch',data.hex()))
            if len(seen_fns) != len(functions):
                raise ValueError('Catalog missing or adding function starts')
            counts['function_starts'] = fc
            ss = dict(entries=0, exact_bytes=0, mismatches=0)
            for r in catalog_rows(cat, 'gtav/readable_strings.csv'):
                va, off = parse_int(r['string_rva']), parse_int(r['eboot_file_offset'])
                value = r['ascii_string']
                try:
                    expected_bytes = value.encode('ascii')
                except UnicodeEncodeError:
                    expected_bytes = b'\xff'  # fail closed
                byte_ok = (map_file(va,segments) == off and off+len(expected_bytes)<len(raw) and
                           raw[off:off+len(expected_bytes)] == expected_bytes and
                           raw[off+len(expected_bytes)] == 0)
                ss['entries'] += 1
                ss['exact_bytes'] += int(byte_ok)
                ss['mismatches'] += int(not byte_ok)
                evidence.execute('INSERT INTO string_checks VALUES (?,?,?,?)',
                    (va,off,value,'exact' if byte_ok else 'mismatch'))
            counts['strings'] = ss
            count = 0
            for r in catalog_rows(cat,'gtav/dynamic_symbols.csv'):
                evidence.execute('INSERT INTO symbol_catalog VALUES (?,?,?,?,?,?)',(
                    int(r['index']), r['encoded_symbol_name'],parse_int(r['symbol_value_rva']),
                    int(r['symbol_size']), r['info'],r['section']))
                count += 1
            counts['dynamic_symbol_rows'] = count
            count = 0
            for r in catalog_rows(cat,'gtav/keyword_anchors.csv'):
                evidence.execute('INSERT INTO keyword_anchors VALUES (?,?,?,?,?,?)',(
                    parse_int(r['string_rva']),parse_int(r['file_offset']),
                    r['ascii_string'],r['matched_terms'],int(r['candidate_reference_count']),
                    r['candidate_caller_function_rvas']))
                count += 1
            counts['keyword_anchor_rows'] = count
            lr = dict(entries=0, confirmed=0, byte_pattern_only=0, rejected=0,
                      caller_mismatches=0, decoded_boundary_unavailable=0)
            examples = {'confirmed':[], 'byte_pattern_only':[], 'rejected':[]}
            # Each candidate is looked up under the actual enclosing unwind range. 
            # Never equate an unwind range with proven function membership.
            stmt = '''SELECT encoding,mnemonic,size FROM instructions
                WHERE module='eboot.bin' AND function_rva=? AND rva=?'''
            for i,r in enumerate(catalog_rows(cat,'gtav/keyword_lea_references.csv'),1):
                pc, target = parse_int(r['lea_instruction_rva']),parse_int(r['keyword_string_rva'])
                caller = parse_int(r['possible_caller_function_rva']) if r['possible_caller_function_rva'] else None
                idx=bisect.bisect_right(starts,pc)-1
                current=functions[idx] if idx>=0 else None
                enclosing=current[0] if current and current[0]<=pc<current[0]+current[1] else None
                byte_decode = decode_rip_lea(raw,pc,segments)
                pattern_ok = byte_decode is not None and byte_decode[0] == target
                decoded_target = byte_decode[0] if byte_decode else None
                recorded = original.execute(stmt,(enclosing,pc)).fetchone() if enclosing is not None else None
                recorded_ok = (pattern_ok and recorded is not None and
                               recorded[0].lower() == byte_decode[1] and
                               recorded[1] == 'lea' and recorded[2] == len(bytes.fromhex(byte_decode[1])))
                if recorded_ok:
                    status='confirmed';reason='instruction_boundary_and_target_verified'
                    lr['confirmed'] += 1
                elif pattern_ok:
                    status='byte_pattern_only'
                    reason='valid_lea_bytes_but_no_matching_decoded_instruction_boundary'
                    lr['byte_pattern_only'] += 1
                    if recorded is None:lr['decoded_boundary_unavailable'] += 1
                else:
                    status='rejected';reason='candidate_does_not_encode_expected_rip_lea_target'
                    lr['rejected'] += 1
                lr['caller_mismatches'] += int(caller != enclosing)
                lr['entries'] += 1
                evidence.execute('INSERT INTO lea_checks VALUES (?,?,?,?,?,?,?,?,?,?,?)',(
                    i,pc,target,caller,enclosing,r['keyword_string'],decoded_target,
                    'target_match' if pattern_ok else 'no_match',
                    'decoded_instruction_confirmed' if recorded_ok else 'unconfirmed',
                    reason,byte_decode[1] if byte_decode else None))
                if len(examples[status]) < 8:
                    examples[status].append({'instruction_rva':hex(pc),
                        'catalog_string_rva':hex(target),'function_rva':hex(enclosing) if enclosing else None,
                        'reason':reason})
            counts['lea_references'] = lr
            evidence.commit()
        os.replace(tmp,output)
        result = {
            'release':'v0.2.2 candidate-offset validation',
            'source_binary_sha256':binary_hash,
            'catalog_sha256':catalog_hash,
            'original_database_sha256':db_expected,
            'overlay_sha256':digest(output),
            'original_database_mutated':False,
            'explanation':(
                'Confirmed means original-byte LEA target and a previously recorded instruction '
                'boundary agree; no gameplay functionality or runtime address has been verified.'),
            'counts':counts,'samples':examples,
            'remaining_limitations':[
                'Not comprehensive instruction decoding; unrecorded boundaries stay unconfirmed',
                'No reclassification of original CFG edges or generated C++',
                'No Ghidra persistence or PS4 execution',
                'Catalog does not provide working patches, source code, or verified gameplay signatures',
                'No additional PRX/SPRX implementation binaries were provided'],
        }
        report.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
        return result
    finally:
        if tmp.exists(): tmp.unlink()


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--binary',required=True)
    ap.add_argument('--offsets',required=True)
    ap.add_argument('--project',default='.')
    ap.add_argument('--output')
    ap.add_argument('--report')
    args=ap.parse_args()
    base=Path(args.project)
    result=run(args.binary,args.offsets,base,
               args.output or base/'analysis/catalog_evidence_v022.sqlite',
               args.report or base/'validation/catalog_validation_v022.json')
    print(json.dumps(result['counts'],indent=2,sort_keys=True))

if __name__=='__main__':main()