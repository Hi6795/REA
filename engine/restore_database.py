#!/usr/bin/env python3
"""Restore the exact SQLite database from the compact, transport-only XZ member.

The original SQLite bytes are preserved verbatim; nothing is reindexed or rebuilt.
"""
import argparse
import hashlib
import lzma
import os
import sqlite3
from pathlib import Path


def digest(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda:f.read(4*1024*1024),b''):
            h.update(block)
    return h.hexdigest()


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--project',default='.')
    args=ap.parse_args()
    project=Path(args.project).resolve()
    compressed=project/'analysis/functions.sqlite.xz'
    original=project/'analysis/functions.sqlite'
    digest_file=project/'analysis/functions.sqlite.sha256'
    if not compressed.exists():raise FileNotFoundError(compressed)
    if not digest_file.exists():raise FileNotFoundError(digest_file)
    expected=digest_file.read_text().strip().split()[0]
    if original.exists():
        if digest(original)==expected:
            print('Existing database already matches SHA-256; no changes made')
            return
        raise ValueError('Existing database differs from expected; refusing to overwrite')
    tmp=original.with_name(original.name+'.restore_tmp')
    try:
        h=hashlib.sha256()
        with lzma.open(compressed,'rb') as src, tmp.open('wb') as dst:
            while block:=src.read(4*1024*1024):
                h.update(block)
                dst.write(block)
        if h.hexdigest()!=expected:raise ValueError('Restored database SHA-256 mismatch')
        with sqlite3.connect('file:'+str(tmp)+'?mode=ro',uri=True) as con:
            if con.execute('SELECT COUNT(*) FROM functions').fetchone()[0]!=162857:
                raise ValueError('Unexpected function count after database restore')
        os.replace(tmp,original)
        print('Restored exact SQLite database; SHA-256 validated:',expected)
    finally:
        if tmp.exists():tmp.unlink()

if __name__=='__main__':main()