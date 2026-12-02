"""Check additive semantic revisions against a synthetic on-disk input DB."""
import pathlib
import sqlite3
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'engine'))
import semantic_refresh


class TestSemanticRefresh(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        (self.root / 'analysis').mkdir()
        self.original = self.root / 'analysis' / 'functions.sqlite'
        with sqlite3.connect(self.original) as con:
            con.executescript('''
            CREATE TABLE modules(id TEXT PRIMARY KEY,sha256 TEXT);
            CREATE TABLE functions(module TEXT,rva INTEGER,size INTEGER);
            CREATE TABLE advanced_ir(module TEXT,function_rva INTEGER,instruction_rva INTEGER,ir_json TEXT);
            CREATE TABLE instructions(module TEXT,function_rva INTEGER,rva INTEGER,size INTEGER,encoding TEXT,asm TEXT,mnemonic TEXT);
            ''')
            con.execute('INSERT INTO modules VALUES (?,?)', ('eboot.bin', 'f'*64))
            con.execute('INSERT INTO functions VALUES (?,?,?)', ('eboot.bin', 0x2000, 5))
            for pc, raw, asm in ((0x2000,'488d4720','lea rax, qword ptr [rdi + 32]'),
                                 (0x2004,'c3','ret')):
                con.execute('INSERT INTO instructions VALUES (?,?,?,?,?,?,?)',
                  ('eboot.bin',0x2000,pc,len(bytes.fromhex(raw)),raw,asm,asm.split()[0]))
                con.execute('INSERT INTO advanced_ir VALUES (?,?,?,?)',
                            ('eboot.bin',0x2000,pc,'{"legacy":true}'))

    def tearDown(self):
        self.tmp.cleanup()

    def test_read_only_source_and_idempotent_overlay(self):
        first=semantic_refresh.reanalyze(self.root,limit=10)
        self.assertEqual(first['results']['new_function_revisions'],1)
        second=semantic_refresh.reanalyze(self.root,limit=10)
        self.assertEqual(second['results']['existing_function_revisions'],1)
        with sqlite3.connect(self.original) as con:
            self.assertEqual(con.execute('select count(*) from advanced_ir').fetchone()[0],2)
            self.assertEqual(con.execute('select ir_json from advanced_ir limit 1').fetchone()[0],'{"legacy":true}')
        with sqlite3.connect(self.root/'analysis'/'semantic_revisions_v021.sqlite') as con:
            self.assertEqual(con.execute('select count(*) from ir_revisions').fetchone()[0],2)
            self.assertEqual(con.execute('select count(*) from type_revisions').fetchone()[0],0)
            self.assertEqual(con.execute('select count(*) from function_revisions').fetchone()[0],1)

    def test_different_module_sha_rejected(self):
        semantic_refresh.reanalyze(self.root,limit=10)
        with sqlite3.connect(self.original) as con:
            con.execute('UPDATE modules SET sha256=?',('e'*64,))
        with self.assertRaisesRegex(ValueError,'identity mismatch'):
            semantic_refresh.reanalyze(self.root,limit=10)

    def test_refuse_overlay_as_original(self):
        with self.assertRaisesRegex(ValueError,'original analysis database'):
            semantic_refresh.reanalyze(self.root,overlay_path=self.original)

if __name__=='__main__':unittest.main()