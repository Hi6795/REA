"""Web console API and archive tests using an independent tiny evidence database."""
import json
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient

from web import server
from web.export_bundle import create_export


class WebConsoleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix='rf_web_unit_')
        cls.root = Path(cls.tmp.name)/'project';cls.root.mkdir()
        cls.data = Path(cls.tmp.name)/'runtime';cls.data.mkdir()
        for directory in ('analysis','reconstructed','input_manifest','validation'):
            (cls.root/directory).mkdir()
        (cls.root/'reconstructed/example.cpp').write_text('// RVA 0x10\nint function() { return 7; }\n')
        (cls.root/'input_manifest/binary_manifest.json').write_text(json.dumps({'sha256':'abcd','module':'eboot.bin'}))
        db=cls.root/'analysis/functions.sqlite'
        with sqlite3.connect(db) as c:
            c.executescript('''
             CREATE TABLE modules(id TEXT,sha256 TEXT,size INTEGER,format TEXT);
             INSERT INTO modules VALUES ('eboot.bin','abcd',64,'PS4 ELF64');
             CREATE TABLE functions(module TEXT,rva INTEGER,size INTEGER,fde_rva INTEGER,evidence TEXT,state TEXT,source_state TEXT,confidence TEXT,failure TEXT,insn_count INTEGER,block_count INTEGER,unresolved_edges INTEGER);
             INSERT INTO functions VALUES ('eboot.bin',16,6,0,'unwind','fully_decoded','source_generated_unverified_behavior','bounded_direct_CFG',NULL,2,1,0);
             CREATE TABLE instructions(module TEXT,function_rva INTEGER,rva INTEGER,size INTEGER,encoding TEXT,asm TEXT,mnemonic TEXT);
             INSERT INTO instructions VALUES('eboot.bin',16,16,5,'b807000000','mov eax, 7','mov');
             CREATE TABLE edges(module TEXT,function_rva INTEGER,src_rva INTEGER,dst_rva INTEGER,kind TEXT,confidence TEXT);
             CREATE TABLE source_artifacts(module TEXT,function_rva INTEGER,path TEXT,signature TEXT,confidence TEXT,evidence TEXT);
             INSERT INTO source_artifacts VALUES('eboot.bin',16,'reconstructed/example.cpp','int function()','register_only','{}');
             CREATE TABLE advanced_source_artifacts(module TEXT,function_rva INTEGER,path TEXT,signature TEXT,method TEXT,validation TEXT,evidence_json TEXT);
             CREATE TABLE advanced_ir(module TEXT,function_rva INTEGER,instruction_rva INTEGER,ir_json TEXT,semantics_state TEXT,run_id INTEGER);
             CREATE TABLE advanced_issues(module TEXT,function_rva INTEGER,instruction_rva INTEGER,stage TEXT,problem TEXT,details_json TEXT);
             INSERT INTO advanced_issues VALUES('eboot.bin',16,16,'type','ambiguous_pointer','{}');
             CREATE TABLE advanced_switch_tables(id TEXT);
             CREATE TABLE ps4_dynamic_symbols(id TEXT);
            ''')
        # sqlite3 context manager commits but does not close; close fixture explicitly.
        c.close()
        cls.patches=[patch.object(server,'ROOT',cls.root),patch.object(server,'DATA',cls.data),
                     patch.object(server,'DB_PATH',cls.data/'web.sqlite'),patch.object(server,'ARCHIVE',None)]
        for p in cls.patches:p.start()
        for d in ('uploads','projects','exports','logs'):(cls.data/d).mkdir()
        server.create_web_db()
        cls.client=TestClient(server.app)

    @classmethod
    def tearDownClass(cls):
        cls.client.close()
        for p in reversed(cls.patches):p.stop()
        cls.tmp.cleanup()

    def test_health(self):
        data=self.client.get('/api/health').json()
        self.assertTrue(data['project_database_ready'])
        self.assertEqual(data['reconstruction_equivalence'],'unverified')

    def test_metrics_from_database(self):
        d=self.client.get('/api/overview').json()
        self.assertEqual((d['functions'],d['instructions'],d['source_bodies']),(1,1,1))
        self.assertFalse(d['flags']['complete_original_game_cpp'])

    def test_function_lookup_and_source(self):
        d=self.client.get('/api/functions/0x10').json()
        self.assertEqual(d['rva'],16)
        self.assertIn('return 7;',d['source']['content'])
        self.assertEqual(d['issues'][0]['problem'],'ambiguous_pointer')

    def test_search_and_filter(self):
        for query in ('q=0x10','q=function','source_only=true'):
            response=self.client.get('/api/functions?'+query)
            self.assertEqual(response.status_code,200)
            self.assertEqual(response.json()['total'],1)
        self.assertEqual(self.client.get('/api/functions?q=0x20').json()['total'],0)
        self.assertEqual(self.client.get('/api/functions?state=invalid').status_code,400)

    def test_invalid_function_address(self):
        self.assertEqual(self.client.get('/api/functions/not_a_hex').status_code,400)
        self.assertEqual(self.client.get('/api/functions/0x9999').status_code,404)

    def test_upload_hash_and_metadata(self):
        b=b'\x7fELF\x02\x01'+b'X'*12+b'\x3e\x00'+b'X'*31
        r=self.client.post('/api/uploads',data={'project_id':server.PROJECT_ID},files={'file':('new.bin',b,'application/octet-stream')})
        self.assertEqual(r.status_code,200,r.text)
        self.assertEqual(r.json()['format'],'ELF64 little endian')
        self.assertEqual(self.client.get('/api/uploads').json()['items'][0]['sha256'],r.json()['sha256'])

    def test_bad_uploads(self):
        bad=self.client.post('/api/uploads',files={'file':('evil.exe',b'MZ','application/octet-stream')})
        self.assertEqual(bad.status_code,200)
        self.assertEqual(bad.json()['format'],'PE / DOS executable candidate')
        invalid=self.client.post('/api/uploads',files={'file':('bad.zip',b'NO ZIP','application/octet-stream')})
        self.assertEqual(invalid.status_code,400)

    def test_predefined_jobs_only(self):
        self.assertEqual(self.client.post('/api/jobs',json={'kind':'execute_shell','command':'rm -rf /'}).status_code,400)
        self.assertEqual(self.client.post('/api/jobs',json={'kind':'advanced_recovery'}).status_code,400)
        r=self.client.post('/api/jobs',json={'kind':'export_source','project_id':server.PROJECT_ID})
        self.assertEqual(r.status_code,200)
        self.assertEqual(r.json()['status'],'queued')
        self.assertIn('items',self.client.get('/api/jobs').json())

    def test_path_traversal_rejected(self):
        out=self.root.parent/'secret.txt';out.write_text('super secret')
        self.assertIsNone(server.safe_source(self.root,'../secret.txt'))
        self.assertIsNone(server.safe_source(self.root,str(out)))

    def test_one_time_streaming_download_ticket(self):
        archive=self.data/'exports/verified.zip'
        with zipfile.ZipFile(archive,'w') as z:z.writestr('hello.txt','world')
        with server.connect_web() as c:
            c.execute("INSERT OR REPLACE INTO jobs (id,project_id,kind,parameters,status,artifact_path,created_at) VALUES (?,?,?,?,?,?,?)",
                      ('completed-zip',server.PROJECT_ID,'export_source','{}','completed',str(archive),server.now()))
        ticket=self.client.post('/api/jobs/completed-zip/ticket')
        self.assertEqual(ticket.status_code,200)
        url=ticket.json()['download_url']
        download=self.client.get(url)
        self.assertEqual(download.status_code,200)
        self.assertEqual(download.content,archive.read_bytes())
        self.assertEqual(self.client.get(url).status_code,404)

    def test_new_project_without_advanced_schema(self):
        other=self.data/'projects'/'mini'
        (other/'analysis').mkdir(parents=True,exist_ok=True)
        with sqlite3.connect(other/'analysis/functions.sqlite') as c:
            c.executescript('''CREATE TABLE modules(id TEXT,sha256 TEXT,size INT,format TEXT);
              INSERT INTO modules VALUES('eboot.bin','abc',123,'ELF64');
              CREATE TABLE functions(module TEXT,rva INT,size INT,state TEXT,source_state TEXT,confidence TEXT,insn_count INT,block_count INT,unresolved_edges INT);
              INSERT INTO functions VALUES('eboot.bin',16,1,'unwind_range','not_attempted','unwind_boundary_only',0,0,0);
              CREATE TABLE source_artifacts(module TEXT,function_rva INT,path TEXT,signature TEXT);
              CREATE TABLE instructions(module TEXT,function_rva INT,rva INT,size INT,encoding TEXT,asm TEXT,mnemonic TEXT);
              CREATE TABLE edges(module TEXT,function_rva INT,src_rva INT,dst_rva INT,kind TEXT,confidence TEXT);
            ''')
        with server.connect_web() as c:
            c.execute('INSERT OR REPLACE INTO projects VALUES(?,?,?,?,?)',('mini','Independent test',str(other),server.now(),0))
        result=self.client.get('/api/functions?project_id=mini')
        self.assertEqual(result.status_code,200,result.text)
        self.assertEqual(result.json()['total'],1)

    def test_source_zip_real_source_and_integrity(self):
        output=self.data/'exports/test_source.zip'
        result=create_export(self.root,output,full=False)
        self.assertEqual(result['integrity'],'passed')
        with zipfile.ZipFile(output) as z:
            self.assertIn('REA_RECONSTRUCTION/reconstructed/example.cpp',z.namelist())
            self.assertNotIn('REA_RECONSTRUCTION/analysis/functions.sqlite',z.namelist())
            self.assertEqual(z.testzip(),None)

    def test_full_export_contains_restorable_database(self):
        output=self.data/'exports/test_full.zip'
        result=create_export(self.root,output,full=True)
        self.assertTrue(result['has_restorable_database'])
        with zipfile.ZipFile(output) as z:
            self.assertIn('REA_RECONSTRUCTION/analysis/functions.sqlite.xz',z.namelist())
            self.assertIn('REA_RECONSTRUCTION/analysis/functions.sqlite.sha256',z.namelist())
            self.assertIsNone(z.testzip())

if __name__=='__main__':unittest.main()