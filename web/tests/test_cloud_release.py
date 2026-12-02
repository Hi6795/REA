"""Cloud deployment regression tests: real one-volume bootstrap and no-data-loss upgrades."""
from __future__ import annotations
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import yaml
from fastapi.testclient import TestClient
from web import server


class CloudReleaseTests(unittest.TestCase):
    def test_render_blueprint_one_durable_disk(self):
        root=Path(__file__).resolve().parents[2]
        spec=yaml.safe_load((root/'render.yaml').read_text())
        service=spec['services'][0]
        self.assertEqual(service['runtime'],'docker')
        self.assertEqual(service['disk']['mountPath'],'/var/forge')
        self.assertGreaterEqual(service['disk']['sizeGB'],10)
        self.assertEqual(service['healthCheckPath'],'/healthz')
        self.assertNotIn('RF_ACCESS_TOKEN', [r['key'] for r in service['envVars']])

    def test_public_healthz_is_boolean_only(self):
        with TestClient(server.app) as client:
            r=client.get('/healthz')
            self.assertEqual(r.status_code,200)
            self.assertEqual(r.json(),{'ready':True,'service':'rea'})
            self.assertNotIn('token',r.text.lower())

    def test_security_headers_and_no_cache(self):
        with TestClient(server.app) as client:
            r=client.get('/')
            self.assertEqual(r.status_code,200)
            self.assertEqual(r.headers['x-content-type-options'],'nosniff')
            self.assertEqual(r.headers['x-frame-options'],'DENY')
            self.assertEqual(r.headers['cache-control'],'no-store')

    def test_no_secret_required_in_startup(self):
        with tempfile.TemporaryDirectory() as d:
            d=Path(d); (d/'seed/engine').mkdir(parents=True)
            (d/'seed/engine/restore_database.py').write_text('print("restored")\n')
            (d/'bin').mkdir()
            runner=d/'bin/uvicorn'; runner.write_text('#!/bin/sh\nprintf "MOCK_UVICORN %s\\n" "$*"\n')
            runner.chmod(0o755)
            env={**os.environ,'PATH':str(d/'bin')+os.pathsep+os.environ['PATH'],
                 'RF_SEED_DIR':str(d/'seed'),'RF_PROJECT_ROOT':str(d/'project'),
                 'RF_DATA_DIR':str(d/'runtime'),'PORT':'8999'}
            env.pop('RF_ACCESS_TOKEN',None)
            p=subprocess.run(['sh',str(Path(__file__).resolve().parents[1]/'start.sh')],
                env=env,text=True,capture_output=True,timeout=10)
            self.assertEqual(p.returncode,0,p.stderr)
            self.assertIn('--port 8999',p.stdout)

    def test_start_script_preserves_data_on_upgrade(self):
        with tempfile.TemporaryDirectory() as d:
            d=Path(d);seed=d/'seed';project=d/'project'
            for name in ('engine','web','tests','ghidra_scripts'):(seed/name).mkdir(parents=True)
            (seed/'engine/restore_database.py').write_text('raise SystemExit("should not restore")\n')
            (seed/'web/server.py').write_text('version = 2\n')
            (seed/'engine/reverse_forge.py').write_text('# engine\n')
            (project/'engine').mkdir(parents=True)
            (project/'web').mkdir()
            (project/'analysis').mkdir()
            (project/'engine/restore_database.py').write_text('# existing engine\n')
            (project/'web/server.py').write_text('version = 1\n')
            (project/'analysis/functions.sqlite').write_bytes(b'preserved database bytes')
            (project/'analysis/extra.sqlite').write_bytes(b'additional evidence')
            (d/'runtime/uploads').mkdir(parents=True)
            (d/'runtime/uploads/my.bin').write_bytes(b'upload')
            (d/'bin').mkdir()
            runner=d/'bin/uvicorn';runner.write_text('#!/bin/sh\nprintf "MOCK_UVICORN %s\\n" "$*"\n')
            runner.chmod(0o755)
            env={**os.environ,'PATH':str(d/'bin')+os.pathsep+os.environ['PATH'],
                 'RF_SEED_DIR':str(seed),'RF_PROJECT_ROOT':str(project),'RF_DATA_DIR':str(d/'runtime'),
                 'PORT':'8999'}
            p=subprocess.run(['sh',str(Path(__file__).resolve().parents[1]/'start.sh')],
                  env=env,capture_output=True,text=True,timeout=10)
            self.assertEqual(p.returncode,0,p.stderr)
            self.assertIn('--port 8999',p.stdout)
            self.assertEqual((project/'web/server.py').read_text(),'version = 2\n')
            self.assertEqual((project/'analysis/functions.sqlite').read_bytes(),b'preserved database bytes')
            self.assertEqual((project/'analysis/extra.sqlite').read_bytes(),b'additional evidence')
            self.assertEqual((d/'runtime/uploads/my.bin').read_bytes(),b'upload')

if __name__ == '__main__':
    unittest.main()