"""REA identity regression tests, including legacy archive reader compatibility."""
import unittest
from pathlib import Path
from web import server
from web.export_bundle import PREFIX, LEGACY_PREFIX
from fastapi.testclient import TestClient

class ReaBrandTests(unittest.TestCase):
    def test_branding_and_page_title(self):
        with TestClient(server.app) as c:
            page=c.get('/')
            self.assertEqual(page.status_code,200)
            self.assertIn('<title>REA — Binary Reconstruction Studio</title>',page.text)
            self.assertIn('class="profile-chip">REA</div>',page.text)
            self.assertNotIn('REVERSE FORGE',page.text)
            self.assertEqual(c.get('/healthz').json()['service'],'rea')
            self.assertEqual(c.get('/api/health').json()['service'],'REA')
    def test_export_archive_roots(self):
        self.assertEqual(PREFIX,'REA_RECONSTRUCTION/')
        self.assertEqual(LEGACY_PREFIX,'REVERSE_FORGE_RECONSTRUCTION/')
    def test_deployment_service_name(self):
        root=Path(__file__).resolve().parents[2]
        self.assertIn('name: rea\n',(root/'render.yaml').read_text())