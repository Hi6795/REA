"""Universal dark interface and truthful format imports."""
import unittest
from fastapi.testclient import TestClient
from web import server

class UniversalUITests(unittest.TestCase):
    def test_html_standalone_dark_theme(self):
        with TestClient(server.app) as client:
            r=client.get('/')
            self.assertEqual(r.status_code,200)
            self.assertIn('color-scheme:dark',r.text)
            self.assertIn('<style>',r.text)
            self.assertIn('<script>',r.text)
            self.assertNotIn('GTA V <span>Executable',r.text)
            self.assertIn('heroProjectName',r.text)
            self.assertIn('sha256-',r.headers['content-security-policy'])
    def test_upload_format_contract(self):
        with TestClient(server.app) as client:
            data=client.get('/api/formats').json()
            for suffix in ('.bin','.elf','.prx','.sprx','.self','.exe','.dll','.so','.dylib','.zip'):
                self.assertIn(suffix,data['accepted_extensions'])
            self.assertIn('decoded ELF64 little-endian x86-64',data['reconstruction_supported'])
    def test_import_raw_file_does_not_claim_decompilation(self):
        with TestClient(server.app) as client:
            r=client.post('/api/uploads', files={'file':('sample.bin',b'RAW\0'+b'\x00'*24,'application/octet-stream')})
            self.assertEqual(r.status_code,200,r.text)
            self.assertIn('Raw / unknown',r.json()['format'])