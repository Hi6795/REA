import base64
import hashlib
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('rea_cloud',ROOT/'tools/ci_cloud_sample.py')
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class PublicCloudJobTests(unittest.TestCase):
    def test_validate_b64_sha_and_size(self):
        raw=b'\x7fELF'+bytes(400)
        body=base64.b64encode(raw).decode()
        sha=hashlib.sha256(raw).hexdigest()
        self.assertEqual(module.read_binary(body,sha),(raw,sha))
        with self.assertRaises(ValueError):module.read_binary(body,'0'*64)
        with self.assertRaises(ValueError):module.read_binary('not/base64!',sha)
        with self.assertRaises(ValueError):module.read_binary(base64.b64encode(bytes(module.MAX_BYTES+1)).decode(),hashlib.sha256(bytes(module.MAX_BYTES+1)).hexdigest())
    def test_dispatch_file_magic_not_filename(self):
        bad=b'not a binary'+bytes(100)
        self.assertFalse(module.is_supported(bad))
        good=bytearray(128);good[:6]=b'\x7fELF\x02\x01';good[18:20]=(62).to_bytes(2,'little')
        self.assertTrue(module.is_supported(good))
    def test_id_has_no_path_traversal(self):
        module.safe_job_id('12345678-abcd-4000-8000-123456789abc')
        for v in ('../../private','abcdef','12345678-abcd-4000-8000-123456789abc/'):
            with self.assertRaises(ValueError): module.safe_job_id(v)
    def test_unsupported_does_not_execute(self):
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            got=module.inspect(b'MZ'+bytes(100),hashlib.sha256(b'MZ'+bytes(100)).hexdigest(),'sample.exe','00000000-0000-4000-8000-000000000001',None,Path(t))
            self.assertEqual(got['status'],'unsupported_format')
            self.assertEqual(got['python']['status'],'not_run')
            self.assertFalse(got['cpp_reconstructed'])

if __name__=='__main__':unittest.main()