import importlib.util
from pathlib import Path
import unittest

MODULE_PATH=Path(__file__).resolve().parents[1]/'engine/catalog_ingest_v022.py'
spec=importlib.util.spec_from_file_location('catalog_ingest_v022',MODULE_PATH)
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class CatalogInputTests(unittest.TestCase):
    def test_lea_positive_signed_displacement(self):
        code=b'\x48\x8d\x05\x34\x12\x00\x00'
        self.assertEqual(m.decode_rip_lea(code,0x1000,[(0x1000,0x1007,0)]),
                         (0x1007+0x1234,code.hex()))

    def test_lea_negative_displacement(self):
        code=b'\x4c\x8d\x05\xf9\xff\xff\xff'
        self.assertEqual(m.decode_rip_lea(code,0x1000,[(0x1000,0x1007,0)])[0],0x1000)

    def test_reject_non_rip_and_non_lea(self):
        for code in (b'\x48\x8d\x00\x34\x12\x00\x00',
                     b'\x48\x8b\x05\x34\x12\x00\x00',
                     b'\x67\x48\x8d\x05\x34\x12\x00\x00'):
            self.assertIsNone(m.decode_rip_lea(code,0x1000,[(0x1000,0x1000+len(code),0)]))

    def test_unmapped_lea(self):
        self.assertIsNone(m.decode_rip_lea(b'\x48\x8d\x05\x00\x00\x00\x00',0x2000,[(0,7,0)]))

    def test_address_translation_no_runtime_inference(self):
        self.assertEqual(m.map_file(0x1005,[(0x1000,0x1010,0x200)]),0x205)
        self.assertIsNone(m.map_file(0x1010,[(0x1000,0x1010,0x200)]))

if __name__=='__main__': unittest.main()