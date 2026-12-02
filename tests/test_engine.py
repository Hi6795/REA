import importlib.util, pathlib, struct, unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('reverse_forge',ROOT/'engine/reverse_forge.py')
rf=importlib.util.module_from_spec(spec);spec.loader.exec_module(rf)

class TestAddressing(unittest.TestCase):
    def test_address_conversion_and_bss(self):
        seg=[dict(type=1,file_offset=0x4000,virtual_address=0x1000,file_size=0x500,memory_size=0x800)]
        self.assertEqual(rf.va_to_file(0x1123,seg),0x4123)
        self.assertEqual(rf.file_to_va(0x4123,seg),0x1123)
        self.assertIsNone(rf.va_to_file(0x1700,seg)) # unmapped file-backed BSS
        self.assertIsNone(rf.file_to_va(0x100,seg))

    def test_elf_rejects_encrypted_and_malformed_inputs(self):
        for d in (b'\0'*512,b'SELF'+b'\0'*100,b'\x7fELF\x01'+b'\0'*100):
            with self.assertRaises(ValueError):rf.elf_parse(d)

    def test_elf_tiny_program_header(self):
        h=bytearray(512);h[:6]=b'\x7fELF\x02\x01'
        struct.pack_into('<HHIQQQIHHHHHH',h,16,0xfe10,62,1,0x80,64,0,0,64,56,1,0,0,0)
        struct.pack_into('<IIQQQQQQ',h,64,1,5,128,0,0,256,256,0x1000)
        p=rf.elf_parse(h)
        self.assertEqual(p['format'],'PS4 ELF64')
        self.assertEqual(p['entry_rva'],0x80)
        self.assertEqual(rf.va_to_file(0x80,p['segments']),0x100)

class TestInstructionRecovery(unittest.TestCase):
    def test_relative_branches(self):
        self.assertEqual(rf.branch_target(bytes.fromhex('eb fe'),0x100),0x100)
        self.assertEqual(rf.branch_target(bytes.fromhex('74 20'),0xa6),0xc8)
        self.assertEqual(rf.branch_target(bytes.fromhex('e9 6b e4 74 02'),0x100),0x274e570)
        self.assertIsNone(rf.branch_target(bytes.fromhex('ff e0'),0x100))

    def test_llvm_decode_and_bounds(self):
        d=rf.LLVMDecoder()
        self.assertEqual(d.decode(bytes.fromhex('b8 00 00 00 e0'),0xd0)[0],5)
        self.assertEqual(d.decode(bytes.fromhex('c3'),0xd5)[1],'ret')
        b=bytes.fromhex('b8 00 00 00 e0 c3')
        seg=[dict(type=1,file_offset=0,virtual_address=0xd0,file_size=len(b),memory_size=len(b))]
        r,err=rf.analyze_function(b,seg,0xd0,6,d)
        self.assertIsNone(err)
        self.assertTrue(r['exact'])
        self.assertEqual(len(r['instructions']),2)
        self.assertIsNotNone(r['lifted'])

    def test_not_source_lifted_if_side_effects_or_unknowns(self):
        inst=lambda m,a:dict(mnemonic=m,asm=a)
        self.assertIsNone(rf.lift_linear([inst('mov','mov rax, qword ptr [rdi]'),inst('ret','ret')]))
        self.assertIsNone(rf.lift_linear([inst('call','call 7'),inst('ret','ret')]))
        self.assertEqual(rf.lift_linear([inst('mov','mov eax, 1'),inst('ret','ret')])[1],
                         'uint64_t(uint32_t(UINT64_C(1)))')
        self.assertIsNotNone(rf.lift_linear([inst('xor','xor eax, eax'),inst('ret','ret')]))

if __name__=='__main__':unittest.main()