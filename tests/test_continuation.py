import importlib.util, json, pathlib, struct, sys, unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'engine'))
import cfg_codegen as cg
import ghidra_sync as gh
import module_link as mod
import ps4_linker as ps
import switch_repair as sw

def i(pc,he,asm):return dict(rva=pc,size=len(bytes.fromhex(he)),encoding=he,asm=asm,mnemonic=asm.split(' ',1)[0])

class TestSwitchRecognition(unittest.TestCase):
    def test_realistic_bounded_relative_switch(self):
        ins=[i(0x990,'55','push rbp'),i(0x99c,'85f6','test esi, esi'),
             i(0x9a4,'83fe04','cmp esi, 4'),i(0x9a7,'0f87ce000000','ja 206'),
             i(0x9ad,'89f2','mov edx, esi'),i(0x9af,'488d05fa000000','lea rax, [rip + 250]'),
             i(0x9b6,'48631490','movsxd rdx, dword ptr [rax + 4*rdx]'),
             i(0x9ba,'4801c2','add rdx, rax'),i(0x9bd,'ffe2','jmp rdx')]
        p=sw.detect_pattern(ins,0x9bd)
        self.assertEqual(p['table_base'],0xab0)
        self.assertEqual(p['table_entries'],5)
        self.assertEqual(p['default_rva'],0xa7b)
        altered=list(ins);altered[3]=i(0x9a7,'0f87ce000000','jg 206')
        self.assertIsNone(sw.detect_pattern(altered,0x9bd))
        altered=list(ins);altered[6]=i(0x9b6,'48631490','movsxd rdx, dword ptr [rax + 8*rdx]')
        self.assertIsNone(sw.detect_pattern(altered,0x9bd))

    def test_table_conflict_not_added(self):
        ins=[i(0x990,'55','push rbp'),i(0x9a4,'83fe04','cmp esi, 4'),
             i(0x9a7,'0f87ce000000','ja 206'),i(0x9ad,'89f2','mov edx, esi'),
             i(0x9af,'488d05fa000000','lea rax, [rip + 250]'),
             i(0x9b6,'48631490','movsxd rdx, dword ptr [rax + 4*rdx]'),
             i(0x9ba,'4801c2','add rdx, rax'),i(0x9bd,'ffe2','jmp rdx'),
             i(0xab0,'c3','ret')]
        # Simulated table populated with in-range targets but overlaps recorded code at 0xab0.
        fake=bytearray(0x500);base=0xab0;offset=0x4000
        for k in range(5):struct.pack_into('<i',fake,base-0x900+4*k,0x9bf-base)
        seg=[dict(type=1,virtual_address=0x900,file_offset=0,file_size=len(fake),memory_size=len(fake))]
        class FakeDecoder:
            def decode(self,data,pc):return 1,'ret'
        got,errors=sw.recover_one(fake,seg,0x990,0x200,ins,FakeDecoder())
        self.assertFalse(got)
        self.assertTrue(any(x['reason']=='table_overlaps_recorded_code' for x in errors))

class TestCodeGeneration(unittest.TestCase):
    def test_cfg_codegen_diamond(self):
        inst=[i(0x1000,'83ff05','cmp edi, 5'),i(0x1003,'7404','je 4'),
              i(0x1005,'31c0','xor eax, eax'),i(0x1007,'eb05','jmp 5'),
              i(0x1009,'b801000000','mov eax, 1'),i(0x100e,'c3','ret')]
        code,why=cg.generate_function('synthetic',0x1000,15,inst)
        self.assertIsNone(why)
        self.assertIn('if (zf) goto L_1009;',code)
        self.assertIn('return rax;',code)
        self.assertIn('_b = 0;',code) # xor eax,eax not reading uninitialized eax
    def test_codegen_rejects_memory_and_loop(self):
        a=[i(0x1000,'488b07','mov rax, qword ptr [rdi]'),i(0x1003,'c3','ret')]
        self.assertIsNone(cg.generate_function('synthetic',0x1000,4,a)[0])
        loop=[i(0x1000,'31c0','xor eax, eax'),i(0x1002,'ebfe','jmp -2'),i(0x1004,'c3','ret')]
        self.assertIsNone(cg.generate_function('synthetic',0x1000,5,loop)[0])

class TestLinkageAndGhidra(unittest.TestCase):
    def test_hash_bound_repair_plan(self):
        plan=dict(schema='reverse_forge_ghidra_plan_v1',binary_sha256='a'*64,module='eboot.bin',expected_image_base=0,
                  patches=[dict(source_rva=0x100,target_rva=0x120,source_bytes='ffe0',target_bytes='c3',
                                kind='computed_jump',status='accepted_verified_target')])
        plan['plan_sha256']=gh.plan_digest(plan)
        self.assertTrue(gh.check_plan(plan))
        plan['patches'][0]['target_rva']+=1
        with self.assertRaises(AssertionError):gh.check_plan(plan)
    def test_cross_module_unresolved_and_unique_match(self):
        from importlib import import_module
        name='12345678901'
        inp=[('eboot.bin',dict(index=1,name=name+'#A#B',library_name='libExample',external=1))]
        exp=[('libExample.sprx',dict(index=7,name=name+'#C#D',library_name='libExample',external=0,value=0x1000))]
        out=mod.link_symbols(inp,exp)
        self.assertEqual(out[0]['decision'],'unique_NID_and_library_match')
        self.assertEqual(out[0]['provider'],'libExample.sprx')
        self.assertIn('unresolved',mod.link_symbols(inp,[])[0]['decision'])
        self.assertEqual(mod.link_symbols(inp,exp+exp)[0]['decision'],'ambiguous_matches')

class TestPS4Dynamic(unittest.TestCase):
    def synthetic_elf(self):
        # Minimal PT_DYNAMIC+PT_SCE_DYNLIBDATA synthetic valid ELF.
        b=bytearray(0x1300);b[:6]=b'\x7fELF\x02\x01'
        struct.pack_into('<HHIQQQIHHHHHH',b,16,0xfe10,62,1,0x80,64,0,0,64,56,3,0,0,0)
        # Text PT_LOAD, PT_DYNAMIC, PT_SCE_DYNLIBDATA
        for idx,(typ,flags,off,virt,size) in enumerate([(1,5,0x200,0x200,0x100),(2,6,0x400,0,0x100),(ps.PT_SCE_DYNLIBDATA,4,0x800,0,0x400)]):
            struct.pack_into('<IIQQQQQQ',b,64+56*idx,typ,flags,off,virt,0,size,size,16)
        # string table at dynlib+0x18, symbol table at dynlib+0x80
        string=b'\0libExample.prx\0abc12345678#A#B\0'
        b[0x818:0x818+len(string)]=string
        tags=[(ps_tag,value) for ps_tag,value in [(0x61000035,0x18),(0x61000037,len(string)),(0x61000039,0x80),
               (0x6100003b,24),(0x6100003f,48),(0x61000029,0xb0),(0x6100002d,24),
               (0x6100002f,0xc8),(0x61000031,0),(0x61000033,24),(1,1),(0,0)]]
        for idx,(tag,value) in enumerate(tags):struct.pack_into('<QQ',b,0x400+idx*16,tag,value)
        nameoffset=1+len('libExample.prx')+1
        struct.pack_into('<IBBHQQ',b,0x800+0x80+24,nameoffset,0x12,0,0,0,0)
        struct.pack_into('<QQq',b,0x800+0xb0,0x228,(1<<32)|7,0)
        return b
    def test_dynamic_import_and_relocation(self):
        b=self.synthetic_elf()
        result=ps.parse_ps4(b)
        self.assertEqual(len(result['symbols']),2)
        self.assertEqual(result['needed'][0]['name'],'libExample.prx')
        self.assertEqual(result['relocs'][0]['symbol_idx'],1)
        self.assertEqual(result['relocs'][0]['type'],7)
    def test_reject_table_oob(self):
        b=self.synthetic_elf()
        # DT_SCE_STRTAB points outside PT_SCE_DYNLIBDATA.
        struct.pack_into('<Q',b,0x400+8,0x500)
        with self.assertRaises(ValueError):ps.parse_ps4(b)

if __name__=='__main__':unittest.main()