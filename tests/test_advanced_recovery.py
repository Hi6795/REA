import importlib.util, pathlib, struct, tempfile, unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('advanced_recovery',ROOT/'engine/advanced_recovery.py')
adv=importlib.util.module_from_spec(spec);spec.loader.exec_module(adv)

def i(pc,b,asm):return dict(rva=pc,size=len(bytes.fromhex(b)),encoding=b,asm=asm,mnemonic=asm.split(' ',1)[0])

class TestCFG(unittest.TestCase):
    def test_conditional_split_and_phi(self):
        # cmp edi, 5 ; je +7 ; xor eax, eax ; jmp +5 ; mov eax, 1 ; ret
        ins=[i(0x1000,'83ff05','cmp edi, 5'),i(0x1003,'7404','je 4'),
             i(0x1005,'31c0','xor eax, eax'),i(0x1007,'eb05','jmp 5'),
             i(0x1009,'9090','nop'),i(0x100b,'b801000000','mov eax, 1'),i(0x1010,'c3','ret')]
        # 1003 je +4 -> 1009 (nop) not 100b; 1007 jmp +5 -> 100e (not boundary).
        # A conflicting target must not be introduced as a verified edge.
        g=adv.make_cfg(0x1000,0x11,ins)
        self.assertTrue(any(x['reason']=='unverified_branch_target' for x in g['issues']))
        self.assertNotIn((0x1007,0x100e,'jump'),g['edges'])

    def test_valid_diamond_ssa(self):
        ins=[i(0x1000,'83ff05','cmp edi, 5'),i(0x1003,'7404','je 4'),
             i(0x1005,'31c0','xor eax, eax'),i(0x1007,'eb05','jmp 5'),
             i(0x1009,'b801000000','mov eax, 1'),i(0x100e,'c3','ret')]
        # 1007 +2 +5 = 100e, 1003 +2 +4 = 1009.
        cfg=adv.make_cfg(0x1000,15,ins)
        self.assertFalse(cfg['issues'],cfg['issues'])
        self.assertIn((0x1003,0x1009,'conditional_true'),cfg['edges'])
        self.assertIn((0x1003,0x1005,'conditional_false'),cfg['edges'])
        self.assertIn((0x1007,0x100e,'jump'),cfg['edges'])
        ir=adv.lift_ssa(cfg)
        self.assertEqual(ir['support'],'complete_for_modeled_instructions')
        self.assertTrue(any(x['variable']=='rax' and x['block']==0x100e for x in ir['phis']))
        self.assertTrue(any(n['opcode']=='cmp' and any(o['root']=='zf' for o in n['outputs']) for n in ir['nodes']))

    def test_boundaries_reject_mid_instruction_target(self):
        ins=[i(0x1000,'eb01','jmp 1'),i(0x1002,'b800000000','mov eax, 0'),i(0x1007,'c3','ret')]
        g=adv.make_cfg(0x1000,8,ins)
        self.assertTrue(any(e['reason']=='unverified_branch_target' for e in g['issues']))

    def test_absolute_rip_jump_pointer_checked(self):
        blob=bytearray(0x100)
        blob[0:6]=bytes.fromhex('ff2510000000') # ptr at 0x16
        struct.pack_into('<Q',blob,0x16,0x1040)
        segments=[dict(type=1,virtual_address=0x1000,file_offset=0,file_size=len(blob))]
        self.assertEqual(adv.resolve_rip_indirect(blob,segments,0x1000,'ff2510000000',{0x1040},0x1000,0x1100)['target'],0x1040)
        self.assertIsNone(adv.resolve_rip_indirect(blob,segments,0x1000,'ff2510000000',{0x1060},0x1000,0x1100))

    def test_relative_switch_bounded_and_validated(self):
        blob=bytearray(0x100)
        struct.pack_into('<iii',blob,0x20,0x30,0x40,0x30)
        segments=[dict(type=1,virtual_address=0x1000,file_offset=0,file_size=len(blob))]
        recovered=adv.bounded_relative_table(blob,segments,0x1020,3,0x1000,0x1100,{0x1050,0x1060})
        self.assertEqual(recovered['targets'],[0x1050,0x1060])
        self.assertIsNone(adv.bounded_relative_table(blob,segments,0x1020,3,0x1000,0x1100,{0x1050}))
        self.assertIsNone(adv.bounded_relative_table(blob,segments,0x1020,1000,0x1000,0x1100,{0x1050}))

class TestSemantics(unittest.TestCase):
    def test_memory_load_and_field_evidence(self):
        state={var:'%entry_'+var for var in adv.STATE_VARS}
        node,state,issues=adv.transfer(i(0x1200,'488b4720','mov rax, qword ptr [rdi + 32]'),state)
        self.assertFalse(issues)
        self.assertEqual(node['effects'][0]['kind'],'load')
        ir={'nodes':[node]}
        ev,errs=adv.infer_types(ir,0x1200)
        self.assertFalse(errs)
        self.assertEqual(ev[0]['subject'],'arg0.field_0x20')
        self.assertEqual(ev[0]['candidate'],'uint64_t')

    def test_register_width_zero_extension_and_flags(self):
        state={var:'%entry_'+var for var in adv.STATE_VARS}
        node,state,issues=adv.transfer(i(0x2000,'31c0','xor eax, eax'),state)
        self.assertFalse(issues)
        self.assertEqual(node['outputs'][0]['extension'],'zero_extend_to_64')
        self.assertEqual(state['zf'],'%zf_2000')

    def test_unknown_opcode_not_misrepresented(self):
        state={var:'%entry_'+var for var in adv.STATE_VARS}
        node,state,issues=adv.transfer(i(0x2000,'0fafc0','imul eax, eax'),state)
        self.assertEqual(node['support'],'unresolved')
        self.assertTrue(issues)
        self.assertIn('unknown',state['mem'])

    def test_immediate_displacement_parse(self):
        m=adv.parse_memory('dword ptr [rip + 0x20]')
        self.assertEqual(m['base'],'rip');self.assertEqual(m['displacement'],32)
        m=adv.parse_memory('dword ptr [rdi + 4*rax - 16]')
        self.assertEqual(m['base'],'rdi');self.assertEqual(m['index'],'rax')
        self.assertEqual(m['scale'],4);self.assertEqual(m['displacement'],-16)

if __name__=='__main__':unittest.main()