"""Instruction-level safety regressions: no false claims of modeled semantics."""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'engine'))
import advanced_recovery as ar


def ins(pc, code, asm):
    return dict(rva=pc, encoding=code, size=len(bytes.fromhex(code)),
                asm=asm, mnemonic=asm.split(' ', 1)[0])


def initial():
    return {name: '%entry_' + name for name in ar.STATE_VARS}


class TestConservativeInstructionSemantics(unittest.TestCase):
    def test_lea_is_address_computation_not_memory_load(self):
        node, state, issues = ar.transfer(ins(0x1000, '488d4708', 'lea rax, [rdi + 8]'), initial())
        self.assertFalse(issues)
        self.assertEqual(node['support'], 'modeled')
        self.assertFalse(any(e['kind'] == 'load' for e in node['effects']))
        self.assertTrue(any(e['root'] == 'rax' for e in node['outputs']))

    def test_inc_does_not_clobber_carry(self):
        node, state, issues = ar.transfer(ins(0x1000, 'ffc0', 'inc eax'), initial())
        self.assertFalse(issues)
        self.assertEqual(node['support'], 'modeled')
        self.assertEqual(state['cf'], '%entry_cf')
        self.assertFalse(any(o['root'] == 'cf' for o in node['outputs']))
        self.assertTrue(any(o['root'] == 'zf' for o in node['outputs']))

    def test_partial_register_write_is_not_reported_complete(self):
        node, state, issues = ar.transfer(ins(0x1000, 'b001', 'mov al, 1'), initial())
        self.assertEqual(node['support'], 'unresolved')
        self.assertTrue(issues)
        self.assertIn('unknown', state['rax'])

    def test_unparsed_memory_address_is_not_reported_complete(self):
        node, state, issues = ar.transfer(ins(0x1000, '8b07', 'mov eax, dword ptr [rdi + index]'), initial())
        self.assertEqual(node['support'], 'unresolved')
        self.assertTrue(issues)

    def test_indirect_jump_does_not_silently_pass_as_modeled(self):
        node, state, issues = ar.transfer(ins(0x1000, 'ffe0', 'jmp rax'), initial())
        self.assertEqual(node['support'], 'unresolved')
        self.assertTrue(issues)

    def test_variable_shift_remains_unresolved(self):
        node, state, issues = ar.transfer(ins(0x1000, 'd3e0', 'shl eax, cl'), initial())
        self.assertEqual(node['support'], 'unresolved')
        self.assertTrue(issues)

    def test_memory_read_modify_write_tracks_both_effects(self):
        node, state, issues = ar.transfer(ins(0x1000, '830701', 'add dword ptr [rdi], 1'), initial())
        self.assertEqual(node['support'], 'modeled')
        self.assertFalse(issues)
        self.assertEqual([e['kind'] for e in node['effects']], ['load', 'store'])

    def test_memory_compare_tracks_load(self):
        node, state, issues = ar.transfer(ins(0x1000, '833f01', 'cmp dword ptr [rdi], 1'), initial())
        self.assertEqual(node['support'], 'modeled')
        self.assertFalse(issues)
        self.assertEqual([e['kind'] for e in node['effects']], ['load'])

    def test_self_xor_does_not_depend_on_previous_destination(self):
        node, state, issues = ar.transfer(ins(0x1000, '31c0', 'xor eax, eax'), initial())
        self.assertEqual(node['support'], 'modeled')
        self.assertFalse(issues)
        self.assertTrue(any(out['root'] == 'rax' for out in node['outputs']))
        self.assertEqual(node['inputs'][0]['kind'], 'zero_idiom')
        self.assertEqual(node['inputs'][1]['kind'], 'zero_idiom')

if __name__ == '__main__':
    unittest.main()

class TestTypeEvidenceIntegrity(unittest.TestCase):
    def test_lea_does_not_infer_dereferenced_field(self):
        node, _, issues = ar.transfer(
            ins(0x2000, '488d4720', 'lea rax, qword ptr [rdi + 32]'), initial())
        self.assertFalse(issues)
        evidence, problems = ar.infer_types({'nodes': [node]}, 0x2000)
        self.assertEqual(problems, [])
        self.assertEqual(evidence, [])

    def test_memory_load_still_infers_field(self):
        node, _, issues = ar.transfer(
            ins(0x2000, '488b4720', 'mov rax, qword ptr [rdi + 32]'), initial())
        self.assertFalse(issues)
        evidence, problems = ar.infer_types({'nodes': [node]}, 0x2000)
        self.assertEqual(problems, [])
        self.assertEqual(evidence[0]['subject'], 'arg0.field_0x20')