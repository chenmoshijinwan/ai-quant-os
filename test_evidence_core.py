import copy
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from gate import Denied
from replay import canonical, digest, replay
from evidence_core import ROLE_IDS, run, verify_report


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = json.loads(Path('synthetic.json').read_text())
        self.report = run(self.snapshot, env={})

    def test_registry_and_order(self):
        self.assertEqual(ROLE_IDS, tuple(f'A{i:02d}' for i in range(1, 11)))
        self.assertEqual([s['role'] for s in self.report['steps']], list(ROLE_IDS))
        self.assertTrue(all(s['status'] == 'accepted' for s in self.report['steps']))

    def test_unmodeled_not_fake_evidence(self):
        for step in self.report['steps'][2:4]:
            self.assertEqual(step['handoff']['evidence']['value'], 'not_modeled')

    def test_chain_and_provenance(self):
        prior = digest(self.snapshot)
        for step in self.report['steps']:
            self.assertEqual(step['previous_sha256'], prior)
            self.assertEqual(step['handoff']['requires'], prior)
            self.assertEqual(step['handoff']['evidence']['snapshot_sha256'], digest(self.snapshot))
            prior = step['step_sha256']
            self.assertEqual(prior, digest({k: v for k, v in step.items() if k != 'step_sha256'}))
        self.assertEqual(prior, self.report['chain_sha256'])
        self.assertTrue(verify_report(self.snapshot, self.report, env={}))

    def test_s02_compatibility(self):
        baseline = replay(self.snapshot, env={})
        self.assertEqual(self.report['s02_sha256'], baseline['result_sha256'])
        self.assertEqual(self.report['stance'], baseline['stance'])
        self.assertIs(self.report['orders_enabled'], False)

    def test_repeat_100(self):
        for _ in range(100):
            self.assertEqual(run(self.snapshot, env={}), self.report)

    def test_no_input_mutation(self):
        before = copy.deepcopy(self.snapshot)
        run(self.snapshot, env={})
        self.assertEqual(before, self.snapshot)

    def test_fault_at_every_role(self):
        for i, role in enumerate(ROLE_IDS):
            with self.subTest(role=role):
                report = run(self.snapshot, {role: None}, env={})
                self.assertEqual([s['status'] for s in report['steps']], ['accepted'] * i + ['failed'] + ['skipped'] * (9-i))
                self.assertEqual(report['stance'], 'blocked')
                self.assertIs(report['orders_enabled'], False)
                self.assertTrue(verify_report(self.snapshot, report, {role: None}, env={}))

    def test_invalid_payloads_no_leak(self):
        for raw in ('not JSON private-marker', '{"version":1,"version":1}', 'x'*4097, '['*2000, 'NaN', None):
            with self.subTest(raw_type=type(raw).__name__):
                report = run(self.snapshot, {'A06': raw}, env={})
                self.assertEqual(report['status'], 'blocked')
                self.assertNotIn('private-marker', str(report))
                self.assertNotIn('handoff', report['steps'][5])

    def test_handoff_tampering(self):
        original = self.report['steps'][5]['handoff']
        for key, value in (('producer', 'A09'), ('requires', 'bad'), ('version', True), ('order', 'buy')):
            altered = {**original, key: value}
            self.assertEqual(run(self.snapshot, {'A06': canonical(altered).decode()}, env={})['status'], 'blocked')
        for key, value in (('value', True), ('value', 9999), ('observed_at', self.snapshot['as_of']+1), ('source', 'live'), ('snapshot_sha256', 'bad')):
            altered = copy.deepcopy(original)
            altered['evidence'][key] = value
            self.assertEqual(run(self.snapshot, {'A06': canonical(altered).decode()}, env={})['status'], 'blocked')

    def test_valid_frozen_override(self):
        raw = json.dumps(self.report['steps'][5]['handoff'], indent=2)
        self.assertEqual(run(self.snapshot, {'A06': raw}, env={}), self.report)

    def test_veto_non_overridable(self):
        self.snapshot['risk_veto'] = True
        blocked = run(self.snapshot, env={})
        self.assertEqual((blocked['status'], blocked['reason'], blocked['stance']), ('blocked', 'RISK_VETO', 'blocked'))
        for index in (8, 9):
            altered = copy.deepcopy(blocked['steps'][index]['handoff'])
            altered['evidence']['value'] = False if index == 8 else 'positive_hypothesis'
            report = run(self.snapshot, {ROLE_IDS[index]: canonical(altered).decode()}, env={})
            self.assertEqual(report['stance'], 'blocked')
            self.assertIs(report['orders_enabled'], False)

    def test_tampered_report(self):
        altered = copy.deepcopy(self.report)
        altered['steps'][0]['handoff']['evidence']['value'] = 'live'
        altered['result_sha256'] = digest({k: v for k, v in altered.items() if k != 'result_sha256'})
        self.assertFalse(verify_report(self.snapshot, altered, env={}))

    def test_startup_and_bad_registry(self):
        for env, overrides in (({'QUANT_MODE': 'live'}, None), ({}, {'A11': None}), ({}, [])):
            with self.assertRaises(Denied):
                run(self.snapshot, overrides, env=env)

    def test_bad_time(self):
        for observed in (self.snapshot['as_of']+1, self.snapshot['as_of']-86401):
            with self.assertRaises(Denied):
                run({**self.snapshot, 'observed_at': observed}, env={})

    def test_cli_and_hash_seeds(self):
        outputs = []
        for seed in ('1', '99'):
            p = subprocess.run([sys.executable, 'evidence_core.py'], env={'PYTHONHASHSEED': seed}, capture_output=True, check=True)
            outputs.append(p.stdout)
        self.assertEqual(*outputs)
        for args in (['--risk-veto'], ['--fail-role', 'A04'], ['--mode', 'live']):
            p = subprocess.run([sys.executable, 'evidence_core.py', *args], env={}, capture_output=True)
            self.assertEqual(p.returncode, 2)
            if args[0] != '--mode':
                self.assertIs(json.loads(p.stdout)['orders_enabled'], False)


if __name__ == '__main__':
    unittest.main()
