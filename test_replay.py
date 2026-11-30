import copy
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from gate import Denied
from replay import digest, replay, unique


class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.sample = json.loads(Path('synthetic.json').read_text())

    def run_sample(self):
        return replay(self.sample, env={})

    def test_repeat_100(self):
        expected = self.run_sample()
        for _ in range(100):
            self.assertEqual(self.run_sample(), expected)

    def test_hash(self):
        result = self.run_sample()
        self.assertEqual(result['input_sha256'], digest(self.sample))
        self.assertEqual(result.pop('result_sha256'), digest(result))

    def test_key_order(self):
        self.assertEqual(self.run_sample(), replay(dict(reversed(list(self.sample.items()))), env={}))

    def test_veto(self):
        self.sample['risk_veto'] = True
        result = self.run_sample()
        self.assertEqual(result['stance'], 'blocked')
        self.assertIs(result['orders_enabled'], False)

    def test_future(self):
        self.sample['observed_at'] = self.sample['as_of'] + 1
        with self.assertRaises(Denied):
            self.run_sample()

    def test_stale(self):
        self.sample['observed_at'] -= 86400
        with self.assertRaises(Denied):
            self.run_sample()

    def test_schema(self):
        self.sample['order'] = 'buy'
        with self.assertRaises(Denied):
            self.run_sample()

    def test_bad_evidence(self):
        for value in (True, 1.5, 10001, '100', None):
            with self.subTest(value=value), self.assertRaises(Denied):
                snapshot = copy.deepcopy(self.sample)
                snapshot['evidence']['bull'] = value
                replay(snapshot, env={})

    def test_missing_evidence(self):
        del self.sample['evidence']['bear']
        with self.assertRaises(Denied):
            self.run_sample()

    def test_env(self):
        with self.assertRaises(Denied):
            replay(self.sample, env={'QUANT_MODE': 'live'})

    def test_duplicates(self):
        with self.assertRaises(Denied):
            json.loads('{"version":1,"version":2}', object_pairs_hook=unique)

    def test_subprocess_hash_seeds(self):
        results = []
        for seed in ('1', '99'):
            p = subprocess.run([sys.executable, 'replay.py'], env={**os.environ, 'PYTHONHASHSEED': seed}, capture_output=True, text=True, check=True)
            results.append(p.stdout)
        self.assertEqual(*results)
