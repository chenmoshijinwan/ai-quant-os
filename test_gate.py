import json
import subprocess
import sys
import unittest
from gate import Denied, verify


class GateTests(unittest.TestCase):
    def test_default(self):
        s = verify(env={})
        self.assertEqual((s.mode, s.orders_enabled), ('paper', False))

    def test_modes(self):
        for mode in ('live', 'real', 'LIVE', 'Paper', '', None, 'unknown', ' paper'):
            with self.subTest(mode=mode), self.assertRaises(Denied):
                verify(mode, env={})

    def test_orders(self):
        for value in (True, 0, 1, None, 'false'):
            with self.subTest(value=value), self.assertRaises(Denied):
                verify(orders_enabled=value, env={})

    def test_environment(self):
        for key in ('QUANT_MODE', 'QUANT_ENABLE_ORDERS', 'AI_QUANT_MODE', 'QUANT_UNKNOWN'):
            with self.subTest(key=key), self.assertRaises(Denied):
                verify(env={key: 'paper'})

    def test_unrelated_environment(self):
        self.assertFalse(verify(env={'PATH': '/bin'}).orders_enabled)

    def test_cli(self):
        for args, code in (([], 0), (['--mode', 'live'], 2), (['--enable-orders'], 2), (['--mod', 'paper'], 2), (['--unknown'], 2)):
            with self.subTest(args=args):
                p = subprocess.run([sys.executable, 'gate.py', *args], env={}, capture_output=True, text=True)
                self.assertEqual(p.returncode, code)
                if code == 0:
                    self.assertIs(json.loads(p.stdout)['orders_enabled'], False)

    def test_cli_env(self):
        p = subprocess.run([sys.executable, 'gate.py'], env={'QUANT_MODE': 'live'}, capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)
        self.assertEqual(json.loads(p.stdout)['status'], 'denied')
