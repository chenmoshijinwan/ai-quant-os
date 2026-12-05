"""Tests for trusted external tool resolution (Mac hardening)."""
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import trusted_tools as t
from gate import Denied


class OpenSSLResolutionTests(unittest.TestCase):
    def setUp(self):
        t._cache.clear(); self.addCleanup(t._cache.clear)
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name); os.chmod(self.d, 0o755)

    def fake(self, name, body='#!/bin/sh\necho "-----BEGIN PRIVATE KEY-----"\n', mode=0o755):
        p = self.d / name; p.write_text(body); os.chmod(p, mode); return str(p)

    def test_fixed_allowlist_only(self):
        self.assertTrue(all(os.path.isabs(c) for c in t.OPENSSL_CANDIDATES))
        self.assertEqual(t.OPENSSL_CANDIDATES[0], '/usr/bin/openssl')

    def test_ignores_environment(self):
        with patch.dict(os.environ, {'OPENSSL': '/tmp/evil', 'PATH': '/tmp'}), \
             patch.object(t, 'OPENSSL_CANDIDATES', (self.fake('good'),)):
            self.assertEqual(t.openssl(), str(Path(self.d / 'good').resolve()))

    def test_skips_binary_without_ed25519(self):
        bad = self.fake('libressl', '#!/bin/sh\nexit 1\n'); good = self.fake('good')
        with patch.object(t, 'OPENSSL_CANDIDATES', (bad, good)):
            self.assertEqual(t.openssl(), str(Path(good).resolve()))

    def test_rejects_world_writable(self):
        w = self.fake('writable', mode=0o757)
        with patch.object(t, 'OPENSSL_CANDIDATES', (w,)):
            with self.assertRaisesRegex(Denied, 'ED25519_OPENSSL_UNAVAILABLE'): t.openssl()

    def test_rejects_writable_parent(self):
        sub = self.d / 'shared'; sub.mkdir(); p = sub / 'openssl'
        p.write_text('#!/bin/sh\necho "-----BEGIN PRIVATE KEY-----"\n'); os.chmod(p, 0o755); os.chmod(sub, 0o777)
        with patch.object(t, 'OPENSSL_CANDIDATES', (str(p),)):
            self.assertIsNone(t._trusted_file(str(p)))
            with self.assertRaises(Denied): t.openssl()

    def test_rejects_missing_and_directory(self):
        with patch.object(t, 'OPENSSL_CANDIDATES', (str(self.d / 'missing'), str(self.d))):
            self.assertFalse(t.has_openssl())

    def test_symlink_resolved_to_real_file(self):
        good = self.fake('real'); link = self.d / 'link'; link.symlink_to(good)
        with patch.object(t, 'OPENSSL_CANDIDATES', (str(link),)):
            self.assertEqual(t.openssl(), str(Path(good).resolve()))

    def test_result_cached(self):
        good = self.fake('good')
        with patch.object(t, 'OPENSSL_CANDIDATES', (good,)):
            first = t.openssl()
        with patch.object(t, 'OPENSSL_CANDIDATES', ()):
            self.assertEqual(t.openssl(), first)

    @unittest.skipUnless(t.has_openssl(), 'no Ed25519-capable OpenSSL installed')
    def test_host_openssl_signs_ed25519(self):
        import subprocess
        key = self.d / 'k.pem'
        subprocess.run([t.openssl(), 'genpkey', '-algorithm', 'ED25519', '-out', str(key)], check=True, capture_output=True)
        der = subprocess.run([t.openssl(), 'pkey', '-in', str(key), '-pubout', '-outform', 'DER'], check=True, capture_output=True).stdout
        self.assertEqual(len(der), 44); self.assertTrue(der.startswith(bytes.fromhex('302a300506032b6570032100')))


if __name__ == '__main__':
    unittest.main()
