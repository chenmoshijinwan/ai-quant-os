"""Trusted external tool resolution (Mac hardening).

The historical code pinned ``/usr/bin/openssl``. On macOS that binary is LibreSSL,
which cannot generate or use Ed25519 keys (``genpkey -algorithm ED25519`` and
``pkeyutl -rawin`` both fail), so every signing / verification path was broken on
the Mac ARM64 deployment target.

Resolution policy (fail closed, no environment overrides):
* only a fixed allowlist of absolute paths is considered, in order;
* the resolved file must be a regular executable, owned by root or the current
  user, and not group/world writable (same for its parent directory);
* the candidate must pass a real Ed25519 capability probe;
* the first candidate that passes is cached for the process lifetime.
No ``PATH`` lookup, no ``QUANT_``/``AI_QUANT_`` variables, no user supplied path.
"""
import os
import stat
import subprocess
import sys
import unittest
from pathlib import Path

from gate import Denied

# The H1/R04 worker sandbox (chroot + uid drop + seccomp) exists only for root on Linux.
# Production code already fails closed with ISOLATION_UNAVAILABLE elsewhere; tests that
# need a live isolated worker are skipped (not silently passed) on other hosts.
LINUX_ISOLATION = sys.platform.startswith('linux') and hasattr(os, 'geteuid') and os.geteuid() == 0
requires_linux_isolation = unittest.skipUnless(
    LINUX_ISOLATION, 'requires root Linux chroot/uid/seccomp worker isolation (H1); fails closed on this host')

OPENSSL_CANDIDATES = (
    '/usr/bin/openssl',            # Linux distributions (historical pin)
    '/opt/homebrew/bin/openssl',   # Homebrew on Apple silicon
    '/usr/local/bin/openssl',      # Homebrew on Intel / manual installs
)
TOOL_ENV = {'PATH': '/usr/bin:/bin', 'LANG': 'C'}
_cache = {}


def _safe_owner(st):
    return st.st_uid in (0, os.getuid()) and not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)


def _trusted_file(candidate):
    try:
        real = Path(candidate).resolve(strict=True)
        st = real.stat()
        parent = real.parent.stat()
    except (OSError, RuntimeError):
        return None
    if not stat.S_ISREG(st.st_mode) or not os.access(real, os.X_OK):
        return None
    if not _safe_owner(st) or not _safe_owner(parent):
        return None
    return str(real)


def _supports_ed25519(binary):
    try:
        r = subprocess.run([binary, 'genpkey', '-algorithm', 'ED25519'], env=TOOL_ENV,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0 and b'BEGIN PRIVATE KEY' in r.stdout


def openssl():
    """Absolute path of a trusted Ed25519-capable OpenSSL, or raise Denied."""
    if 'openssl' not in _cache:
        found = None
        for candidate in OPENSSL_CANDIDATES:
            real = _trusted_file(candidate)
            if real and _supports_ed25519(real):
                found = real
                break
        _cache['openssl'] = found
    if _cache['openssl'] is None:
        raise Denied('ED25519_OPENSSL_UNAVAILABLE')
    return _cache['openssl']


def has_openssl():
    try:
        openssl()
        return True
    except Denied:
        return False
