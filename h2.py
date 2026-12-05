"""H2 synthetic trust protocol. External pins and authorities are operator supplied."""
import json
import os
import sqlite3
import stat
import tempfile
import subprocess
import sys
from pathlib import Path
from gate import verify, Denied
from replay import canonical, digest, unique
import h1
import pit
import rc1
import paper
from trusted_tools import openssl as openssl_bin

BASE = 'eff412bbb1c37615ba0d8d53b9dc8db18e2c7cd0'
ROLES = ('operator', 'witness', 'clock')
GENESIS = digest(['H2-v1', BASE, 'synthetic_only'])
MAX_ENTRIES = 128


def require(ok, reason):
    if not ok:
        raise Denied(reason)


def hex64(value):
    require(type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value), 'HASH')
    return value


def keys(public, pins, root_pin):
    verify()
    require(set(public) == set(pins) == set(ROLES), 'ROLE_SET')
    require(digest(pins) == hex64(root_pin), 'ROOT_PIN')
    fingerprints = []
    for role in ROLES:
        raw = Path(public[role]).read_bytes()
        require(h1.sha(raw) == hex64(pins[role]), 'KEY_PIN')
        p = subprocess.run([openssl_bin(), 'pkey', '-pubin', '-outform', 'DER'], input=raw,
                           capture_output=True, timeout=5, env={'PATH':'/usr/bin:/bin','LANG':'C'})
        require(p.returncode == 0 and len(p.stdout) == 44 and p.stdout.startswith(bytes.fromhex('302a300506032b6570032100')), 'KEY_TYPE')
        fingerprints.append(h1.sha(p.stdout))
    require(len(set(fingerprints)) == 3, 'ROLE_KEY_REUSE')


def authenticate(role, kind, envelope, public, pins):
    return h1.authenticated('H2:' + kind, envelope, public[role], digest(envelope), pins[role])


def proposal(sequence, previous, kind, subject, nonce):
    require(type(sequence) is int and 1 <= sequence <= MAX_ENTRIES, 'SEQUENCE')
    require(kind in ('ledger', 'snapshot', 'release'), 'KIND')
    hex64(previous); hex64(nonce); hex64(subject)
    return dict(version=1, mode='synthetic_only', sequence=sequence, previous=previous,
                kind=kind, subject=subject, nonce=nonce)


def clock_body(p, issued_at):
    pit.timestamp(issued_at)
    return dict(proposal_sha256=digest(p), nonce=p['nonce'], issued_at=issued_at, mode='synthetic_clock')


def verify_entry(entry, public, pins, sequence, previous, now=None, nonce=None):
    h1.exact(entry, 'operator witness clock')
    p = authenticate('operator', 'proposal', entry['operator'], public, pins)
    h1.exact(p, 'version mode sequence previous kind subject nonce')
    require(canonical(p) == canonical(proposal(sequence, previous, p['kind'], p['subject'], p['nonce'])), 'CHAIN')
    w = authenticate('witness', 'witness', entry['witness'], public, pins)
    require(canonical(w) == canonical(dict(proposal_sha256=digest(p), clock_sha256=digest(entry['clock']))), 'WITNESS_BINDING')
    t = authenticate('clock', 'clock', entry['clock'], public, pins)
    h1.exact(t, 'proposal_sha256 nonce issued_at mode')
    require(canonical(t) == canonical(clock_body(p, t['issued_at'])), 'CLOCK_BINDING')
    issued = pit.timestamp(t['issued_at'])
    if now is not None:
        require(nonce is not None and p['nonce'] == hex64(nonce), 'CHALLENGE')
        require(0 <= pit.timestamp(now)-issued <= 60, 'CLOCK_FRESHNESS')
    return p, issued


class Journal:
    """Separate local reference registry, not an independently hosted trust service."""
    def __init__(self, path, public, pins, root_pin, initialize=False):
        keys(public, pins, root_pin)
        self.public, self.pins, self.root_pin = dict(public), dict(pins), root_pin
        path = Path(path).absolute()
        require(not path.is_symlink(), 'REGISTRY_PATH')
        if initialize:
            fd = os.open(path, os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW, 0o600)
            os.close(fd)
        require(path.is_file() and path.stat().st_nlink == 1 and path.stat().st_mode & 0o077 == 0, 'REGISTRY_PATH')
        self.db = sqlite3.connect(path.as_uri()+'?mode=rw', uri=True, timeout=5)
        try:
            self.db.execute('PRAGMA trusted_schema=OFF')
            if initialize:
                with self.db:
                    self.db.execute('CREATE TABLE entries (seq INTEGER PRIMARY KEY, body TEXT NOT NULL)')
            require(self.db.execute("SELECT name,type FROM sqlite_master WHERE type IN ('table','view','trigger')").fetchall() == [('entries','table')], 'REGISTRY_SCHEMA')
        except Exception:
            self.db.close(); raise

    def close(self): self.db.close()

    def audit(self, external_head):
        keys(self.public, self.pins, self.root_pin)
        hex64(external_head)
        head, last_time, count, latest, nonces, subjects = GENESIS, 0, 0, {}, set(), set()
        for seq, body in self.db.execute('SELECT seq,body FROM entries ORDER BY seq LIMIT 129'):
            count += 1
            require(seq == count and count <= MAX_ENTRIES and len(body) <= 16000, 'REGISTRY_SEQUENCE')
            entry = json.loads(body, object_pairs_hook=unique)
            require(body == canonical(entry).decode('ascii'), 'REGISTRY_CANONICAL')
            p, issued = verify_entry(entry, self.public, self.pins, count, head)
            require(issued >= last_time and p['nonce'] not in nonces, 'REGISTRY_REPLAY')
            pair = (p['kind'], p['subject'])
            require(pair not in subjects, 'SUBJECT_REPLAY'); subjects.add(pair)
            nonces.add(p['nonce']); latest[p['kind']] = p['subject']; last_time = issued; head = digest(entry)
        require(head == external_head, 'EXTERNAL_HEAD_MISMATCH')
        return dict(sequence=count, head=head, latest=latest, last_time=last_time, nonces=sorted(nonces), subjects=sorted(subjects))

    def append(self, entry, external_head, now, challenge):
        verify(); require(type(now) is str, 'TRUSTED_TIME_REQUIRED'); hex64(challenge)
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            state = self.audit(external_head)
            p, issued = verify_entry(entry, self.public, self.pins, state['sequence']+1, state['head'], now, challenge)
            require(issued >= state['last_time'] and p['nonce'] not in state['nonces'], 'REGISTRY_REPLAY')
            require((p['kind'], p['subject']) not in state['subjects'], 'SUBJECT_REPLAY')
            self.db.execute('INSERT INTO entries VALUES (?,?)', (p['sequence'], canonical(entry).decode('ascii')))
        # The independent witness must retain this new head outside this database.
        return digest(entry)

    def require_subject(self, kind, subject, external_head):
        require(self.audit(external_head)['latest'].get(kind) == hex64(subject), 'STALE_SUBJECT')


def checked_ledger(journal, head, path, envelope, key, key_pin):
    journal.require_subject('ledger', digest(envelope), head)
    return h1.checked_ledger(path, envelope, key, digest(envelope), key_pin)


def checked_snapshot(journal, head, ledger, envelope, key, key_pin):
    journal.require_subject('snapshot', digest(envelope), head)
    return h1.checked_snapshot(ledger, envelope, key, digest(envelope), key_pin)


def ledger_extension(path, envelope, key, key_pin, previous=None):
    """Verify a stable synthetic snapshot and its exact previous ledger prefix."""
    path=Path(path)
    for suffix in ('-wal','-shm','-journal'):
        require(not os.path.lexists(str(path)+suffix),'ACTIVE_LEDGER')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        before=os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<before.st_size<=rc1.MAX_DB,'LEDGER_FILE')
        raw=stream.read(rc1.MAX_DB+1); after=os.fstat(stream.fileno())
    require(len(raw)==before.st_size and before.st_size==after.st_size and before.st_mtime_ns==after.st_mtime_ns,'LEDGER_FILE')
    with tempfile.TemporaryDirectory() as d:
        p=Path(d)/'snapshot.db'; p.write_bytes(raw)
        head=h1.checked_ledger(p,envelope,key,digest(envelope),key_pin)
        if previous is not None:
            h1.exact(previous,'ledger_id sequence head_sha256 stopped')
            n=previous['sequence']; require(type(n) is int and 0<=n<head['count'],'LEDGER_NOT_ADVANCING')
            require(previous['ledger_id']=='DEMO_LEDGER' and type(previous['stopped']) is bool,'LEDGER_ID')
            require(not previous['stopped'] or head['state']['stopped'],'STOP_ROLLBACK')
            db=sqlite3.connect(p.as_uri()+'?mode=ro&immutable=1',uri=True)
            try:
                prefix=paper.CONFIG_HASH if n==0 else json.loads(db.execute('SELECT body FROM paper_events WHERE seq=?',(n,)).fetchone()[0])['sha256']
            finally: db.close()
            require(prefix==previous['head_sha256'],'LEDGER_FORK')
        return head


def inventory(root):
    root=Path(root); require(root.is_dir() and not root.is_symlink(),'ROOT')
    files={}
    for p in sorted(root.rglob('*')):
        name=p.relative_to(root).as_posix()
        require(not p.is_symlink(),'SYMLINK')
        if p.is_dir(): continue
        require(p.is_file() and p.stat().st_nlink==1,'FILE_TYPE')
        if name=='H2-SIGNATURE.json': continue
        require('__pycache__' not in p.relative_to(root).parts and '.git' not in p.relative_to(root).parts,'DIRTY_RELEASE')
        files[name]=h1.sha(p.read_bytes())
    return dict(release='RC1-H2',base=BASE,mode='synthetic_only',files=files)


def isolation_plan(platform):
    if platform == 'linux': return 'dedicated_linux_h1'
    if platform == 'darwin': return 'separate_linux_vm_required_unverified'
    return 'unsupported'


def acceptance(journal, head, release, root, key, key_pin, run_workers=False):
    verify(); journal.require_subject('release', digest(release), head)
    payload = h1.authenticated('H2:release', release, key, digest(release), key_pin)
    require(canonical(payload)==canonical(inventory(root)), 'RELEASE_CHANGED')
    count = len(payload['files'])
    require(type(run_workers) is bool, 'CONFIG')
    workers = None
    if run_workers:
        require(sys.platform == 'linux' and os.geteuid() == 0, 'ISOLATION_UNAVAILABLE')
        require(Path(root).resolve()==Path(__file__).resolve().parent,'WORKER_RELEASE_MISMATCH')
        workers = h1.run_all()
        require(workers['status'] == 'complete', 'WORKERS_DENIED')
    return dict(mode='synthetic_only', signed_files=count, journal_head=head,
                workers=workers, isolation=isolation_plan(sys.platform),
                external_authority_certified=False, mac_verified=False, cloud_ci_verified=False,
                real_data_allowed=False, production_allowed=False, orders_enabled=False)
