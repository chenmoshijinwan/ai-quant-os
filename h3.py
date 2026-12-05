"""H3 offline witness reference; no real data, network or execution permission."""
import argparse
import fcntl
import json
import os
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from gate import Denied, verify
from replay import canonical, digest, unique, integer
from pit import timestamp
import h1
import h2
from trusted_tools import openssl as openssl_bin

BASE = '518c873e69405ec34a69b312dc289e67618babff'
ROLES = ('operator', 'witness', 'clock')
RECOVERY = ('custodian1', 'custodian2', 'custodian3')
LIMIT = 2_000_000
MAX_EVENTS = 128


def require(ok, reason):
    if not ok: raise Denied(reason)


def read_file(path, limit=LIMIT, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        s = os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_size <= limit, 'FILE')
        if private: require(s.st_uid == os.geteuid() and not s.st_mode & 0o077, 'PERMISSIONS')
        raw = f.read(limit+1)
        end = os.fstat(f.fileno())
    require(len(raw) == s.st_size and s.st_mtime_ns == end.st_mtime_ns, 'FILE_CHANGED')
    return raw


def load(raw):
    obj = json.loads(raw, object_pairs_hook=unique)
    require(canonical(obj) == raw, 'NONCANONICAL')
    return obj


def keyset(pins, roles):
    require(type(pins) is dict and set(pins) == set(roles), 'KEYSET')
    for p in pins.values(): h2.hex64(p)
    require(len(set(pins.values())) == len(roles), 'KEY_REUSE')


def genesis(root, root_pin):
    verify(); h1.exact(root, 'version mode base h2_head h2_root operational recovery')
    require(type(root['version']) is int and root['version']==1 and root['mode']=='synthetic_only' and root['base']==BASE, 'ROOT')
    h2.hex64(root['h2_head']); h2.hex64(root['h2_root'])
    keyset(root['operational'],ROLES); keyset(root['recovery'],RECOVERY)
    used=set(root['operational'].values()) | set(root['recovery'].values())
    require(len(used)==6 and digest(root)==h2.hex64(root_pin),'ROOT_PIN')
    return dict(sequence=0,head=root_pin,generation=1,active=dict(root['operational']),used=sorted(used),
                frozen=False,revoked=[],latest=None,last_time=0,nonces=[])


def signatures(kind, body, sigs, pins, keys, quorum=None):
    require(type(sigs) is dict and set(sigs)<=set(pins),'SIGNERS')
    require(len(sigs)==len(pins) if quorum is None else len(sigs)>=quorum,'QUORUM')
    for role,sig in sigs.items():
        pin=pins[role]; require(pin in keys,'KEY_MISSING')
        # Pin canonical DER fingerprint too, preventing PEM formatting aliases.
        raw=read_file(keys[pin],4096)
        require(h1.sha(raw)==pin,'KEY_PIN')
        p=subprocess.run([openssl_bin(),'pkey','-pubin','-outform','DER'],input=raw,capture_output=True,
                         env={'PATH':'/usr/bin:/bin','LANG':'C'},timeout=5)
        require(p.returncode==0 and len(p.stdout)==44 and p.stdout.startswith(bytes.fromhex('302a300506032b6570032100')),'KEY_TYPE')
        env=dict(payload=body,signature=sig)
        h1.authenticated('H3:'+kind,env,keys[pin],digest(env),pin)


def check_keys(pins, keys):
    # Compare actual public key encodings across all generations and custodians.
    fingerprints=[]
    for pin in pins:
        require(pin in keys,'KEY_MISSING'); raw=read_file(keys[pin],4096)
        require(h1.sha(raw)==pin,'KEY_PIN')
        p=subprocess.run([openssl_bin(),'pkey','-pubin','-outform','DER'],input=raw,capture_output=True,
                         env={'PATH':'/usr/bin:/bin','LANG':'C'},timeout=5)
        require(p.returncode==0 and len(p.stdout)==44 and p.stdout.startswith(bytes.fromhex('302a300506032b6570032100')),'KEY_TYPE')
        fingerprints.append(h1.sha(p.stdout))
    require(len(set(fingerprints))==len(fingerprints),'KEY_ALIAS')


def step(root, state, event, keys, now=None, challenge=None):
    h1.exact(event,'body active recovery new'); b=event['body']
    h1.exact(b,'version mode root_pin sequence previous generation action subject next_keys nonce issued_at')
    require(type(b['version']) is int and b['version']==1 and b['mode']=='synthetic_only' and b['root_pin']==digest(root),'DOMAIN')
    integer(b['sequence'],1,MAX_EVENTS); integer(b['generation'],1,MAX_EVENTS+1)
    require(b['sequence']==state['sequence']+1 and b['previous']==state['head'] and b['generation']==state['generation'],'CHAIN')
    nonce=h2.hex64(b['nonce']); issued=timestamp(b['issued_at'])
    require(issued>=state['last_time'] and nonce not in state['nonces'],'REPLAY')
    if now is not None:
        require(nonce==h2.hex64(challenge) and 0<=timestamp(now)-issued<=60,'TIME_OR_CHALLENGE')
    action=b['action']; require(action in ('release','rotate','revoke','recover'),'ACTION')
    h2.hex64(b['subject']); s=dict(state)
    if action=='release':
        require(not state['frozen'] and b['next_keys']=={} and event['recovery']=={} and event['new']=={},'FROZEN_OR_SCHEMA')
        signatures('active',b,event['active'],state['active'],keys)
        s['latest']=b['subject']
    elif action=='revoke':
        require(not state['frozen'] and b['subject'] in state['active'].values() and b['next_keys']=={} and event['active']=={} and event['new']=={},'REVOCATION')
        signatures('recovery',b,event['recovery'],root['recovery'],keys,2)
        s.update(frozen=True,revoked=sorted(set(state['revoked'])|{b['subject']}),latest=None)
    else:
        require((action=='recover')==state['frozen'],'ROTATION_STATE')
        keyset(b['next_keys'],ROLES)
        require(b['subject']==digest(b['next_keys']) and not set(b['next_keys'].values())&set(state['used']),'ROTATION_KEYS')
        check_keys(state['used']+list(b['next_keys'].values()),keys)
        if action=='rotate':
            require(event['recovery']=={},'UNEXPECTED_RECOVERY'); signatures('active',b,event['active'],state['active'],keys)
        else:
            require(event['active']=={},'REVOKED_AUTHORITY'); signatures('recovery',b,event['recovery'],root['recovery'],keys,2)
        signatures('new',b,event['new'],b['next_keys'],keys)
        s.update(generation=state['generation']+1,active=dict(b['next_keys']),used=sorted(state['used']+list(b['next_keys'].values())),frozen=False,latest=None)
    s.update(sequence=b['sequence'],head=digest(event),last_time=issued,nonces=state['nonces']+[nonce])
    return s


def audit(root, root_pin, events, keys, external_head):
    s=genesis(root,root_pin); check_keys(s['used'],keys)
    require(type(events) is list and len(events)<=MAX_EVENTS,'EVENTS')
    for event in events: s=step(root,s,event,keys)
    require(s['head']==h2.hex64(external_head),'EXTERNAL_HEAD')
    return s


class Witness:
    """Local reference only: the independently retained current head is mandatory."""
    def __init__(self,directory):
        verify(); self.directory=Path(directory); s=self.directory.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077,'WITNESS_DIRECTORY')
        self.path=self.directory/'journal.json'

    @contextmanager
    def locked(self):
        fd=os.open(self.directory/'lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
        try:
            s=os.fstat(fd); require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.geteuid() and not s.st_mode&0o077,'LOCK')
            fcntl.flock(fd,fcntl.LOCK_EX); yield
        finally: os.close(fd)

    def events(self): return load(read_file(self.path,private=True))

    def save(self,events):
        raw=canonical(events); require(len(raw)<=LIMIT,'JOURNAL_LIMIT')
        fd,name=tempfile.mkstemp(dir=self.directory)
        try:
            with os.fdopen(fd,'wb') as f: f.write(raw); f.flush(); os.fsync(f.fileno())
            os.replace(name,self.path)
            d=os.open(self.directory,os.O_DIRECTORY|os.O_NOFOLLOW|os.O_RDONLY)
            try: os.fsync(d)
            finally: os.close(d)
        finally:
            if os.path.exists(name): os.unlink(name)

    def restore(self,root,root_pin,backup,keys,external_head):
        # Exact independently pinned backup only; no reset to an older valid prefix.
        with self.locked():
            require(not os.path.lexists(self.path),'RESTORE_REQUIRES_EMPTY_DESTINATION')
            events=load(read_file(backup)); s=audit(root,root_pin,events,keys,external_head)
            self.save(events); return s

    def commit(self,root,root_pin,event,keys,external_head,now,challenge):
        verify(); require(type(now) is str,'TIME_REQUIRED')
        with self.locked():
            events=self.events(); s=audit(root,root_pin,events,keys,external_head)
            out=step(root,s,event,keys,now,challenge); self.save(events+[event]); return out


VM_PLAN=dict(version=1,mode='synthetic_only',host='mac_arm64',guest='linux_arm64',network=False,
             shared_folders=False,clipboard=False,host_credentials=False,usb_passthrough=False,
             immutable_input=True,export_only=True,disposable_guest=True)


def vm_contract(plan):
    require(canonical(plan)==canonical(VM_PLAN),'VM_POLICY')
    return dict(config_valid=True,mac_verified=False,vm_deployed=False,guest_isolation_verified=False)


def inventory(root):
    root=Path(root); require(root.is_dir() and not root.is_symlink(),'RELEASE_ROOT')
    files={}
    for p in sorted(root.rglob('*')):
        require(not p.is_symlink(),'SYMLINK'); name=p.relative_to(root).as_posix()
        if p.is_dir(): continue
        require(not set(p.relative_to(root).parts)&{'.git','__pycache__'},'DIRTY_RELEASE')
        files[name]=h1.sha(read_file(p))
    require(files,'EMPTY_RELEASE')
    return dict(version=1,release='RC1-H3',base=BASE,mode='synthetic_only',files=files)


def accept(root, trust, root_pin, external_head, run_workers=False):
    verify(); root,trust=Path(root),Path(trust)
    require(not root.is_symlink() and not trust.is_symlink(),'ROOT_SYMLINK')
    root,trust=root.resolve(),trust.resolve()
    require(type(run_workers) is bool,'WORKER_FLAG')
    require(root!=trust and root not in trust.parents and trust not in root.parents,'SEPARATE_TRUST')
    config=load(read_file(trust/'root.json')); journal=load(read_file(trust/'journal.json'))
    keydir=trust/'keys'; require(keydir.is_dir() and not keydir.is_symlink(),'KEY_DIR')
    keys={p.stem:p for p in keydir.glob('*.pub')}; s=audit(config,root_pin,journal,keys,external_head)
    manifest=inventory(root)
    require(not s['frozen'] and s['latest']==digest(manifest),'RELEASE_NOT_CURRENT')
    plan=vm_contract(load(read_file(root/'H3-VM-PLAN.json'))) if (root/'H3-VM-PLAN.json').exists() else None
    workers=None; probe=None
    if run_workers:
        require(sys.platform=='linux' and os.geteuid()==0,'ISOLATION_UNAVAILABLE')
        require(root==Path(__file__).resolve().parent,'WORKER_RELEASE_MISMATCH')
        with tempfile.TemporaryDirectory() as d:
            canary=Path(d)/'synthetic-canary'; canary.write_bytes(b'synthetic-only')
            probe=h1.launch('evidence','probe',canary)
            require(canary.read_bytes()==b'synthetic-only','CANARY_CHANGED')
        workers=h1.run_all(); require(workers['status']=='complete','WORKERS_DENIED')
        require(canonical(inventory(root))==canonical(manifest),'RELEASE_CHANGED_DURING_RUN')
    return dict(status='synthetic_inspection_pass',generation=s['generation'],head=s['head'],
                files=len(manifest['files']),external_authority_certified=False,mac_verified=False,
                cloud_ci_verified=False,workers_run=run_workers,workers=workers,probe=probe,vm_plan=plan,
                real_data_allowed=False,production_allowed=False,orders_enabled=False)


def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument('--release-dir',required=True); p.add_argument('--trust-dir',required=True)
    p.add_argument('--root-pin',required=True); p.add_argument('--external-head',required=True); p.add_argument('--workers',action='store_true')
    a=p.parse_args()
    try: print(canonical(accept(a.release_dir,a.trust_dir,a.root_pin,a.external_head,a.workers)).decode()); return 0
    except (ValueError,OSError,TypeError,KeyError,RuntimeError):
        print('{"status":"denied","orders_enabled":false,"real_data_allowed":false,"production_allowed":false}'); return 2


if __name__=='__main__': raise SystemExit(main())
