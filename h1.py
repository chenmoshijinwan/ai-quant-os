"""E00 Linux synthetic hardening boundary. Legacy RC1 remains unchanged."""
import argparse
import base64
import ctypes
import hashlib
import json
import os
import resource
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from datetime import datetime, timezone

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gate import Denied, verify
from replay import canonical, digest, unique
import rc1
import integration as bridge
import pit
from trusted_tools import openssl as openssl_bin

ROOT = Path(__file__).resolve().parent
BASE = 'a87cb94386169a49184772e7bf9c293806ada221'
MODE = 'linux_chroot_uid_seccomp'
DOMAIN = 'RC1-H1-v1'


def require(ok, reason):
    if not ok:
        raise Denied(reason)


def exact(obj, keys):
    require(type(obj) is dict and set(obj) == set(keys.split()), 'SCHEMA')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def signed_body(kind, payload):
    return canonical(dict(domain=DOMAIN, kind=kind, payload=payload))


def openssl(args, data):
    # Trusted operator environment only. No keys or signing capability in workers.
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / 'message'; p.write_bytes(data)
        result = subprocess.run([openssl_bin(), 'pkeyutl', *args, '-rawin', '-in', str(p)],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env={'PATH':'/usr/bin:/bin','LANG':'C'}, timeout=10, check=False)
    require(result.returncode == 0, 'SIGNATURE_DENIED')
    return result.stdout


def sign(kind, payload, private_key):
    verify()
    signature = openssl(['-sign','-inkey',str(Path(private_key).resolve())], signed_body(kind,payload))
    require(len(signature)==64, 'ED25519_REQUIRED')
    return dict(payload=payload, signature=base64.b64encode(signature).decode('ascii'))


def authenticated(kind, envelope, public_key, pin, key_pin):
    verify(); exact(envelope, 'payload signature')
    require(type(pin) is str and digest(envelope)==pin, 'TRUSTED_PIN_MISMATCH')
    key_bytes=Path(public_key).read_bytes(); require(sha(key_bytes)==key_pin,'KEY_PIN_MISMATCH')
    try: sig=base64.b64decode(envelope['signature'],validate=True)
    except (ValueError,TypeError): raise Denied('SIGNATURE_ENCODING') from None
    require(len(sig)==64,'ED25519_REQUIRED')
    with tempfile.TemporaryDirectory() as d:
        key=Path(d)/'public.pem'; key.write_bytes(key_bytes)
        der=subprocess.run([openssl_bin(),'pkey','-pubin','-in',str(key),'-outform','DER'],
                           stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10,check=False,
                           env={'PATH':'/usr/bin:/bin','LANG':'C'})
        require(der.returncode==0 and len(der.stdout)==44 and der.stdout.startswith(bytes.fromhex('302a300506032b6570032100')),'ED25519_REQUIRED')
        sigfile=Path(d)/'signature'; sigfile.write_bytes(sig)
        openssl(['-verify','-pubin','-inkey',str(key),'-sigfile',str(sigfile)],signed_body(kind,envelope['payload']))
    return envelope['payload']


def ledger_checkpoint(ledger_id, head):
    require(type(ledger_id) is str and ledger_id=='DEMO_LEDGER', 'LEDGER_ID')
    return dict(ledger_id=ledger_id,sequence=head['count'],head_sha256=head['sha256'],stopped=head['state']['stopped'])


def checked_ledger(path, envelope, public_key, pin, key_pin):
    payload=authenticated('ledger',envelope,public_key,pin,key_pin)
    head=rc1.audit_db(path)
    require(canonical(payload)==canonical(ledger_checkpoint('DEMO_LEDGER',head)), 'LEDGER_ROLLBACK_OR_REPLACEMENT')
    return head


def source_evidence(ledger, cutoff, archive_id):
    require(type(archive_id) is str and archive_id.startswith('synthetic-') and len(archive_id)<=80,'ARCHIVE_ID')
    return dict(mode='synthetic_archive',archive_id=archive_id,cutoff=cutoff,snapshot=ledger.snapshot(cutoff))


def seal_snapshot(ledger, source, source_key, source_pin, source_key_pin):
    # A trusted operator verifies a separately signed synthetic archive before sealing.
    p=authenticated('source',source,source_key,source_pin,source_key_pin)
    exact(p,'mode archive_id cutoff snapshot')
    require(canonical(p)==canonical(source_evidence(ledger,p['cutoff'],p['archive_id'])),'SOURCE_MISMATCH')
    imported=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    require(pit.timestamp(imported)>=pit.timestamp(p['cutoff']),'TIME_EVIDENCE')
    return dict(mode='synthetic_historical_reconstruction',cutoff=p['cutoff'],imported_at_actual=imported,
                source_pin=source_pin,snapshot=p['snapshot'])


def checked_snapshot(ledger, envelope, public_key, pin, key_pin):
    p=authenticated('pit',envelope,public_key,pin,key_pin)
    exact(p,'mode cutoff imported_at_actual source_pin snapshot')
    require(p['mode']=='synthetic_historical_reconstruction' and pit.timestamp(p['imported_at_actual'])>=pit.timestamp(p['cutoff']),'TIME_EVIDENCE')
    require(type(p['source_pin']) is str and len(p['source_pin'])==64 and all(x in '0123456789abcdef' for x in p['source_pin']),'SOURCE_PIN')
    require(canonical(p['snapshot'])==canonical(ledger.snapshot(p['cutoff'])),'SEALED_SNAPSHOT_CHANGED')
    return p['snapshot']


def inventory(root):
    root=Path(root); require(root.is_dir() and not root.is_symlink(),'ROOT')
    files={}
    for p in sorted(root.rglob('*')):
        name=p.relative_to(root).as_posix()
        require(not p.is_symlink(),'SYMLINK')
        if p.is_dir(): continue
        require(p.is_file() and p.stat().st_nlink==1,'FILE_TYPE')
        if name in ('H1-MANIFEST.json','H1-SIGNATURE.json'): continue
        require('__pycache__' not in p.parts and '.git' not in p.relative_to(root).parts,'DIRTY_RELEASE')
        files[name]=sha(p.read_bytes())
    return dict(release='RC1-H1',base=BASE,files=files)


def checked_release(root, envelope, public_key, pin, key_pin):
    p=authenticated('release',envelope,public_key,pin,key_pin)
    require(canonical(p)==canonical(inventory(root)),'RELEASE_CHANGED')
    return len(p['files'])


def expected(task):
    require(task in rc1.TASKS,'TASK')
    if task!='paper': return bridge.adapt(task,bridge.envelope(task,bridge.expected(task)))
    return dict(source='paper',status='accepted',validation='recomputed',mode='synthetic_only',orders_enabled=False,
                summary=rc1.paper_summary(rc1.paper.demo()))


def report(task, nonce):
    row=expected(task)
    body=dict(version=1,task=task,nonce=nonce,mode=MODE,report=row)
    return dict(body,sha256=digest(body))


def validate_report(task, nonce, obj):
    require(canonical(obj)==canonical(report(task,nonce)),'IPC_REPLAY_MISMATCH')
    return obj['report']


def process_filter():
    lib=ctypes.CDLL('libseccomp.so.2',use_errno=True)
    lib.seccomp_init.argtypes=[ctypes.c_uint32]; lib.seccomp_init.restype=ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes=[ctypes.c_char_p]; lib.seccomp_syscall_resolve_name.restype=ctypes.c_int
    lib.seccomp_rule_add.argtypes=[ctypes.c_void_p,ctypes.c_uint32,ctypes.c_int,ctypes.c_uint]; lib.seccomp_rule_add.restype=ctypes.c_int
    lib.seccomp_load.argtypes=[ctypes.c_void_p]; lib.seccomp_load.restype=ctypes.c_int
    lib.seccomp_release.argtypes=[ctypes.c_void_p]
    ctx=lib.seccomp_init(0x7fff0000); require(bool(ctx),'FILTER_INIT')
    try:
        for name in ('kill','tkill','tgkill','pidfd_send_signal','pidfd_open','rt_sigqueueinfo','rt_tgsigqueueinfo',
                     'shmget','shmat','shmctl','msgget','msgsnd','msgrcv','msgctl','semget','semop','semtimedop','semctl',
                     'keyctl','add_key','request_key','mount','umount2','setns','unshare','open_by_handle_at'):
            nr=lib.seccomp_syscall_resolve_name(name.encode())
            if nr>=0: require(lib.seccomp_rule_add(ctx,0x00050001,nr,0)==0,'FILTER_RULE')
        require(lib.seccomp_load(ctx)==0,'FILTER_LOAD')
    finally: lib.seccomp_release(ctx)


def isolate(jail):
    # Only a dedicated already-privileged Linux research environment is supported.
    require(sys.platform.startswith('linux') and os.geteuid()==0,'ISOLATION_UNAVAILABLE')
    resource.setrlimit(resource.RLIMIT_AS,(512*1024*1024,512*1024*1024))
    resource.setrlimit(resource.RLIMIT_CPU,(15,15))
    resource.setrlimit(resource.RLIMIT_FSIZE,(rc1.MAX_OUTPUT,rc1.MAX_OUTPUT))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    # Load filter before chroot: its shared library is not present in jail.
    rc1.linux_filter()
    process_filter()
    os.chroot(jail); os.chdir('/')
    os.setgroups([]); os.setgid(65534); os.setuid(65534)
    require(os.getresuid()==(65534,)*3 and os.getresgid()==(65534,)*3 and not os.getgroups(),'DROP_PRIVILEGES')
    libc=ctypes.CDLL(None,use_errno=True)
    require(libc.prctl(38,1,0,0,0)==0,'NO_NEW_PRIVS')
    try: socket.socket().close()
    except PermissionError: pass
    else: raise Denied('NETWORK_NOT_BLOCKED')


def launch(task, fault='none', canary=None):
    verify(); require(task in rc1.TASKS,'TASK'); require(fault in ('none','crash','malformed','timeout','probe'),'FAULT')
    require(sys.platform.startswith('linux') and os.geteuid()==0,'ISOLATION_UNAVAILABLE')
    nonce=os.urandom(16).hex()
    with tempfile.TemporaryDirectory() as d, tempfile.TemporaryFile() as out:
        jail=Path(d)/'jail'; jail.mkdir(mode=0o755)
        fixture=jail/ROOT.relative_to('/')/'synthetic.json'; fixture.parent.mkdir(parents=True); fixture.write_bytes((ROOT/'synthetic.json').read_bytes()); fixture.chmod(0o444)
        # Only fixture and temporary scratch; no host mounts, credentials or real data.
        tmp=jail/'tmp'; tmp.mkdir(exist_ok=True); tmp.chmod(0o1777)
        args=[sys.executable,'-I','-S','-B',str(ROOT/'h1.py'),'--worker',task,nonce,str(jail),fault,str(canary or '')]
        try:
            p=subprocess.run(args,cwd=d,env={'HOME':'/tmp','TMPDIR':'/tmp','PATH':'/usr/bin:/bin','LANG':'C'},stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.DEVNULL,close_fds=True,start_new_session=True,timeout=4 if fault=='timeout' else 20)
            require(p.returncode==0,'WORKER_FAILED'); out.seek(0); raw=out.read(rc1.MAX_OUTPUT+1)
            require(len(raw)<=rc1.MAX_OUTPUT,'OUTPUT_LIMIT'); obj=json.loads(raw,object_pairs_hook=unique)
            if fault=='probe':
                require(obj==dict(read_denied=True,write_denied=True,uid=65534,fixture_read=True,scratch_write=True,signal_denied=True),'PROBE_FAILED'); return obj
            return validate_report(task,nonce,obj)
        except subprocess.TimeoutExpired: raise Denied('WORKER_TIMEOUT') from None
        except (OSError,ValueError,TypeError,KeyError): raise Denied('WORKER_DENIED') from None


def worker(task, nonce, jail, fault, canary):
    isolate(jail)
    if fault=='crash': raise RuntimeError('synthetic')
    if fault=='timeout': time.sleep(60)
    if fault=='malformed': print('{}'); return
    if fault=='probe':
        denied=[]
        for mode in ('rb','wb'):
            try:
                with open(canary,mode): pass
            except OSError: denied.append(True)
            else: denied.append(False)
        try: os.kill(os.getpid(),0)
        except PermissionError: signal_denied=True
        else: signal_denied=False
        Path('/tmp/probe').write_text('synthetic')
        print(canonical(dict(read_denied=denied[0],write_denied=denied[1],uid=os.getuid(),fixture_read=bool((ROOT/'synthetic.json').read_bytes()),scratch_write=Path('/tmp/probe').read_text()=='synthetic',signal_denied=signal_denied)).decode()); return
    print(canonical(report(task,nonce)).decode())


def run_all():
    verify(); rows=[]
    for task in rc1.TASKS:
        try: rows.append(launch(task))
        except (Denied,OSError): rows.append(rc1.rejected(task,'H1_DENIED'))
    body=dict(release='RC1-H1',mode='synthetic_only',orders_enabled=False,real_ai_evidence=False,
              status='complete' if all(r['status']=='accepted' for r in rows) else 'degraded',reports=rows)
    return dict(body,sha256=digest(body))


if __name__=='__main__':
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--worker',nargs=5)
    parser.add_argument('--public-key'); parser.add_argument('--release-pin'); parser.add_argument('--key-pin')
    args=parser.parse_args()
    if args.worker:
        require(not any((args.public_key,args.release_pin,args.key_pin)),'CONFIG')
        worker(*args.worker)
    else:
        require(all((args.public_key,args.release_pin,args.key_pin)),'TRUST_INPUT_REQUIRED')
        manifest=json.loads((ROOT/'H1-SIGNATURE.json').read_bytes(),object_pairs_hook=unique)
        checked_release(ROOT,manifest,args.public_key,args.release_pin,args.key_pin)
        out=run_all(); print(canonical(out).decode()); raise SystemExit(0 if out['status']=='complete' else 2)
