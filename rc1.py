"""S10: offline synthetic release supervisor; no broker or live execution interface."""
import argparse
import ctypes
import errno
import html
import json
import os
import resource
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))  # isolated Python (-I) omits script directory
from gate import Denied, verify
from replay import canonical, digest, unique
import integration as bridge
import paper

TASKS = ('quantdesk', 'evidence', 'risk', 'alpha', 'walk', 'paper')
FAULTS = ('none', 'crash', 'timeout', 'malformed', 'oversize')
MAX_DB = 2_000_000
MAX_OUTPUT = 131072
MAX_EVENTS = 64
MAC_PROFILE = '(version 1)(allow default)(deny network*)(deny process-fork)'


def policy(config):
    verify()
    if type(config) is not dict or set(config) != {'version','mode','orders_enabled','network_enabled'}:
        raise Denied('CONFIG_SCHEMA')
    if type(config['version']) is not int or config['version'] != 1 or config['mode'] != 'synthetic_only' or config['orders_enabled'] is not False or config['network_enabled'] is not False:
        raise Denied('CONFIG_DENIED')
    return dict(config)


def config():
    return dict(version=1,mode='synthetic_only',orders_enabled=False,network_enabled=False)


def linux_filter():
    # Kernel-enforced deny list; not a general filesystem sandbox.
    lib = ctypes.CDLL('libseccomp.so.2', use_errno=True)
    lib.seccomp_init.argtypes = [ctypes.c_uint32]; lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]; lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p,ctypes.c_uint32,ctypes.c_int,ctypes.c_uint]; lib.seccomp_rule_add.restype = ctypes.c_int
    lib.seccomp_load.argtypes = [ctypes.c_void_p]; lib.seccomp_load.restype = ctypes.c_int
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    ctx = lib.seccomp_init(0x7fff0000)
    if not ctx: raise Denied('FILTER_INIT')
    try:
        for name in ('socket','socketpair','connect','bind','listen','accept','accept4','sendto','sendmsg','sendmmsg','recvfrom','recvmsg','recvmmsg','socketcall','io_uring_setup','io_uring_enter','io_uring_register','fork','vfork','clone','clone3','execve','execveat','ptrace','process_vm_readv','process_vm_writev','pidfd_getfd'):
            nr = lib.seccomp_syscall_resolve_name(name.encode())
            if nr < 0:
                if name in ('socket','connect','execve','clone'): raise Denied('FILTER_SYSCALL')
                continue
            if lib.seccomp_rule_add(ctx,0x00050000 | errno.EPERM,nr,0) != 0: raise Denied('FILTER_RULE')
        if lib.seccomp_load(ctx) != 0: raise Denied('FILTER_LOAD')
    finally: lib.seccomp_release(ctx)


def isolate():
    resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_OUTPUT,MAX_OUTPUT))
    resource.setrlimit(resource.RLIMIT_CPU,(15,15))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    if sys.platform.startswith('linux'): linux_filter(); mode='linux_seccomp'
    elif sys.platform == 'darwin': mode='mac_sandbox_exec'
    else: raise Denied('ISOLATION_UNAVAILABLE')
    # Verify that the actual worker cannot create a socket (no connection attempted).
    try:
        s=socket.socket(); s.close()
    except OSError as e:
        if e.errno not in (errno.EPERM,errno.EACCES): raise Denied('NETWORK_PROBE_FAILED') from None
    else: raise Denied('NETWORK_NOT_BLOCKED')
    return mode


def audit_db(path):
    """Read a standalone synthetic SQLite snapshot into memory; never initialize or mutate it."""
    verify()
    p=Path(path)
    for suffix in ('-wal','-shm','-journal'):
        if os.path.lexists(str(p)+suffix): raise Denied('ACTIVE_LEDGER')
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        before=os.fstat(f.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or not 0<before.st_size<=MAX_DB: raise Denied('LEDGER_FILE')
        raw=f.read(MAX_DB+1); after=os.fstat(f.fileno())
    if len(raw)!=before.st_size or before.st_mtime_ns!=after.st_mtime_ns or before.st_size!=after.st_size or not raw.startswith(b'SQLite format 3\0'):
        raise Denied('LEDGER_FILE')
    with tempfile.TemporaryDirectory() as d:
        copy=Path(d)/'snapshot.db'; copy.write_bytes(raw)
        db=sqlite3.connect(copy.as_uri()+'?mode=ro&immutable=1',uri=True)
        try:
            db.execute('PRAGMA trusted_schema=OFF'); db.execute('PRAGMA query_only=ON')
            tables=db.execute("SELECT name,type FROM sqlite_master WHERE type IN ('table','view')").fetchall()
            if tables != [('paper_events','table')]: raise Denied('LEDGER_SCHEMA')
            if [r[1] for r in db.execute('PRAGMA table_info(paper_events)')]!=['seq','id','body']: raise Denied('LEDGER_SCHEMA')
            rows=db.execute('SELECT seq,id,body FROM paper_events ORDER BY seq LIMIT ?', (MAX_EVENTS+1,)).fetchall()
            if len(rows)>MAX_EVENTS: raise Denied('LEDGER_LIMIT')
            state=paper.initial(); prev=paper.CONFIG_HASH; ids=set()
            for n,(seq,eid,body) in enumerate(rows,1):
                if type(body) is not str or len(body)>MAX_OUTPUT: raise Denied('LEDGER_BODY')
                obj=json.loads(body,object_pairs_hook=unique); e=paper.request(obj['event'])
                if seq!=n or eid!=e['id'] or eid in ids: raise Denied('LEDGER_SEQUENCE')
                ids.add(eid); state,out=paper.transition(state,e)
                expected=paper.Paper.envelope(n,prev,e,state,out)
                if body!=canonical(expected).decode('ascii'): raise Denied('LEDGER_REPLAY')
                prev=expected['sha256']
            return dict(count=len(rows),state=state,sha256=prev,orders_enabled=False)
        finally: db.close()


def ledger_demo(path, stopped=False):
    p=paper.Paper(path)
    try:
        for e in (dict(id='e1',kind='submit',order_id='o1',side='buy',qty=200,limit=1100),dict(id='e2',kind='advance'),dict(id='e3',kind='match',order_id='o1'),dict(id='e4',kind='advance'),dict(id='e5',kind='match',order_id='o1')):
            p.apply(e)
        if stopped: p.apply(dict(id='e6',kind='stop'))
    finally: p.close()


def paper_summary(head):
    s=head['state']
    return dict(events=head['count'],equity_cents=paper.equity(s),cash_cents=s['cash'],shares=s['qty'],sellable=s['sellable'],fees_cents=s['fees'],stopped=s['stopped'],stop_reasons=s['stop_reasons'],chain_sha256=head['sha256'])


def worker(task, fault):
    mode=isolate(); policy(config())
    if fault=='crash': raise RuntimeError('test fault')
    if fault=='timeout':
        import time
        time.sleep(60)
    if fault=='malformed': print('invalid JSON'); return
    if fault=='oversize': print('x'*(MAX_OUTPUT+1)); return
    if task=='paper':
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'paper.db'; ledger_demo(p); summary=paper_summary(audit_db(p))
        row=dict(source=task,status='accepted',validation='recomputed',mode='synthetic_only',orders_enabled=False,summary=summary)
    else: row=bridge.adapt(task,bridge.envelope(task,bridge.expected(task)))
    print(canonical(dict(isolation=mode,report=row)).decode('ascii'))


def launch(task, fault='none', timeout=10):
    policy(config())
    if task not in TASKS or fault not in FAULTS: raise Denied('TASK_DENIED')
    if type(timeout) not in (int,float) or not 0<timeout<=30: raise Denied('TIMEOUT_DENIED')
    cmd=[sys.executable,'-I','-S','-B',str(ROOT/'rc1.py'),'--worker',task,'--fault',fault]
    if sys.platform=='darwin':
        if not Path('/usr/bin/sandbox-exec').is_file(): return rejected(task,'ISOLATION_UNAVAILABLE')
        cmd=['/usr/bin/sandbox-exec','-p',MAC_PROFILE]+cmd
    elif not sys.platform.startswith('linux'): return rejected(task,'ISOLATION_UNAVAILABLE')
    with tempfile.TemporaryDirectory() as d, tempfile.TemporaryFile() as out:
        try:
            proc=subprocess.run(cmd,cwd=d,env={'HOME':d,'TMPDIR':d,'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.DEVNULL,timeout=timeout,close_fds=True,start_new_session=True)
            if proc.returncode!=0: return rejected(task,'WORKER_FAILED')
            out.seek(0); raw=out.read(MAX_OUTPUT+1)
            if len(raw)>MAX_OUTPUT: return rejected(task,'OUTPUT_LIMIT')
            obj=json.loads(raw,object_pairs_hook=unique); r=obj['report']
            if set(obj)!={'isolation','report'} or obj['isolation']!=('mac_sandbox_exec' if sys.platform=='darwin' else 'linux_seccomp') or r['source']!=task or r['status']!='accepted' or r['orders_enabled'] is not False or r['mode']!='synthetic_only': raise Denied('WORKER_CONTRACT')
            return dict(r,isolation=obj['isolation'])
        except subprocess.TimeoutExpired: return rejected(task,'TIMEOUT')
        except (OSError,ValueError,TypeError,KeyError,RecursionError): return rejected(task,'WORKER_DENIED')


def rejected(task, reason):
    return dict(source=task,status='rejected',reason=reason,summary=None,orders_enabled=False)


def run_all(faults=None):
    policy(config()); faults={} if faults is None else faults
    if type(faults) is not dict or not set(faults)<=set(TASKS) or any(v not in FAULTS for v in faults.values()): raise Denied('FAULT_CONFIG')
    rows=[launch(t,faults.get(t,'none'),timeout=.2 if faults.get(t)=='timeout' else 10) for t in TASKS]
    body=dict(version=1,release='V4.4-RC1',mode='synthetic_only',real_ai_evidence=False,orders_enabled=False,reports=rows,status='complete' if all(r['status']=='accepted' for r in rows) else 'degraded')
    return dict(body,sha256=digest(body))


def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument('--format',choices=('json','html'),default='json'); p.add_argument('--worker',choices=TASKS); p.add_argument('--fault',choices=FAULTS,default='none')
    a=p.parse_args()
    if a.worker: worker(a.worker,a.fault); return 0
    if a.fault!='none': raise Denied('FAULT_CONFIG')
    view=run_all(); print(bridge.render(view) if a.format=='html' else canonical(view).decode('ascii'))
    return 0 if view['status']=='complete' else 2


if __name__=='__main__': raise SystemExit(main())
