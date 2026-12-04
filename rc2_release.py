"""RC2-R05 synthetic-only release admission and atomic research publication.
Legacy modules remain importable for historical regression; not supported CLI routes.
Trusted local filesystem, interpreter, kernel and operator are prerequisites.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import sqlite3
import stat
import tempfile
import zipfile
import h1
import rc2_fair as f
import rc2_research as r
from gate import Denied, verify
from replay import canonical, digest, unique

VERSION = 'V4.5-SYNTHETIC-RC2-R05'
BASE = '68ddddcdfd72b4fd37e17fa060bdfdc6316b0f28'
ROOT = Path(__file__).resolve().parent
FLAGS = dict(real_data_allowed=False, real_model_allowed=False, orders_enabled=False, production_allowed=False)
FILES = ('registration.json','candidates.json','experiment.json','supervisor-public.pem','attestation.json','pins.json','acceptance.json')
STAGES = ('registered','candidates','supervised','completed')
MAX = 32_000_000
KIND = 'RC2-R05-release-local'


def need(ok, code):
    if not ok: raise Denied(code)


def sha(data): return hashlib.sha256(data).hexdigest()


def pin(s): return type(s) is str and len(s)==64 and all(c in '0123456789abcdef' for c in s)


def read(path):
    p=Path(path); s=p.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=MAX,'FILE_TYPE_OR_SIZE')
    return p.read_bytes()


def load(path): return json.loads(read(path),object_pairs_hook=unique)


def write(path,obj):
    with Path(path).open('xb') as stream:
        stream.write(canonical(obj)+b'\n');stream.flush();os.fsync(stream.fileno())


def check_registration(expected):
    verify();need(pin(expected),'REGISTRATION_REQUIRED');reg=f.protocol();f.check_registration(reg,expected)
    return reg


def prepare():
    verify();reg=f.protocol();return dict(version=VERSION,base_commit=BASE,registration=reg,registration_pin=digest(reg),**FLAGS)


def payloads(out):
    p=Path(out);reg=load(p/'registration.json');pins=load(p/'pins.json');report=load(p/'experiment.json');accept=load(p/'acceptance.json')
    need(set(pins)=={'registration_pin','key_pin','envelope_pin'} and all(pin(v) for v in pins.values()),'RUN_PINS')
    need(digest(reg)==pins['registration_pin'] and digest(load(p/'attestation.json'))==pins['envelope_pin'] and sha(read(p/'supervisor-public.pem'))==pins['key_pin'],'RUN_PIN_MISMATCH')
    need(accept['valid'] is True and all(accept[k] is False and report[k] is False for k in FLAGS) and report['real_ai_evidence'] is False and report['primary_pvalue'] is None,'UNSAFE_REPORT')
    need(accept['comparison_eligible'] is report['comparison_eligible'],'COMPARISON')
    return [dict(registration_pin=pins['registration_pin'],file_sha256=sha(read(p/'registration.json'))),
            dict(file_sha256=sha(read(p/'candidates.json'))),
            dict(envelope_pin=pins['envelope_pin'],key_pin=pins['key_pin']),
            dict(files={n:sha(read(p/n)) for n in FILES},report_pin=report['sha256'],batches=accept['batches'],comparison_eligible=report['comparison_eligible'],**FLAGS)]


def chain(items):
    need(len(items)==4,'JOURNAL_LENGTH');head='0'*64;rows=[]
    for seq,(stage,payload) in enumerate(zip(STAGES,items),1):
        body=dict(version=VERSION,stage=stage,previous=head,payload=payload);head=digest(body);rows.append((seq,canonical(body),head))
    return rows,head


def journal(path,items):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600);os.close(fd)
    rows,head=chain(items);db=sqlite3.connect(path)
    try:
        db.executescript("CREATE TABLE evidence(seq INTEGER PRIMARY KEY,body BLOB NOT NULL,head TEXT NOT NULL);CREATE TRIGGER no_u BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT,'append only'); END;CREATE TRIGGER no_d BEFORE DELETE ON evidence BEGIN SELECT RAISE(ABORT,'append only'); END;")
        with db:db.executemany('INSERT INTO evidence VALUES(?,?,?)',rows)
    finally:db.close()
    return head


def verify_journal(path,items,head):
    need(pin(head),'CHECKPOINT_REQUIRED');read(path);expected,actual=chain(items);need(actual==head,'CHECKPOINT')
    db=sqlite3.connect(Path(path).absolute().as_uri()+'?mode=ro&immutable=1',uri=True)
    try:rows=db.execute('SELECT seq,body,head FROM evidence ORDER BY seq LIMIT 5').fetchall()
    finally:db.close()
    need(rows==expected,'JOURNAL_RECOMPUTE');return head


def audit(out,anchor):
    verify();out=Path(out);need(out.is_dir() and not out.is_symlink(),'RUN_DIRECTORY')
    need(set(anchor)=={'registration_pin','envelope_pin','key_pin','journal_head'} and all(pin(v) for v in anchor.values()),'ANCHOR_REQUIRED')
    need({p.name for p in out.iterdir()}==set(FILES)|{'evidence.sqlite'},'RUN_INVENTORY')
    items=payloads(out);need(items[0]['registration_pin']==anchor['registration_pin'] and items[2]=={k:anchor[k] for k in ('envelope_pin','key_pin')},'ANCHOR_MISMATCH')
    verify_journal(out/'evidence.sqlite',items,anchor['journal_head'])
    reg=load(out/'registration.json');check_registration(anchor['registration_pin'])
    result=f.audit(reg,anchor['registration_pin'],load(out/'candidates.json'),load(out/'experiment.json'),load(out/'attestation.json'),out/'supervisor-public.pem',anchor['envelope_pin'],anchor['key_pin'])
    need(canonical(result)==canonical(load(out/'acceptance.json')),'ACCEPTANCE_RECOMPUTE')
    verify_journal(out/'evidence.sqlite',payloads(out),anchor['journal_head']);return dict(version=VERSION,local_synthetic_valid=True,**result,**{'release_real_world':'NO-GO'})


def publish(output,registration_pin):
    """Cooperative exclusive lock; only complete verified runs are renamed into place.
    A failed run is discarded, not resumed from untrusted partial files. Host trusted.
    """
    check_registration(registration_pin);out=Path(output).absolute();need(out.parent.is_dir(),'PARENT_REQUIRED');lock=out.with_name(out.name+'.lock')
    fd=os.open(lock,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600);os.close(fd)
    try:
        need(not out.exists() and not out.is_symlink(),'OUTPUT_EXISTS')
        with tempfile.TemporaryDirectory(prefix='.r05-stage-',dir=out.parent) as tmp:
            stage=Path(tmp)/'run';f.run(stage)
            items=payloads(stage);need(items[0]['registration_pin']==registration_pin,'REGISTRATION_CHANGED')
            head=journal(stage/'evidence.sqlite',items);anchor=dict(load(stage/'pins.json'),journal_head=head)
            result=audit(stage,anchor);need(not out.exists() and not out.is_symlink(),'OUTPUT_EXISTS')
            os.rename(stage,out)
            directory=os.open(out.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(directory)
            finally:os.close(directory)
            return dict(anchor=anchor,acceptance=result)
    finally:lock.unlink()


def safe_name(n):
    return type(n) is str and 0<len(n)<=240 and '\\' not in n and not n.startswith('/') and all(p not in ('','.','..') for p in n.split('/')) and not any(ord(c)<32 for c in n)


def zip_files(path):
    """Read bounded archive; reject duplicate, traversal, symlink and special members."""
    out={};total=0
    with zipfile.ZipFile(path) as z:
        need(len(z.infolist())<=500,'ZIP_COUNT')
        for i in z.infolist():
            n=i.filename;mode=(i.external_attr>>16)&0o170000
            need(safe_name(n) and n not in out and not i.is_dir() and mode in (0,stat.S_IFREG),'ZIP_MEMBER')
            total+=i.file_size;need(i.file_size<=MAX and total<=200_000_000,'ZIP_LIMIT')
            out[n]=z.read(i)
    return out


def build(path,files):
    need(type(files) is dict and all(safe_name(k) and type(v) is bytes for k,v in files.items()),'BUILD_INPUT')
    with zipfile.ZipFile(path,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for n,b in sorted(files.items()):
            i=zipfile.ZipInfo(n,(1980,1,1,0,0,0));i.create_system=3;i.external_attr=0o100644<<16;i.compress_type=zipfile.ZIP_DEFLATED;z.writestr(i,b,compresslevel=9)


def manifest(files):return dict(version=VERSION,base_commit=BASE,files={k:sha(v) for k,v in sorted(files.items())},**FLAGS)


def verify_release(path,envelope,public_key,envelope_pin,key_pin):
    verify();need(pin(envelope_pin) and pin(key_pin),'RELEASE_PINS_REQUIRED');m=h1.authenticated(KIND,envelope,public_key,envelope_pin,key_pin)
    files=zip_files(path);need(m==manifest(files),'RELEASE_CONTENT');return dict(files=len(files),archive_sha256=sha(Path(path).read_bytes()),**FLAGS)


def main(argv=None):
    verify();p=argparse.ArgumentParser(allow_abbrev=False);sub=p.add_subparsers(dest='cmd',required=True)
    sub.add_parser('prepare',allow_abbrev=False);a=sub.add_parser('run',allow_abbrev=False);a.add_argument('--output',required=True);a.add_argument('--registration-pin',required=True)
    a=sub.add_parser('audit',allow_abbrev=False);a.add_argument('--output',required=True);a.add_argument('--anchor',required=True)
    a=sub.add_parser('verify-release',allow_abbrev=False);a.add_argument('--archive',required=True);a.add_argument('--envelope',required=True);a.add_argument('--public-key',required=True);a.add_argument('--envelope-pin',required=True);a.add_argument('--key-pin',required=True)
    args=p.parse_args(argv)
    if args.cmd=='prepare':result=prepare()
    elif args.cmd=='run':result=publish(args.output,args.registration_pin)
    elif args.cmd=='audit':result=audit(args.output,load(args.anchor))
    else:result=verify_release(args.archive,load(args.envelope),args.public_key,args.envelope_pin,args.key_pin)
    print(canonical(result).decode())


if __name__=='__main__':main()
