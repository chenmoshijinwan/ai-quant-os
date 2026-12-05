"""Offline external-witness reference. No socket listener; trusted admin/OS required.
Operator and witness keys distinct; every read/write requires independently retained head.
No clock attestation, HSM, WORM or activation. Never store private keys in journal/guest.
"""
import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import h1
from gate import verify
from replay import canonical,digest
from deploy_vm import BASE, RC2_SHA, FLAGS, need, pin, sha, load, write
from trusted_tools import openssl as openssl_bin

VERSION='RC2-DEPLOY-WITNESS-1'
REQ=VERSION+'-request'; RECEIPT=VERSION+'-receipt'; MAX_EVENTS=100
SUBJECT_KEYS={'archive_sha256','guest_report_sha256','research_anchor_sha256','release_envelope_pin'}

def private_dir(path):
    p=Path(path);s=p.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and s.st_mode&0o077==0,'PRIVATE_DIRECTORY');return p

def keygen(directory):
    """Fresh file-based reference key only, on separate custody machine."""
    verify();p=Path(directory);need(not p.exists() and not p.is_symlink(),'KEY_DIRECTORY_EXISTS');p.mkdir(mode=0o700);os.chmod(p,0o700)
    fd=os.open(p/'private.pem',os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600);os.close(fd)
    def openssl(args):
        subprocess.run([openssl_bin(),*args],env={'PATH':'/usr/bin:/bin','LANG':'C'},check=True,timeout=30,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    openssl(['genpkey','-algorithm','ED25519','-out',str(p/'private.pem')]);os.chmod(p/'private.pem',0o600)
    openssl(['pkey','-in',str(p/'private.pem'),'-pubout','-out',str(p/'public.pem')]);os.chmod(p/'public.pem',0o644)
    return {'public_key_pin':sha(p/'public.pem'),'private_key_exported':False}

def private_key(path):
    p=Path(path);private_dir(p.parent);s=p.lstat();need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.getuid() and s.st_mode&0o077==0,'PRIVATE_KEY_PERMISSIONS');return p

def der(path):
    sha(path);a=subprocess.run([openssl_bin(),'pkey','-pubin','-in',str(path),'-outform','DER'],env={'PATH':'/usr/bin:/bin','LANG':'C'},capture_output=True,timeout=10,check=False)
    need(a.returncode==0 and len(a.stdout)==44 and a.stdout.startswith(bytes.fromhex('302a300506032b6570032100')),'ED25519_PUBLIC_KEY');return a.stdout

def root(operator,witness,operator_pin,witness_pin):
    verify();need(pin(operator_pin) and pin(witness_pin) and sha(operator)==operator_pin and sha(witness)==witness_pin,'ROOT_KEY_PIN');need(der(operator)!=der(witness),'DISTINCT_CUSTODIANS')
    return dict(version=VERSION,base=BASE,operator_pin=operator_pin,witness_pin=witness_pin,**FLAGS)

def subject_check(subject):
    need(type(subject) is dict and set(subject)==SUBJECT_KEYS and all(pin(v) for v in subject.values()) and subject['archive_sha256']==RC2_SHA,'SUBJECT')

def request_body(trust,head,seq,nonce,subject):
    need(pin(head) and pin(nonce) and type(seq) is int and 1<=seq<=MAX_EVENTS,'REQUEST');subject_check(subject)
    return dict(version=VERSION,root_pin=digest(trust),previous=head,seq=seq,nonce=nonce,subject=subject,decision='NO-GO',**FLAGS)

def signed_request(trust,head,seq,nonce,subject,key,operator):
    req=h1.sign(REQ,request_body(trust,head,seq,nonce,subject),private_key(key))
    h1.authenticated(REQ,req,operator,digest(req),trust['operator_pin']);return req

def parse_request(trust,req,operator,head,seq,nonces):
    p=h1.authenticated(REQ,req,operator,digest(req),trust['operator_pin']);need(type(p) is dict,'REQUEST_TYPE');need(p==request_body(trust,head,seq,p['nonce'],p['subject']),'REQUEST_CONTENT');need(p['nonce'] not in nonces,'NONCE_REUSE');return p

def replay(journal,trust,operator,witness,expected):
    need(pin(expected) and type(journal) is dict and set(journal)=={'root','receipts'} and journal['root']==trust and type(journal['receipts']) is list and len(journal['receipts'])<=MAX_EVENTS,'JOURNAL')
    head=digest(trust);nonces=set()
    for seq,env in enumerate(journal['receipts'],1):
        body=h1.authenticated(RECEIPT,env,witness,digest(env),trust['witness_pin']);need(type(body) is dict and set(body)=={'request','root_pin','seq','previous','decision',*FLAGS},'RECEIPT')
        req=body['request'];p=parse_request(trust,req,operator,head,seq,nonces)
        need(body==dict(request=req,root_pin=digest(trust),seq=seq,previous=head,decision='NO-GO',**FLAGS),'RECEIPT_CONTENT');nonces.add(p['nonce']);head=digest(env)
    need(head==expected,'LATEST_HEAD_MISMATCH');return head,nonces

def sync_dir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

def atomic_store(directory,journal):
    p=private_dir(directory);fd,tmp=tempfile.mkstemp(prefix='.witness-',dir=p)
    try:
        with os.fdopen(fd,'wb') as f:f.write(canonical(journal)+b'\n');f.flush();os.fsync(f.fileno())
        os.replace(tmp,p/'journal.json');sync_dir(p)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def initialize(directory,trust,expected):
    need(expected==digest(trust),'GENESIS_PIN');p=Path(directory);need(not p.exists() and not p.is_symlink(),'STORE_EXISTS');p.mkdir(mode=0o700);os.chmod(p,0o700);atomic_store(p,dict(root=trust,receipts=[]));return expected

def append(directory,trust,operator,witness,key,expected,req):
    p=private_dir(directory);fd=os.open(p/'lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.getuid() and s.st_mode&0o077==0,'LOCK_FILE');fcntl.flock(fd,fcntl.LOCK_EX)
        j=load(p/'journal.json');head,nonces=replay(j,trust,operator,witness,expected);seq=len(j['receipts'])+1
        parse_request(trust,req,operator,head,seq,nonces)
        body=dict(request=req,root_pin=digest(trust),seq=seq,previous=head,decision='NO-GO',**FLAGS)
        env=h1.sign(RECEIPT,body,private_key(key));new=dict(root=trust,receipts=j['receipts']+[env]);newhead=digest(env)
        replay(new,trust,operator,witness,newhead);atomic_store(p,new)
        return dict(head=newhead,receipt=env,external_publication_verified=False,trusted_time_verified=False,decision='NO-GO',**FLAGS)
    finally:os.close(fd)

def audit(directory,trust,operator,witness,expected):
    j=load(private_dir(directory)/'journal.json');replay(j,trust,operator,witness,expected);return dict(head=expected,events=len(j['receipts']),decision='NO-GO',**FLAGS)

def backup(directory,destination,trust,operator,witness,expected):
    j=load(private_dir(directory)/'journal.json');replay(j,trust,operator,witness,expected);write(destination,j);return dict(head=expected,backup_sha256=sha(destination),events=len(j['receipts']),**FLAGS)

def restore(source,destination,trust,operator,witness,expected):
    j=load(source);replay(j,trust,operator,witness,expected);p=Path(destination);need(not p.exists() and not p.is_symlink(),'RESTORE_EXISTS');p.mkdir(mode=0o700);os.chmod(p,0o700);atomic_store(p,j);return audit(p,trust,operator,witness,expected)

def main(argv=None):
    p=argparse.ArgumentParser(allow_abbrev=False);sub=p.add_subparsers(dest='cmd',required=True);a=sub.add_parser('keygen',allow_abbrev=False);a.add_argument('--directory',required=True)
    for cmd in ('root','init','request','append','audit','backup','restore'):
        a=sub.add_parser(cmd,allow_abbrev=False)
        for k in ('operator','witness','operator-pin','witness-pin'):a.add_argument('--'+k,required=True)
        if cmd!='root':a.add_argument('--expected',required=True)
        if cmd in ('init','append','audit','backup'):a.add_argument('--directory',required=True)
        if cmd in ('request','append'):a.add_argument('--key',required=True)
        if cmd=='request':
            a.add_argument('--seq',type=int,required=True);a.add_argument('--nonce',required=True);a.add_argument('--subject',required=True)
        if cmd=='append':a.add_argument('--request',required=True)
        if cmd in ('backup','restore'):a.add_argument('--destination',required=True)
        if cmd=='restore':a.add_argument('--source',required=True)
    a=p.parse_args(argv)
    if a.cmd=='keygen':out=keygen(a.directory)
    else:
        t=root(a.operator,a.witness,a.operator_pin,a.witness_pin);o,w=a.operator,a.witness
        if a.cmd=='root':out=dict(root=t,genesis_pin=digest(t))
        elif a.cmd=='init':out=dict(head=initialize(a.directory,t,a.expected))
        elif a.cmd=='request':out=signed_request(t,a.expected,a.seq,a.nonce,load(a.subject),a.key,o)
        elif a.cmd=='append':out=append(a.directory,t,o,w,a.key,a.expected,load(a.request))
        elif a.cmd=='audit':out=audit(a.directory,t,o,w,a.expected)
        elif a.cmd=='backup':out=backup(a.directory,a.destination,t,o,w,a.expected)
        else:out=restore(a.source,a.destination,t,o,w,a.expected)
    print(canonical(out).decode());return 0

if __name__=='__main__':raise SystemExit(main())
