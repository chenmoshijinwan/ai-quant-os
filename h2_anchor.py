"""Local reference witness store; provision independently for a real trust domain."""
import fcntl
import json
import os
import stat
import tempfile
from pathlib import Path
from contextlib import contextmanager
from replay import canonical, unique
from gate import verify
from h2 import GENESIS, MAX_ENTRIES, hex64, require, verify_entry, ledger_extension
from replay import digest
import h1


class Anchor:
    def __init__(self, directory, root_pin, initialize=False):
        verify(); self.root_pin=hex64(root_pin); self.root=Path(directory).absolute()
        if initialize: self.root.mkdir(mode=0o700)
        s=self.root.lstat()
        require(stat.S_ISDIR(s.st_mode) and not s.st_mode&0o077 and s.st_uid==os.geteuid(),'WITNESS_DIRECTORY')
        self.path=self.root/'head.json'; self.lock=self.root/'lock'
        if initialize:
            with self.locked():
                require(not self.path.exists(),'ANCHOR_EXISTS')
                self._save(dict(version=1,root_pin=self.root_pin,sequence=0,head=GENESIS))
        self.read()

    @contextmanager
    def locked(self):
        fd=os.open(self.lock,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            s=os.fstat(fd); require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and not s.st_mode&0o077 and s.st_uid==os.geteuid(),'LOCK_FILE')
            fcntl.flock(fd,fcntl.LOCK_EX)
            yield
        finally: os.close(fd)

    def read(self):
        fd=os.open(self.path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as stream:
            s=os.fstat(stream.fileno()); require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and not s.st_mode&0o077 and s.st_uid==os.geteuid() and s.st_size<=1024,'ANCHOR_FILE')
            raw=stream.read(1025)
        obj=json.loads(raw,object_pairs_hook=unique)
        require(type(obj) is dict and set(obj)=={'version','root_pin','sequence','head'} and canonical(obj)==raw,'ANCHOR_SCHEMA')
        require(type(obj['version']) is int and obj['version']==1 and obj['root_pin']==self.root_pin,'ANCHOR_ROOT')
        require(type(obj['sequence']) is int and 0<=obj['sequence']<=MAX_ENTRIES,'ANCHOR_SEQUENCE')
        hex64(obj['head']); require((obj['sequence']==0)==(obj['head']==GENESIS),'ANCHOR_GENESIS')
        return obj

    def _save(self,obj):
        fd,name=tempfile.mkstemp(dir=self.root)
        try:
            with os.fdopen(fd,'wb') as stream:
                stream.write(canonical(obj)); stream.flush(); os.fsync(stream.fileno())
            os.replace(name,self.path)
            d=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try: os.fsync(d)
            finally: os.close(d)
        finally:
            if os.path.exists(name): os.unlink(name)

    def audit(self,journal):
        require(journal.root_pin==self.root_pin,'ANCHOR_ROOT')
        a=self.read(); state=journal.audit(a['head'])
        require(state['sequence']==a['sequence'],'ANCHOR_SEQUENCE')
        return state

    def commit(self,journal,entry,now,challenge,ledger_proof=None):
        verify(); require(type(now) is str, 'TRUSTED_TIME_REQUIRED'); hex64(challenge)
        with self.locked():
            current=self.audit(journal)
            p,_=verify_entry(entry,journal.public,journal.pins,current['sequence']+1,current['head'],now,challenge)
            if p['kind']=='ledger':
                require(type(ledger_proof) is dict and set(ledger_proof)=={'path','envelope','key','key_pin','previous'},'LEDGER_PROOF_REQUIRED')
                proof=ledger_proof; require(p['subject']==digest(proof['envelope']),'LEDGER_SUBJECT')
                old=current['latest'].get('ledger'); prior=proof['previous']
                require((old is None)==(prior is None),'LEDGER_PREVIOUS_REQUIRED')
                previous=None
                if old is not None:
                    require(digest(prior)==old,'LEDGER_PREVIOUS_MISMATCH')
                    previous=h1.authenticated('ledger',prior,proof['key'],old,proof['key_pin'])
                ledger_extension(proof['path'],proof['envelope'],proof['key'],proof['key_pin'],previous)
            else:
                require(ledger_proof is None,'UNEXPECTED_LEDGER_PROOF')
            head=journal.append(entry,current['head'],now,challenge)
            # If this write fails, the two stores disagree and subsequent runs deny.
            # Never automatically promote an unacknowledged database head.
            self._save(dict(version=1,root_pin=self.root_pin,sequence=current['sequence']+1,head=head))
            return self.audit(journal)
