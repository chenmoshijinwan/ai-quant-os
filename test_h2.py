import copy
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from gate import Denied
from replay import digest
import h1
import h2
import rc1
import pit
from unittest.mock import patch
from h2_anchor import Anchor
from trusted_tools import openssl as openssl_bin

NOW = '2026-12-02T00:01:00Z'
EARLY = '2026-12-02T00:00:00Z'
NONCE = 'a'*64
SUBJECT = 'b'*64


class TrustTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(); cls.addClassCleanup(cls.tmp.cleanup)
        cls.keys = Path(cls.tmp.name); cls.private = {}; cls.public = {}; cls.pins = {}
        for role in h2.ROLES:
            p = cls.keys/(role+'.pem'); q = cls.keys/(role+'.pub')
            subprocess.run([openssl_bin(),'genpkey','-algorithm','ED25519','-out',str(p)],check=True)
            subprocess.run([openssl_bin(),'pkey','-in',str(p),'-pubout','-out',str(q)],check=True)
            cls.private[role]=p; cls.public[role]=q; cls.pins[role]=h1.sha(q.read_bytes())
        cls.root_pin=digest(cls.pins)

    def setUp(self):
        self.tmp2=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp2.cleanup)
        self.path=Path(self.tmp2.name)/'registry.db'
        self.j=h2.Journal(self.path,self.public,self.pins,self.root_pin,initialize=True); self.addCleanup(self.j.close)

    def sign(self, role, kind, payload): return h1.sign('H2:'+kind,payload,self.private[role])

    def entry(self, seq=1, prev=h2.GENESIS, kind='ledger', subject=SUBJECT, nonce=NONCE, issued=EARLY):
        p=h2.proposal(seq,prev,kind,subject,nonce)
        t=self.sign('clock','clock',h2.clock_body(p,issued))
        return dict(operator=self.sign('operator','proposal',p),clock=t,
                    witness=self.sign('witness','witness',dict(proposal_sha256=digest(p),clock_sha256=digest(t))))

    def append(self,e=None,head=h2.GENESIS,nonce=NONCE,now=NOW):
        return self.j.append(e or self.entry(),head,now,nonce)

    def test_append_reopen(self):
        head=self.append(); self.assertEqual(self.j.audit(head)['latest'],{'ledger':SUBJECT})
        k=h2.Journal(self.path,self.public,self.pins,self.root_pin); self.addCleanup(k.close)
        self.assertEqual(k.audit(head),self.j.audit(head))

    def test_stale_anchor(self):
        self.append()
        with self.assertRaises(Denied): self.j.audit(h2.GENESIS)

    def test_truncate_restore(self):
        backup=self.path.with_name('backup'); shutil.copyfile(self.path,backup); backup.chmod(0o600)
        head=self.append(); other=h2.Journal(backup,self.public,self.pins,self.root_pin); self.addCleanup(other.close)
        with self.assertRaises(Denied): other.audit(head)

    def test_cas(self):
        self.append()
        with self.assertRaises(Denied): self.append()

    def test_latest(self):
        head=self.append(); new=self.entry(2,head,subject='c'*64,nonce='d'*64)
        head=self.append(new,head,'d'*64)
        self.j.require_subject('ledger','c'*64,head)
        with self.assertRaises(Denied): self.j.require_subject('ledger',SUBJECT,head)

    def test_nonce_replay(self):
        head=self.append()
        with self.assertRaises(Denied): self.append(self.entry(2,head),head)

    def test_time_backwards(self):
        head=self.append(self.entry(issued=NOW))
        with self.assertRaises(Denied): self.append(self.entry(2,head,nonce='d'*64),head,'d'*64)

    def test_rollback_on_failure(self):
        e=self.entry(); e['clock']['signature']='!'
        with self.assertRaises(Denied): self.append(e)
        self.assertEqual(self.j.audit(h2.GENESIS)['sequence'],0)

    def test_wrong_nonce(self):
        with self.assertRaises(Denied): self.append(nonce='d'*64)

    def test_old_clock(self):
        with self.assertRaises(Denied): self.append(now='2026-12-02T00:01:01Z')

    def test_future_clock(self):
        with self.assertRaises(Denied): self.append(now='2026-12-01T23:59:59Z')

    def test_role_reuse(self):
        p={r:self.public['operator'] for r in h2.ROLES}; pins={r:self.pins['operator'] for r in h2.ROLES}
        with self.assertRaises(Denied): h2.keys(p,pins,digest(pins))

    def test_root_pin(self):
        with self.assertRaises(Denied): h2.keys(self.public,self.pins,'0'*64)

    def test_permissions(self):
        self.path.chmod(0o644)
        with self.assertRaises(Denied): h2.Journal(self.path,self.public,self.pins,self.root_pin)

    def test_symlink(self):
        p=self.path.with_name('link'); p.symlink_to(self.path)
        with self.assertRaises(Denied): h2.Journal(p,self.public,self.pins,self.root_pin)

    def test_missing_registry(self):
        with self.assertRaises(Denied): h2.Journal(self.path.with_name('missing'),self.public,self.pins,self.root_pin)

    def test_ledger(self):
        p=self.path.with_name('ledger.db'); rc1.ledger_demo(p,True)
        e=h1.sign('ledger',h1.ledger_checkpoint('DEMO_LEDGER',rc1.audit_db(p)),self.private['operator'])
        head=self.append(self.entry(subject=digest(e)))
        self.assertTrue(h2.checked_ledger(self.j,head,p,e,self.public['operator'],self.pins['operator'])['state']['stopped'])
        q=self.path.with_name('old.db'); rc1.ledger_demo(q)
        with self.assertRaises(Denied): h2.checked_ledger(self.j,head,q,e,self.public['operator'],self.pins['operator'])

    def test_snapshot(self):
        l=pit.Ledger(); self.addCleanup(l.close); pit.seed(l); cutoff='2026-04-25T01:00:00Z'
        s=h1.sign('source',h1.source_evidence(l,cutoff,'synthetic-h2'),self.private['operator'])
        e=h1.sign('pit',h1.seal_snapshot(l,s,self.public['operator'],digest(s),self.pins['operator']),self.private['operator'])
        head=self.append(self.entry(kind='snapshot',subject=digest(e)))
        self.assertEqual(h2.checked_snapshot(self.j,head,l,e,self.public['operator'],self.pins['operator']),l.snapshot(cutoff))
        l.append(pit.fixture('revenue_cny',1))
        with self.assertRaises(Denied): h2.checked_snapshot(self.j,head,l,e,self.public['operator'],self.pins['operator'])

    def test_release_gate(self):
        root=self.path.with_name('release'); root.mkdir(); (root/'demo').write_text('synthetic')
        e=h1.sign('H2:release',h2.inventory(root),self.private['operator'])
        head=self.append(self.entry(kind='release',subject=digest(e)))
        r=h2.acceptance(self.j,head,e,root,self.public['operator'],self.pins['operator'])
        for k in ('real_data_allowed','production_allowed','orders_enabled','mac_verified','cloud_ci_verified','external_authority_certified'): self.assertIs(r[k],False)
        (root/'demo').write_text('changed')
        with self.assertRaises(Denied): h2.acceptance(self.j,head,e,root,self.public['operator'],self.pins['operator'])

    def test_platform(self):
        self.assertEqual(h2.isolation_plan('linux'),'dedicated_linux_h1')
        self.assertEqual(h2.isolation_plan('darwin'),'separate_linux_vm_required_unverified')
        self.assertEqual(h2.isolation_plan('win32'),'unsupported')

    def test_subject_replay(self):
        head=self.append(); second=self.entry(2,head,subject='c'*64,nonce='d'*64)
        head=self.append(second,head,'d'*64)
        with self.assertRaises(Denied): self.append(self.entry(3,head,nonce='e'*64),head,'e'*64)

    def anchor(self): return Anchor(self.path.with_name('witness'),self.root_pin,initialize=True)

    def test_anchor_persistence(self):
        a=self.anchor(); r=a.commit(self.j,self.entry(kind='release'),NOW,NONCE)
        b=Anchor(a.root,self.root_pin); self.assertEqual(b.audit(self.j),r)

    def test_anchor_old_database(self):
        a=self.anchor(); backup=self.path.with_name('backup'); shutil.copyfile(self.path,backup); backup.chmod(0o600)
        a.commit(self.j,self.entry(kind='release'),NOW,NONCE)
        other=h2.Journal(backup,self.public,self.pins,self.root_pin); self.addCleanup(other.close)
        with self.assertRaises(Denied): a.audit(other)

    def test_anchor_interrupted_commit(self):
        a=self.anchor()
        with patch.object(a,'_save',side_effect=OSError('synthetic failure')):
            with self.assertRaises(OSError): a.commit(self.j,self.entry(kind='release'),NOW,NONCE)
        with self.assertRaises(Denied): a.audit(self.j)
        with self.assertRaises(Denied): a.commit(self.j,self.entry(kind='release'),NOW,NONCE)

    def test_anchor_root(self):
        a=self.anchor()
        with self.assertRaises(Denied): Anchor(a.root,'0'*64)

    def test_anchor_symlink(self):
        a=self.anchor(); other=a.root/'other'; a.path.rename(other); a.path.symlink_to(other)
        with self.assertRaises(OSError): a.read()

    def test_anchor_permissions(self):
        a=self.anchor(); a.path.chmod(0o644)
        with self.assertRaises(Denied): a.read()

    def test_anchor_conflicting_writer(self):
        a=self.anchor(); a.commit(self.j,self.entry(kind='release'),NOW,NONCE)
        with self.assertRaises(Denied): a.commit(self.j,self.entry(kind='release',nonce='d'*64),NOW,'d'*64)

    def test_anchor_ledger_extension(self):
        a=self.anchor(); p=self.path.with_name('ledger.db'); rc1.ledger_demo(p)
        old=h1.sign('ledger',h1.ledger_checkpoint('DEMO_LEDGER',rc1.audit_db(p)),self.private['operator'])
        proof=dict(path=p,envelope=old,key=self.public['operator'],key_pin=self.pins['operator'],previous=None)
        first=a.commit(self.j,self.entry(subject=digest(old)),NOW,NONCE,proof)
        from paper import Paper
        db=Paper(p); db.apply(dict(id='e6',kind='stop')); db.close()
        new=h1.sign('ledger',h1.ledger_checkpoint('DEMO_LEDGER',rc1.audit_db(p)),self.private['operator'])
        proof.update(envelope=new,previous=old)
        second=a.commit(self.j,self.entry(2,first['head'],subject=digest(new),nonce='d'*64),NOW,'d'*64,proof)
        self.assertEqual(second['latest']['ledger'],digest(new))
        with self.assertRaises(Denied): h2.ledger_extension(p,new,proof['key'],proof['key_pin'],new['payload'])
        wrong=dict(old['payload'],head_sha256='0'*64)
        with self.assertRaises(Denied): h2.ledger_extension(p,new,proof['key'],proof['key_pin'],wrong)

    def test_anchor_requires_ledger_proof(self):
        a=self.anchor()
        with self.assertRaises(Denied): a.commit(self.j,self.entry(),NOW,NONCE)

    def test_acceptance_worker_root(self):
        root=self.path.with_name('release'); root.mkdir(); (root/'demo').write_text('synthetic')
        e=h1.sign('H2:release',h2.inventory(root),self.private['operator'])
        head=self.append(self.entry(kind='release',subject=digest(e)))
        with self.assertRaises(Denied): h2.acceptance(self.j,head,e,root,self.public['operator'],self.pins['operator'],run_workers=True)

    def test_time_required(self):
        with self.assertRaises(Denied): self.append(now=None)
        a=self.anchor()
        with self.assertRaises(Denied): a.commit(self.j,self.entry(kind='release'),None,NONCE)

    def test_accept_cli_nested_trust(self):
        from h2_accept import accept
        with self.assertRaises(Denied): accept(self.path.parent,self.path.parent/'trust',self.root_pin)


def mutation(role, field, value):
    def test(self):
        e=self.entry(); e[role]['payload'][field]=value
        with self.assertRaises(Denied): self.append(e)
        self.assertEqual(self.j.audit(h2.GENESIS)['sequence'],0)
    return test

for role, fields in {'operator':{'version':True,'mode':'live','sequence':2,'previous':'0'*64,'kind':'other','subject':'0'*64,'nonce':'0'*64},'clock':{'issued_at':NOW,'nonce':'0'*64,'mode':'real','proposal_sha256':'0'*64},'witness':{'proposal_sha256':'0'*64,'clock_sha256':'0'*64}}.items():
    for field,value in fields.items(): setattr(TrustTests,'test_mutation_'+role+'_'+field,mutation(role,field,value))

if __name__=='__main__': unittest.main()
