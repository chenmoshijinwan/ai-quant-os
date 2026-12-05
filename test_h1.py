"""Independent synthetic E00 regression and adversarial tests."""
import copy
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from gate import Denied
from replay import digest
import h1
import pit
import rc1
from trusted_tools import openssl as openssl_bin
from trusted_tools import requires_linux_isolation

CUTOFF='2026-04-25T01:00:00Z'

class HardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(); cls.addClassCleanup(cls.tmp.cleanup)
        cls.dir=Path(cls.tmp.name); cls.private=cls.dir/'private.pem'; cls.public=cls.dir/'public.pem'
        subprocess.run([openssl_bin(),'genpkey','-algorithm','ED25519','-out',str(cls.private)],check=True)
        subprocess.run([openssl_bin(),'pkey','-in',str(cls.private),'-pubout','-out',str(cls.public)],check=True)
        cls.key_pin=h1.sha(cls.public.read_bytes())

    def sign(self,kind,p): return h1.sign(kind,p,self.private)
    def auth(self,kind,e,pin=None,key_pin=None): return h1.authenticated(kind,e,self.public,pin or digest(e),key_pin or self.key_pin)
    def test_signature(self):
        e=self.sign('test',{'x':1}); self.assertEqual(self.auth('test',e),{'x':1})
    def test_signature_wrong_domain(self):
        e=self.sign('test',{'x':1})
        with self.assertRaises(Denied): self.auth('other',e)
    def test_signature_changed_payload(self):
        e=self.sign('test',{'x':1}); e['payload']['x']=2
        with self.assertRaises(Denied): self.auth('test',e)
    def test_signature_wrong_key_pin(self):
        with self.assertRaises(Denied): self.auth('test',self.sign('test',{}),key_pin='0'*64)
    def test_signature_wrong_pin(self):
        with self.assertRaises(Denied): self.auth('test',self.sign('test',{}),pin='0'*64)
    def test_signature_bad_encoding(self):
        e=self.sign('test',{});e['signature']='!'
        with self.assertRaises(Denied): self.auth('test',e)
    def test_signature_short(self):
        e=self.sign('test',{});e['signature']='AA=='
        with self.assertRaises(Denied): self.auth('test',e)
    def test_signature_extra(self):
        e=self.sign('test',{});e['order']=True
        with self.assertRaises(Denied): self.auth('test',e)
    def test_checkpoint(self):
        with tempfile.TemporaryDirectory() as d:
            a=Path(d)/'a.db';rc1.ledger_demo(a,True);head=rc1.audit_db(a)
            e=self.sign('ledger',h1.ledger_checkpoint('DEMO_LEDGER',head));before=a.read_bytes()
            self.assertEqual(h1.checked_ledger(a,e,self.public,digest(e),self.key_pin),head)
            self.assertEqual(before,a.read_bytes())
    def test_checkpoint_truncated(self):
        with tempfile.TemporaryDirectory() as d:
            a,b=Path(d)/'a.db',Path(d)/'b.db';rc1.ledger_demo(a,True);rc1.ledger_demo(b)
            e=self.sign('ledger',h1.ledger_checkpoint('DEMO_LEDGER',rc1.audit_db(a)))
            with self.assertRaises(Denied): h1.checked_ledger(b,e,self.public,digest(e),self.key_pin)
    def test_checkpoint_old_signed(self):
        with tempfile.TemporaryDirectory() as d:
            a,b=Path(d)/'a.db',Path(d)/'b.db';rc1.ledger_demo(a,True);rc1.ledger_demo(b)
            current=self.sign('ledger',h1.ledger_checkpoint('DEMO_LEDGER',rc1.audit_db(a)))
            old=self.sign('ledger',h1.ledger_checkpoint('DEMO_LEDGER',rc1.audit_db(b)))
            with self.assertRaises(Denied): h1.checked_ledger(b,old,self.public,digest(current),self.key_pin)
    def test_checkpoint_wrong_identity(self):
        with self.assertRaises(Denied): h1.ledger_checkpoint('other',{})
    def seal(self,l):
        s=self.sign('source',h1.source_evidence(l,CUTOFF,'synthetic-archive'))
        p=h1.seal_snapshot(l,s,self.public,digest(s),self.key_pin)
        return self.sign('pit',p)
    def test_snapshot(self):
        l=pit.Ledger();self.addCleanup(l.close);pit.seed(l); e=self.seal(l)
        self.assertEqual(h1.checked_snapshot(l,e,self.public,digest(e),self.key_pin),l.snapshot(CUTOFF))
        self.assertEqual(e['payload']['mode'],'synthetic_historical_reconstruction')
        self.assertGreaterEqual(pit.timestamp(e['payload']['imported_at_actual']),pit.timestamp(CUTOFF))
    def test_snapshot_backfill(self):
        l=pit.Ledger();self.addCleanup(l.close);e=self.seal(l);l.append(pit.fixture('revenue_cny',1))
        with self.assertRaises(Denied): h1.checked_snapshot(l,e,self.public,digest(e),self.key_pin)
    def test_snapshot_future(self):
        l=pit.Ledger();self.addCleanup(l.close);e=self.seal(l);l.append(pit.fixture('revenue_cny',1,published_at='2026-04-25T02:00:00Z',ingested_at='2026-04-25T02:01:00Z'))
        self.assertEqual(h1.checked_snapshot(l,e,self.public,digest(e),self.key_pin),e['payload']['snapshot'])
    def test_source_mismatch(self):
        l=pit.Ledger();self.addCleanup(l.close);s=self.sign('source',h1.source_evidence(l,CUTOFF,'synthetic-archive'));l.append(pit.fixture('revenue_cny',1))
        with self.assertRaises(Denied): h1.seal_snapshot(l,s,self.public,digest(s),self.key_pin)
    def test_source_unapproved(self):
        l=pit.Ledger();self.addCleanup(l.close)
        with self.assertRaises(Denied): h1.source_evidence(l,CUTOFF,'real')
    def test_release(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'demo.txt').write_text('synthetic');e=self.sign('release',h1.inventory(p))
            self.assertEqual(h1.checked_release(p,e,self.public,digest(e),self.key_pin),1)
            (p/'demo.txt').write_text('changed')
            with self.assertRaises(Denied): h1.checked_release(p,e,self.public,digest(e),self.key_pin)
    def test_release_replacement(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'demo.txt').write_text('synthetic');e=self.sign('release',h1.inventory(p));(p/'demo.txt').write_text('changed');other=self.sign('release',h1.inventory(p))
            with self.assertRaises(Denied): h1.checked_release(p,other,self.public,digest(e),self.key_pin)
    def test_release_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'x').symlink_to(p/'missing')
            with self.assertRaises(Denied): h1.inventory(p)
    def test_release_hardlink(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'a').write_text('synthetic');os.link(p/'a',p/'b')
            with self.assertRaises(Denied): h1.inventory(p)
    def test_release_dirty(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'__pycache__').mkdir();(p/'__pycache__'/'x.pyc').write_bytes(b'x')
            with self.assertRaises(Denied): h1.inventory(p)
    def test_environment(self):
        with patch.dict(os.environ,{'QUANT_MODE':'live'}):
            with self.assertRaises(Denied): h1.launch('risk')
    def test_unprivileged(self):
        with patch('h1.os.geteuid',return_value=1000):
            with self.assertRaises(Denied): h1.launch('risk')
    def test_mac_fail_closed(self):
        with patch('h1.sys.platform','darwin'):
            with self.assertRaises(Denied): h1.launch('risk')
    @requires_linux_isolation
    def test_filesystem_canary(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'canary';p.write_text('synthetic')
            self.assertEqual(h1.launch('quantdesk','probe',p),dict(read_denied=True,write_denied=True,uid=65534,fixture_read=True,scratch_write=True,signal_denied=True))
            self.assertEqual(p.read_text(),'synthetic')
    @requires_linux_isolation
    def test_timeout(self):
        with self.assertRaises(Denied): h1.launch('quantdesk','timeout')
        self.assertEqual(h1.launch('quantdesk')['status'],'accepted')
    @requires_linux_isolation
    def test_supervisor(self):
        r=h1.run_all();self.assertEqual(r['status'],'complete');self.assertIs(r['orders_enabled'],False)
        self.assertEqual(len(r['reports']),6)
    @requires_linux_isolation
    def test_launch_from_tmp_root(self):
        import shutil
        import sys
        with tempfile.TemporaryDirectory(dir='/tmp') as d:
            target=Path(d)
            for source in h1.ROOT.glob('*.py'): shutil.copyfile(source,target/source.name)
            shutil.copyfile(h1.ROOT/'synthetic.json',target/'synthetic.json')
            code="import h1; assert h1.launch('evidence')['status']=='accepted'"
            result=subprocess.run([sys.executable,'-B','-c',code],cwd=d,capture_output=True,timeout=30)
            self.assertEqual(result.returncode,0,result.stderr.decode())
    def test_degraded(self):
        def launch(task):
            if task=='risk':raise Denied('TEST')
            return h1.expected(task)
        with patch('h1.launch',side_effect=launch): r=h1.run_all()
        self.assertEqual(r['status'],'degraded');self.assertEqual(sum(x['status']=='accepted' for x in r['reports']),5)


def ipc_case(task,mutation):
    def test(self):
        r=h1.report(task,'nonce'); self.assertEqual(h1.validate_report(task,'nonce',r),r['report'])
        r=copy.deepcopy(r)
        if mutation=='missing_validation': del r['report']['validation']
        elif mutation=='wrong_nonce': r['nonce']='different'
        elif mutation=='fake_summary': r['report']['summary']={}
        elif mutation=='extra': r['report']['orders_enabled']=True
        elif mutation=='wrong_task': r['task']='wrong'
        elif mutation=='wrong_mode': r['mode']='none'
        r['sha256']=digest({k:v for k,v in r.items() if k!='sha256'})
        with self.assertRaises(Denied): h1.validate_report(task,'nonce',r)
    return test
for task in rc1.TASKS:
    for mutation in ('missing_validation','wrong_nonce','fake_summary','extra','wrong_task','wrong_mode'):
        setattr(HardeningTests,f'test_ipc_{task}_{mutation}',ipc_case(task,mutation))

if __name__=='__main__': unittest.main()
