import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import paper
import rc1 as r
import release_manifest as m
from gate import Denied
from replay import canonical, digest


class RC1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.view=r.run_all()
        cls.available=all(x['status']=='accepted' for x in cls.view['reports'])

    def require_isolation(self):
        if sys.platform=='darwin' and not self.available:
            self.skipTest('macOS sandbox unavailable; separate Mac acceptance remains blocked')
        self.assertTrue(self.available)

    def test_integrated(self):
        self.require_isolation(); self.assertEqual(self.view['status'],'complete')
        self.assertEqual([x['source'] for x in self.view['reports']],list(r.TASKS))
        self.assertEqual(self.view['sha256'],digest({k:v for k,v in self.view.items() if k!='sha256'}))

    def test_synthetic_only(self):
        self.assertFalse(self.view['orders_enabled']); self.assertFalse(self.view['real_ai_evidence'])
        self.assertTrue(all(not x['orders_enabled'] for x in self.view['reports']))

    def test_isolation_marker(self):
        self.require_isolation()
        self.assertEqual({x['isolation'] for x in self.view['reports']},{'linux_seccomp' if sys.platform.startswith('linux') else 'mac_sandbox_exec'})

    def test_console(self):
        h=r.bridge.render(self.view); self.assertIn('paper',h); self.assertNotIn('<script',h)

    def test_genesis(self):
        self.require_isolation()
        self.assertEqual(r.bridge.genesis(self.view,'2026-04-25T01:00:00Z')['metrics'],dict(research_runs=6,validated_runs=5))

    def test_recovery(self):
        self.require_isolation(); v=r.run_all({'risk':'crash'})
        self.assertEqual(v['status'],'degraded'); self.assertEqual(v['reports'][2]['status'],'rejected')
        self.assertTrue(all(x['status']=='accepted' for i,x in enumerate(v['reports']) if i!=2))
        self.assertEqual(r.launch('risk'),self.view['reports'][2])

    def test_repeat(self):
        self.require_isolation(); self.assertEqual(r.run_all(),self.view)

    def test_no_env_override(self):
        with patch.dict(os.environ,{'QUANT_MODE':'live'}):
            with self.assertRaises(Denied): r.launch('paper')

    def test_child_environment(self):
        self.require_isolation()
        with patch.dict(os.environ,{'PYTHONPATH':'/not/a/path','DEEPSEEK_API_KEY':'test-marker'}):
            out=r.launch('paper')
        self.assertEqual(out,self.view['reports'][-1]); self.assertNotIn('test-marker',str(out))

    def test_ledger_exact(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'paper.db'; r.ledger_demo(p); before=p.read_bytes(); out=r.audit_db(p)
            self.assertEqual(out,paper.demo()); self.assertEqual(before,p.read_bytes())
            self.assertEqual(list(Path(d).iterdir()),[p])
            self.assertEqual(r.paper_summary(out)['equity_cents'],10004300)

    def test_ledger_stopped(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'paper.db'; r.ledger_demo(p,True); out=r.audit_db(p)
            self.assertTrue(out['state']['stopped']); self.assertEqual(out['state']['stop_reasons'],['MANUAL_STOP'])

    def test_ledger_no_file(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'paper.db'
            with self.assertRaises(OSError): r.audit_db(p)
            self.assertFalse(p.exists())

    def test_ledger_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'paper.db'; r.ledger_demo(p); q=Path(d)/'link'; q.symlink_to(p)
            with self.assertRaises(OSError): r.audit_db(q)

    def test_ledger_hardlink(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'paper.db'; r.ledger_demo(p); os.link(p,Path(d)/'link')
            with self.assertRaises(Denied): r.audit_db(p)

    def test_ledger_invalid(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'paper.db'; p.write_bytes(b'not sqlite')
            with self.assertRaises(Denied): r.audit_db(p)

    def test_ledger_limit(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'paper.db'; p.write_bytes(b'x'*(r.MAX_DB+1))
            with self.assertRaises(Denied): r.audit_db(p)

    def test_ledger_schema(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'paper.db'; db=sqlite3.connect(p); db.execute('CREATE TABLE other(x)'); db.close()
            with self.assertRaises(Denied): r.audit_db(p)

    def test_manifest_positive(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'a.py'; p.write_text('a'); obj=manifest(d)
            self.assertEqual(m.verify_manifest(d,obj),1)

    def test_manifest_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'a.py'; p.write_text('a'); obj=manifest(d); p.write_text('b')
            with self.assertRaises(Denied): m.verify_manifest(d,obj)

    def test_manifest_extra(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'a.py'; p.write_text('a'); obj=manifest(d); (Path(d)/'b.py').write_text('b')
            with self.assertRaises(Denied): m.verify_manifest(d,obj)

    def test_manifest_missing(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'a.py'; p.write_text('a'); obj=manifest(d); p.unlink()
            with self.assertRaises(Denied): m.verify_manifest(d,obj)

    def test_manifest_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'a.py'; p.write_text('a'); obj=manifest(d); (Path(d)/'link').symlink_to(p)
            with self.assertRaises(Denied): m.verify_manifest(d,obj)


def manifest(root):
    return dict(version=1,release='V4.4-RC1',base='12b778fab79545da84e3c5f685eadd1b34c098da',files=m.inventory(root))


def worker_fault(task,fault):
    def test(self):
        self.require_isolation(); out=r.launch(task,fault,timeout=.2 if fault=='timeout' else 10)
        self.assertEqual(out['status'],'rejected'); self.assertIsNone(out['summary']); self.assertFalse(out['orders_enabled'])
        if fault=='timeout': self.assertEqual(out['reason'],'TIMEOUT')
    return test
for task in r.TASKS:
    for fault in r.FAULTS[1:]: setattr(RC1Tests,f'test_fault_{task}_{fault}',worker_fault(task,fault))


def bad_config(field,value,remove=False):
    def test(self):
        c=r.config()
        if remove: del c[field]
        else: c[field]=value
        with self.assertRaises(Denied): r.policy(c)
    return test
for name,field,value in [('version','version',2),('bool_version','version',True),('float_version','version',1.0),('mode','mode','live'),('paper_mode','mode','paper'),('order','orders_enabled',True),('order_int','orders_enabled',0),('order_null','orders_enabled',None),('order_str','orders_enabled','false'),('network','network_enabled',True),('network_int','network_enabled',0),('network_null','network_enabled',None),('network_str','network_enabled','false'),('broker','broker','fake'),('account','account','fake'),('api_key','api_key','fake')]:
    setattr(RC1Tests,'test_config_'+name,bad_config(field,value))
for field in r.config(): setattr(RC1Tests,'test_config_missing_'+field,bad_config(field,None,True))


def bad_launch(task,fault,timeout):
    def test(self):
        with self.assertRaises(Denied): r.launch(task,fault,timeout)
    return test
for i,args in enumerate([('live','none',10),('../paper','none',10),('paper','live',10),('paper','none',0),('paper','none',31),('paper','none',True),('paper','none','10'),('paper','none',float('nan'))]): setattr(RC1Tests,f'test_launch_{i}',bad_launch(*args))


def sidecar(suffix):
    def test(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'paper.db'; r.ledger_demo(p); Path(str(p)+suffix).touch()
            with self.assertRaises(Denied): r.audit_db(p)
    return test
for suffix in ('-wal','-shm','-journal'): setattr(RC1Tests,'test_sidecar_'+suffix[1:],sidecar(suffix))


def tamper(seq,field,value):
    def test(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'paper.db'; r.ledger_demo(p); db=sqlite3.connect(p)
            db.execute('DROP TRIGGER paper_no_update'); obj=json.loads(db.execute('SELECT body FROM paper_events WHERE seq=?',(seq,)).fetchone()[0]); obj[field]=value
            obj['sha256']=digest({k:v for k,v in obj.items() if k!='sha256'})
            db.execute('UPDATE paper_events SET body=? WHERE seq=?',(canonical(obj).decode(),seq)); db.commit(); db.close()
            before=p.read_bytes()
            with self.assertRaises(Denied): r.audit_db(p)
            self.assertEqual(p.read_bytes(),before)
    return test
for seq in range(1,6):
    for field,value in [('version',2),('previous_sha256','fake'),('config_sha256','fake'),('state',{}),('result',{'orders_enabled':True}),('seq',99)]: setattr(RC1Tests,f'test_tamper_{seq}_{field}',tamper(seq,field,value))

if __name__=='__main__': unittest.main()
