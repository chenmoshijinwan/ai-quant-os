import copy
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from gate import Denied
from replay import canonical,digest
import experiment_engine as x
import research_rc1 as r


class ResearchAcceptance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.trace=r.candidates()
        # Small synthetic report fixture with deliberately patched pins for unit tests.
        # Full unpatched E04 replay is separately exercised by the release CLI.
        b=dict(protocol=x.PROTOCOL,protocol_sha256=x.PIN,real_ai_evidence=False,real_model_allowed=False,
               real_data_allowed=False,orders_enabled=False,freezes=[{'frozen':v['freeze']} for v in cls.trace],
               paths={str(i):{a:dict(valid=True,commitments=[{}]*5) for a in x.ARMS} for i in range(12)},
               holdout=list(range(16,24)),holdout_summary={a:dict(mean_net_cents=0,mean_drawdown_bp=0) for a in x.ARMS},
               contrasts={a:dict(p_holm=1) for a in x.FAMILY})
        cls.report=dict(b,result_sha256=digest(b)); cls.raw=canonical(cls.report)+b'\n'
    def pins(self): return patch.multiple(r,BASE_SHA=r.sha(self.raw),RESULT_SHA=self.report['result_sha256'])
    def journal(self,p):
        j=r.Journal(p); j.append('registered',r.freeze()); j.append('candidates',self.trace)
        pin=j.append('completed',r.accept_report(self.raw,self.trace)); j.close(); return pin
    def test_freeze(self):
        f=r.freeze(); self.assertEqual(f['base_commit'],r.BASE_COMMIT); self.assertEqual(f['e04_protocol_sha256'],x.PIN)
        self.assertFalse(any(f[k] for k in ('real_data_allowed','real_model_allowed','production_allowed','orders_enabled')))
    def test_trace(self):
        r.validate_candidates(self.trace)
        self.assertEqual([v['freeze']['threshold'] for v in self.trace],[1100]*3)
    def test_trace_reproducible(self): self.assertEqual(self.trace,r.candidates())
    def test_score_scope(self):
        for row,spec in zip(self.trace,x.FOLDS):
            tr,va,te=x.split(spec)
            for s in row['scores'].values(): self.assertEqual(set(s),{str(i) for i in tr+va}); self.assertFalse(set(s)&{str(i) for i in te})
    def test_unpatched_pin_rejects_fixture(self):
        with self.assertRaises(Denied): r.accept_report(self.raw,self.trace)
    def test_report(self):
        with self.pins():
            v=r.accept_report(self.raw,self.trace); self.assertEqual((v['paths'],v['valid_paths'],v['decisions'],v['holdout_paths']),(120,120,600,8))
            self.assertIs(v['real_ai_evidence'],False)
    def test_report_whitespace(self):
        with self.pins(), self.assertRaises(Denied): r.accept_report(self.raw+b' ',self.trace)
    def test_report_mutation(self):
        b=copy.deepcopy(self.report); b['orders_enabled']=True; b['result_sha256']=digest({k:v for k,v in b.items() if k!='result_sha256'})
        with self.pins(), self.assertRaises(Denied): r.accept_report(canonical(b)+b'\n',self.trace)
    def test_report_rehashed_permissions(self):
        b=copy.deepcopy(self.report); b['orders_enabled']=True; b['result_sha256']=digest({k:v for k,v in b.items() if k!='result_sha256'}); raw=canonical(b)+b'\n'
        with patch.multiple(r,BASE_SHA=r.sha(raw),RESULT_SHA=b['result_sha256']),self.assertRaises(Denied): r.accept_report(raw,self.trace)
    def test_audit_unchanged(self):
        with tempfile.TemporaryDirectory() as d,self.pins():
            p=Path(d)/'db'; pin=self.journal(p); before=p.read_bytes(); v=r.audit(p,pin,self.raw)
            self.assertEqual(p.read_bytes(),before); self.assertEqual(v['checkpoint_sha256'],pin); self.assertIs(v['external_security_accepted'],False)
            self.assertEqual(r.genesis(v,'2026-12-03T00:00:00Z')['metrics'],{'research_runs':120,'validated_runs':120})
            self.assertIn('NO-GO',r.render(v)); self.assertNotIn('<script',r.render(v))
    def test_bad_pin(self):
        with tempfile.TemporaryDirectory() as d,self.pins():
            p=Path(d)/'db'; self.journal(p)
            with self.assertRaises(Denied): r.audit(p,r.ZERO,self.raw)
    def test_existing_db(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'db'; p.write_bytes(b'canary')
            with self.assertRaises(FileExistsError): r.Journal(p)
            self.assertEqual(p.read_bytes(),b'canary')
    def test_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'db'; p.write_text('canary'); link=Path(d)/'link'; link.symlink_to(p)
            with self.assertRaises(OSError): r.Journal(link)
            with self.assertRaises(Denied): r.audit(link,r.ZERO,self.raw)
    def test_hardlink(self):
        with tempfile.TemporaryDirectory() as d,self.pins():
            p=Path(d)/'db'; pin=self.journal(p); os.link(p,Path(d)/'link')
            with self.assertRaises(Denied): r.audit(p,pin,self.raw)
    def test_transition(self):
        with tempfile.TemporaryDirectory() as d:
            j=r.Journal(Path(d)/'db')
            try:
                with self.assertRaises(Denied): j.append('completed',{})
                self.assertEqual(j.rows(),[]); j.append('registered',r.freeze())
                with self.assertRaises(Denied): j.append('registered',r.freeze())
                self.assertEqual(len(j.rows()),1)
            finally:j.close()
    def test_sqlite_triggers(self):
        with tempfile.TemporaryDirectory() as d:
            j=r.Journal(Path(d)/'db'); j.append('registered',r.freeze())
            try:
                for sql in ('DELETE FROM evidence','UPDATE evidence SET head="fake"'):
                    with self.assertRaises(sqlite3.DatabaseError),j.db: j.db.execute(sql)
            finally:j.close()
    def test_truncation(self):
        with tempfile.TemporaryDirectory() as d,self.pins():
            p=Path(d)/'db'; pin=self.journal(p)
            with sqlite3.connect(p) as db: db.executescript('DROP TRIGGER no_delete; DELETE FROM evidence WHERE seq=3;')
            with self.assertRaises(Denied): r.audit(p,pin,self.raw)
    def test_forged_summary_with_rehashed_chain(self):
        with tempfile.TemporaryDirectory() as d,self.pins():
            p=Path(d)/'db'; self.journal(p)
            with sqlite3.connect(p) as db:
                b=json.loads(db.execute('SELECT body FROM evidence WHERE seq=3').fetchone()[0]); b['payload']['valid_paths']=121
                pin=digest(b); db.execute('DROP TRIGGER no_update'); db.execute('UPDATE evidence SET body=?,head=? WHERE seq=3',(canonical(b),pin))
            with self.assertRaises(Denied): r.audit(p,pin,self.raw)
    def test_incomplete(self):
        with tempfile.TemporaryDirectory() as d,self.pins():
            p=Path(d)/'db'; j=r.Journal(p); pin=j.append('registered',r.freeze()); j.close()
            with self.assertRaises(Denied): r.audit(p,pin,self.raw)
    def test_env(self):
        with patch.dict(os.environ,{'QUANT_MODE':'live'}),self.assertRaises(Denied): r.freeze()
    def test_output_exists(self):
        with tempfile.TemporaryDirectory() as d,self.assertRaises(FileExistsError): r.run(d)


def candidate_mutation(kind):
    def test(self):
        a=copy.deepcopy(self.trace); row=a[0]; s=row['scores']['0']; key=next(iter(s))
        if kind=='missing':del s[key]
        elif kind=='future':s['23']=0
        elif kind=='bool':s[key]=True
        elif kind=='float':s[key]=1.5
        elif kind=='extra_threshold':row['scores']['999']={}
        elif kind=='freeze':row['freeze']['threshold']=999
        elif kind=='hash':row['freeze']['freeze_sha256']='x'
        elif kind=='missing_fold':a.pop()
        elif kind=='extra_field':row['foo']=0
        elif kind=='huge':s[key]=10**13
        with self.assertRaises(Denied):r.validate_candidates(a)
    return test
for k in ('missing','future','bool','float','extra_threshold','freeze','hash','missing_fold','extra_field','huge'):
    setattr(ResearchAcceptance,'test_candidate_'+k,candidate_mutation(k))

if __name__=='__main__':unittest.main()
