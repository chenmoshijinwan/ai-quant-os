import copy
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from gate import Denied
from replay import digest, canonical
import integration as x


class IntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.payloads={s:x.expected(s) for s in x.SOURCES}
        cls.envelopes={s:x.envelope(s,p) for s,p in cls.payloads.items()}
        cls.view=x.demo()

    def test_demo(self):
        self.assertEqual(len(self.view['reports']),5)
        self.assertTrue(all(r['status']=='accepted' and r['orders_enabled'] is False for r in self.view['reports']))
        self.assertIs(self.view['real_ai_evidence'],False)

    def test_schema_not_evidence(self):
        self.assertEqual(self.view['reports'][0]['validation'],'schema_only')
        self.assertNotIn('reason',self.view['reports'][0]['summary'])

    def test_genesis(self):
        g=x.genesis(self.view,'2026-04-25T01:00:00Z')
        self.assertEqual(g,dict(version=1,source='quantdesk',as_of='2026-04-25T01:00:00Z',mode='demo',metrics=dict(research_runs=5,validated_runs=4)))

    def test_genesis_bad_time(self):
        with self.assertRaises(Denied): x.genesis(self.view,'2026-04-25T09:00:00+08:00')

    def test_html(self):
        h=x.render(self.view)
        self.assertIn('Content-Security-Policy',h); self.assertIn('真实交易关闭',h)
        self.assertNotIn('<script',h); self.assertNotIn('<form',h)

    def test_html_escape(self):
        v=copy.deepcopy(self.view); v['reports'][0]['summary']='<script>alert(1)</script>'
        self.assertIn('&lt;script&gt;',x.render(v)); self.assertNotIn('<script>',x.render(v))

    def test_empty_inbox(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertTrue(all(r['status']=='missing' for r in x.collect(d)['reports']))

    def test_isolation(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); (p/'quantdesk.json').write_bytes(canonical(self.envelopes['quantdesk']))
            (p/'risk.json').write_text('not JSON private-marker')
            before=(p/'quantdesk.json').read_bytes(); v=x.collect(d)
            self.assertEqual([r['status'] for r in v['reports']],['accepted','missing','rejected','missing','missing'])
            self.assertNotIn('private-marker',str(v)); self.assertEqual(before,(p/'quantdesk.json').read_bytes())
            self.assertEqual(x.genesis(v,'2026-04-25T01:00:00Z')['metrics'],dict(research_runs=1,validated_runs=0))

    def test_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); (p/'other').write_text('{}'); (p/'quantdesk.json').symlink_to(p/'other')
            self.assertEqual(x.collect(d)['reports'][0]['status'],'rejected')

    def test_root_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); (p/'dir').mkdir(); (p/'link').symlink_to(p/'dir',target_is_directory=True)
            self.assertTrue(all(r['status']=='rejected' for r in x.collect(p/'link')['reports']))

    def test_hardlink(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); (p/'other').write_text('{}'); os.link(p/'other',p/'quantdesk.json')
            self.assertEqual(x.collect(d)['reports'][0]['status'],'rejected')

    def test_fifo(self):
        with tempfile.TemporaryDirectory() as d:
            os.mkfifo(Path(d)/'quantdesk.json'); self.assertEqual(x.collect(d)['reports'][0]['status'],'rejected')

    def test_oversize(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/'quantdesk.json').write_bytes(b' '* (x.LIMIT+1))
            self.assertEqual(x.collect(d)['reports'][0]['status'],'rejected')

    def test_duplicate_json(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/'quantdesk.json').write_text('{"a":1,"a":2}')
            self.assertEqual(x.collect(d)['reports'][0]['status'],'rejected')

    def test_unknown_source(self):
        with self.assertRaises(Denied): x.read('.', '../config')

    def test_gate(self):
        with patch.dict(os.environ,{'QUANT_MODE':'live'}):
            with self.assertRaises(Denied): x.demo()

    def test_blocked_risk(self):
        r=x.adapt('risk',x.envelope('risk',x.expected('risk',True)))
        self.assertEqual(r['summary']['status'],'blocked'); self.assertIn('KILL_SWITCH',r['summary']['reasons'])

    def test_blocked_evidence(self):
        r=x.adapt('evidence',x.envelope('evidence',x.expected('evidence',True)))
        self.assertEqual(r['summary']['status'],'blocked')

    def test_qd_veto(self):
        p=x.qd_demo(); p['vetoed']=True
        self.assertTrue(x.adapt('quantdesk',x.envelope('quantdesk',p))['summary']['vetoed'])

    def test_qd_untrusted_text_discarded(self):
        p=x.qd_demo(); p['reason']='private-marker'
        self.assertNotIn('private-marker',str(x.adapt('quantdesk',x.envelope('quantdesk',p))))


def envelope_case(source,field,value):
    def test(self):
        p=copy.deepcopy(self.envelopes[source]); p[field]=value
        if field!='sha256': p['sha256']=digest({k:v for k,v in p.items() if k!='sha256'})
        with self.assertRaises((Denied,ValueError,TypeError)): x.adapt(source,p)
    return test

for source in x.SOURCES:
    for name,field,value in [('version','version',2),('bool_version','version',True),('producer','producer_version','unknown'),('source','source','live'),('mode','mode','live'),('hash','sha256','bad'),('extra','orders_enabled',True),('account','account_id','fake')]:
        setattr(IntegrationTests,f'test_{source}_{name}',envelope_case(source,field,value))


def qd_case(field,value):
    def test(self):
        p=x.qd_demo(); p[field]=value
        with self.assertRaises((Denied,ValueError,TypeError)): x.adapt('quantdesk',x.envelope('quantdesk',p))
    return test

for name,field,value in [('symbol','symbol','REAL'),('source','source','multi_agent'),('calls','n_llm_calls',1),('bool_calls','n_llm_calls',False),('time','ts','2026-04-25'),('decision','decision','buy'),('confidence','confidence','bad'),('stance','stance',2),('bool_stance','stance',False),('cap','capped_position',2),('bool_cap','capped_position',False),('veto','vetoed',1),('degraded','degraded',False),('model','model','external'),('context','context_digest','unknown'),('evidence','evidence',[{}]),('opinions','opinions',[{}]),('reason','reason','x'*301),('control','reason','x\n'),('risks','key_risks','bad'),('risk_count','key_risks',['x']*21),('invalidation','invalidation',1),('veto_reasons','veto_reasons',[1]),('extra','orders_enabled',True)]:
    setattr(IntegrationTests,'test_qd_invalid_'+name,qd_case(field,value))


def replay_case(source):
    def test(self):
        p=copy.deepcopy(self.payloads[source]); p['orders_enabled']=True
        with self.assertRaises(Denied): x.adapt(source,x.envelope(source,p))
    return test

for source in x.SOURCES[1:]: setattr(IntegrationTests,'test_recomputed_'+source,replay_case(source))

if __name__=='__main__': unittest.main()
