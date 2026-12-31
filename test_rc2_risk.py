"""R02 regression and independent synthetic adversarial controls."""
import copy,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import rc2_risk as r
import rc2_data as r01
import r02_probes as probes
import portfolio_sim as old
from gate import Denied
from replay import canonical,digest
D=r01.DAYS
I=old.intent

class RiskTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _,_,cls.source=probes.fixture()
        _,_,cls.stress=probes.fixture({('DEMO_A',D[0]):probes.bar(1000),('DEMO_A',D[1]):probes.bar(120)})
    def setUp(self):self.p=r.Portfolio(self.source);self.addCleanup(self.p.close)
    def step(self,d,intents,head=None,halt=False,window=1,p=None,s=None,pin=r.DEFAULT_PIN):
        p=self.p if p is None else p;s=self.source if s is None else s
        return probes.step(p,s,d,intents,p.initial_head if head is None else head,halt,window,pin)
    def stress_book(self,source=None):
        s=self.stress if source is None else source;p=r.Portfolio(s);self.addCleanup(p.close)
        a=self.step(D[0],[I('DEMO_A','buy',400)],p=p,s=s);self.assertEqual(a['result']['fills'][0]['status'],'filled');return p,a
    def test_original_A04(self):self.assertEqual(probes.a04()['r02']['reasons'],['FILL_OUTSIDE_OHLC'])
    def test_original_A05(self):self.assertEqual(probes.a05()['mode'],r.REDUCE_ONLY)
    def test_original_A06(self):self.assertTrue(probes.a06()['immutable'])
    def test_normal(self):
        a=self.step(D[0],[I('DEMO_A','buy')]);self.assertEqual(a['state']['risk_mode'],r.NORMAL);self.assertEqual(a['result']['fills'][0]['price'],1001)
    def test_sell_outside_range(self):
        _,_,s=probes.fixture({('DEMO_A',D[1]):probes.bar(1000,0)})
        p=r.Portfolio(s);self.addCleanup(p.close);a=self.step(D[0],[I('DEMO_A','buy')],p=p,s=s);b=self.step(D[1],[I('DEMO_A','sell')],a['sha256'],p=p,s=s)
        self.assertEqual(b['result']['fills'][0]['reasons'],['FILL_OUTSIDE_OHLC']);self.assertEqual(b['state']['holdings']['DEMO_A']['qty'],100)
    def test_boundary_exact_high(self):
        _,_,s=probes.fixture({('DEMO_A',D[0]):probes.bar(1000,1)})
        p=r.Portfolio(s);self.addCleanup(p.close);a=self.step(D[0],[I('DEMO_A','buy')],p=p,s=s);self.assertEqual(a['result']['fills'][0]['price'],1001)
    def test_boundary_exact_low(self):
        _,_,s=probes.fixture({('DEMO_A',D[1]):probes.bar(1000,1)})
        p=r.Portfolio(s);self.addCleanup(p.close);a=self.step(D[0],[I('DEMO_A','buy')],p=p,s=s);b=self.step(D[1],[I('DEMO_A','sell')],a['sha256'],p=p,s=s);self.assertEqual(b['result']['fills'][0]['price'],999)
    def test_zero_slip_flat_bar(self):
        _,_,s=probes.fixture({('DEMO_A',D[0]):probes.bar(1000,0)})
        policy=dict(r.config()['policy'],slip=0);pin=digest(r.config(policy));p=r.Portfolio(s,policy=policy,config_pin=pin);self.addCleanup(p.close);a=self.step(D[0],[I('DEMO_A','buy')],p=p,s=s,pin=pin);self.assertEqual(a['result']['fills'][0]['price'],1000)
    def test_t1(self):
        a=self.step(D[0],[I('DEMO_A','buy'),I('DEMO_A','sell')]);self.assertIn('T_PLUS_ONE_OR_POSITION',a['result']['fills'][1]['reasons'])
    def test_t1_next_day(self):
        a=self.step(D[0],[I('DEMO_A','buy')]);b=self.step(D[1],[I('DEMO_A','sell')],a['sha256']);self.assertEqual(b['result']['fills'][0]['status'],'filled')
    def test_reduce_only_sell(self):
        p,a=self.stress_book();b=self.step(D[1],[I('DEMO_A','sell',400)],a['sha256'],p=p,s=self.stress);self.assertEqual(b['state']['risk_mode'],r.REDUCE_ONLY);self.assertEqual(b['result']['gross_cents'],0)
    def test_reduce_only_buy_rejected(self):
        p,a=self.stress_book();b=self.step(D[1],[I('DEMO_B','buy')],a['sha256'],p=p,s=self.stress);self.assertEqual(b['result']['fills'][0]['reasons'],['REDUCE_ONLY'])
    def test_reduce_only_position_limit(self):
        p,a=self.stress_book();b=self.step(D[1],[I('DEMO_A','sell',500)],a['sha256'],p=p,s=self.stress);self.assertIn('T_PLUS_ONE_OR_POSITION',b['result']['fills'][0]['reasons'])
    def test_reduce_only_liquidity(self):
        _,_,s=probes.fixture({('DEMO_A',D[0]):probes.bar(1000),('DEMO_A',D[1]):probes.bar(120,5,10000)})
        p,a=self.stress_book(s);b=self.step(D[1],[I('DEMO_A','sell'),I('DEMO_A','sell')],a['sha256'],p=p,s=s);self.assertEqual(b['result']['fills'][0]['status'],'filled');self.assertIn('PARTICIPATION',b['result']['fills'][1]['reasons']);self.assertEqual(b['state']['holdings']['DEMO_A']['qty'],300)
    def test_reduce_only_bad_lot(self):
        p,a=self.stress_book();b=self.step(D[1],[I('DEMO_A','sell',99)],a['sha256'],p=p,s=self.stress);self.assertIn('LOT',b['result']['fills'][0]['reasons'])
    def test_reduce_only_sticky_after_sale(self):
        p,a=self.stress_book();b=self.step(D[1],[I('DEMO_A','sell',400)],a['sha256'],p=p,s=self.stress);c=self.step(D[2],[I('DEMO_C','buy')],b['sha256'],p=p,s=self.stress);self.assertEqual(c['state']['risk_mode'],r.REDUCE_ONLY);self.assertEqual(c['result']['fills'][0]['reasons'],['REDUCE_ONLY'])
    def test_manual_halt_blocks_buy(self):
        a=self.step(D[0],[I('DEMO_A','buy')],halt=True);self.assertEqual(a['state']['risk_mode'],r.HALTED);self.assertIn('HALTED',a['result']['fills'][0]['reasons'])
    def test_manual_halt_blocks_sell(self):
        a=self.step(D[0],[I('DEMO_A','buy')]);b=self.step(D[1],[I('DEMO_A','sell')],a['sha256'],halt=True);self.assertEqual(b['result']['fills'][0]['reasons'],['HALTED']);self.assertEqual(b['state']['holdings']['DEMO_A']['qty'],100)
    def test_halt_persists_and_corporate_action(self):
        a=self.step(D[0],[I('DEMO_A','buy')]);b=self.step(D[1],[],a['sha256'],halt=True);c=self.step(D[2],[I('DEMO_A','sell')],b['sha256']);self.assertEqual(c['state']['risk_mode'],r.HALTED);self.assertEqual(c['state']['holdings']['DEMO_A']['qty'],200);self.assertEqual(c['state']['dividends'],10000)
    def test_reduce_to_halt(self):
        p,a=self.stress_book();b=self.step(D[1],[],a['sha256'],p=p,s=self.stress);c=self.step(D[2],[I('DEMO_A','sell')],b['sha256'],halt=True,p=p,s=self.stress);self.assertEqual(c['state']['risk_mode'],r.HALTED);self.assertIn('HALTED',c['result']['fills'][0]['reasons'])
    def test_suspension(self):
        z=r.demo();f=z['events'][3]['result']['fills'][0];self.assertIn('NOT_TRADABLE',f['reasons']);self.assertEqual(z['events'][3]['state']['holdings']['DEMO_C']['mark'],1200)
    def test_delist_no_cash_credit(self):
        z=r.demo();a=z['events'][3];self.assertNotIn('DEMO_B',a['state']['holdings']);self.assertTrue(any(x['kind']=='delist_writeoff' for x in a['result']['actions']));self.assertEqual(a['state']['cash'],z['events'][2]['state']['cash'])
    def test_nav_and_cash_basis(self):
        z=r.demo();c=z['config'];self.assertEqual(z['state']['nav'],9920916)
        for e in z['events']:
            s=e['state'];r.invariant(s,c);self.assertEqual(s['nav'],r.equity(s));self.assertEqual(s['nav']-r.BASE,s['realized']+s['dividends']+e['result']['unrealized'])
    def test_deterministic(self):self.assertEqual(canonical(r.demo()),canonical(r.demo()))
    def test_policy_readonly(self):
        with self.assertRaises(TypeError):self.p.policy['slip']=0
    def test_binding_defensive(self):
        b=self.p.binding;b['config_pin']='f'*64;self.assertEqual(self.p.binding['config_pin'],r.DEFAULT_PIN)
    def test_custom_policy_requires_pin(self):
        with self.assertRaisesRegex(Denied,'CONFIG_CHANGED'):r.Portfolio(self.source,policy=dict(r.config()['policy'],notional=1))
    def test_custom_policy_defensive(self):
        c=dict(r.config()['policy'],notional=1);pin=digest(r.config(c));p=r.Portfolio(self.source,policy=c,config_pin=pin);self.addCleanup(p.close);c['notional']=500;a=self.step(D[0],[I('DEMO_A','buy')],p=p,pin=pin);self.assertIn('NOTIONAL',a['result']['fills'][0]['reasons'])
    def test_invalid_policy_bool(self):
        with self.assertRaises(Denied):r.config(dict(r.config()['policy'],slip=True))
    def test_invalid_policy_extra(self):
        with self.assertRaises(Denied):r.config(dict(r.config()['policy'],unknown=0))
    def test_invalid_policy_order(self):
        with self.assertRaises(Denied):r.config(dict(r.config()['policy'],single=4000))
    def test_legacy_mutation_no_effect(self):
        with patch.dict(old.POLICY,{'slip':999,'notional':1}):a=self.step(D[0],[I('DEMO_A','buy')]);self.assertEqual(a['result']['fills'][0]['price'],1001)
    def test_tampered_config_fails_before_append(self):
        self.p._config=self.p._config.replace(b'"notional":500',b'"notional":1')
        with self.assertRaisesRegex(Denied,'CONFIG_CHANGED'):self.step(D[0],[])
        self.assertEqual(self.p.db.execute('SELECT count(*) FROM r02_events').fetchone()[0],0)
    def test_wrong_config_event(self):
        with self.assertRaisesRegex(Denied,'CONFIG_PIN'):self.step(D[0],[],pin='f'*64)
    def test_wrong_checkpoint(self):
        with self.assertRaisesRegex(Denied,'CHECKPOINT'):self.step(D[0],[],head='f'*64)
    def test_forged_packet_rehash(self):
        d=D[0];a,b=self.source.day_packets(d);a['snapshot']['states'][0]['status']='suspended';a['snapshot']['pin']=digest({k:v for k,v in a['snapshot'].items() if k!='pin'});a['sha256']=digest({k:v for k,v in a.items() if k!='sha256'});e=r.event(self.source,d,1,[]);e['decision_pin']=a['sha256']
        with self.assertRaisesRegex(Denied,'UNTRUSTED_SNAPSHOT'):self.p.apply(e,a,b,self.p.initial_head)
        self.assertEqual(self.p.audit(self.p.initial_head)['events'],[])
    def test_phase_swapped(self):
        a,b=self.source.day_packets(D[0]);e=r.event(self.source,D[0],1,[])
        with self.assertRaisesRegex(Denied,'UNTRUSTED_SNAPSHOT'):self.p.apply(e,b,a,self.p.initial_head)
    def test_missing_source_rejected(self):
        with self.assertRaisesRegex(Denied,'SOURCE_TYPE'):r.Portfolio(object())
    def test_repeat_idempotent(self):
        a=self.step(D[0],[]);b=self.step(D[0],[],a['sha256']);self.assertEqual(a,b);self.assertEqual(len(self.p.audit(a['sha256'])['events']),1)
    def test_conflicting_repeat(self):
        a=self.step(D[0],[])
        with self.assertRaisesRegex(Denied,'DAY_CONFLICT'):self.step(D[0],[],a['sha256'],halt=True)
    def test_skipped_day(self):
        with self.assertRaisesRegex(Denied,'CHRONOLOGY'):self.step(D[1],[])
    def test_bad_window(self):
        with self.assertRaisesRegex(Denied,'CHRONOLOGY'):self.step(D[0],[],window=2)
    def test_reopen_and_wrong_policy(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'synthetic.sqlite';p=r.Portfolio(self.source,path);a=self.step(D[0],[],p=p);z=p.audit(a['sha256']);p.close();q=r.Portfolio(self.source,path)
            try:self.assertEqual(q.audit(a['sha256']),z)
            finally:q.close()
            c=dict(r.config()['policy'],notional=1)
            with self.assertRaisesRegex(Denied,'PORTFOLIO_BINDING'):r.Portfolio(self.source,path,c,digest(r.config(c)))
    def test_truncated_db_rejects_old_head(self):
        a=self.step(D[0],[]);self.p.db.execute('DROP TRIGGER r02_d');self.p.db.execute('DELETE FROM r02_events')
        with self.assertRaisesRegex(Denied,'CHECKPOINT'):self.p.audit(a['sha256'])
        with self.assertRaisesRegex(Denied,'CHECKPOINT'):self.step(D[0],[],a['sha256'])
    def test_rehash_forged_fill(self):
        a=self.step(D[0],[I('DEMO_A','buy')]);a['result']['fills'][0]['price']=1006;a['sha256']=digest({k:v for k,v in a.items() if k!='sha256'});self.p.db.execute('DROP TRIGGER r02_u');self.p.db.execute('UPDATE r02_events SET body=?',(canonical(a).decode(),))
        with self.assertRaisesRegex(Denied,'JOURNAL_MISMATCH'):self.p.audit(a['sha256'])
    def test_write_failure_rolls_back(self):
        self.p.db.execute("CREATE TRIGGER stop_insert BEFORE INSERT ON r02_events BEGIN SELECT RAISE(ABORT,'test'); END")
        import sqlite3
        with self.assertRaises(sqlite3.IntegrityError):self.step(D[0],[])
        self.assertEqual(self.p.audit(self.p.initial_head)['events'],[])
    def test_real_mode_denied(self):
        a,b=self.source.day_packets(D[0]);e=r.event(self.source,D[0],1,[]);e['mode']='real'
        with self.assertRaises(Denied):self.p.apply(e,a,b,self.p.initial_head)
    def test_buy_exposure(self):
        c=dict(r.config()['policy'],single=50);pin=digest(r.config(c));p=r.Portfolio(self.source,policy=c,config_pin=pin);self.addCleanup(p.close);a=self.step(D[0],[I('DEMO_A','buy')],p=p,pin=pin);self.assertIn('SINGLE',a['result']['fills'][0]['reasons'])
    def test_market_exposure_latch(self):
        c=dict(r.config()['policy'],single=150);pin=digest(r.config(c));_,_,s=probes.fixture({('DEMO_A',D[1]):probes.bar(2000)});p=r.Portfolio(s,policy=c,config_pin=pin);self.addCleanup(p.close);a=self.step(D[0],[I('DEMO_A','buy')],p=p,s=s,pin=pin);self.assertEqual(a['result']['fills'][0]['status'],'filled');b=self.step(D[1],[I('DEMO_B','buy'),I('DEMO_A','sell')],a['sha256'],p=p,s=s,pin=pin);self.assertEqual(b['state']['risk_mode'],r.REDUCE_ONLY);self.assertIn('SINGLE',b['state']['stop_reasons']);self.assertEqual(b['result']['fills'][1]['status'],'filled')

if __name__=='__main__':unittest.main()
