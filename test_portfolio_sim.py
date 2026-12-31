import copy
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from gate import Denied
from replay import canonical,digest
import portfolio_sim as p
import data_lake as dl


class PortfolioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.l,cls.m=p.fixture(); cls.report=p.demo()
    @classmethod
    def tearDownClass(cls): cls.l.close()
    def setUp(self): self.book=p.Portfolio(self.m)
    def tearDown(self): self.book.close()
    def event(self,i=0,intents=None,window=1): return p.event(self.m,dl.DAYS[i],window,[] if intents is None else intents)
    def fill(self,side='buy',symbol='DEMO_A',qty=100): return p.intent(symbol,side,qty)
    def test_demo_curve(self):
        self.assertEqual(self.report['state']['curve'],[10000000,9998800,9998800,9998200,9920200,9920916])
    def test_demo_attribution(self):
        s=self.report['state']; self.assertEqual(s['nav']-p.BASE,-79084); self.assertEqual(s['realized'],-85784)
        self.assertEqual(s['dividends'],10000); self.assertEqual(self.report['events'][-1]['result']['unrealized'],-3300)
        self.assertEqual(s['fees'],2584); self.assertEqual(s['slippage'],500)
    def test_demo_conservation(self):
        for r in self.report['events']: p.invariant(r['state']); self.assertEqual(r['state']['nav'],p.equity(r['state']))
    def test_demo_chain(self):
        prev='0'*64
        for j,r in enumerate(self.report['events'],1):
            self.assertEqual(r['seq'],j); self.assertEqual(r['previous'],prev)
            self.assertEqual(r['sha256'],digest({k:v for k,v in r.items() if k!='sha256'})); prev=r['sha256']
        self.assertEqual(prev,self.report['head'])
    def test_demo_t1(self): self.assertIn('T_PLUS_ONE_OR_POSITION',self.report['events'][0]['result']['fills'][2]['reasons'])
    def test_demo_suspended(self):
        r=self.report['events'][3]; self.assertEqual(r['state']['holdings']['DEMO_C']['mark'],1200)
        self.assertIn('NOT_TRADABLE',r['result']['fills'][0]['reasons'])
    def test_demo_delist(self):
        r=self.report['events'][3]; self.assertNotIn('DEMO_B',r['state']['holdings']); self.assertEqual(r['result']['actions'][0]['kind'],'delist_writeoff')
        self.assertEqual(r['state']['cash'],self.report['events'][2]['state']['cash'])
    def test_demo_action(self):
        r=self.report['events'][2]; self.assertEqual(r['state']['holdings']['DEMO_A']['qty'],200)
        self.assertEqual(r['state']['holdings']['DEMO_A']['basis'],100600); self.assertEqual(r['result']['actions'][0]['cash'],10000)
    def test_demo_resume(self): self.assertEqual(self.report['events'][4]['result']['fills'][1]['status'],'filled')
    def test_window_continuity(self):
        a,b=self.report['events'][1:3]; self.assertEqual(b['event']['window'],2); self.assertEqual(b['result']['day_start'],a['state']['nav']); self.assertEqual(b['state']['curve'][:3],a['state']['curve'])
    def test_open_no_close(self):
        for d in dl.DAYS:
            a,b=self.m.day(d); v,_=p.view(a,d)
            self.assertTrue(all(v.get('bar',s,d) is None for s in dl.SYMBOLS)); self.assertNotEqual(a['pin'],b['pin'])
    def test_prelisting(self): self.assertIn('NOT_TRADABLE',self.book.apply(self.event(intents=[self.fill(symbol='DEMO_C')]))['result']['fills'][0]['reasons'])
    def test_participation(self):
        r=self.book.apply(self.event(intents=[self.fill(),self.fill()])); self.assertEqual(r['result']['fills'][0]['status'],'filled'); self.assertIn('PARTICIPATION',r['result']['fills'][1]['reasons'])
    def test_notional(self): self.assertIn('NOTIONAL',self.book.apply(self.event(intents=[self.fill(qty=1000)]))['result']['fills'][0]['reasons'])
    def test_lot(self): self.assertIn('LOT',self.book.apply(self.event(intents=[self.fill(qty=99)]))['result']['fills'][0]['reasons'])
    def test_sell_missing(self): self.assertIn('T_PLUS_ONE_OR_POSITION',self.book.apply(self.event(intents=[self.fill('sell')]))['result']['fills'][0]['reasons'])
    def test_t1_next_day(self):
        self.book.apply(self.event(intents=[self.fill()])); r=self.book.apply(self.event(1,[self.fill('sell')]))
        self.assertEqual(r['result']['fills'][0]['status'],'filled'); self.assertEqual(r['state']['holdings'],{})
    def test_skip_day(self):
        with self.assertRaises(Denied): self.book.apply(self.event(1))
    def test_window_skip(self):
        self.book.apply(self.event());
        with self.assertRaises(Denied): self.book.apply(self.event(1,window=3))
    def test_duplicate(self):
        e=self.event(intents=[self.fill()]); r=self.book.apply(e); self.assertEqual(self.book.apply(e),r); self.assertEqual(len(self.book.audit()['events']),1)
    def test_conflicting_retry(self):
        self.book.apply(self.event());
        with self.assertRaises(Denied): self.book.apply(self.event(intents=[self.fill()]))
    def test_rollback(self):
        self.book.db.execute("CREATE TRIGGER bad BEFORE INSERT ON portfolio BEGIN SELECT RAISE(ABORT,'test'); END")
        with self.assertRaises(sqlite3.Error): self.book.apply(self.event())
        self.assertEqual(self.book.audit()['events'],[]); self.book.db.execute('DROP TRIGGER bad'); self.book.apply(self.event())
    def test_update_delete(self):
        self.book.apply(self.event());
        for sql in ['UPDATE portfolio SET body=body','DELETE FROM portfolio']:
            with self.assertRaises(sqlite3.Error): self.book.db.execute(sql)
    def test_recomputed_tamper(self):
        r=self.book.apply(self.event()); r['state']['cash']+=1; r['sha256']=digest({k:v for k,v in r.items() if k!='sha256'})
        self.book.db.execute('DROP TRIGGER portfolio_u'); self.book.db.execute('UPDATE portfolio SET body=?',(canonical(r).decode(),))
        with self.assertRaises(Denied): self.book.audit()
    def test_truncation_pin(self):
        self.book.apply(self.event()); pin=self.book.audit()['head']; self.book.db.execute('DROP TRIGGER portfolio_d'); self.book.db.execute('DELETE FROM portfolio')
        with self.assertRaises(Denied): self.book.audit(pin)
    def test_reopen(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'p.db'; a=p.Portfolio(self.m,path); a.apply(self.event(intents=[self.fill()])); r=a.audit(); a.close(); b=p.Portfolio(self.m,path)
            try: self.assertEqual(b.audit(r['head']),r)
            finally: b.close()
    def test_gate(self):
        with patch.dict('os.environ',{'QUANT_MODE':'live'}):
            with self.assertRaises(Denied): self.book.apply(self.event())
    def test_market_missing_status(self):
        m=p.Market(self.l,[]); a,b=m.day(dl.DAYS[0]);
        with self.assertRaises(Denied): p.view(a,dl.DAYS[0])
    def test_suspension_bar_conflict(self):
        r=json.loads(self.m._states); r[0]['status']='suspended'; m=p.Market(self.l,r); a,b=m.day(dl.DAYS[0]);
        with self.assertRaises(Denied): p.view(b,dl.DAYS[0])
    def test_status_immutable_input(self):
        rows=json.loads(self.m._states); m=p.Market(self.l,rows); a=m.day(dl.DAYS[0]); rows[0]['status']='suspended'; self.assertEqual(m.day(dl.DAYS[0]),a)
    def test_status_import_cutoff(self):
        a=self.m.snapshot(dl.DAYS[0]+'T07:01:00Z','2026-02-01T00:00:59Z'); self.assertEqual(a['states'],[])
    def test_duplicate_status(self):
        r=json.loads(self.m._states)
        with self.assertRaises(Denied): p.Market(self.l,r+[r[0]])
    def test_future_status_visibility(self):
        for d in dl.DAYS:
            a,_=self.m.day(d); self.assertTrue(all(r['day']<=d for r in a['states']))
    def test_future_mutation_100(self):
        rows=json.loads(self.m._states); a=self.m.day(dl.DAYS[0]);
        for n in range(100):
            later=copy.deepcopy(rows); later[-1]['status']='suspended' if n%2 else 'trading'; later[-1]['imported_at']=f'2026-02-01T01:{n//60:02d}:{n%60:02d}Z'
            self.assertEqual(p.Market(self.l,later).day(dl.DAYS[0]),a)
    def test_latch(self):
        s=p.initial(); s['cash']-=400000; s['realized']-=400000; p.latch(s,p.BASE); self.assertTrue(s['stopped']); self.assertIn('DAY_LOSS',s['stop_reasons']); s['cash']+=400000; p.latch(s,p.BASE); self.assertTrue(s['stopped'])
    def test_drawdown(self):
        s=p.initial(); s['peak']=12000000; p.latch(s,p.BASE); self.assertIn('DRAWDOWN',s['stop_reasons'])
    def test_stopped_blocks(self):
        s=p.initial(); s['stopped']=True; s['stop_reasons']=['DAY_LOSS']; q,r=p.transition(s,self.event(intents=[self.fill()]),self.m); self.assertIn('LOSS_LATCH',r['fills'][0]['reasons']); self.assertTrue(q['stopped'])
    def test_single_risk(self):
        s=p.initial(); s['holdings']['DEMO_A']=dict(qty=1950,sellable=1950,basis=1950000,mark=1000); s['cash']-=1950000
        q,r=p.transition(s,self.event(intents=[self.fill()]),self.m); self.assertIn('SINGLE',r['fills'][0]['reasons']); self.assertEqual(q['holdings']['DEMO_A']['qty'],1950)
    def test_sector_risk(self):
        s=p.initial(); s['holdings']={'DEMO_A':dict(qty=1750,sellable=1750,basis=1750000,mark=1000),'DEMO_B':dict(qty=2100,sellable=2100,basis=1680000,mark=800)}; s['cash']-=3430000
        q,r=p.transition(s,self.event(intents=[self.fill()]),self.m); self.assertIn('SECTOR',r['fills'][0]['reasons'])
    def test_risk_reducing_sell(self):
        s=p.initial(); s['holdings']['DEMO_A']=dict(qty=2100,sellable=2100,basis=2100000,mark=1000); s['cash']-=2100000
        q,r=p.transition(s,self.event(intents=[self.fill('sell')]),self.m); self.assertEqual(r['fills'][0]['status'],'filled')
    def test_deterministic_replay(self):
        for r in self.report['events']: self.book.apply(r['event'])
        self.assertEqual(self.book.audit(),self.report)
    def test_order_disabled(self):
        self.assertIs(self.report['orders_enabled'],False); self.assertIs(self.report['real_data_allowed'],False)
    def test_mutated_decision_pin(self):
        e=self.event(); e['decision_pin']='f'*64
        with self.assertRaises(Denied): self.book.apply(e)
    def test_mutated_execution_pin(self):
        e=self.event(); e['execution_pin']='f'*64
        with self.assertRaises(Denied): self.book.apply(e)

    def test_mark_and_drawdown(self):
        r=self.report['events'][-1]['result']; self.assertEqual(r['exposure_cents'],{'DEMO_A':47000}); self.assertEqual(r['gross_cents'],47000); self.assertEqual(r['max_drawdown_bp'],79)
        self.assertEqual(self.report['events'][3]['result']['market_state']['DEMO_C'],'suspended')
    def test_pnl_conservation_every_day(self):
        for r in self.report['events']:
            s=r['state']; out=r['result']; self.assertEqual(out['net'],s['realized']+s['dividends']+out['unrealized'])
    def test_trading_bar_missing(self):
        l=dl.Lake()
        try:
            for r in dl.fixture():
                if (r['kind'],r['entity'],r['day']) in [('bar','DEMO_C',dl.DAYS[3]),('bar','DEMO_A',dl.DAYS[0])]: continue
                l.append(r)
            m=p.Market(l,json.loads(self.m._states)); a,b=m.day(dl.DAYS[0]);
            with self.assertRaises(Denied): p.view(b,dl.DAYS[0])
        finally: l.close()
    def test_late_status(self):
        rows=json.loads(self.m._states); rows[0]['available_at']=dl.DAYS[0]+'T02:00:00Z'; m=p.Market(self.l,rows)
        with self.assertRaises(Denied): p.transition(p.initial(),p.event(m,dl.DAYS[0],1,[]),m)
    def test_sell_after_action(self):
        self.book.apply(self.event(intents=[self.fill()])); self.book.apply(self.event(1)); r=self.book.apply(self.event(2,[self.fill('sell')],2)); self.assertEqual(r['result']['fills'][0]['status'],'filled'); self.assertEqual(r['state']['holdings']['DEMO_A']['qty'],100)
    def test_future_bar_mutation(self):
        l=dl.Lake()
        try:
            for r in dl.fixture():
                if (r['kind'],r['entity'],r['day'])==('bar','DEMO_C',dl.DAYS[3]): continue
                if (r['kind'],r['entity'],r['day'])==('bar','DEMO_A',dl.DAYS[-1]):
                    r['value']['close']=r['value']['high']; r['evidence_sha256']=digest(['synthetic_fixture',r['kind'],r['entity'],r['day'],r['value']])
                l.append(r)
            m=p.Market(l,json.loads(self.m._states)); self.assertEqual(m.day(dl.DAYS[0]),self.m.day(dl.DAYS[0]))
            s=p.initial(); e=self.event(intents=[self.fill()]); self.assertEqual(p.transition(s,e,m),p.transition(s,e,self.m))
        finally: l.close()


def invalid_event(field,value):
    def test(self):
        e=self.event(); e[field]=value
        with self.assertRaises(Denied): self.book.apply(e)
    return test
for name,k,v in [('version','version',True),('mode','mode','live'),('window','window',0),('day','day','2026-01-10'),('extra','orders_enabled',True),('account','account_id','fake'),('pin','decision_pin','bad'),('intents','intents',{}),('qty_bool','intents',[p.intent('DEMO_A','buy',True)]),('qty_zero','intents',[p.intent('DEMO_A','buy',0)]),('symbol','intents',[p.intent('REAL','buy')]),('side','intents',[p.intent('DEMO_A','short')])]:
    setattr(PortfolioTests,'test_invalid_'+name,invalid_event(k,v))


def invalid_status(field,value):
    def test(self):
        r=p.state_row('DEMO_A',dl.DAYS[0],'trading'); r[field]=value
        with self.assertRaises(Denied): p.Market(self.l,[r])
    return test
for name,k,v in [('version','version',True),('mode','mode','live'),('source','source','external'),('entity','entity','REAL'),('day','day','2026-02-30'),('status','status','unknown'),('available','available_at','2026-01-04T00:00:00Z'),('import','imported_at','2026-01-04T00:00:00Z'),('extra','account','fake')]:
    setattr(PortfolioTests,'test_invalid_status_'+name,invalid_status(k,v))

if __name__=='__main__': unittest.main()
