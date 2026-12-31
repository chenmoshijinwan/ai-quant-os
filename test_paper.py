import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from gate import Denied
from replay import canonical, digest
from paper import Paper, TAPE, CONFIG_HASH, costs, demo, equity, initial, request, transition


class PaperTests(unittest.TestCase):
    def setUp(self):
        self.p=Paper(); self.addCleanup(self.p.close); self.n=0

    def event(self, kind, **kw):
        self.n+=1
        return self.p.apply(dict(id=f'e{self.n}',kind=kind,**kw))

    def submit(self, side='buy', qty=200, limit=1100, order_id='o'):
        return self.event('submit',order_id=order_id,side=side,qty=qty,limit=limit)

    def advance(self, n=1):
        for _ in range(n): r=self.event('advance')
        return r

    def match(self, order_id='o'):
        return self.event('match',order_id=order_id)

    def state(self): return self.p.audit()['state']

    def blocked(self,r,reason):
        self.assertEqual(r['result']['status'],'blocked'); self.assertIn(reason,r['result']['reasons'])
        self.assertFalse(r['result']['orders_enabled']); self.assertIsNone(r['result']['fill'])

    def test_initial(self): self.assertEqual(self.state(),initial())
    def test_submit(self): self.assertEqual(self.submit()['state']['orders']['o']['status'],'pending')
    def test_same_tick(self): self.submit(); self.blocked(self.match(),'NO_SAME_TICK_FILL')
    def test_partial(self):
        self.submit(); self.advance(); r=self.match()
        self.assertEqual((r['state']['orders']['o']['status'],r['result']['fill']['qty']),('partial',100))
    def test_fill(self):
        self.submit(); self.advance(); self.match(); self.advance(); r=self.match()
        self.assertEqual((r['state']['orders']['o']['status'],r['state']['orders']['o']['remaining']),('filled',0))
    def test_capacity(self): self.submit(); self.advance(); self.match(); self.blocked(self.match(),'NO_LIQUIDITY')
    def test_cancel_pending(self): self.submit(); self.assertEqual(self.event('cancel',order_id='o')['state']['orders']['o']['status'],'cancelled')
    def test_cancel_partial(self):
        self.submit(); self.advance(); self.match(); r=self.event('cancel',order_id='o')
        self.assertEqual((r['state']['orders']['o']['status'],r['state']['qty']),( 'cancelled',1100))
    def test_cancel_unknown(self): self.blocked(self.event('cancel',order_id='x'),'NOT_OPEN')
    def test_match_unknown(self): self.blocked(self.match(),'NOT_OPEN')
    def test_cancelled_match(self): self.submit(); self.event('cancel',order_id='o'); self.advance(); self.blocked(self.match(),'NOT_OPEN')
    def test_filled_match(self): self.submit(qty=100); self.advance(); self.match(); self.blocked(self.match(),'NOT_OPEN')
    def test_unique_order(self): self.submit(); self.event('cancel',order_id='o'); self.blocked(self.submit(),'ORDER_ID_EXISTS')
    def test_one_open(self): self.submit(); self.blocked(self.submit(order_id='other'),'ONE_OPEN_ORDER')
    def test_expire(self): self.submit(); self.advance(4); self.assertEqual(self.state()['orders']['o']['status'],'expired')
    def test_buy_limit(self): self.submit(limit=1000); self.advance(); self.blocked(self.match(),'LIMIT_OR_BAND')
    def test_sell_limit(self): self.submit(side='sell',limit=1000); self.advance(); self.blocked(self.match(),'LIMIT_OR_BAND')
    def test_exact_limit(self): self.submit(limit=1001,qty=100); self.advance(); self.assertEqual(self.match()['result']['fill']['price'],1001)
    def test_cost_buy(self): self.assertEqual(costs('buy',1000,100),(1001,500,100))
    def test_cost_sell(self): self.assertEqual(costs('sell',1000,100),(999,550,100))
    def test_cost_round(self): self.assertEqual(costs('buy',1005,100),(1006,500,100))
    def test_cash_buy(self): self.submit(); self.advance(); self.match(); self.assertEqual(self.state()['cash'],8899400)
    def test_cash_sell(self): self.submit('sell',100,900); self.advance(); self.match(); self.assertEqual(self.state()['cash'],9099350)
    def test_realized(self): self.submit('sell',100,900); self.advance(); self.match(); self.assertEqual(self.state()['realized'],-650)
    def test_cost_basis(self): self.submit(); self.advance(); self.match(); self.assertEqual(self.state()['basis'],1100600)
    def test_conservation(self):
        self.submit(); self.advance(); self.match(); self.advance(); self.match()
        s=self.state(); self.assertEqual(s['cash']+s['basis']-s['realized'],10000000)
        self.assertEqual(equity(s)-10000000,s['realized']+s['qty']*TAPE[s['tick']][2]-s['basis'])
    def test_t1_locked(self): self.submit(); self.advance(); self.match(); self.assertEqual(self.state()['sellable'],1000)
    def test_t1_release(self): self.submit(); self.advance(); self.match(); self.advance(3); self.assertEqual(self.state()['sellable'],1100)
    def test_sellable_decrease(self): self.submit('sell',100,900); self.advance(); self.match(); self.assertEqual(self.state()['sellable'],900)
    def test_risk_at_submit(self): self.blocked(self.submit(qty=600),'INTENT_SIZE')
    def test_recheck_veto(self): self.submit(); self.advance(3); self.blocked(self.match(),'RESEARCH_BLOCKED')
    def test_recheck_suspended(self): self.advance(4); self.submit(); self.advance(); self.blocked(self.match(),'SUSPENDED')
    def test_recheck_closed(self): self.advance(4); self.submit(); self.advance(2); self.blocked(self.match(),'SESSION_CLOSED')
    def test_lot(self): self.blocked(self.submit(qty=101),'LOT_SIZE')
    def test_stop(self): self.submit(); self.event('stop'); self.assertTrue(self.state()['stopped']); self.assertEqual(self.state()['orders']['o']['status'],'cancelled')
    def test_stop_submit(self): self.event('stop'); self.blocked(self.submit(),'KILL_SWITCH')
    def test_stop_match(self): self.submit(); self.event('stop'); self.advance(); self.blocked(self.match(),'KILL_SWITCH')
    def test_auto_loss_latch(self): self.advance(8); self.assertTrue(self.state()['stopped'])
    def test_recovery_no_reset(self): self.advance(9); self.assertTrue(self.state()['stopped']); self.blocked(self.submit(),'KILL_SWITCH')
    def test_end_tape(self): self.advance(9); self.blocked(self.advance(),'END_OF_TAPE')
    def test_day_baseline(self): self.advance(3); before=equity(self.state()); self.advance(); self.assertEqual(self.state()['day_start'],before)
    def test_duplicate(self):
        e=dict(id='dup',kind='advance'); a=self.p.apply(e); b=self.p.apply(e)
        self.assertEqual(a,b); self.assertEqual(self.p.audit()['count'],1)
    def test_conflict(self):
        self.p.apply(dict(id='dup',kind='advance'))
        with self.assertRaises(Denied): self.p.apply(dict(id='dup',kind='stop'))
        self.assertEqual(self.p.audit()['count'],1)
    def test_duplicate_fill(self):
        self.submit(); self.advance(); e=dict(id='fill',kind='match',order_id='o'); a=self.p.apply(e)
        self.assertEqual(a,self.p.apply(e)); self.assertEqual(self.state()['qty'],1100)
    def test_rejected_idempotent(self):
        e=dict(id='missing',kind='match',order_id='o'); a=self.p.apply(e); self.submit(); self.advance()
        self.assertEqual(a,self.p.apply(e)); self.assertEqual(self.state()['qty'],1000)
    def test_chain(self):
        a=self.submit(); b=self.advance(); self.assertEqual(a['previous_sha256'],CONFIG_HASH)
        self.assertEqual(b['previous_sha256'],a['sha256']); self.assertEqual(b['sha256'],digest({k:v for k,v in b.items() if k!='sha256'}))
    def test_risk_binding(self):
        self.submit(); self.advance(); r=self.match()['result']['risk']
        self.assertIsNotNone(r['pit_sha256']); self.assertIsNotNone(r['research_sha256']); self.assertFalse(r['orders_enabled'])
    def test_reopen(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'paper.db'; a=Paper(path); a.apply(dict(id='s',kind='stop')); before=a.audit(); a.close()
            b=Paper(path)
            try: self.assertEqual(b.audit(),before); self.assertTrue(b.audit()['state']['stopped'])
            finally: b.close()
    def test_two_connections(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'paper.db'; a=Paper(path); b=Paper(path)
            try:
                e=dict(id='a',kind='advance'); self.assertEqual(a.apply(e),b.apply(e)); b.apply(dict(id='b',kind='stop')); self.assertTrue(a.audit()['state']['stopped'])
            finally: a.close(); b.close()
    def test_transaction_rollback(self):
        self.submit(); self.advance(); before=self.p.audit()
        self.p.db.execute("CREATE TRIGGER fail_insert BEFORE INSERT ON paper_events BEGIN SELECT RAISE(ABORT,'test'); END")
        with self.assertRaises(sqlite3.IntegrityError): self.match()
        self.assertEqual(self.p.audit(),before)
    def test_update_rejected(self):
        self.advance()
        with self.assertRaises(sqlite3.IntegrityError): self.p.db.execute("UPDATE paper_events SET body='{}'")
    def test_delete_rejected(self):
        self.advance()
        with self.assertRaises(sqlite3.IntegrityError): self.p.db.execute('DELETE FROM paper_events')
    def test_tamper_recomputed_hash(self):
        r=self.advance(); self.p.db.execute('DROP TRIGGER paper_no_update'); r['state']['cash']+=1
        r['sha256']=digest({k:v for k,v in r.items() if k!='sha256'})
        self.p.db.execute('UPDATE paper_events SET body=?',(canonical(r).decode(),))
        with self.assertRaises(Denied): self.p.audit()
    def test_repeat_100(self):
        a=demo()
        for _ in range(100): self.assertEqual(demo(),a)
    def test_environment(self):
        with patch.dict(os.environ,{'QUANT_MODE':'live'}):
            with self.assertRaises(Denied): self.advance()
        self.assertEqual(self.p.audit()['count'],0)
    def test_cli(self):
        p=subprocess.run([sys.executable,'paper.py'],capture_output=True,check=True)
        self.assertEqual(json.loads(p.stdout),demo())
    def test_cli_live(self):
        p=subprocess.run([sys.executable,'paper.py','--mode','live'],capture_output=True)
        self.assertEqual(p.returncode,2)
    def test_no_order_permission(self):
        self.assertFalse(self.submit()['result']['orders_enabled']); self.advance(); self.assertFalse(self.match()['result']['orders_enabled'])
    def test_size_cost_boundary(self):
        self.submit(qty=500); self.advance(); self.match(); self.advance(); self.match(); self.assertEqual(self.state()['qty'],1200)
    def test_loss_reason(self):
        self.advance(8); self.assertIn('DAY_LOSS',self.state()['stop_reasons'])
    def test_manual_reason(self):
        self.event('stop'); self.assertIn('MANUAL_STOP',self.state()['stop_reasons'])
    def test_cost_adjusted_exposure(self):
        s=initial(); s.update(qty=1900,sellable=1900,basis=1900000,cash=8100000)
        e=dict(id='a',kind='submit',order_id='o',side='buy',qty=100,limit=1100)
        s,r=transition(s,e); self.assertEqual(r['status'],'accepted')
        s,_=transition(s,dict(id='b',kind='advance'))
        after,r=transition(s,dict(id='c',kind='match',order_id='o'))
        self.assertIn('EXPOSURE_AFTER_COST',r['reasons']); self.assertEqual(s,after)
    def test_session_volume_cap(self):
        s=initial(); s['day_used']=1000
        s,_=transition(s,dict(id='a',kind='submit',order_id='o',side='buy',qty=100,limit=1100))
        s,_=transition(s,dict(id='b',kind='advance'))
        after,r=transition(s,dict(id='c',kind='match',order_id='o'))
        self.assertIn('NO_LIQUIDITY',r['reasons']); self.assertEqual(s,after)
    def test_inputs_immutable(self):
        e=dict(id='a',kind='submit',order_id='o',side='buy',qty=100,limit=1100); before=dict(e); self.p.apply(e); self.assertEqual(e,before)


# Distinct invalid-contract cases, each executed as a separate unittest.
BAD = {
    'unknown_kind':dict(id='x',kind='live'), 'extra_field':dict(id='x',kind='advance',price=1),
    'missing_id':dict(kind='advance'), 'bad_id':dict(id='../x',kind='advance'),
    'missing_order':dict(id='x',kind='match'), 'bad_order':dict(id='x',kind='match',order_id=''),
    'reset':dict(id='x',kind='reset'), 'ai_override':dict(id='x',kind='stop',override=True),
}
BASE=dict(id='x',kind='submit',order_id='o',side='buy',qty=100,limit=1100)
for key,field,value in [('bool_qty','qty',True),('zero_qty','qty',0),('float_qty','qty',1.5),('negative_qty','qty',-100),('huge_qty','qty',1000001),('bad_side','side','short'),('zero_limit','limit',0),('bool_limit','limit',True),('huge_limit','limit',100000001),('broker_field','broker','fake'),('policy_field','policy',{}),('enable_orders','orders_enabled',True)]:
    BAD[key]={**BASE,field:value}

def invalid(payload):
    def test(self):
        with self.assertRaises(Denied): self.p.apply(payload)
        self.assertEqual(self.p.audit()['count'],0)
    return test
for name,payload in BAD.items(): setattr(PaperTests,'test_invalid_'+name,invalid(payload))

if __name__=='__main__': unittest.main()
