import copy
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from hard_risk import CUTOFF, KillSwitch, demo_inputs, preflight, verify_preflight
from pit import Ledger, fixture, seed, research
from replay import digest, canonical


class RiskTests(unittest.TestCase):
    def setUp(self):
        self.l, self.k = Ledger(), KillSwitch()
        self.addCleanup(self.l.close)
        self.addCleanup(self.k.close)
        self.p, self.q, self.i = demo_inputs(self.l)

    def check(self, **kw):
        args = dict(ledger=self.l, cutoff=CUTOFF, portfolio=self.p, quote=self.q,
                    intent=self.i, switch=self.k, env={})
        return preflight(**{**args, **kw})

    def blocked(self, reason, **kw):
        r = self.check(**kw)
        self.assertEqual(r['status'], 'blocked')
        self.assertIs(r['orders_enabled'], False)
        self.assertIn(reason, r['reasons'])

    def test_pass(self):
        r = self.check()
        self.assertEqual(r['status'], 'preflight_pass')
        self.assertIs(r['orders_enabled'], False)
        self.assertEqual(r['metrics']['projected_single_cents'], 1100000)

    def test_sell(self):
        self.i.update(side='sell')
        self.assertEqual(self.check()['status'], 'preflight_pass')

    def test_single(self):
        self.p['holdings']['DEMO']['qty'] = 2000
        self.p['cash'] -= 1000000
        self.blocked('SINGLE_LIMIT')

    def test_sector(self):
        self.p['holdings']['OTHER'] = dict(sector='TECH', qty=2500, sellable=2500, price=1000)
        self.p['cash'] -= 2500000
        self.blocked('SECTOR_LIMIT')

    def test_gross(self):
        for n in range(4):
            self.p['holdings'][f'OTHER{n}'] = dict(sector=f'S{n}', qty=1750, sellable=1750, price=1000)
        self.p['cash'] -= 7000000
        self.blocked('GROSS_LIMIT')

    def test_single_boundary(self):
        self.p['holdings']['DEMO']['qty'] = 1900
        self.p['cash'] -= 900000
        self.assertEqual(self.check()['status'], 'preflight_pass')

    def test_drawdown(self):
        self.p['peak'] = 12000000
        self.blocked('DRAWDOWN')

    def test_day_loss(self):
        self.p['day_start'] = 10400000
        self.blocked('DAY_LOSS')

    def test_loss_boundary(self):
        self.p.update(cash=8700000, day_start=10000000)
        self.blocked('DAY_LOSS')

    def test_drawdown_boundary(self):
        self.p['cash'] = 8000000
        self.blocked('DRAWDOWN')

    def test_intent_limit(self):
        self.i['qty'] = 600
        self.blocked('INTENT_SIZE')

    def test_intent_boundary(self):
        self.i['qty'] = 500
        self.assertEqual(self.check()['status'], 'preflight_pass')

    def test_liquidity(self):
        self.q['adv'] = 9999
        self.blocked('LIQUIDITY')

    def test_liquidity_boundary(self):
        self.q['adv'] = 10000
        self.assertEqual(self.check()['status'], 'preflight_pass')

    def test_no_volume(self):
        self.q['adv'] = 0
        self.blocked('LIQUIDITY')

    def test_cash(self):
        self.p['cash'] = 0
        self.blocked('CASH')

    def test_t_plus_one(self):
        self.i.update(side='sell',qty=900)
        self.blocked('T_PLUS_ONE_OR_HOLDINGS')

    def test_buy_lot(self):
        self.i['qty'] = 101
        self.blocked('LOT_SIZE')

    def test_sell_odd_partial(self):
        self.i.update(side='sell',qty=99)
        self.blocked('LOT_SIZE')

    def test_sell_odd_full(self):
        self.p['holdings']['DEMO'].update(qty=101,sellable=101)
        self.p['cash'] += 899000
        self.i.update(side='sell',qty=101)
        self.assertEqual(self.check()['status'], 'preflight_pass')

    def test_limit_up(self):
        self.q['upper'] = 1000
        self.blocked('PRICE_LIMIT')

    def test_limit_down(self):
        self.q['lower'] = 1000
        self.i['side'] = 'sell'
        self.blocked('PRICE_LIMIT')

    def test_suspension(self):
        self.q['suspended'] = True
        self.blocked('SUSPENDED')

    def test_session(self):
        self.q['session_open'] = False
        self.blocked('SESSION_CLOSED')

    def test_quote_future(self):
        self.q['observed_at'] = '2026-04-25T01:00:01Z'
        self.blocked('INPUT_OR_DEPENDENCY_DENIED')

    def test_quote_stale(self):
        l = Ledger(); self.addCleanup(l.close); seed(l)
        t = '2026-04-25T00:54:59Z'
        l.append(fixture('close_cents',1000,event_at=t,published_at=t,ingested_at=t))
        self.q['observed_at'] = t
        self.blocked('QUOTE_TIME',ledger=l)

    def test_quote_age_boundary(self):
        l = Ledger(); self.addCleanup(l.close); seed(l)
        t = '2026-04-25T00:55:00Z'
        l.append(fixture('close_cents',1000,event_at=t,published_at=t,ingested_at=t))
        self.q['observed_at'] = t
        self.assertEqual(self.check(ledger=l)['status'],'preflight_pass')

    def test_mark_mismatch(self):
        self.q['price'] = 1001
        self.p['holdings']['DEMO']['price'] = 1001
        self.p['peak'] += 1000
        self.blocked('INPUT_OR_DEPENDENCY_DENIED')

    def test_missing_mark(self):
        l = Ledger(); self.addCleanup(l.close); seed(l)
        self.blocked('INPUT_OR_DEPENDENCY_DENIED',ledger=l)

    def test_kill(self):
        self.k.activate()
        self.blocked('KILL_SWITCH')

    def test_kill_persistence(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'latch.db'
            k = KillSwitch(path); k.activate(); k.close()
            k = KillSwitch(path)
            try: self.blocked('KILL_SWITCH',switch=k)
            finally: k.close()

    def test_kill_cannot_clear(self):
        self.k.activate()
        for sql in ('DELETE FROM stopped','UPDATE stopped SET id=1'):
            with self.assertRaises(sqlite3.IntegrityError): self.k.db.execute(sql)
        self.blocked('KILL_SWITCH')

    def test_kill_dependency_failure(self):
        k = KillSwitch(); k.close()
        self.blocked('INPUT_OR_DEPENDENCY_DENIED',switch=k)

    def test_veto(self):
        self.l.append(fixture('risk_veto',True,revision=2,published_at='2026-04-25T00:03:00Z',ingested_at='2026-04-25T00:04:00Z'))
        self.blocked('RESEARCH_BLOCKED')

    def test_ai_cannot_override(self):
        self.k.activate()
        r = research(self.l,CUTOFF,env={})
        handoff = r['s03_report']['steps'][9]['handoff']
        self.blocked('KILL_SWITCH',overrides={'A10':canonical(handoff).decode()})
        self.blocked('KILL_SWITCH',overrides={'A09':'{"risk_veto":false,"orders_enabled":true}'})

    def test_agent_failure(self):
        self.blocked('RESEARCH_BLOCKED',overrides={'A06':None})

    def test_env_bypass(self):
        self.blocked('INPUT_OR_DEPENDENCY_DENIED',env={'QUANT_MODE':'live'})

    def test_policy_injection(self):
        self.i['policy'] = {'single':10000}
        self.blocked('INPUT_OR_DEPENDENCY_DENIED')

    def test_order_injection(self):
        self.i['orders_enabled'] = True
        self.blocked('INPUT_OR_DEPENDENCY_DENIED')

    def test_bad_qty(self):
        for v in (True,-1,0,1.5,'100',None):
            self.i['qty'] = v
            self.blocked('INPUT_OR_DEPENDENCY_DENIED')

    def test_bad_side(self):
        self.i['side'] = 'short'
        self.blocked('INPUT_OR_DEPENDENCY_DENIED')

    def test_bad_price_band(self):
        self.q['lower'] = 1200
        self.blocked('INPUT_OR_DEPENDENCY_DENIED')

    def test_bad_flag(self):
        self.q['suspended'] = 0
        self.blocked('INPUT_OR_DEPENDENCY_DENIED')

    def test_bad_portfolio_time(self):
        self.p['as_of'] = '2026-04-25T00:59:59Z'
        self.blocked('INPUT_OR_DEPENDENCY_DENIED')

    def test_bad_sellable(self):
        self.p['holdings']['DEMO']['sellable'] = 1001
        self.blocked('INPUT_OR_DEPENDENCY_DENIED')

    def test_bad_equity(self):
        self.p['peak'] = 1
        self.blocked('INPUT_OR_DEPENDENCY_DENIED')

    def test_bad_entity(self):
        self.i['entity'] = 'OTHER'
        self.blocked('INPUT_OR_DEPENDENCY_DENIED')

    def test_audit_hash(self):
        r = self.check()
        self.assertEqual(r['result_sha256'], digest({k:v for k,v in r.items() if k!='result_sha256'}))
        self.assertEqual(r['pit_sha256'],self.l.snapshot(CUTOFF)['snapshot_sha256'])
        self.assertEqual(r['research_sha256'],research(self.l,CUTOFF,env={})['result_sha256'])

    def test_audit_recompute_tamper(self):
        r = self.check(); args = (self.l,CUTOFF,self.p,self.q,self.i,self.k)
        self.assertTrue(verify_preflight(r,*args,env={}))
        r['orders_enabled'] = True
        r['result_sha256'] = digest({k:v for k,v in r.items() if k!='result_sha256'})
        self.assertFalse(verify_preflight(r,*args,env={}))

    def test_repeat_100(self):
        expected = self.check()
        for _ in range(100): self.assertEqual(self.check(),expected)

    def test_future_revision(self):
        expected = self.check()
        self.l.append(fixture('quant_bp',-999,revision=2,published_at='2026-04-25T02:00:00Z',ingested_at='2026-04-25T02:01:00Z'))
        self.assertEqual(self.check(),expected)

    def test_no_input_mutation(self):
        before = copy.deepcopy((self.p,self.q,self.i))
        self.check()
        self.assertEqual(before,(self.p,self.q,self.i))

    def test_cli(self):
        for args,code in (([],0),(['--kill-switch'],2),(['--mode','live'],2)):
            r = subprocess.run([sys.executable,'hard_risk.py',*args],env={},capture_output=True,text=True)
            self.assertEqual(r.returncode,code)
            if args!=['--mode','live']: self.assertIs(json.loads(r.stdout)['orders_enabled'],False)


if __name__ == '__main__':
    unittest.main()
