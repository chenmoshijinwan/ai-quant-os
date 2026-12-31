import itertools
import unittest
from dataclasses import FrozenInstanceError
from unittest.mock import patch
from gate import Denied
from replay import digest
from walk_forward import (N,H,GAP,COST,CANDIDATES,THRESHOLDS,FOLDS,HOLDOUT,BENCHMARKS,
    REGIMES,SEEDS,BASE,BUDGET_BP,PROTOCOL,PROTOCOL_HASH,Frozen,tape,validate,purge,
    split,freeze,run_fold,evaluate,sign_p,holm,experiment)


class WalkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.report=experiment()

    def test_grid(self):
        self.assertEqual([(r['regime'],r['seed']) for r in self.report['runs']],list(itertools.product(REGIMES,SEEDS)))
    def test_protocol(self): self.assertEqual(self.report['protocol_sha256'],digest(PROTOCOL))
    def test_digest(self): self.assertEqual(self.report['result_sha256'],digest({k:v for k,v in self.report.items() if k!='result_sha256'}))
    def test_real_evidence(self): self.assertIs(self.report['real_ai_evidence'],False)
    def test_order_disabled(self): self.assertIs(self.report['orders_enabled'],False)
    def test_purge_overlap(self): self.assertEqual(purge(range(5,16),[10],3,0),(5,6,7,13,14,15))
    def test_embargo(self): self.assertEqual(purge(range(5,16),[10],3,2),(5,15))
    def test_purge_duplicate(self):
        with self.assertRaises(Denied): purge([1,1],[10])
    def test_purge_empty(self):
        with self.assertRaises(Denied): purge([1],[])
    def test_purge_bad_horizon(self):
        with self.assertRaises(Denied): purge([1],[10],0)
    def test_purge_bad_embargo(self):
        with self.assertRaises(Denied): purge([1],[10],3,-1)
    def test_purge_bad_index(self):
        with self.assertRaises(Denied): purge([179],[10])
    def test_split_invalid(self):
        with self.assertRaises(Denied): split((8,10,12,14))
    def test_holdout_disjoint(self):
        self.assertTrue(all(max(split(s)[2])<min(split(HOLDOUT)[2]) for s in FOLDS))
    def test_frozen_dataclass(self):
        with self.assertRaises(FrozenInstanceError): Frozen(2,0).threshold=50
    def test_sign_all_wins(self): self.assertEqual(sign_p([1]*4),0.125)
    def test_sign_balanced(self): self.assertEqual(sign_p([1,-1,1,-1]),1.0)
    def test_sign_ties(self): self.assertEqual(sign_p([0]*4),1.0)
    def test_sign_ignores_ties(self): self.assertEqual(sign_p([1,0,-1]),1.0)
    def test_holm(self): self.assertEqual(holm(dict(lag1=.01,lag4=.04,cash=.03)),dict(lag1=.03,cash=.06,lag4=.06))
    def test_holm_monotone(self): self.assertEqual(holm(dict(lag1=.04,lag4=.041,cash=.042)),dict(lag1=.12,lag4=.12,cash=.12))
    def test_holm_missing(self):
        with self.assertRaises(Denied): holm({'lag1':.01})
    def test_holm_nan(self):
        with self.assertRaises(Denied): holm(dict(lag1=float('nan'),lag4=.01,cash=.1))
    def test_holm_bool(self):
        with self.assertRaises(Denied): holm(dict(lag1=True,lag4=.01,cash=.1))
    def test_unregistered_tape(self):
        with self.assertRaises(Denied): tape('live',11)
    def test_bad_seed(self):
        with self.assertRaises(Denied): tape('trend',True)
    def test_bad_data(self):
        for data in ([0], [True]*N, [9001]*N, [0.1]*N):
            with self.assertRaises(Denied): validate(data)
    def test_gate(self):
        with patch.dict('os.environ',{'QUANT_MODE':'live'}):
            with self.assertRaises(Denied): experiment()
    def test_repeated_freeze(self):
        data=tape('trend',11); expected=freeze(data,FOLDS[0])
        for _ in range(100): self.assertEqual(freeze(data,FOLDS[0]),expected)
    def test_cash(self): self.assertEqual(evaluate(tape('trend',11),range(80,100),None)['net_cents'],0)
    def test_latch(self):
        data=(200,)*80+(-1800,)+(200,)*99
        r=evaluate(data,range(80,100),Frozen(2,0))
        self.assertTrue(r['rows'][0][-1]); self.assertTrue(all(x[1]==0 for x in r['rows'][1:]))
    def test_holdout_stats(self):
        contrasts={b:[r['holdout']['results']['adaptive']['net_cents']-r['holdout']['results'][b]['net_cents'] for r in self.report['runs']] for b in BENCHMARKS}
        raw={b:sign_p(v) for b,v in contrasts.items()}; adj=holm(raw)
        self.assertEqual({b:v['p_holm'] for b,v in self.report['holdout_contrasts'].items()},adj)
    def test_stability_complete(self):
        self.assertEqual(set(self.report['stability']),set(REGIMES))
        self.assertTrue(all(set(v)==set(('adaptive',)+BENCHMARKS) for v in self.report['stability'].values()))


def case(regime,seed,spec):
    def test(self):
        data=tape(regime,seed); r=run_fold(data,spec); f=r['freeze']; tr,va,te=split(spec)
        self.assertLess(max(tr)+H-1,min(va)-GAP)
        self.assertLess(max(va)+H-1,min(te)-GAP)
        self.assertEqual(f['freeze_sha256'],digest({k:v for k,v in f.items() if k!='freeze_sha256'}))
        self.assertEqual(len(f['candidates']),len(CANDIDATES))
        self.assertIn(f['chosen']['lookback'],CANDIDATES); self.assertIn(f['chosen']['threshold'],THRESHOLDS)
        self.assertEqual(f['chosen'],max(f['candidates'],key=lambda x:(x['val_net'],-x['params']['lookback']))['params'])
        mutated=data[:te[0]-GAP]+tuple(-v for v in data[te[0]-GAP:])
        self.assertEqual(f,run_fold(mutated,spec)['freeze'])
        # Mutate only future after the first half of the test; past results invariant.
        mid=te[len(te)//2]; mutated=data[:mid]+tuple(-v for v in data[mid:])
        changed=run_fold(mutated,spec)
        for arm,out in r['results'].items():
            self.assertEqual(out['rows'][:10],changed['results'][arm]['rows'][:10])
            previous=BASE; stopped=False
            for t,notional,pnl,fee,nav,latched in out['rows']:
                self.assertLessEqual(notional,previous*BUDGET_BP//10000)
                self.assertEqual(nav,previous+pnl-fee)
                if stopped: self.assertEqual(notional,0); self.assertTrue(latched)
                previous=nav; stopped=latched
            self.assertEqual(out['net_cents'],out['gross_cents']-out['cost_cents'])
        self.assertIs(r['orders_enabled'],False)
    return test

for regime,seed,spec in itertools.product(REGIMES,SEEDS,FOLDS+(HOLDOUT,)):
    setattr(WalkTests,f'test_grid_{regime}_{seed}_{spec[2]}',case(regime,seed,spec))

if __name__=='__main__': unittest.main()
