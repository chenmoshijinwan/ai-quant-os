import itertools
import unittest
from unittest.mock import patch
from gate import Denied
from replay import digest
from alpha import (ARMS, REGIMES, SEEDS, COSTS, BASE, STEPS, BUDGET_BP, PROTOCOL,
                   PROTOCOL_HASH, path, signal, simulate, metrics, paired_ci, experiment)


class AlphaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.report=experiment()

    def test_complete_grid(self):
        keys=[(r['regime'],r['seed'],r['cost_bp'],r['arm']) for r in self.report['runs']]
        self.assertEqual(keys,list(itertools.product(REGIMES,SEEDS,COSTS,ARMS)))

    def test_common_paths(self):
        for r in self.report['runs']:
            self.assertEqual(r['tape_sha256'],digest(path(r['regime'],r['seed'])))

    def test_protocol_hash(self): self.assertEqual(self.report['protocol_sha256'],digest(PROTOCOL))
    def test_report_hash(self): self.assertEqual(self.report['result_sha256'],digest({k:v for k,v in self.report.items() if k!='result_sha256'}))
    def test_no_real_evidence(self):
        self.assertIs(self.report['real_ai_evidence'],False)
        self.assertIs(self.report['orders_enabled'],False)

    def test_summary_complete(self):
        self.assertEqual(len(self.report['summary']),len(ARMS)*len(COSTS))
        self.assertTrue(all(r['paths']==24 for r in self.report['summary']))

    def test_primary_pairing(self):
        values={(r['regime'],r['seed'],r['arm']):r['final_cents'] for r in self.report['runs'] if r['cost_bp']==10}
        groups=[[(values[g,s,'multi_mock']-values[g,s,'rule'])*100/BASE for s in SEEDS] for g in REGIMES]
        self.assertEqual(self.report['primary_contrast'],paired_ci(groups))

    def test_ci_zero(self): self.assertEqual(paired_ci([[0]*6 for _ in REGIMES]),dict(mean_pp=0,lo_pp=0,hi_pp=0,paired_paths=24))
    def test_ci_constant(self): self.assertEqual(paired_ci([[2]*6 for _ in REGIMES])['lo_pp'],2)
    def test_ci_missing(self):
        with self.assertRaises(Denied): paired_ci([[1]])

    def test_sharpe_undefined(self): self.assertIsNone(metrics([100,100,100])['sharpe_per_step'])
    def test_drawdown(self): self.assertEqual(metrics([100,120,90,110])['max_drawdown_pct'],25)
    def test_return(self): self.assertEqual(metrics([100,120])['return_pct'],20)
    def test_signal_no_history(self): self.assertTrue(all(not signal(a,(),11,0) for a in ARMS))
    def test_ablation_bull(self):
        self.assertTrue(signal('multi_mock',(100,),11,1)); self.assertFalse(signal('without_bull',(100,),11,1))
    def test_ablation_bear(self):
        self.assertFalse(signal('multi_mock',(-200,100),11,2)); self.assertTrue(signal('without_bear',(-200,100),11,2))
    def test_ablation_verifier(self):
        self.assertTrue(signal('multi_mock',(100,100,-50),11,3)); self.assertFalse(signal('without_verifier',(100,100,-50),11,3))
    def test_unregistered(self):
        for args in [('unknown',path('trend',11),11,10),('rule',path('trend',11),11,11),('rule',path('trend',11),1,10)]:
            with self.assertRaises(Denied): simulate(*args)
    def test_bad_tape(self):
        for tape in ([0], [True]*STEPS,[9001]*STEPS,[0.1]*STEPS):
            with self.assertRaises(Denied): simulate('rule',tape,11,10)
    def test_unknown_regime(self):
        with self.assertRaises(Denied): path('live',11)
    def test_gate(self):
        with patch.dict('os.environ',{'QUANT_MODE':'live'}):
            with self.assertRaises(Denied): experiment()
    def test_repeat_100(self):
        tape=path('trend',11); expected=simulate('multi_mock',tape,11,10)
        for _ in range(100): self.assertEqual(simulate('multi_mock',tape,11,10),expected)
    def test_loss_latch(self):
        r=simulate('rule',[100,-1800]+[100]*30,11,0)
        self.assertTrue(r['rows'][1]['stopped']); self.assertTrue(all(x['notional']==0 for x in r['rows'][2:]))
    def test_cost_sensitivity(self):
        for arm in ARMS:
            tape=[100]*STEPS
            self.assertGreaterEqual(simulate(arm,tape,11,0)['final_cents'],simulate(arm,tape,11,30)['final_cents'])


def scenario_test(arm,regime,cost):
    def test(self):
        tape=path(regime,11); r=simulate(arm,tape,11,cost); prior=BASE
        for i,row in enumerate(r['rows']):
            self.assertLessEqual(row['notional'],prior*BUDGET_BP//10000)
            self.assertEqual(row['equity'],prior+row['gross']-row['cost'])
            self.assertGreater(row['equity'],0); prior=row['equity']
            if i and r['rows'][i-1]['stopped']: self.assertEqual(row['notional'],0)
        self.assertEqual(r['net_cents'],r['gross_cents']-r['cost_cents'])
        self.assertEqual(r['net_cents'],prior-BASE)
        self.assertFalse(r['orders_enabled'])
        # Future suffix cannot change prior rows, including stop state and costs.
        other=simulate(arm,tape[:16]+tuple(-v for v in tape[16:]),11,cost)
        self.assertEqual(r['rows'][:16],other['rows'][:16])
    return test

for arm,regime,cost in itertools.product(ARMS,REGIMES,COSTS):
    setattr(AlphaTests,f'test_grid_{arm}_{regime}_{cost}',scenario_test(arm,regime,cost))

if __name__=='__main__': unittest.main()
