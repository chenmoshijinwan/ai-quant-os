import copy
import json
import unittest
from unittest.mock import patch
from gate import Denied
from replay import digest,canonical
import experiment_engine as x
import data_lake as dl
import portfolio_sim as ps
import model_gateway as mg
from trusted_tools import requires_linux_isolation


class ExperimentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lake,cls.market=x.scenario(1)
        cls.paths={a:x.run_path(cls.market,1,a) for a in x.ARMS}
    @classmethod
    def tearDownClass(cls): cls.lake.close()
    def test_protocol(self): self.assertEqual(x.PIN,digest(x.PROTOCOL))
    def test_gate(self):
        with patch.dict('os.environ',{'QUANT_MODE':'live'}):
            with self.assertRaises(Denied): x.scenario(0)
    def test_purge_overlap(self): self.assertEqual(x.purge(range(8),[3],6,0),(0,1,5,6,7))
    def test_purge_embargo(self): self.assertEqual(x.purge(range(8),[3],5,5),(0,1,5,6,7))
    def test_purge_invalid(self):
        for a,b,h,g in [([1,1],[2],5,5),([1],[],5,5),([True],[2],5,5),([24],[2],5,5),([1],[2],0,5),([1],[2],5,-1)]:
            with self.assertRaises(Denied): x.purge(a,b,h,g)
    def test_holdout_disjoint(self):
        tr,va,te=x.split(x.FOLDS[-1]); self.assertTrue(all(max(x.split(s)[2])<min(te) for s in x.FOLDS[:-1])); self.assertFalse(set(tr+va)&set(te))
    def test_bad_fold(self):
        with self.assertRaises(Denied): x.split((0,1,2,3))
    def test_freeze_future(self):
        scores={c:{i:c+i for i in range(x.N)} for c in x.THRESHOLDS}; a=x.choose(scores,x.FOLDS[-1]); b=copy.deepcopy(scores)
        for c in b:
            for i in x.split(x.FOLDS[-1])[2]: b[c][i]=-10000*c
        self.assertEqual(a,x.choose(b,x.FOLDS[-1])); self.assertEqual(a['freeze_sha256'],digest({k:v for k,v in a.items() if k!='freeze_sha256'}))
    def test_train_then_validation(self):
        tr,va,te=x.split(x.FOLDS[0]); scores={c:{i:0 for i in tr+va} for c in x.THRESHOLDS}
        for i in tr: scores[0][i]=5; scores[800][i]=4; scores[1100][i]=-1
        for i in va: scores[0][i]=-1; scores[800][i]=-2; scores[1100][i]=100
        r=x.choose(scores,x.FOLDS[0]); self.assertEqual(r['threshold'],0); self.assertTrue(r['overfit_warning'])
    def test_holm(self):
        p={a:.001*(i+1) for i,a in enumerate(x.FAMILY)}; q=x.holm(p)
        self.assertAlmostEqual(q[x.FAMILY[0]],.009); self.assertTrue(all(q[a]>=p[a] for a in p)); self.assertEqual(sorted(q.values()),[q[a] for a in x.FAMILY])
    def test_holm_invalid(self):
        for v in ({},dict.fromkeys(x.FAMILY,float('nan')),dict.fromkeys(x.FAMILY,True)):
            with self.assertRaises(Denied): x.holm(v)
    def test_cash(self): self.assertEqual(self.paths['cash']['curve'],[ps.BASE]*6)
    def test_repeat_single(self): self.assertEqual(self.paths['single']['curve'],self.paths['single_repeat']['curve'])
    def test_equal_call_slots(self):
        a,b=self.paths['single_repeat'],self.paths['multi']
        for ca,cb in zip(a['commitments'],b['commitments']):
            for ra,rb in zip(ca['decisions'],cb['decisions']):
                self.assertEqual(ra['logical_calls'],rb['logical_calls']); self.assertEqual(ra['context'],rb['context'])
    def test_ablation_same_reports(self):
        for arm in x.ARMS:
            if not arm.startswith('without_'): continue
            for a,b in zip(self.paths[arm]['commitments'],self.paths['multi']['commitments']):
                for ra,rb in zip(a['decisions'],b['decisions']): self.assertEqual(ra['reports'],rb['reports']); self.assertEqual(ra['reserved_bytes'],rb['reserved_bytes'])
    def test_future_mutation(self):
        l,m=x.scenario(1,mutation=1000)
        try:
            r=x.run_path(m,1,'rule'); a=self.paths['rule']; self.assertEqual(r['commitments'],a['commitments']); self.assertEqual(r['curve'][:-1],a['curve'][:-1]); self.assertNotEqual(r['curve'][-1],a['curve'][-1])
        finally: l.close()
    def test_determinism(self): self.assertEqual(self.paths['random'],x.run_path(self.market,1,'random'))
    def test_snapshot_copy(self):
        a=self.market.snapshot(dl.DAYS[0]+'T01:30:00Z'); pin=a['pin']; a['pin']='bad'; self.assertEqual(self.market.snapshot(dl.DAYS[0]+'T01:30:00Z')['pin'],pin)
    @requires_linux_isolation
    def test_isolated_mock(self):
        d=dl.DAYS[2]; e='DEMO_A'; a=x.research(self.market,d,e,'multi',1); b=x.research(self.market,d,e,'multi',1,isolated=True)
        self.assertEqual(a['reports'],b['reports']); self.assertEqual(a['stance'],b['stance']); self.assertEqual(b['completed_calls'],3)
    def test_failure(self):
        with patch.object(mg,'launch',side_effect=Denied('SYNTHETIC_FAILURE')):
            r=x.research(self.market,dl.DAYS[2],'DEMO_A','multi',1,isolated=True)
        self.assertEqual(r['stance'],'abstain'); self.assertEqual(r['failure'],'SYNTHETIC_FAILURE'); self.assertEqual(r['completed_calls'],0); self.assertGreater(r['reserved_bytes'],0)
    def test_invalid_scenario(self):
        for i in (-1,24,True):
            with self.assertRaises(Denied): x.scenario(i)
    def test_protocol_tamper(self):
        with patch.dict(x.PROTOCOL,paths=99):
            with self.assertRaises(Denied): x.run_path(self.market,1,'cash')


def arm_case(arm):
    def test(self):
        r=self.paths[arm]; self.assertTrue(r['valid']); self.assertIs(r['orders_enabled'],False)
        self.assertEqual(r['sha256'],digest({k:v for k,v in r.items() if k!='sha256'})); self.assertEqual(len(r['curve']),6)
        self.assertEqual(r['net_cents'],r['curve'][-1]-ps.BASE)
        previous='0'*64
        for j,(c,e) in enumerate(zip(r['commitments'],r['ledger']['events'])):
            self.assertEqual(c['previous_head'],previous); previous=e['sha256']; self.assertEqual(c['decision_pin'],e['event']['decision_pin']); self.assertEqual(c['intents'],e['event']['intents']); self.assertEqual(c['sha256'],digest({k:v for k,v in c.items() if k!='sha256'})); self.assertEqual(e['state']['nav'],r['curve'][j+1]); self.assertEqual(e['event']['window'],1 if j<2 else 2); ps.invariant(e['state'])
            for d in c['decisions']:
                self.assertLessEqual(d['reserved_bytes'],mg.ARM_LIMIT); self.assertIsNone(d['actual_tokens']); self.assertIs(d['orders_enabled'],False)
    return test
for arm in x.ARMS: setattr(ExperimentTests,'test_arm_'+arm,arm_case(arm))


def scenario_case(i):
    def test(self):
        l,m=x.scenario(i)
        try:
            for d in dl.DAYS:
                a,b=m.day(d); av,ast=ps.view(a,d); bv,bst=ps.view(b,d); self.assertEqual(ast,bst)
                for e in ast: self.assertIsNone(av.get('bar',e,d))
            r=x.run_path(m,i,'rule'); self.assertTrue(r['valid']); self.assertEqual(r['curve'][0],ps.BASE)
        finally: l.close()
    return test
for i in range(x.N): setattr(ExperimentTests,f'test_scenario_{i:02d}',scenario_case(i))

if __name__=='__main__': unittest.main()
