"""Independent R01 regression and adversarial controls using synthetic fixtures only."""
import copy
import tempfile
import unittest
from pathlib import Path
import data_lake as dl
import portfolio_sim as ps
import rc2_data as r
from gate import Denied
from replay import canonical,digest


def rehash(p):
    p['snapshot']['pin']=digest({k:v for k,v in p['snapshot'].items() if k!='pin'})
    p['sha256']=digest({k:v for k,v in p.items() if k!='sha256'})
    return p


def changed(row,**kw):
    row=copy.deepcopy(row);row.update(kw);row['evidence_sha256']=digest(['synthetic_fixture',row['kind'],row['entity'],row['day'],row['value']]);return row


class R01(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows,cls.states=r.fixture_inputs();cls.s=r.Source(cls.rows,cls.states,r.DEMO_SOURCE_PIN,r.COVERAGE_PIN)
    def candidate(self,rows=None,states=None):
        rows=self.rows if rows is None else rows;states=self.states if states is None else states
        return r.Source(rows,states,r.pin_of(rows,states),r.COVERAGE_PIN)
    def test_A01_late_finance_reconstructs(self):
        late=self.s.at(dl.LATE);early=self.s.at(dl.EARLY)
        self.assertEqual(late.finance('DEMO_A',r.DAYS[1]),early.finance('DEMO_A',r.DAYS[1]));self.assertEqual(late.finance('DEMO_A',r.DAYS[1])['value']['revenue'],100000)
        self.assertEqual(late.finance('DEMO_A',r.DAYS[-1])['value']['revenue'],95000)
    def test_A01_late_news_reconstructs(self):
        h=self.s.at(dl.LATE);self.assertEqual(h.news(r.DAYS[1]),[]);self.assertEqual(len(h.news(r.DAYS[2])),1)
    def test_intraday_news_before_release(self):
        self.assertEqual(self.s.at(r.DAYS[2]+'T01:59:59Z').news(r.DAYS[2]),[])
        self.assertEqual(len(self.s.at(r.DAYS[2]+'T02:00:00Z').news(r.DAYS[2])),1)
    def test_intraday_finance_before_release(self):
        d=r.DAYS[1];self.assertIsNone(self.s.at(d+'T11:59:59Z').finance('DEMO_A',d));self.assertEqual(self.s.at(d+'T12:00:00Z').finance('DEMO_A',d)['value']['revenue'],100000)
    def test_intraday_revision_before_release(self):
        d=r.DAYS[-1];self.assertEqual(self.s.at(d+'T11:59:59Z').finance('DEMO_A',d)['value']['revenue'],100000)
    def test_import_cutoff_finance(self):
        row=next(x for x in self.rows if x['kind']=='finance' and x['revision']==1)
        # Use a separate archive vintage in which market status was already imported.
        states=[dict(x,imported_at='2026-02-01T00:00:00Z') for x in self.states]
        h=self.candidate(states=states).at(dl.LATE,row['imported_at']);self.assertEqual(h.finance('DEMO_A',r.DAYS[-1])['value']['revenue'],100000);self.assertEqual(h.news(r.DAYS[-1]),[])
    def test_import_cutoff_missing_state(self):
        with self.assertRaises(Denied):self.s.at(dl.EARLY,'2026-02-01T00:59:59Z')
    def test_future_get_denied(self):
        with self.assertRaisesRegex(Denied,'FUTURE_DAY'):self.s.at(dl.EARLY).get('bar','DEMO_A',r.DAYS[-1])
    def test_morning_close_unavailable(self):
        d=r.DAYS[0];self.assertIsNone(self.s.at(d+'T01:30:00Z').get('bar','DEMO_A',d))
    def test_known_universe(self):
        h=self.s.at(dl.LATE);self.assertEqual(h.universe(r.DAYS[1]),['DEMO_A','DEMO_B']);self.assertEqual(h.universe(r.DAYS[-1]),['DEMO_A','DEMO_C']);self.assertIsNotNone(h.get('bar','DEMO_B',r.DAYS[1]))
    def test_A02_omission_even_repin(self):
        rows=[x for x in self.rows if x['entity']!='DEMO_B'];states=[x for x in self.states if x['entity']!='DEMO_B']
        with self.assertRaisesRegex(Denied,'STATUS_COVERAGE'):self.candidate(rows,states)
    def test_missing_delist_record(self):
        rows=[x for x in self.rows if not (x['kind']=='master' and x['entity']=='DEMO_B' and x['day']==r.DAYS[3])]
        with self.assertRaisesRegex(Denied,'MASTER_COVERAGE'):self.candidate(rows)
    def test_missing_listing(self):
        rows=[x for x in self.rows if not (x['kind']=='master' and x['entity']=='DEMO_C')]
        with self.assertRaisesRegex(Denied,'MASTER_COVERAGE'):self.candidate(rows)
    def test_wrong_lifecycle(self):
        rows=[changed(x,value={'status':'listed'}) if x['kind']=='master' and x['entity']=='DEMO_B' and x['day']==r.DAYS[3] else x for x in self.rows]
        with self.assertRaisesRegex(Denied,'MASTER_COVERAGE_AT_TIME'):self.candidate(rows)
    def test_missing_calendar_start(self):
        with self.assertRaisesRegex(Denied,'CALENDAR_COVERAGE'):self.candidate([x for x in self.rows if not (x['kind']=='calendar' and x['day']==r.DAYS[0])])
    def test_missing_trading_bar(self):
        with self.assertRaisesRegex(Denied,'BAR_COVERAGE'):self.candidate([x for x in self.rows if not (x['kind']=='bar' and x['entity']=='DEMO_B' and x['day']==r.DAYS[0])])
    def test_false_suspension(self):
        states=copy.deepcopy(self.states);states[0]['status']='suspended'
        with self.assertRaisesRegex(Denied,'STATUS_COVERAGE'):self.candidate(states=states)
    def test_duplicate_state(self):
        with self.assertRaisesRegex(Denied,'STATUS_DUPLICATE'):self.candidate(states=self.states+[self.states[0]])
    def test_future_available_even_repin(self):
        states=copy.deepcopy(self.states);states[0]['available_at']=r.DAYS[0]+'T23:00:00Z'
        with self.assertRaisesRegex(Denied,'STATUS_COVERAGE_AT_TIME'):self.candidate(states=states)
    def test_future_import_even_repin(self):
        states=copy.deepcopy(self.states);states[0]['imported_at']='2026-02-03T00:00:00Z'
        with self.assertRaisesRegex(Denied,'STATUS_COVERAGE_AT_TIME'):self.candidate(states=states)
    def test_A03_forged_state_rehash(self):
        d=r.DAYS[0];a,b=self.s.day_packets(d);a['snapshot']['states'][0].update(available_at=d+'T23:00:00Z',imported_at='2026-02-03T00:00:00Z');rehash(a)
        with self.assertRaisesRegex(Denied,'UNTRUSTED_SNAPSHOT'):self.s.verify_snapshot(a,d+'T01:30:00Z')
    def test_A03_valid_time_but_forged_status_rehash(self):
        d=r.DAYS[0];a,b=self.s.day_packets(d);a['snapshot']['states'][0]['status']='suspended';rehash(a)
        with self.assertRaisesRegex(Denied,'UNTRUSTED_SNAPSHOT'):self.s.verify_snapshot(a,d+'T01:30:00Z')
    def test_wrong_phase(self):
        d=r.DAYS[0];a,b=self.s.day_packets(d)
        with self.assertRaisesRegex(Denied,'UNTRUSTED_SNAPSHOT'):self.s.verify_snapshot(b,d+'T01:30:00Z')
    def test_wrong_source_pin(self):
        with self.assertRaisesRegex(Denied,'SOURCE_PIN'):r.Source(self.rows,self.states,'f'*64,r.COVERAGE_PIN)
    def test_wrong_coverage_pin(self):
        with self.assertRaisesRegex(Denied,'TRUST_PIN'):r.Source(self.rows,self.states,r.DEMO_SOURCE_PIN,'f'*64)
    def test_future_change_no_early_payload_change(self):
        base=self.s.snapshot(dl.EARLY);rows=copy.deepcopy(self.rows)
        index=next(i for i,x in enumerate(rows) if x['kind']=='news')
        for n in range(1,11):
            rows[index]=changed(rows[index],value={'code':n});s=self.candidate(rows);p=s.snapshot(dl.EARLY)
            self.assertEqual(base['snapshot'],p['snapshot']);self.assertNotEqual(base['source_pin'],p['source_pin']);self.assertNotEqual(base['sha256'],p['sha256'])
    def test_defensive_copy(self):
        rows,states=r.fixture_inputs();s=r.Source(rows,states,r.DEMO_SOURCE_PIN,r.COVERAGE_PIN);rows.clear();states.clear();self.assertEqual(s.day_packets(r.DAYS[0]),self.s.day_packets(r.DAYS[0]))
    def test_withdrawal_does_not_erase_original(self):
        rows=copy.deepcopy(self.rows);last=next(x for x in reversed(rows) if x['kind']=='finance')
        rows.append(dl.record('finance','DEMO_A',last['day'],last['event_at'],r.DAYS[-1]+'T20:00:00Z','2026-02-01T00:01:00Z',None,last,True));s=self.candidate(rows);h=s.at(dl.LATE)
        self.assertIsNone(h.finance('DEMO_A',r.DAYS[-1]));self.assertEqual(h.finance('DEMO_A',r.DAYS[1])['value']['revenue'],100000)
    def test_portfolio_binding_and_reopen(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'synthetic.db';p=r.BoundPortfolio(self.s,path)
            try:
                d=r.DAYS[0];a,b=self.s.day_packets(d);e=ps.event(self.s,d,1,[ps.intent('DEMO_A','buy')]);out=p.apply(e,a,b);self.assertEqual(out,p.apply(e,a,b));report=p.audit(out['sha256']);self.assertEqual(report['binding']['source_pin'],r.DEMO_SOURCE_PIN)
            finally:p.close()
            p=r.BoundPortfolio(self.s,path)
            try:self.assertEqual(report,p.audit(out['sha256']))
            finally:p.close()
            rows=copy.deepcopy(self.rows);idx=next(i for i,x in enumerate(rows) if x['kind']=='news');rows[idx]=changed(rows[idx],value={'code':19});other=self.candidate(rows)
            with self.assertRaisesRegex(Denied,'PORTFOLIO_BINDING'):r.BoundPortfolio(other,path)
    def test_portfolio_rejects_forged_packet_and_rolls_back(self):
        p=r.BoundPortfolio(self.s)
        try:
            d=r.DAYS[0];a,b=self.s.day_packets(d);e=ps.event(self.s,d,1,[]);fake=copy.deepcopy(a);fake['snapshot']['states'][0]['status']='suspended';rehash(fake)
            with self.assertRaisesRegex(Denied,'UNTRUSTED_SNAPSHOT'):p.apply(e,fake,b)
            self.assertEqual(p.audit(digest(p.binding))['events'],[]);row=p.apply(e,a,b)
            with self.assertRaisesRegex(Denied,'UNTRUSTED_SNAPSHOT'):p.apply(e,fake,b)
            self.assertEqual(len(p.audit(row['sha256'])['events']),1)
        finally:p.close()
    def test_portfolio_wrong_event_pin(self):
        p=r.BoundPortfolio(self.s)
        try:
            d=r.DAYS[0];a,b=self.s.day_packets(d);e=ps.event(self.s,d,1,[]);e['decision_pin']='f'*64
            with self.assertRaisesRegex(Denied,'PIT_PIN_MISMATCH'):p.apply(e,a,b)
        finally:p.close()
    def test_portfolio_external_checkpoint(self):
        p=r.BoundPortfolio(self.s)
        try:
            with self.assertRaisesRegex(Denied,'CHECKPOINT_REQUIRED'):p.audit(None)
            with self.assertRaisesRegex(Denied,'CHECKPOINT'):p.audit('f'*64)
        finally:p.close()
    def test_portfolio_five_day_parity(self):
        p=r.BoundPortfolio(self.s);legacy=ps.demo()
        try:
            for j,entry in enumerate(legacy['events']):
                e=entry['event'];a,b=self.s.day_packets(e['day']);row=p.apply(e,a,b);self.assertEqual(row['state'],entry['state']);self.assertEqual(row['result'],entry['result'])
            self.assertEqual(p.audit(row['sha256'])['state'],legacy['state'])
        finally:p.close()
    def test_no_real_mode(self):
        rows=copy.deepcopy(self.rows);rows[0]['mode']='real'
        with self.assertRaises(Denied):self.candidate(rows)
    def test_demo_deterministic(self):self.assertEqual(canonical(r.demo()),canonical(r.demo()))

if __name__=='__main__':unittest.main()
