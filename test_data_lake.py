import copy
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from gate import Denied
from replay import digest, canonical
from pit import timestamp
import data_lake as x


def view(l,a=x.LATE,b=x.IMPORT):
    s=l.snapshot(a,b); return x.View(s,s['snapshot_sha256'])


def load(rows):
    l=x.Lake()
    try:
        for r in rows: l.append(r)
        return l
    except BaseException:
        l.close(); raise


def replace(r,**values):
    v=copy.deepcopy(r); v.update(values)
    v['evidence_sha256']=digest(['synthetic_fixture',v['kind'],v['entity'],v['day'],v['value']]); return v


def rev(r,value,available='2026-01-10T10:00:00Z',imported='2026-02-03T00:00:00Z',withdrawn=False):
    return x.record(r['kind'],r['entity'],r['day'],r['event_at'],available,imported,value,r,withdrawn)


class LakeTests(unittest.TestCase):
    def setUp(self): self.rows=x.fixture(); self.l=load(self.rows)
    def tearDown(self): self.l.close()
    def item(self,k,e,d): return next(r for r in self.rows if x.key(r)==(k,e,d))
    def test_demo(self):
        d=x.demo(); self.assertEqual(d['early_universe'],['DEMO_A','DEMO_B']); self.assertEqual(d['late_universe'],['DEMO_A','DEMO_C']); self.assertFalse(d['orders_enabled']); self.assertFalse(d['real_data_allowed'])
    def test_deterministic(self): self.assertEqual(x.demo(),x.demo())
    def test_universe_prelist(self): self.assertNotIn('DEMO_C',view(self.l,x.EARLY).universe(x.DAYS[1]))
    def test_universe_delist(self): self.assertNotIn('DEMO_B',view(self.l).universe(x.DAYS[3]))
    def test_retained_delisted_history(self): self.assertEqual(view(self.l).get('bar','DEMO_B',x.DAYS[2])['value']['close'],800)
    def test_finance_original(self): self.assertEqual(view(self.l,x.EARLY).finance('DEMO_A',x.DAYS[1])['value']['revenue'],100000)
    def test_finance_revision(self): self.assertEqual(view(self.l).finance('DEMO_A',x.DAYS[-1])['value']['revenue'],95000)
    def test_finance_before_publication(self): self.assertIsNone(view(self.l,'2026-01-06T11:59:59Z').finance('DEMO_A',x.DAYS[1]))
    def test_finance_at_publication(self): self.assertEqual(view(self.l,'2026-01-06T12:00:00Z').finance('DEMO_A',x.DAYS[1])['revision'],1)
    def test_news_before_availability(self): self.assertEqual(view(self.l,x.EARLY).news(x.DAYS[1]),[])
    def test_news_after_availability(self): self.assertEqual(view(self.l).news(x.DAYS[-1])[0]['value']['code'],17)
    def test_news_eligible(self): self.assertEqual(view(self.l).news_eligible('DEMO_A',x.DAYS[1]),timestamp('2026-01-07T02:00:00Z'))
    def test_news_missing(self):
        with self.assertRaises(Denied): view(self.l,x.EARLY).news_eligible('DEMO_A',x.DAYS[1])
    def test_news_after_close(self):
        rows=[replace(r,available_at='2026-01-07T07:00:00Z') if r['kind']=='news' else r for r in self.rows]; l=load(rows)
        try: self.assertEqual(view(l).news_eligible('DEMO_A',x.DAYS[1]),timestamp('2026-01-08T01:30:00Z'))
        finally: l.close()
    def test_import_cutoff(self): self.assertEqual(self.l.snapshot(x.LATE,'2026-01-31T23:59:59Z')['records'],[])
    def test_import_cutoff_revision(self):
        original=self.item('finance','DEMO_A','2025-12-31'); v=view(self.l,x.LATE,original['imported_at']); self.assertEqual(v.finance('DEMO_A',x.DAYS[-1])['revision'],1)
    def test_adjustment(self): self.assertEqual(view(self.l).adjusted('DEMO_A',x.DAYS[0],x.DAYS[-1])['adjusted_cents'],[450,1])
    def test_adjustment_no_future_factor(self): self.assertEqual(view(self.l,x.EARLY).adjusted('DEMO_A',x.DAYS[0],x.DAYS[1])['adjusted_cents'],[1000,1])
    def test_adjustment_post_action(self): self.assertEqual(view(self.l).adjusted('DEMO_A',x.DAYS[2],x.DAYS[-1])['adjusted_cents'],[450,1])
    def test_adjustment_future_basis(self):
        with self.assertRaises(Denied): view(self.l,x.EARLY).adjusted('DEMO_A',x.DAYS[0],x.DAYS[-1])
    def test_quality(self): self.assertEqual(view(self.l).quality(x.DAYS[-1])['status'],'pass')
    def test_missing_bar(self):
        l=load([r for r in self.rows if x.key(r)!=('bar','DEMO_A',x.DAYS[1])]); v=view(l)
        try:
            self.assertEqual(v.quality(x.DAYS[-1])['status'],'blocked')
            with self.assertRaises(Denied): v.adjusted('DEMO_A',x.DAYS[0],x.DAYS[-1])
        finally: l.close()
    def test_calendar_gap(self):
        l=load([r for r in self.rows if x.key(r)!=('calendar','DEMO_CAL',x.DAYS[3])]); v=view(l)
        try:
            self.assertIn(['calendar','DEMO_CAL',x.DAYS[3],'MISSING_CALENDAR'],v.quality(x.DAYS[-1])['issues'])
            with self.assertRaises(Denied): v.news_eligible('DEMO_A',x.DAYS[1])
        finally: l.close()
    def test_closed_session_bar(self):
        l=load([replace(r,value=dict(open=False,start=None,end=None)) if x.key(r)==('calendar','DEMO_CAL',x.DAYS[1]) else r for r in self.rows]);
        try: self.assertIn(['bar','DEMO_A',x.DAYS[1],'NO_OPEN_SESSION'],view(l).quality(x.DAYS[-1])['issues'])
        finally: l.close()
    def test_delist_invalid(self):
        l=load([r for r in self.rows if x.key(r)!=('master','DEMO_B',x.DAYS[0])]);
        try:
            with self.assertRaises(Denied): view(l).universe(x.DAYS[-1])
        finally: l.close()
    def test_close_timestamp(self):
        l=load([replace(r,event_at=r['day']+'T06:59:00Z') if x.key(r)==('bar','DEMO_A',x.DAYS[1]) else r for r in self.rows]);
        try: self.assertIn(['bar','DEMO_A',x.DAYS[1],'BAR_CLOSE_TIME'],view(l).quality(x.DAYS[-1])['issues'])
        finally: l.close()
    def test_action_invalid_base(self):
        l=load([replace(r,value=dict(new=2,old=1,cash=1000)) if r['kind']=='action' else r for r in self.rows]);
        try: self.assertIn(['action','DEMO_A',x.DAYS[2],'ACTION_BASE_MISSING_OR_INVALID'],view(l).quality(x.DAYS[-1])['issues'])
        finally: l.close()
    def test_seal_and_revision(self):
        s=self.l.seal(x.LATE,x.IMPORT); pin=s['snapshot_sha256']; r=self.rows[-1]; self.l.append(rev(r,None,withdrawn=True)); self.assertEqual(self.l.load(pin),s); self.assertEqual(self.l.snapshot(x.LATE,x.IMPORT),s)
        newer=view(self.l,'2026-01-11T00:00:00Z','2026-02-04T00:00:00Z'); self.assertEqual(newer.news('2026-01-09'),[])
    def test_mutable_input(self):
        s=self.l.snapshot(x.LATE,x.IMPORT); v=x.View(s,s['snapshot_sha256']); s['records'].clear(); row=v.get('bar','DEMO_A',x.DAYS[0]); row['value']['close']=7; self.assertEqual(v.get('bar','DEMO_A',x.DAYS[0])['value']['close'],1000)
    def test_snapshot_tamper(self):
        s=self.l.seal(x.LATE,x.IMPORT); pin=s['snapshot_sha256']; s['records'].pop(); s['snapshot_sha256']=digest({k:v for k,v in s.items() if k!='snapshot_sha256'});
        with self.assertRaises(Denied): x.View(s,pin)
    def test_snapshot_update_trigger(self):
        self.l.seal(x.LATE,x.IMPORT)
        with self.assertRaises(sqlite3.IntegrityError): self.l.db.execute("UPDATE snapshots SET body='{}'")
    def test_event_delete_trigger(self):
        with self.assertRaises(sqlite3.IntegrityError): self.l.db.execute('DELETE FROM events')
    def test_journal_tamper(self):
        self.l.db.execute('DROP TRIGGER events_u'); self.l.db.execute("UPDATE events SET hash='bad' WHERE seq=1")
        with self.assertRaises(Denied): self.l.snapshot(x.LATE,x.IMPORT)
    def test_reopen(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'lake.sqlite'; l=x.Lake(p); l.append(self.rows[0]); s=l.seal(x.LATE,x.IMPORT); l.close(); l=x.Lake(p)
            try: self.assertEqual(l.load(s['snapshot_sha256']),s); self.assertEqual(l.snapshot(x.LATE,x.IMPORT),s)
            finally: l.close()
    def test_import_watermark(self):
        with self.assertRaises(Denied): self.l.append(rev(self.rows[-1],dict(code=99),imported=self.rows[-1]['imported_at']))
    def test_revision_link(self):
        r=rev(self.rows[-1],dict(code=99)); r['supersedes']='0'*64
        with self.assertRaises(Denied): self.l.append(r)
    def test_revision_event_change(self):
        r=rev(self.rows[-1],dict(code=99)); r['event_at']='2026-01-06T13:00:00Z'
        with self.assertRaises(Denied): self.l.append(r)
    def test_revision_availability(self):
        with self.assertRaises(Denied): self.l.append(rev(self.rows[-1],dict(code=99),available=self.rows[-1]['available_at']))
    def test_future_data_mutation(self):
        early=self.l.snapshot(x.EARLY,x.IMPORT)
        for i in range(1,101):
            rows=[replace(r,value=dict(code=i)) if r['kind']=='news' else r for r in self.rows]; l=load(rows)
            try: self.assertEqual(l.snapshot(x.EARLY,x.IMPORT),early)
            finally: l.close()
    def test_append_rollback(self):
        before=self.l.snapshot(x.LATE,x.IMPORT)
        with self.assertRaises(Denied): self.l.append(self.rows[-1])
        self.assertEqual(self.l.snapshot(x.LATE,x.IMPORT),before)
    def test_gate(self):
        with patch.dict('os.environ',{'QUANT_MODE':'live'}):
            with self.assertRaises(Denied): self.l.snapshot(x.LATE,x.IMPORT)


def invalid(field,value):
    def test(self):
        r=copy.deepcopy(self.item('bar','DEMO_A',x.DAYS[0])); r[field]=value
        with self.assertRaises((Denied,TypeError,ValueError)): x.validate(r)
    return test

for field,value in [('mode','real'),('source','vendor'),('entity','600519.SH'),('version',True),('day','20260105'),('kind','account'),('event_at','2026-01-04T07:00:00Z'),('available_at','2026-01-05T06:00:00Z'),('imported_at','2026-01-01T00:00:00Z'),('revision',True),('supersedes','0'*64),('withdrawn',1),('evidence_sha256','0'*64),('value',None),('extra','forbidden')]:
    setattr(LakeTests,'test_invalid_'+field,invalid(field,value))


def invalid_bar(field,value):
    def test(self):
        r=self.item('bar','DEMO_A',x.DAYS[0]); v=dict(r['value']); v[field]=value
        with self.assertRaises(Denied): x.validate(replace(r,value=v))
    return test

for name,field,value in [('zero','close',0),('boolean','volume',True),('negative','volume',-1),('low','low',1100),('high','high',900),('float','close',1000.0),('unknown','account_id',1)]:
    setattr(LakeTests,'test_bar_'+name,invalid_bar(field,value))

if __name__=='__main__': unittest.main()
