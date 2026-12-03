"""RC2-R01 strict synthetic data admission and source-bound portfolio adapter.
RC1 modules are retained for historical replay only. No external ingestion API.
"""
import json
import sqlite3
from datetime import datetime, timezone
from copy import deepcopy
import data_lake as dl
import portfolio_sim as ps
from gate import verify, Denied
from pit import timestamp
from replay import canonical, digest, unique

VERSION = 'RC2-R01'
DAYS = ('2026-01-05','2026-01-06','2026-01-07','2026-01-08','2026-01-09')
# Separately specified expected synthetic coverage, not derived from the input lake.
COVERAGE = {
    'version': 1, 'mode': 'synthetic_only', 'days': list(DAYS),
    'lifecycle': [['DEMO_A',DAYS[0],'listed'],['DEMO_B',DAYS[0],'listed'],
                  ['DEMO_B',DAYS[3],'delisted'],['DEMO_C',DAYS[2],'listed']],
    'sessions': {'open': True,'start':90,'end':420},
    'status': [['DEMO_A',d,'trading'] for d in DAYS]
              + [['DEMO_B',d,'trading'] for d in DAYS[:3]]
              + [['DEMO_C',DAYS[2],'trading'],['DEMO_C',DAYS[3],'suspended'],['DEMO_C',DAYS[4],'trading']]
}
COVERAGE_BYTES = canonical(COVERAGE)
COVERAGE_PIN = digest(COVERAGE)
ZERO = '0'*64


def req(ok, code):
    if not ok: raise Denied(code)


def clone(v): return json.loads(canonical(v),object_pairs_hook=unique)


def pin_of(rows, states):
    """Digest calculation only. A computed digest is not an authenticated source pin."""
    return digest({'version':VERSION,'mode':'synthetic_only','records':rows,'states':states})


def fixture_inputs():
    rows=[r for r in dl.fixture() if (r['kind'],r['entity'],r['day'])!=('bar','DEMO_C',DAYS[3])]
    states=[ps.state_row(e,d,s) for e,d,s in clone(COVERAGE)['status']]
    return rows,states


def _status(r):
    dl.exact(r,'version mode source entity day status available_at imported_at')
    req(type(r['version']) is int and r['version']==1 and r['mode']=='synthetic_only' and r['source']=='synthetic_fixture','STATUS_SCHEMA')
    req(r['entity'] in dl.SYMBOLS and r['day'] in DAYS and r['status'] in ('trading','suspended'),'STATUS_IDENTITY')
    a,b=timestamp(r['available_at']),timestamp(r['imported_at'])
    req(dl.base(r['day'])<=a<=b,'STATUS_TIME'); return a,b


def _clock(v):
    t=timestamp(v) if type(v) is str else v
    req(type(t) is int and dl.base(DAYS[0])<=t<=dl.base(DAYS[-1])+86399,'CLOCK_RANGE');return t


def _query_day(t): return datetime.fromtimestamp(t,timezone.utc).date().isoformat()


class Source:
    """A pinned, complete synthetic archive. Pin supplied by caller's trust domain.
    Does not claim real provider authenticity or live-time ingestion.
    """
    def __init__(self, rows, states, source_pin, coverage_pin):
        verify();req(type(rows) is list and type(states) is list and len(rows)<=256 and len(states)<=64,'SOURCE_SIZE')
        req(dl.hex64(source_pin) and dl.hex64(coverage_pin) and coverage_pin==COVERAGE_PIN,'TRUST_PIN')
        rows,states=clone(rows),clone(states)
        req(pin_of(rows,states)==source_pin,'SOURCE_PIN')
        # Validate every original revision, including supersedes links and import watermark.
        last={}; imported=0
        for r in rows:
            t=dl.validate(r);dl.Lake._link(r,t,last,imported);imported=t[2]
        seen=set()
        for r in states:
            _status(r);k=(r['entity'],r['day']);req(k not in seen,'STATUS_DUPLICATE');seen.add(k)
        self._rows=canonical(rows);self._states=canonical(states)
        self.source_pin=source_pin;self.coverage_pin=coverage_pin
        # No inference of the expected universe from supplied records.
        c=clone(COVERAGE); req(digest(c)==coverage_pin and canonical(c)==COVERAGE_BYTES,'COVERAGE_PIN')
        self._coverage=canonical(c)
        self._check_archive()
    def _inputs(self):
        rows=json.loads(self._rows,object_pairs_hook=unique);states=json.loads(self._states,object_pairs_hook=unique)
        req(pin_of(rows,states)==self.source_pin and digest(json.loads(self._coverage))==self.coverage_pin==COVERAGE_PIN,'SOURCE_CHANGED')
        return rows,states
    def _snapshot(self,a,b):
        rows,states=self._inputs();visible={}
        for r in rows:
            if timestamp(r['available_at'])<=a and timestamp(r['imported_at'])<=b:
                visible[dl.key(r)]=r
        body=dict(version=1,mode='synthetic_only',as_of=a,import_cutoff=b,records=[visible[k] for k in sorted(visible)],real_data_allowed=False,orders_enabled=False)
        lake=dict(body,snapshot_sha256=digest(body))
        statuses=sorted((r for r in states if _status(r)[0]<=a and _status(r)[1]<=b),key=lambda r:(r['entity'],r['day']))
        body=dict(version=1,mode='synthetic_only',lake=lake,states=statuses,orders_enabled=False,real_data_allowed=False)
        return dict(body,pin=digest(body))
    def _check_archive(self):
        rows,states=self._inputs(); c=json.loads(self._coverage)
        expected={(e,d):s for e,d,s in c['status']}
        req({(r['entity'],r['day']):r['status'] for r in states}==expected,'STATUS_COVERAGE')
        expected_master={(e,d):s for e,d,s in c['lifecycle']}
        req({(r['entity'],r['day']) for r in rows if r['kind']=='master'}==set(expected_master),'MASTER_COVERAGE')
        req({r['day'] for r in rows if r['kind']=='calendar'}==set(DAYS),'CALENDAR_COVERAGE')
        req({(r['entity'],r['day']) for r in rows if r['kind']=='bar'}=={k for k,v in expected.items() if v=='trading'},'BAR_COVERAGE')
        # Check both morning and close for every day. Late master/state/calendar records
        # cannot silently turn a historical listed asset into an absent one.
        for d in DAYS:
            for suffix in ('T01:30:00Z','T07:01:00Z'):
                a=timestamp(d+suffix);b=timestamp(dl.IMPORT);s=self._snapshot(a,b)
                self._validate_visible(s,d)
    def _validate_visible(self,s,d):
        c=json.loads(self._coverage);a=s['lake']['as_of'];b=s['lake']['import_cutoff']
        rows=dl.checked(s['lake'],s['lake']['snapshot_sha256']); expected_master={(e,t):v for e,t,v in c['lifecycle'] if t<=d and dl.base(t)+90*60<=a}
        actual_master={(e,t):r['value']['status'] for (k,e,t),r in rows.items() if k=='master' and t<=d and dl.base(t)+90*60<=a}
        req(actual_master==expected_master,'MASTER_COVERAGE_AT_TIME')
        for t in DAYS:
            if t>d or dl.base(t)+90*60>a:continue
            r=rows.get(('calendar','DEMO_CAL',t));req(r is not None and r['value']==c['sessions'],'CALENDAR_COVERAGE_AT_TIME')
        actual={}
        for r in s['states']:
            av,im=_status(r);req(av<=a and im<=b,'STATUS_FUTURE');k=(r['entity'],r['day']);req(k not in actual,'STATUS_DUPLICATE');actual[k]=r['status']
        expected={(e,t):v for e,t,v in c['status'] if t<=d and dl.base(t)+90*60<=a}
        req({k:v for k,v in actual.items() if k[1]<=d and dl.base(k[1])+90*60<=a}==expected,'STATUS_COVERAGE_AT_TIME')
        for (e,t),v in expected.items():
            bar=rows.get(('bar',e,t))
            if v=='suspended':req(bar is None and rows.get(('action',e,t)) is None,'SUSPENSION_CONFLICT')
            elif dl.base(t)+421*60<=a:req(bar is not None,'BAR_COVERAGE_AT_TIME')
        # Legacy quality checks are safe here for exact same-day decision/close snapshots.
        if dl.base(d)+90*60<=a:ps.view(s,d)
    def snapshot(self,as_of,import_cutoff=dl.IMPORT):
        verify();a=_clock(as_of);b=timestamp(import_cutoff) if type(import_cutoff) is str else import_cutoff
        req(type(b) is int and 1<=b<=253402300799,'IMPORT_CUTOFF')
        s=self._snapshot(a,b);self._validate_visible(s,_query_day(a))
        body=dict(version=VERSION,source_pin=self.source_pin,coverage_pin=self.coverage_pin,snapshot=s,real_data_allowed=False,orders_enabled=False)
        return dict(body,sha256=digest(body))
    def verify_snapshot(self,packet,as_of,import_cutoff=dl.IMPORT):
        verify();expected=self.snapshot(as_of,import_cutoff)
        req(type(packet) is dict and canonical(packet)==canonical(expected),'UNTRUSTED_SNAPSHOT')
        return clone(expected['snapshot'])
    def at(self,as_of,import_cutoff=dl.IMPORT):
        return History(self,_clock(as_of),timestamp(import_cutoff) if type(import_cutoff) is str else import_cutoff)
    def day_packets(self,d):
        req(d in DAYS,'DAY_OUTSIDE_PROTOCOL');return self.snapshot(d+'T01:30:00Z'),self.snapshot(d+'T07:01:00Z')
    def day(self,d):
        """Adapter for legacy E02 transition, only generated from the pinned archive."""
        a,b=self.day_packets(d);return self.verify_snapshot(a,d+'T01:30:00Z'),self.verify_snapshot(b,d+'T07:01:00Z')


class History:
    """Date-based reads reconstruct the original revision, capped by parent's exact as-of.
    For intraday research use Source.at(exact_timestamp), not a date-only convention.
    """
    def __init__(self,source,a,b):
        self._source=source;self._a=a;self._b=b;source.snapshot(a,b)
    def _view(self,d):
        dl.day(d);req(d in DAYS and dl.base(d)<=self._a,'FUTURE_DAY')
        a=min(self._a,dl.base(d)+86399);p=self._source.snapshot(a,self._b);s=self._source.verify_snapshot(p,a,self._b)
        return dl.View(s['lake'],s['lake']['snapshot_sha256'])
    def finance(self,e,d):return self._view(d).finance(e,d)
    def news(self,d):return self._view(d).news(d)
    def universe(self,d):return self._view(d).universe(d)
    def sessions(self,d):return self._view(d).sessions(d)
    def get(self,k,e,d):return self._view(d).get(k,e,d)
    def adjusted(self,e,d,basis):return self._view(basis).adjusted(e,d,basis)


class BoundPortfolio:
    """RC2 source-bound persistent wrapper; E02 accounting rules unchanged in R01."""
    def __init__(self,source,path=':memory:'):
        verify();req(type(source) is Source,'SOURCE_TYPE');self.source=source
        self.binding=dict(version=VERSION,source_pin=source.source_pin,coverage_pin=source.coverage_pin,legacy_config=ps.CONFIG,real_data_allowed=False,orders_enabled=False)
        self.db=sqlite3.connect(path,isolation_level=None)
        try:
            self.db.executescript('CREATE TABLE IF NOT EXISTS r01_meta(body TEXT NOT NULL); CREATE TABLE IF NOT EXISTS r01_events(seq INTEGER PRIMARY KEY,body TEXT NOT NULL);')
            self.db.execute('BEGIN IMMEDIATE'); rows=self.db.execute('SELECT body FROM r01_meta').fetchall()
            if not rows:
                req(self.db.execute('SELECT count(*) FROM r01_events').fetchone()[0]==0,'MISSING_BINDING')
                self.db.execute('INSERT INTO r01_meta VALUES(?)',(canonical(self.binding).decode(),))
            else:req(rows==[(canonical(self.binding).decode(),)],'PORTFOLIO_BINDING')
            self._read();self.db.commit()
        except BaseException:self.db.rollback();self.db.close();raise
    def close(self):self.db.close()
    def _step(self,state,event,seq,head,packets):
        d=event['day'];a,b=packets
        av=self.source.verify_snapshot(a,d+'T01:30:00Z');bv=self.source.verify_snapshot(b,d+'T07:01:00Z')
        req(event['decision_pin']==av['pin'] and event['execution_pin']==bv['pin'],'PIT_PIN_MISMATCH')
        nxt,out=ps.transition(state,event,self.source)
        body=dict(binding=self.binding,seq=seq,previous=head,event=event,packet_pins=[a['sha256'],b['sha256']],state=nxt,result=out)
        return dict(body,sha256=digest(body))
    def _read(self):
        req(self.db.execute('SELECT body FROM r01_meta').fetchall()==[(canonical(self.binding).decode(),)],'PORTFOLIO_BINDING')
        state=ps.initial();head=digest(self.binding);out=[]
        for seq,raw in self.db.execute('SELECT seq,body FROM r01_events ORDER BY seq'):
            req(seq==len(out)+1,'SEQ');r=json.loads(raw,object_pairs_hook=unique);e=ps.request(r['event'])
            expected=self._step(state,e,seq,head,self.source.day_packets(e['day']))
            req(raw==canonical(expected).decode(),'JOURNAL_MISMATCH');state=expected['state'];head=expected['sha256'];out.append(expected)
        return state,head,out
    def apply(self,event,decision,execution):
        verify();e=ps.request(event);self.db.execute('BEGIN IMMEDIATE')
        try:
            state,head,rows=self._read();d=e['day']
            # Verify even on duplicate requests.
            self.source.verify_snapshot(decision,d+'T01:30:00Z');self.source.verify_snapshot(execution,d+'T07:01:00Z')
            for r in rows:
                if r['event']['day']==d:
                    req(r['event']==e,'DAY_CONFLICT');self.db.commit();return clone(r)
            r=self._step(state,e,len(rows)+1,head,(decision,execution));self.db.execute('INSERT INTO r01_events VALUES(?,?)',(r['seq'],canonical(r).decode()));self.db.commit();return clone(r)
        except BaseException:self.db.rollback();raise
    def audit(self,expected_head):
        verify();req(dl.hex64(expected_head),'CHECKPOINT_REQUIRED');state,head,rows=self._read();req(head==expected_head,'CHECKPOINT');return dict(binding=clone(self.binding),head=head,state=state,events=rows)


# Fixed independently retained pin for the bundled demonstration fixture only.
DEMO_SOURCE_PIN = '8ebb5cff34a18fc0595f27ab8ea222e5a5fc3fb9885c3a47f5e4e4be98dede0f'


def demo():
    rows,states=fixture_inputs();s=Source(rows,states,DEMO_SOURCE_PIN,COVERAGE_PIN)
    h=s.at(dl.LATE);d=DAYS[1];p=BoundPortfolio(s)
    try:
        a,b=s.day_packets(DAYS[0]);e=ps.event(s,DAYS[0],1,[ps.intent('DEMO_A','buy')]);r=p.apply(e,a,b)
        return dict(version=VERSION,source_pin=s.source_pin,coverage_pin=s.coverage_pin,early_finance=h.finance('DEMO_A',d)['value']['revenue'],early_news=len(h.news(d)),early_universe=h.universe(d),late_universe=h.universe(DAYS[-1]),portfolio=p.audit(r['sha256']),real_data_allowed=False,orders_enabled=False)
    finally:p.close()

if __name__=='__main__':
    import argparse
    argparse.ArgumentParser(allow_abbrev=False).parse_args();print(canonical(demo()).decode())
