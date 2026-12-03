"""E01 synthetic-only bitemporal research lake. No external ingestion or trading API."""
import argparse
import json
import sqlite3
from datetime import date, timedelta, datetime, timezone
from fractions import Fraction
from gate import Denied, verify
from replay import canonical, digest, integer, unique
from pit import timestamp

SYMBOLS = ('DEMO_A', 'DEMO_B', 'DEMO_C')
KINDS = ('calendar', 'master', 'bar', 'action', 'finance', 'news')
KEYS = 'version mode source kind entity day event_at available_at imported_at revision supersedes withdrawn value evidence_sha256'


def require(condition, code):
    if not condition: raise Denied(code)


def exact(obj, keys):
    require(type(obj) is dict and set(obj) == set(keys.split()), 'SCHEMA')


def day(v):
    try:
        require(type(v) is str and len(v) == 10, 'DAY')
        d = date.fromisoformat(v)
        require(d.isoformat() == v and 2020 <= d.year <= 2030, 'DAY')
        return d
    except ValueError: raise Denied('DAY') from None


def hex64(v):
    return type(v) is str and len(v) == 64 and all(c in '0123456789abcdef' for c in v)


def base(d): return timestamp(d+'T00:00:00Z')


def key(r): return (r['kind'],r['entity'],r['day'])


def validate(r):
    verify(); exact(r,KEYS); integer(r['version'],1,1)
    require(r['mode']=='synthetic_only' and r['source']=='synthetic_fixture','SYNTHETIC_ONLY')
    k,e,d=r['kind'],r['entity'],r['day']; day(d)
    require(k in KINDS and (e=='DEMO_CAL' if k=='calendar' else e in SYMBOLS),'IDENTITY')
    event,available,imported=(timestamp(r[x]) for x in ('event_at','available_at','imported_at'))
    require(event<=available<=imported,'TIME_ORDER')
    # Calendar and master may be announced before their effective day; all other events cannot.
    if k not in ('calendar','master'): require(event>=base(d),'EVENT_BEFORE_DAY')
    rev=integer(r['revision'],1,1000000)
    require((r['supersedes'] is None if rev==1 else hex64(r['supersedes'])) and hex64(r['evidence_sha256']),'LINK')
    require(type(r['withdrawn']) is bool,'WITHDRAWN')
    v=r['value']; require(r['evidence_sha256']==digest(['synthetic_fixture',k,e,d,v]),'EVIDENCE_HASH')
    if r['withdrawn']:
        require(rev>1 and v is None,'TOMBSTONE'); return event,available,imported
    if k=='calendar':
        exact(v,'open start end'); require(type(v['open']) is bool,'CALENDAR')
        if v['open']:
            integer(v['start'],0,1438); integer(v['end'],v['start']+1,1439)
        else: require(v['start'] is None and v['end'] is None,'CLOSED')
    elif k=='master':
        exact(v,'status'); require(v['status'] in ('listed','delisted'),'STATUS')
    elif k=='bar':
        exact(v,'open high low close volume');
        for x in ('open','high','low','close'): integer(v[x],1,10**8)
        integer(v['volume'],0,10**12)
        require(v['low']<=min(v['open'],v['close'])<=max(v['open'],v['close'])<=v['high'],'OHLC')
    elif k=='action':
        exact(v,'new old cash'); integer(v['new'],1,1000); integer(v['old'],1,1000); integer(v['cash'],0,10**8)
        require(v['new']!=v['old'] or v['cash']>0,'NO_ACTION')
    elif k=='finance':
        exact(v,'revenue profit'); integer(v['revenue'],0,10**15); integer(v['profit'],-10**15,10**15)
    else:
        exact(v,'code'); integer(v['code'],1,9999)
    return event,available,imported


class Lake:
    """Append-only SQLite records and sealed snapshots; trusted synthetic writer only."""
    def __init__(self,path=':memory:'):
        verify(); self.db=sqlite3.connect(path,isolation_level=None)
        self.db.executescript('''CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, body TEXT NOT NULL, hash TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS snapshots(hash TEXT PRIMARY KEY, body TEXT NOT NULL);
        CREATE TRIGGER IF NOT EXISTS events_u BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT,'append only'); END;
        CREATE TRIGGER IF NOT EXISTS events_d BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT,'append only'); END;
        CREATE TRIGGER IF NOT EXISTS snapshots_u BEFORE UPDATE ON snapshots BEGIN SELECT RAISE(ABORT,'append only'); END;
        CREATE TRIGGER IF NOT EXISTS snapshots_d BEFORE DELETE ON snapshots BEGIN SELECT RAISE(ABORT,'append only'); END;''')
    def close(self): self.db.close()
    def _read(self):
        last={}; entries=[]; head='0'*64; imported=0
        for seq,raw,h in self.db.execute('SELECT seq,body,hash FROM events ORDER BY seq'):
            r=json.loads(raw,object_pairs_hook=unique); t=validate(r)
            require(seq==len(entries)+1 and raw==canonical(r).decode() and h==digest([head,seq,r]),'JOURNAL_HASH')
            self._link(r,t,last,imported); imported=t[2]; head=h; entries.append((r,t))
        return entries,last,head,imported
    @staticmethod
    def _link(r,t,last,imported):
        p=last.get(key(r)); require(t[2]>imported,'IMPORT_WATERMARK')
        if p is None: require(r['revision']==1 and not r['withdrawn'],'FIRST_REVISION')
        else:
            old,ot=p
            require(r['revision']==old['revision']+1 and r['supersedes']==digest(old) and t[0]==ot[0] and t[1]>ot[1],'REVISION_CHAIN')
        last[key(r)]=(r,t)
    def append(self,r):
        verify(); validate(r); r=json.loads(canonical(r),object_pairs_hook=unique); t=validate(r)
        self.db.execute('BEGIN IMMEDIATE')
        try:
            entries,last,head,imported=self._read(); self._link(r,t,last,imported)
            seq=len(entries)+1; h=digest([head,seq,r]); self.db.execute('INSERT INTO events VALUES(?,?,?)',(seq,canonical(r).decode(),h)); self.db.commit(); return h
        except BaseException: self.db.rollback(); raise
    def snapshot(self,as_of,import_cutoff):
        verify(); a,b=timestamp(as_of),timestamp(import_cutoff); visible={}
        for r,t in self._read()[0]:
            if t[1]<=a and t[2]<=b: visible[key(r)]=r
        body=dict(version=1,mode='synthetic_only',as_of=a,import_cutoff=b,records=[visible[k] for k in sorted(visible)],real_data_allowed=False,orders_enabled=False)
        return dict(body,snapshot_sha256=digest(body))
    def seal(self,as_of,import_cutoff):
        s=self.snapshot(as_of,import_cutoff); pin=s['snapshot_sha256']; self.db.execute('INSERT OR IGNORE INTO snapshots VALUES(?,?)',(pin,canonical(s).decode())); return self.load(pin)
    def load(self,pin):
        verify(); require(hex64(pin),'PIN'); row=self.db.execute('SELECT body FROM snapshots WHERE hash=?',(pin,)).fetchone(); require(row is not None,'SNAPSHOT_MISSING')
        s=json.loads(row[0],object_pairs_hook=unique); checked(s,pin); return s


def checked(s,pin):
    verify(); exact(s,'version mode as_of import_cutoff records real_data_allowed orders_enabled snapshot_sha256')
    integer(s['version'],1,1); require(s['mode']=='synthetic_only' and s['real_data_allowed'] is False and s['orders_enabled'] is False,'MODE')
    a=integer(s['as_of'],1,253402300799); b=integer(s['import_cutoff'],1,253402300799)
    require(hex64(pin) and s['snapshot_sha256']==pin and digest({k:v for k,v in s.items() if k!='snapshot_sha256'})==pin,'SNAPSHOT_HASH')
    require(type(s['records']) is list,'RECORDS'); keys=[]
    for r in s['records']:
        _,v,i=validate(r); require(v<=a and i<=b,'SNAPSHOT_FUTURE'); keys.append(key(r))
    require(keys==sorted(set(keys)),'SNAPSHOT_ORDER')
    return {key(r):r for r in s['records'] if not r['withdrawn']}


class View:
    def __init__(self,s,pin):
        checked(s,pin); self._rows=checked(json.loads(canonical(s)),pin); self.pin=pin; self.cutoff=s['as_of']
    def get(self,k,e,d): return json.loads(canonical(self._rows.get((k,e,d))))
    def sessions(self,d):
        day(d); require(base(d)<=self.cutoff,'FUTURE_DAY')
        return sorted(t for k,e,t in self._rows if k=='calendar' and t<=d and self._rows[k,e,t]['value']['open'])
    def universe(self,d):
        day(d); require(base(d)<=self.cutoff,'FUTURE_DAY')
        out=[]
        for e in SYMBOLS:
            status=None
            for t in sorted(t for k,s,t in self._rows if k=='master' and s==e and t<=d):
                current=self._rows['master',e,t]['value']['status']
                require((status is None and current=='listed') or (status=='listed' and current=='delisted'),'LIFECYCLE')
                status=current
            if status=='listed': out.append(e)
        return out
    def quality(self,d):
        sessions=self.sessions(d); issues=[]; self.universe(d)
        calendar=sorted(t for k,e,t in self._rows if k=='calendar' and t<=d)
        if not calendar: issues.append(['calendar','DEMO_CAL',d,'NO_CALENDAR'])
        else:
            t=day(calendar[0]); end=day(d)
            while t<=end:
                if t.isoformat() not in calendar: issues.append(['calendar','DEMO_CAL',t.isoformat(),'MISSING_CALENDAR'])
                t+=timedelta(days=1)
        # All checks are limited to visible rows/effective dates; never count future rows.
        for k,e,t in sorted(self._rows):
            if t>d: continue
            r=self._rows[k,e,t]; v=r['value']
            if k in ('bar','action'):
                if t not in sessions: issues.append([k,e,t,'NO_OPEN_SESSION']); continue
                if e not in self.universe(t): issues.append([k,e,t,'NOT_LISTED'])
                if k=='bar' and timestamp(r['event_at'])!=base(t)+self.get('calendar','DEMO_CAL',t)['value']['end']*60: issues.append([k,e,t,'BAR_CLOSE_TIME'])
                if k=='action':
                    if timestamp(r['event_at'])!=base(t)+self.get('calendar','DEMO_CAL',t)['value']['start']*60: issues.append([k,e,t,'ACTION_OPEN_TIME'])
                    prior=[x for x in sessions if x<t]; prev=self.get('bar',e,prior[-1]) if prior else None
                    if prev is None or prev['value']['close']<=v['cash']: issues.append([k,e,t,'ACTION_BASE_MISSING_OR_INVALID'])
        if sessions:
            for t in sessions:
                end=base(t)+self.get('calendar','DEMO_CAL',t)['value']['end']*60
                if end>self.cutoff: continue
                for e in self.universe(t):
                    if self.get('bar',e,t) is None: issues.append(['bar',e,t,'MISSING_BAR'])
        return dict(snapshot_sha256=self.pin,status='pass' if not issues else 'blocked',issues=issues,real_data_allowed=False,orders_enabled=False)
    def adjusted(self,e,d,basis):
        require(e in SYMBOLS,'IDENTITY'); day(d); day(basis); require(d<=basis,'BASIS')
        sessions=self.sessions(basis); require(d in sessions and basis in sessions,'SESSION'); require(self.quality(basis)['status']=='pass','QUALITY_BLOCKED')
        r=self.get('bar',e,d); require(r is not None,'BAR_MISSING'); price=Fraction(r['value']['close']); factors=[]
        for t in sessions:
            if not d<t<=basis: continue
            action=self.get('action',e,t)
            if action is None: continue
            prev=self.get('bar',e,sessions[sessions.index(t)-1]); v=action['value']; p=prev['value']['close']
            f=Fraction((p-v['cash'])*v['old'],p*v['new']); price*=f; factors.append([t,f.numerator,f.denominator])
        return dict(raw_cents=r['value']['close'],adjusted_cents=[price.numerator,price.denominator],factors=factors,basis=basis,snapshot_sha256=self.pin)
    def finance(self,e,d):
        day(d); require(e in SYMBOLS and base(d)<=self.cutoff,'QUERY'); rows=[r for (k,s,t),r in self._rows.items() if k=='finance' and s==e and t<=d]; return json.loads(canonical(max(rows,key=lambda r:r['day']))) if rows else None
    def news(self,d):
        day(d); require(base(d)<=self.cutoff,'FUTURE_DAY'); return json.loads(canonical([r for (k,e,t),r in self._rows.items() if k=='news' and t<=d]))
    def news_eligible(self,e,d):
        r=self.get('news',e,d); require(r is not None,'NEWS_NOT_VISIBLE'); available=timestamp(r['available_at'])
        first=datetime.fromtimestamp(available,timezone.utc).date(); last=datetime.fromtimestamp(self.cutoff,timezone.utc).date()
        require(2020<=first.year<=2030 and 2020<=last.year<=2030,'CALENDAR_RANGE')
        t=first
        while t<=last:
            require(self.get('calendar','DEMO_CAL',t.isoformat()) is not None,'NEWS_CALENDAR_GAP'); t+=timedelta(days=1)
        for k,s,t in sorted(self._rows):
            if k!='calendar': continue
            v=self._rows[k,s,t]['value']
            if not v['open']: continue
            start,end=base(t)+v['start']*60,base(t)+v['end']*60
            eligible=max(available,start)
            if eligible<end and eligible<=self.cutoff: return eligible
        return None


def record(kind,entity,d,event,available,imported,value,prior=None,withdrawn=False):
    return dict(version=1,mode='synthetic_only',source='synthetic_fixture',kind=kind,entity=entity,day=d,event_at=event,available_at=available,imported_at=imported,revision=1 if prior is None else prior['revision']+1,supersedes=None if prior is None else digest(prior),withdrawn=withdrawn,value=value,evidence_sha256=digest(['synthetic_fixture',kind,entity,d,value]))


DAYS=('2026-01-05','2026-01-06','2026-01-07','2026-01-08','2026-01-09')
EARLY='2026-01-06T23:00:00Z'; LATE='2026-01-09T23:00:00Z'; IMPORT='2026-02-02T00:00:00Z'


def fixture():
    rows=[]
    def add(k,e,d,event,available,v,prior=None,withdrawn=False):
        r=record(k,e,d,event,available,f'2026-02-01T00:00:{len(rows):02d}Z',v,prior,withdrawn); rows.append(r); return r
    for d in DAYS: add('calendar','DEMO_CAL',d,'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z',dict(open=True,start=90,end=420))
    for e,d,status in [('DEMO_A',DAYS[0],'listed'),('DEMO_B',DAYS[0],'listed'),('DEMO_B',DAYS[3],'delisted'),('DEMO_C',DAYS[2],'listed')]:
        add('master',e,d,d+'T01:00:00Z',d+'T01:00:00Z',dict(status=status))
    for i,d in enumerate(DAYS):
        for e,p in [('DEMO_A',(1000,1000,450,460,470)[i]),('DEMO_B',800),('DEMO_C',1200)]:
            if (e=='DEMO_B' and i>=3) or (e=='DEMO_C' and i<2): continue
            add('bar',e,d,d+'T07:00:00Z',d+'T07:01:00Z',dict(open=p,high=p+5,low=p-5,close=p,volume=10000))
    d=DAYS[2]; add('action','DEMO_A',d,d+'T01:30:00Z',d+'T01:30:00Z',dict(new=2,old=1,cash=100))
    d='2025-12-31'; p=add('finance','DEMO_A',d,d+'T00:00:00Z',DAYS[1]+'T12:00:00Z',dict(revenue=100000,profit=10000))
    add('finance','DEMO_A',d,d+'T00:00:00Z',DAYS[4]+'T12:00:00Z',dict(revenue=95000,profit=8000),p)
    d=DAYS[1]; add('news','DEMO_A',d,d+'T12:00:00Z',DAYS[2]+'T02:00:00Z',dict(code=17))
    return rows


def demo():
    l=Lake()
    try:
        for r in fixture(): l.append(r)
        a=l.seal(EARLY,IMPORT); b=l.seal(LATE,IMPORT); v=View(a,a['snapshot_sha256']); w=View(b,b['snapshot_sha256'])
        return dict(mode='synthetic_only',real_data_allowed=False,orders_enabled=False,early=a,late=b,early_universe=v.universe(DAYS[1]),late_universe=w.universe(DAYS[-1]),early_quality=v.quality(DAYS[1]),late_quality=w.quality(DAYS[-1]),adjustment=w.adjusted('DEMO_A',DAYS[0],DAYS[-1]),early_revenue=v.finance('DEMO_A',DAYS[1])['value']['revenue'],late_revenue=w.finance('DEMO_A',DAYS[-1])['value']['revenue'],early_news=len(v.news(DAYS[1])),late_news=len(w.news(DAYS[-1])),news_eligible_epoch=w.news_eligible('DEMO_A',DAYS[1]))
    finally: l.close()


if __name__=='__main__':
    argparse.ArgumentParser(allow_abbrev=False).parse_args(); print(canonical(demo()).decode())
