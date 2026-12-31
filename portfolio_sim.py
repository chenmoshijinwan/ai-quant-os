"""E02 synthetic-only multi-symbol daily portfolio; no external order interface."""
import argparse
import json
import sqlite3
from copy import deepcopy
from gate import verify, Denied
from replay import canonical, digest, integer, unique
import data_lake as dl
from pit import timestamp

BASE = 10_000_000  # cents
SECTORS = {'DEMO_A':'TECH','DEMO_B':'TECH','DEMO_C':'HEALTH'}
POLICY = dict(single=2000,sector=3500,gross=8000,notional=500,participation=100,
              drawdown=1000,day_loss=300,slip=5,commission=3,min_fee=500,sell_tax=5,lot=100)
CONFIG = digest([1,BASE,SECTORS,POLICY,dl.DAYS,dl.IMPORT])


def require(ok, code): dl.require(ok,code)


def state_row(e,d,status,available=None,imported='2026-02-01T01:00:00Z'):
    return dict(version=1,mode='synthetic_only',source='synthetic_fixture',entity=e,day=d,
                status=status,available_at=available or d+'T01:00:00Z',imported_at=imported)


class Market:
    """Companion immutable status book; both cutoffs bind the E01 snapshot and status rows."""
    def __init__(self,lake,states):
        verify(); require(type(states) in (list,tuple),'STATUS_COLLECTION'); self.lake=lake; self._states=canonical(states)
        seen=set()
        for r in json.loads(self._states):
            dl.exact(r,'version mode source entity day status available_at imported_at')
            integer(r['version'],1,1); dl.day(r['day'])
            require(r['mode']=='synthetic_only' and r['source']=='synthetic_fixture' and r['entity'] in dl.SYMBOLS,'STATUS_SOURCE')
            require(r['status'] in ('trading','suspended'),'STATUS_VALUE')
            require(dl.base(r['day'])<=timestamp(r['available_at'])<=timestamp(r['imported_at']),'STATUS_TIME')
            k=(r['entity'],r['day']); require(k not in seen,'STATUS_DUPLICATE'); seen.add(k)
    def snapshot(self,as_of,import_cutoff=dl.IMPORT):
        s=self.lake.snapshot(as_of,import_cutoff)
        rows=sorted((r for r in json.loads(self._states) if timestamp(r['available_at'])<=s['as_of'] and timestamp(r['imported_at'])<=s['import_cutoff']),key=lambda r:(r['entity'],r['day']))
        b=dict(version=1,mode='synthetic_only',lake=s,states=rows,orders_enabled=False,real_data_allowed=False)
        return dict(b,pin=digest(b))
    def day(self,d):
        require(d in dl.DAYS,'DAY_OUTSIDE_PROTOCOL')
        a=self.snapshot(d+'T01:30:00Z'); b=self.snapshot(d+'T07:01:00Z')
        return a,b


def view(s,d):
    dl.exact(s,'version mode lake states orders_enabled real_data_allowed pin')
    require(type(s['version']) is int and s['version']==1 and s['mode']=='synthetic_only' and s['orders_enabled'] is False and s['real_data_allowed'] is False,'MODE')
    require(digest({k:v for k,v in s.items() if k!='pin'})==s['pin'],'COMPOSITE_PIN')
    v=dl.View(s['lake'],s['lake']['snapshot_sha256']); statuses={(r['entity'],r['day']):r['status'] for r in s['states']}
    sessions=v.sessions(d); universe=v.universe(d)
    require(d in sessions,'NO_SESSION')
    c=v.get('calendar','DEMO_CAL',d)['value']; require(c==dict(open=True,start=90,end=420),'SESSION_PROTOCOL')
    for t in sessions:
        for e in v.universe(t): require((e,t) in statuses,'STATUS_MISSING')
    for (e,t),status in statuses.items():
        if t<=d:
            require(t in sessions and e in v.universe(t),'STATUS_NOT_LISTED')
            if status=='suspended': require(v.get('bar',e,t) is None and v.get('action',e,t) is None,'SUSPENSION_CONFLICT')
    issues=[i for i in v.quality(d)['issues'] if not (i[3]=='MISSING_BAR' and statuses.get((i[1],i[2]))=='suspended')]
    require(not issues,'QUALITY_BLOCKED')
    return v,{e:statuses[e,d] for e in universe}


def initial():
    return dict(cash=BASE,holdings={},realized=0,dividends=0,fees=0,slippage=0,
                nav=BASE,peak=BASE,stopped=False,stop_reasons=[],curve=[BASE],day=None,window=None)


def equity(s): return s['cash']+sum(p['qty']*p['mark'] for p in s['holdings'].values())


def exposure(s):
    by={e:p['qty']*p['mark'] for e,p in s['holdings'].items()}; sectors={}
    for e,n in by.items(): sectors[SECTORS[e]]=sectors.get(SECTORS[e],0)+n
    return by,sectors,sum(by.values())


def latch(s,day_start):
    n=equity(s); s['peak']=max(s['peak'],n)
    for reason,ref,limit in [('DRAWDOWN',s['peak'],POLICY['drawdown']),('DAY_LOSS',day_start,POLICY['day_loss'])]:
        if (ref-n)*10000>=ref*limit and reason not in s['stop_reasons']: s['stop_reasons'].append(reason)
    s['stopped']=bool(s['stop_reasons'])


def invariant(s):
    require(s['cash']>=0 and equity(s)>=0,'NEGATIVE_CASH_OR_NAV')
    require(all(p['qty']>0 and 0<=p['sellable']<=p['qty'] and p['basis']>=0 and p['mark']>0 for p in s['holdings'].values()),'HOLDING_INVARIANT')
    require(s['cash']+sum(p['basis'] for p in s['holdings'].values())==BASE+s['realized']+s['dividends'],'CASH_BASIS_CONSERVATION')


def event(market,d,window,intents):
    a,b=market.day(d)
    return dict(version=1,mode='synthetic_only',day=d,window=window,intents=intents,decision_pin=a['pin'],execution_pin=b['pin'])


def request(e):
    dl.exact(e,'version mode day window intents decision_pin execution_pin'); integer(e['version'],1,1)
    require(e['mode']=='synthetic_only' and e['day'] in dl.DAYS and dl.hex64(e['decision_pin']) and dl.hex64(e['execution_pin']),'EVENT_SCHEMA')
    integer(e['window'],1,100); require(type(e['intents']) is list and len(e['intents'])<=12,'INTENTS')
    for i in e['intents']:
        dl.exact(i,'entity side qty'); require(i['entity'] in dl.SYMBOLS and i['side'] in ('buy','sell'),'INTENT'); integer(i['qty'],1,10**6)
    return json.loads(canonical(e))


def transition(old,e,market):
    verify(); e=request(e); d=e['day']; idx=dl.DAYS.index(d)
    require((idx==0 and old['day'] is None and e['window']==1) or (idx>0 and old['day']==dl.DAYS[idx-1] and e['window'] in (old['window'],old['window']+1)),'CHRONOLOGY')
    a,b=market.day(d); require(a['pin']==e['decision_pin'] and b['pin']==e['execution_pin'],'PIT_PIN_MISMATCH')
    av,ast=view(a,d); bv,bst=view(b,d)
    require(ast==bst,'LATE_STATUS_CHANGE')
    s=deepcopy(old); day_start=equity(s); actions=[]; fills=[]; used={}
    for symbol in dl.SYMBOLS:
        ar=av.get('action',symbol,d); require(ar==bv.get('action',symbol,d),'LATE_ACTION_CHANGE')
        p=s['holdings'].get(symbol)
        if p is None: continue
        p['sellable']=p['qty']
        if symbol not in ast:
            # Explicit conservative terminal write-off, never a fictional sale or cash credit.
            require(av.get('master',symbol,d) is not None and av.get('master',symbol,d)['value']['status']=='delisted','MISSING_HELD_STATUS')
            s['realized']-=p['basis']; actions.append(dict(entity=symbol,kind='delist_writeoff',qty=p['qty'],basis=p['basis'])); del s['holdings'][symbol]; continue
        if ar:
            v=ar['value']; new=p['qty']*v['new']; require(new%v['old']==0,'FRACTIONAL_SHARES')
            cash=p['qty']*v['cash']; s['cash']+=cash; s['dividends']+=cash; p['qty']=new//v['old']; p['sellable']=p['qty']
            actions.append(dict(entity=symbol,kind='corporate_action',cash=cash,qty=p['qty']))
        if bst[symbol]=='trading': p['mark']=bv.get('bar',symbol,d)['value']['close']
    latch(s,day_start); invariant(s)
    for i in e['intents']:
        symbol,side,qty=i['entity'],i['side'],i['qty']; reasons=[]; price=fee=slip=0
        if s['stopped']: reasons.append('LOSS_LATCH')
        if ast.get(symbol)!='trading': reasons.append('NOT_TRADABLE')
        if qty%POLICY['lot']: reasons.append('LOT')
        p=s['holdings'].get(symbol)
        if side=='sell' and (p is None or qty>p['sellable']): reasons.append('T_PLUS_ONE_OR_POSITION')
        if not reasons:
            bar=bv.get('bar',symbol,d)['value']; mark=bar['close']; nav=equity(s)
            slip_per=(mark*POLICY['slip']+9999)//10000; price=mark+slip_per if side=='buy' else mark-slip_per
            require(price>0,'NONPOSITIVE_FILL'); amount=price*qty; slip=slip_per*qty
            fee=max(POLICY['min_fee'],(amount*POLICY['commission']+9999)//10000)+(0 if side=='buy' else (amount*POLICY['sell_tax']+9999)//10000)
            if used.get(symbol,0)+qty>bar['volume']*POLICY['participation']//10000: reasons.append('PARTICIPATION')
            if (amount+fee)*10000>nav*POLICY['notional']: reasons.append('NOTIONAL')
            if side=='buy' and amount+fee>s['cash']: reasons.append('CASH')
            if side=='sell' and amount<fee: reasons.append('COST_EXCEEDS_PROCEEDS')
            if not reasons:
                q=deepcopy(s); pos=q['holdings'].get(symbol)
                if side=='buy':
                    if pos is None: pos=dict(qty=0,sellable=0,basis=0,mark=mark); q['holdings'][symbol]=pos
                    pos['qty']+=qty; pos['basis']+=amount+fee; q['cash']-=amount+fee
                else:
                    cost=pos['basis']*qty//pos['qty']; pos['basis']-=cost; pos['qty']-=qty; pos['sellable']-=qty
                    q['cash']+=amount-fee; q['realized']+=amount-fee-cost
                    if not pos['qty']: del q['holdings'][symbol]
                q['fees']+=fee; q['slippage']+=slip; post=equity(q); by,sec,gross=exposure(q)
                if post<=0: reasons.append('NAV')
                if side=='buy':
                    if any(n*10000>post*POLICY['single'] for n in by.values()): reasons.append('SINGLE')
                    if any(n*10000>post*POLICY['sector'] for n in sec.values()): reasons.append('SECTOR')
                    if gross*10000>post*POLICY['gross']: reasons.append('GROSS')
                if (q['peak']-post)*10000>=q['peak']*POLICY['drawdown'] or (day_start-post)*10000>=day_start*POLICY['day_loss']: reasons.append('PROJECTED_LOSS')
                if not reasons: invariant(q); s=q; used[symbol]=used.get(symbol,0)+qty; latch(s,day_start)
        fills.append(dict(intent=i,status='blocked' if reasons else 'filled',reasons=reasons,price=0 if reasons else price,fee=0 if reasons else fee,slippage=0 if reasons else slip))
    invariant(s); s['nav']=equity(s); s['curve'].append(s['nav']); s['day']=d; s['window']=e['window']
    unrealized=sum(p['qty']*p['mark']-p['basis'] for p in s['holdings'].values())
    require(s['nav']-BASE==s['realized']+s['dividends']+unrealized,'PNL_CONSERVATION')
    by,sec,gross=exposure(s); peak=0; max_dd=0
    for nav in s['curve']:
        peak=max(peak,nav); max_dd=max(max_dd,(peak-nav)*10000//peak)
    return s,dict(actions=actions,fills=fills,day_start=day_start,market_state=ast,
                  unrealized=unrealized,net=s['nav']-BASE,exposure_cents=by,sector_cents=sec,
                  gross_cents=gross,max_drawdown_bp=max_dd,orders_enabled=False,real_data_allowed=False)


class Portfolio:
    def __init__(self,market,path=':memory:'):
        verify(); self.market=market; self.db=sqlite3.connect(path,isolation_level=None)
        self.db.executescript("CREATE TABLE IF NOT EXISTS portfolio(seq INTEGER PRIMARY KEY,body TEXT NOT NULL); CREATE TRIGGER IF NOT EXISTS portfolio_u BEFORE UPDATE ON portfolio BEGIN SELECT RAISE(ABORT,'append only'); END; CREATE TRIGGER IF NOT EXISTS portfolio_d BEFORE DELETE ON portfolio BEGIN SELECT RAISE(ABORT,'append only'); END;")
        self.audit()
    def close(self): self.db.close()
    def _read(self):
        s=initial(); head='0'*64; rows=[]
        for seq,raw in self.db.execute('SELECT seq,body FROM portfolio ORDER BY seq'):
            r=json.loads(raw,object_pairs_hook=unique); require(seq==len(rows)+1,'SEQ'); s,out=transition(s,r['event'],self.market)
            body=dict(version=1,config_sha256=CONFIG,seq=seq,previous=head,event=r['event'],state=s,result=out); expected=dict(body,sha256=digest(body))
            require(raw==canonical(expected).decode(),'JOURNAL_MISMATCH'); head=expected['sha256']; rows.append(expected)
        return s,head,rows
    def audit(self,pin=None):
        verify(); s,head,rows=self._read(); require(pin is None or pin==head,'EXTERNAL_PIN_MISMATCH')
        return dict(mode='synthetic_only',orders_enabled=False,real_data_allowed=False,state=s,head=head,events=rows)
    def apply(self,e):
        verify(); e=request(e); self.db.execute('BEGIN IMMEDIATE')
        try:
            s,head,rows=self._read()
            for r in rows:
                if r['event']['day']==e['day']:
                    require(r['event']==e,'DAY_CONFLICT'); self.db.commit(); return r
            s,out=transition(s,e,self.market); body=dict(version=1,config_sha256=CONFIG,seq=len(rows)+1,previous=head,event=e,state=s,result=out); r=dict(body,sha256=digest(body)); self.db.execute('INSERT INTO portfolio VALUES(?,?)',(body['seq'],canonical(r).decode())); self.db.commit(); return r
        except BaseException: self.db.rollback(); raise


def fixture():
    l=dl.Lake(); states=[]
    for r in dl.fixture():
        if (r['kind'],r['entity'],r['day'])==('bar','DEMO_C',dl.DAYS[3]): continue
        l.append(r)
    for j,d in enumerate(dl.DAYS):
        for e in dl.SYMBOLS:
            if (e=='DEMO_B' and j>=3) or (e=='DEMO_C' and j<2): continue
            states.append(state_row(e,d,'suspended' if e=='DEMO_C' and j==3 else 'trading'))
    return l,Market(l,states)


def intent(e,side,qty=100): return dict(entity=e,side=side,qty=qty)


def demo():
    l,m=fixture(); p=Portfolio(m)
    try:
        plan=[[intent('DEMO_A','buy'),intent('DEMO_B','buy'),intent('DEMO_A','sell')],[],[intent('DEMO_C','buy')],[intent('DEMO_C','sell')],[intent('DEMO_A','sell'),intent('DEMO_C','sell')]]
        for j,d in enumerate(dl.DAYS): p.apply(event(m,d,1 if j<2 else 2,plan[j]))
        return p.audit()
    finally: p.close(); l.close()


if __name__=='__main__':
    argparse.ArgumentParser(allow_abbrev=False).parse_args(); print(canonical(demo()).decode())
