"""RC2-R02: source-bound, synthetic-only daily execution and monotone risk state.
RC1/R01 historical APIs are intentionally preserved, not authorized R02 entries.
No network, broker, real data ingestion or actual order interfaces.
"""
import json
import sqlite3
from copy import deepcopy
from types import MappingProxyType
import data_lake as dl
import portfolio_sim as legacy
import rc2_data as r01
from gate import verify
from replay import canonical, digest, unique, integer

VERSION = 'RC2-R02'
NORMAL, REDUCE_ONLY, HALTED = 'NORMAL', 'REDUCE_ONLY', 'HALTED'
BASE = 10_000_000
# The executable policy is deliberately independent of mutable legacy globals.
_DEFAULT = (('single',2000),('sector',3500),('gross',8000),('notional',500),
            ('participation',100),('drawdown',1000),('day_loss',300),('slip',5),
            ('commission',3),('min_fee',500),('sell_tax',5),('lot',100))
_SECTORS = (('DEMO_A','TECH'),('DEMO_B','TECH'),('DEMO_C','HEALTH'))
_DAYS = ('2026-01-05','2026-01-06','2026-01-07','2026-01-08','2026-01-09')
_IMPORT = '2026-02-02T00:00:00Z'
req = r01.req
clone = r01.clone


def config(policy=None):
    """Canonical protocol document. Custom policies require an independently pinned digest."""
    p = dict(_DEFAULT) if policy is None else clone(policy)
    req(type(p) is dict and set(p)==set(dict(_DEFAULT)), 'POLICY_SCHEMA')
    for k,v in p.items():
        integer(v,1 if k in ('single','sector','gross','notional','participation','drawdown','day_loss','lot') else 0,
                10**6 if k in ('lot','min_fee') else 10000)
    req(p['single']<=p['sector']<=p['gross'], 'POLICY_LIMITS')
    req(p['slip']<10000, 'POLICY_SLIP')
    return dict(version=VERSION,mode='synthetic_only',base_cents=BASE,days=list(_DAYS),
                sectors=dict(_SECTORS),import_cutoff=_IMPORT,policy=p,
                execution='close_plus_adverse_slip_reject_outside_ohlc',
                risk='monotone_loss_or_exposure_reduce_only_manual_halt',
                orders_enabled=False,real_data_allowed=False)

DEFAULT_PIN = digest(config())


def _checked_config(raw,pin):
    req(type(raw) is bytes and dl.hex64(pin),'CONFIG_REQUIRED')
    c=json.loads(raw,object_pairs_hook=unique)
    req(canonical(config(c['policy']))==raw and digest(c)==pin,'CONFIG_CHANGED')
    return c


def initial(c):
    b=c['base_cents']
    return dict(cash=b,holdings={},realized=0,dividends=0,fees=0,slippage=0,
                nav=b,peak=b,curve=[b],day=None,window=None,risk_mode=NORMAL,stop_reasons=[])


def equity(s):return s['cash']+sum(p['qty']*p['mark'] for p in s['holdings'].values())


def exposures(s,c):
    by={e:p['qty']*p['mark'] for e,p in s['holdings'].items()}; sectors={}
    for e,n in by.items():sectors[c['sectors'][e]]=sectors.get(c['sectors'][e],0)+n
    return by,sectors,sum(by.values())


def limits(s,c):
    p=c['policy'];n=equity(s);by,sec,gross=exposures(s,c)
    out=[]
    if n<=0:out.append('NAV')
    if any(v*10000>n*p['single'] for v in by.values()):out.append('SINGLE')
    if any(v*10000>n*p['sector'] for v in sec.values()):out.append('SECTOR')
    if gross*10000>n*p['gross']:out.append('GROSS')
    return out


def loss_reasons(s,day_start,c):
    n=equity(s);p=c['policy'];out=[]
    for name,ref,key in [('DRAWDOWN',s['peak'],'drawdown'),('DAY_LOSS',day_start,'day_loss')]:
        if ref>0 and (ref-n)*10000>=ref*p[key]:out.append(name)
    return out


def risk_update(s,day_start,c,halt=False):
    s['peak']=max(s['peak'],equity(s))
    reasons=loss_reasons(s,day_start,c)+limits(s,c)
    if halt:reasons.append('OPERATOR_HALT')
    for reason in reasons:
        if reason not in s['stop_reasons']:s['stop_reasons'].append(reason)
    if halt or s['risk_mode']==HALTED or 'NAV' in reasons:s['risk_mode']=HALTED
    elif reasons or s['risk_mode']==REDUCE_ONLY:s['risk_mode']=REDUCE_ONLY


def invariant(s,c):
    req(s['cash']>=0 and equity(s)>=0,'NEGATIVE_CASH_OR_NAV')
    req(all(e in c['sectors'] and p['qty']>0 and 0<=p['sellable']<=p['qty'] and p['basis']>=0 and p['mark']>0 for e,p in s['holdings'].items()),'HOLDING_INVARIANT')
    req(s['cash']+sum(p['basis'] for p in s['holdings'].values())==c['base_cents']+s['realized']+s['dividends'],'CASH_BASIS_CONSERVATION')


def request(e):
    dl.exact(e,'version mode day window intents decision_pin execution_pin config_pin halt');req(e['version']==VERSION and e['mode']=='synthetic_only' and type(e['halt']) is bool and dl.hex64(e['config_pin']),'EVENT_SCHEMA')
    legacy.request(dict(version=1,**{k:e[k] for k in ('mode','day','window','intents','decision_pin','execution_pin')}))
    req(e['day'] in _DAYS,'DAY_OUTSIDE_PROTOCOL');return clone(e)


def event(source,d,window,intents,config_pin=DEFAULT_PIN,halt=False):
    req(type(source) is r01.Source,'SOURCE_TYPE');a,b=source.day_packets(d)
    return request(dict(version=VERSION,mode='synthetic_only',day=d,window=window,intents=intents,
                        decision_pin=a['sha256'],execution_pin=b['sha256'],config_pin=config_pin,halt=halt))


def _transition(old,e,source,packets,c):
    """Internal deterministic transition; only authenticated R01 packets enter."""
    verify();e=request(e);p=c['policy'];d=e['day'];idx=c['days'].index(d)
    req(e['config_pin']==digest(c),'CONFIG_PIN')
    req((idx==0 and old['day'] is None and e['window']==1) or (idx>0 and old['day']==c['days'][idx-1] and e['window'] in (old['window'],old['window']+1)),'CHRONOLOGY')
    a,b=packets;av_raw=source.verify_snapshot(a,d+'T01:30:00Z',c['import_cutoff']);bv_raw=source.verify_snapshot(b,d+'T07:01:00Z',c['import_cutoff'])
    req(e['decision_pin']==a['sha256'] and e['execution_pin']==b['sha256'],'PIT_PIN_MISMATCH')
    av,ast=legacy.view(av_raw,d);bv,bst=legacy.view(bv_raw,d);req(ast==bst,'LATE_STATUS_CHANGE')
    s=deepcopy(old);day_start=equity(s);actions=[];fills=[];used={};entry_mode=s['risk_mode']
    for symbol in c['sectors']:
        ar=av.get('action',symbol,d);req(ar==bv.get('action',symbol,d),'LATE_ACTION_CHANGE');pos=s['holdings'].get(symbol)
        if pos is None:continue
        pos['sellable']=pos['qty']
        if symbol not in ast:
            master=av.get('master',symbol,d);req(master is not None and master['value']['status']=='delisted','MISSING_HELD_STATUS')
            s['realized']-=pos['basis'];actions.append(dict(entity=symbol,kind='delist_writeoff',qty=pos['qty'],basis=pos['basis']));del s['holdings'][symbol];continue
        if ar:
            v=ar['value'];new=pos['qty']*v['new'];req(new%v['old']==0,'FRACTIONAL_SHARES')
            cash=pos['qty']*v['cash'];s['cash']+=cash;s['dividends']+=cash;pos['qty']=new//v['old'];pos['sellable']=pos['qty'];actions.append(dict(entity=symbol,kind='corporate_action',cash=cash,qty=pos['qty']))
        if bst[symbol]=='trading':pos['mark']=bv.get('bar',symbol,d)['value']['close']
    risk_update(s,day_start,c,e['halt']);invariant(s,c);pre_trade_mode=s['risk_mode']
    for i in e['intents']:
        symbol,side,qty=i['entity'],i['side'],i['qty'];reasons=[];price=fee=slip=0;mode=s['risk_mode'];pos=s['holdings'].get(symbol)
        if mode==HALTED:reasons.append('HALTED')
        elif mode==REDUCE_ONLY and side=='buy':reasons.append('REDUCE_ONLY')
        if ast.get(symbol)!='trading':reasons.append('NOT_TRADABLE')
        if qty%p['lot']:reasons.append('LOT')
        if side=='sell' and (pos is None or qty>pos['sellable']):reasons.append('T_PLUS_ONE_OR_POSITION')
        if not reasons:
            bar=bv.get('bar',symbol,d)['value'];mark=bar['close'];nav=equity(s)
            per=(mark*p['slip']+9999)//10000;price=mark+per if side=='buy' else mark-per
            if not (0<bar['low']<=price<=bar['high']):reasons.append('FILL_OUTSIDE_OHLC')
            if not reasons:
                amount=price*qty;slip=per*qty;fee=max(p['min_fee'],(amount*p['commission']+9999)//10000)+(0 if side=='buy' else (amount*p['sell_tax']+9999)//10000)
                if used.get(symbol,0)+qty>bar['volume']*p['participation']//10000:reasons.append('PARTICIPATION')
                if (amount+fee)*10000>nav*p['notional']:reasons.append('NOTIONAL')
                if side=='buy' and amount+fee>s['cash']:reasons.append('CASH')
                if side=='sell' and amount<=fee:reasons.append('COST_EXCEEDS_PROCEEDS')
            if not reasons:
                q=deepcopy(s);h=q['holdings'].get(symbol)
                if side=='buy':
                    if h is None:h=dict(qty=0,sellable=0,basis=0,mark=mark);q['holdings'][symbol]=h
                    h['qty']+=qty;h['basis']+=amount+fee;q['cash']-=amount+fee
                else:
                    cost=h['basis']*qty//h['qty'];h['basis']-=cost;h['qty']-=qty;h['sellable']-=qty;q['cash']+=amount-fee;q['realized']+=amount-fee-cost
                    if not h['qty']:del q['holdings'][symbol]
                q['fees']+=fee;q['slippage']+=slip;post=equity(q)
                if post<=0:reasons.append('NAV')
                if side=='buy':
                    reasons+=limits(q,c)
                    if loss_reasons(q,day_start,c):reasons.append('PROJECTED_LOSS')
                else:
                    # Absolute risk reduction, not an assumption that ratios or NAV improve after costs.
                    if exposures(q,c)[2]>=exposures(s,c)[2]:reasons.append('NOT_RISK_REDUCING')
                if not reasons:invariant(q,c);s=q;used[symbol]=used.get(symbol,0)+qty;risk_update(s,day_start,c)
        fills.append(dict(intent=i,status='blocked' if reasons else 'filled',reasons=reasons,price=0 if reasons else price,fee=0 if reasons else fee,slippage=0 if reasons else slip,risk_mode=mode))
    invariant(s,c);s['nav']=equity(s);s['curve'].append(s['nav']);s['day']=d;s['window']=e['window']
    unrealized=sum(h['qty']*h['mark']-h['basis'] for h in s['holdings'].values());req(s['nav']-c['base_cents']==s['realized']+s['dividends']+unrealized,'PNL_CONSERVATION')
    by,sec,gross=exposures(s,c);peak=0;dd=0
    for n in s['curve']:peak=max(peak,n);dd=max(dd,(peak-n)*10000//peak)
    return s,dict(actions=actions,fills=fills,day_start=day_start,market_state=ast,entry_mode=entry_mode,pre_trade_mode=pre_trade_mode,risk_mode=s['risk_mode'],unrealized=unrealized,net=s['nav']-c['base_cents'],exposure_cents=by,sector_cents=sec,gross_cents=gross,max_drawdown_bp=dd,orders_enabled=False,real_data_allowed=False)


class Portfolio:
    """Append-only, checkpoint-required research ledger. Caller retains latest head separately.
    No auto reset/unhalt. Invalid source/config/checkpoint rejects the transaction;
    it does not assert a durable HALTED record when trusted input is unavailable.
    """
    def __init__(self,source,path=':memory:',policy=None,config_pin=DEFAULT_PIN):
        verify();req(type(source) is r01.Source,'SOURCE_TYPE');self._source=source
        self._config=canonical(config(policy));self._pin=config_pin;_checked_config(self._config,self._pin)
        self._binding=canonical(dict(version=VERSION,source_pin=source.source_pin,coverage_pin=source.coverage_pin,config_pin=config_pin,orders_enabled=False,real_data_allowed=False));self.db=sqlite3.connect(path,isolation_level=None)
        try:
            self.db.executescript("CREATE TABLE IF NOT EXISTS r02_meta(body TEXT NOT NULL); CREATE TABLE IF NOT EXISTS r02_events(seq INTEGER PRIMARY KEY,body TEXT NOT NULL); CREATE TRIGGER IF NOT EXISTS r02_u BEFORE UPDATE ON r02_events BEGIN SELECT RAISE(ABORT,'append only'); END; CREATE TRIGGER IF NOT EXISTS r02_d BEFORE DELETE ON r02_events BEGIN SELECT RAISE(ABORT,'append only'); END;")
            self.db.execute('BEGIN IMMEDIATE');rows=self.db.execute('SELECT body FROM r02_meta').fetchall()
            if not rows:
                req(self.db.execute('SELECT count(*) FROM r02_events').fetchone()[0]==0,'MISSING_BINDING');self.db.execute('INSERT INTO r02_meta VALUES(?)',(self._binding.decode(),))
            self._read();self.db.commit()
        except BaseException:self.db.rollback();self.db.close();raise
    @property
    def binding(self):return json.loads(self._binding,object_pairs_hook=unique)
    @property
    def policy(self):return MappingProxyType(_checked_config(self._config,self._pin)['policy'])
    @property
    def initial_head(self):return digest(self.binding)
    def close(self):self.db.close()
    def _context(self):
        c=_checked_config(self._config,self._pin);b=self.binding
        req(b==dict(version=VERSION,source_pin=self._source.source_pin,coverage_pin=self._source.coverage_pin,config_pin=self._pin,orders_enabled=False,real_data_allowed=False),'BINDING_CHANGED')
        req(self.db.execute('SELECT body FROM r02_meta').fetchall()==[(self._binding.decode(),)],'PORTFOLIO_BINDING');return c,b
    def _step(self,s,e,seq,head,packets,c,b):
        nxt,out=_transition(s,e,self._source,packets,c);body=dict(binding=b,seq=seq,previous=head,event=e,packet_pins=[x['sha256'] for x in packets],state=nxt,result=out)
        return dict(body,sha256=digest(body))
    def _read(self):
        c,b=self._context();s=initial(c);head=digest(b);rows=[]
        for seq,raw in self.db.execute('SELECT seq,body FROM r02_events ORDER BY seq'):
            req(seq==len(rows)+1,'SEQ');r=json.loads(raw,object_pairs_hook=unique);e=request(r['event']);expected=self._step(s,e,seq,head,self._source.day_packets(e['day']),c,b)
            req(raw==canonical(expected).decode(),'JOURNAL_MISMATCH');s=expected['state'];head=expected['sha256'];rows.append(expected)
        return s,head,rows,c,b
    def apply(self,e,decision,execution,expected_head):
        verify();e=request(e);req(dl.hex64(expected_head),'CHECKPOINT_REQUIRED');self.db.execute('BEGIN IMMEDIATE')
        try:
            s,head,rows,c,b=self._read();req(head==expected_head,'CHECKPOINT');req(e['config_pin']==self._pin,'CONFIG_PIN');d=e['day']
            self._source.verify_snapshot(decision,d+'T01:30:00Z',c['import_cutoff']);self._source.verify_snapshot(execution,d+'T07:01:00Z',c['import_cutoff'])
            for r in rows:
                if r['event']['day']==d:
                    req(r['event']==e,'DAY_CONFLICT');self.db.commit();return clone(r)
            r=self._step(s,e,len(rows)+1,head,(decision,execution),c,b);self.db.execute('INSERT INTO r02_events VALUES(?,?)',(r['seq'],canonical(r).decode()));self.db.commit();return clone(r)
        except BaseException:self.db.rollback();raise
    def audit(self,expected_head):
        verify();req(dl.hex64(expected_head),'CHECKPOINT_REQUIRED');self.db.execute('BEGIN')
        try:
            s,head,rows,c,b=self._read();req(head==expected_head,'CHECKPOINT');self.db.commit();return dict(binding=b,config=c,head=head,state=s,events=rows)
        except BaseException:self.db.rollback();raise


def demo():
    rows,states=r01.fixture_inputs();source=r01.Source(rows,states,r01.DEMO_SOURCE_PIN,r01.COVERAGE_PIN);p=Portfolio(source)
    try:
        head=p.initial_head;plan=[[legacy.intent('DEMO_A','buy'),legacy.intent('DEMO_B','buy'),legacy.intent('DEMO_A','sell')],[],[legacy.intent('DEMO_C','buy')],[legacy.intent('DEMO_C','sell')],[legacy.intent('DEMO_A','sell'),legacy.intent('DEMO_C','sell')]]
        for j,d in enumerate(_DAYS):
            a,b=source.day_packets(d);head=p.apply(event(source,d,1 if j<2 else 2,plan[j]),a,b,head)['sha256']
        return p.audit(head)
    finally:p.close()

if __name__=='__main__':
    import argparse
    argparse.ArgumentParser(allow_abbrev=False).parse_args();print(canonical(demo()).decode())
