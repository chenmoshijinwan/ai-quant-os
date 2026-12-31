"""Independent paired RC1/R02 audit probes on synthetic fixtures only."""
import copy,json,sys
from unittest.mock import patch
import data_lake as dl
import portfolio_sim as old
import rc2_data as r01
import rc2_risk as r02
from replay import digest
from gate import Denied


def inputs(prices=None):
    rows,states=r01.fixture_inputs()
    for row in rows:
        k=(row['entity'],row['day'])
        if row['kind']=='bar' and k in (prices or {}):
            row['value']=copy.deepcopy(prices[k]);row['evidence_sha256']=digest(['synthetic_fixture',row['kind'],row['entity'],row['day'],row['value']])
    return rows,states


def fixture(prices=None):
    rows,states=inputs(prices)
    # Custom synthetic archive pin is a local test fixture, not an authenticated provider.
    return rows,states,r01.Source(rows,states,r01.pin_of(rows,states),r01.COVERAGE_PIN)


def bar(close,spread=5,volume=100000):
    return dict(open=close,high=close+spread,low=max(1,close-spread),close=close,volume=volume)


def old_market(rows,states):
    lake=dl.Lake()
    for row in rows:lake.append(row)
    return lake,old.Market(lake,states)


def step(p,s,d,intents,head,halt=False,window=1,pin=r02.DEFAULT_PIN):
    a,b=s.day_packets(d);return p.apply(r02.event(s,d,window,intents,pin,halt),a,b,head)


def a04():
    d=dl.DAYS[0];rows,states,s=fixture({('DEMO_A',d):bar(1000,0,10000)})
    l,m=old_market(rows,states);p=old.Portfolio(m);q=r02.Portfolio(s)
    try:
        intents=[old.intent('DEMO_A','buy')];a=p.apply(old.event(m,d,1,intents))['result']['fills'][0]
        b=step(q,s,d,intents,q.initial_head)['result']['fills'][0]
        assert a['status']=='filled' and a['price']>1000
        assert b['status']=='blocked' and b['reasons']==['FILL_OUTSIDE_OHLC'] and b['price']==0
        return dict(high=1000,legacy=a,r02=b)
    finally:p.close();q.close();l.close()


def a05():
    # Reproduce exact original zero-width audit case in legacy. Use a separate paired
    # executable-range case to isolate loss-latch semantics from A04 price rejection.
    d0,d1=dl.DAYS[:2];buy=[old.intent('DEMO_A','buy',400)];sell=[old.intent('DEMO_A','sell',400)]
    def old_run(spread,close):
        rows,states=inputs({('DEMO_A',d0):bar(1000,spread),('DEMO_A',d1):bar(close,spread)})
        l,m=old_market(rows,states);p=old.Portfolio(m)
        try:
            a=p.apply(old.event(m,d0,1,buy));b=p.apply(old.event(m,d1,1,sell));assert a['result']['fills'][0]['status']=='filled' and 'LOSS_LATCH' in b['result']['fills'][0]['reasons'];return b
        finally:p.close();l.close()
    original=old_run(0,100);paired=old_run(5,120)
    _,_,s=fixture({('DEMO_A',d0):bar(1000),('DEMO_A',d1):bar(120)});p=r02.Portfolio(s)
    try:
        a=step(p,s,d0,buy,p.initial_head);b=step(p,s,d1,[old.intent('DEMO_B','buy')]+sell,a['sha256']);f=b['result']['fills']
        assert a['result']['fills'][0]['status']=='filled' and b['state']['risk_mode']==r02.REDUCE_ONLY and f[0]['reasons']==['REDUCE_ONLY'] and f[1]['status']=='filled' and not b['state']['holdings']
        return dict(original_zero_width_legacy=original['result']['fills'][0],paired_legacy=paired['result']['fills'][0],new_buy_blocked=f[0],new_sell=f[1],mode=b['state']['risk_mode'],nav=b['state']['nav'],gross=b['result']['gross_cents'])
    finally:p.close()


def a06():
    d=dl.DAYS[0];rows,states,s=fixture();l,m=old_market(rows,states);p=old.Portfolio(m);q=r02.Portfolio(s)
    try:
        intent=[old.intent('DEMO_A','buy')];head=q.initial_head
        with patch.dict(old.POLICY,{'notional':1}):
            a=p.apply(old.event(m,d,1,intent));b=step(q,s,d,intent,head)
            assert 'NOTIONAL' in a['result']['fills'][0]['reasons'] and a['config_sha256']==old.CONFIG and b['result']['fills'][0]['status']=='filled'
        try:q.policy['notional']=1
        except TypeError:immutable=True
        else:raise AssertionError('policy mutable')
        q._config=q._config.replace(b'"notional":500',b'"notional":1')
        try:q.audit(b['sha256'])
        except Denied as exc:reason=str(exc)
        else:raise AssertionError('config changed accepted')
        assert reason=='CONFIG_CHANGED'
        return dict(legacy=a['result']['fills'][0],legacy_config_pin=a['config_sha256'],r02=b['result']['fills'][0],r02_config_pin=b['binding']['config_pin'],immutable=immutable,modified_config_rejection=reason)
    finally:p.close();q.close();l.close()

if __name__=='__main__':
    failed=0
    for name,fn in [('A04',a04),('A05',a05),('A06',a06)]:
        try:print(json.dumps(dict(id=name,result='PASS',evidence=fn()),sort_keys=True),flush=True)
        except Exception as exc:failed+=1;print(json.dumps(dict(id=name,result='ERROR',error=repr(exc))),flush=True)
    sys.exit(bool(failed))
