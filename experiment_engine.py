"""E04 synthetic comparison on fixed five-session E02 paths, no live interfaces."""
import argparse
import hashlib
import json
from pathlib import Path
from statistics import mean
from gate import verify, Denied
from replay import canonical, digest, integer
import data_lake as dl
import portfolio_sim as ps
import model_gateway as mg
from alpha import draw
from walk_forward import sign_p

N=24
REGIMES=('trend','reversal','noise','stress')
ARMS=('cash','rule','random','single','single_repeat','multi','without_bull','without_bear','without_verifier','adaptive_rule')
ROLES={'single':('single',),'single_repeat':('single',)*3,'multi':('bull','bear','verifier')}
THRESHOLDS=(0,800,1100)
FOLDS=((0,5,8,10),(4,9,12,14),(8,13,16,24))
HORIZON=5
EMBARGO=5
FAMILY=tuple(a for a in ARMS if a!='multi')
PROTOCOL=dict(version=1,mode='synthetic_only',paths=N,regimes=REGIMES,arms=ARMS,roles=ROLES,
              thresholds=THRESHOLDS,folds=FOLDS,horizon=HORIZON,embargo=EMBARGO,primary='multi-vs-single_repeat',
              family=FAMILY,alpha=.05,policy=ps.CONFIG,model=mg.PROTOCOL,selection='top2-train-then-validation',
              source=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),orders_enabled=False)
PIN=digest(PROTOCOL)


def require(ok,code):
    if not ok: raise Denied(code)


def purge(candidates,evaluation,horizon=HORIZON,embargo=EMBARGO):
    """Half-open logical session label intervals; symmetric gap around evaluation."""
    integer(horizon,1,100); integer(embargo,0,100)
    a,b=tuple(candidates),tuple(evaluation)
    for i in a+b: integer(i,0,N-1)
    require(bool(b) and len(set(a))==len(a) and len(set(b))==len(b),'SPLIT')
    return tuple(i for i in sorted(a) if all(i*5+horizon+embargo<=j*5 or j*5+horizon+embargo<=i*5 for j in b))


def split(spec):
    require(spec in FOLDS,'FOLD'); start,v,t,end=spec
    test=tuple(range(t,end)); val=purge(range(v,t),test)
    train=purge(range(start,v),val+test)
    require(bool(train) and bool(val) and max(train)<min(val) and max(val)<min(test),'CHRONOLOGY')
    return train,val,test


class FrozenMarket(ps.Market):
    """Cache canonical snapshots from a private, fixed synthetic lake, never caller data."""
    def __init__(self,lake,states):
        super().__init__(lake,states); self._cache={}
    def snapshot(self,as_of,import_cutoff=dl.IMPORT):
        k=(as_of,import_cutoff)
        if k not in self._cache: self._cache[k]=canonical(super().snapshot(*k))
        return json.loads(self._cache[k])


def scenario(index,mutation=0):
    verify(); integer(index,0,N-1); integer(mutation,0,10000)
    regime=REGIMES[index%4]; lake=dl.Lake(); states=[]; previous={}; prior_finance=None
    try:
        for original in dl.fixture():
            r=json.loads(canonical(original)); e,d,k=r['entity'],r['day'],r['kind']
            if (k,e,d)==('bar','DEMO_C',dl.DAYS[3]): continue
            if k=='bar':
                j=dl.DAYS.index(d); p=previous.get(e,r['value']['close'])
                if e=='DEMO_A' and j==2: p=(p-100)//2
                noise=draw('E04',index,e,j,modulus=81)-40
                shift={'trend':55,'reversal':60 if j%2==0 else -60,'noise':0,'stress':-160 if j==3 else 0}[regime]
                p=max(150,p+noise+shift+(mutation if j==4 else 0)); previous[e]=p
                r['value']=dict(open=p,high=p+5,low=p-5,close=p,volume=10000)
                r['evidence_sha256']=digest(['synthetic_fixture',k,e,d,r['value']])
            if k=='finance':
                r['value']['profit']*=(-1 if index%3==0 else 1)
                if prior_finance is not None: r['supersedes']=digest(prior_finance)
                r['evidence_sha256']=digest(['synthetic_fixture',k,e,d,r['value']]); prior_finance=r
            lake.append(r)
        for j,d in enumerate(dl.DAYS):
            for e in dl.SYMBOLS:
                if (e=='DEMO_B' and j>=3) or (e=='DEMO_C' and j<2): continue
                states.append(ps.state_row(e,d,'suspended' if e=='DEMO_C' and j==3 else 'trading'))
        return lake,FrozenMarket(lake,states)
    except BaseException:
        lake.close(); raise


def vote(votes):
    p,n=votes.count('positive'),votes.count('nonpositive')
    return 'positive' if p>n else ('nonpositive' if n>p else 'abstain')


def research(market,day,entity,arm,index,threshold=0,isolated=False):
    require(arm in ARMS and threshold in THRESHOLDS and type(isolated) is bool,'ARM')
    ctx=mg.facts(market,day,entity); f={x['field']:x['value'] for x in ctx['facts']}
    active=f['tradable']==1; reports=[]; reserved=0; reason=None
    roles=ROLES.get('multi' if arm.startswith('without_') else arm,())
    for role in roles:
        req=mg.freeze(market,day,entity,role); reserved+=len(canonical(req))+mg.OUTPUT_LIMIT
        require(reserved<=mg.ARM_LIMIT,'BUDGET')
        try:
            report=mg.launch(market,req) if isolated else mg.frozen_report(req,canonical(mg.mock(req)))
            reports.append(mg.replay(market,report,report['report_sha256']))
        except Denied as exc:
            reason=str(exc); break
    if reason: stance='abstain'
    elif roles: stance=vote([r['response']['hypothesis'] for r in reports if arm!='without_'+r['request']['role']])
    elif arm=='cash': stance='abstain'
    elif arm=='random': stance='positive' if active and draw('E04-random',index,day,entity,modulus=2) else 'abstain'
    else: stance='positive' if active and f.get('previous_close',0)>threshold else 'abstain'
    return dict(entity=entity,stance=stance,context=ctx,reports=reports,reserved_bytes=reserved,
                logical_calls=len(roles),completed_calls=len(reports),failure=reason,actual_tokens=None,
                transport='isolated_mock' if isolated else 'inprocess_mock',orders_enabled=False)


def run_path(market,index,arm,threshold=0,isolated=False):
    verify(); require(digest(PROTOCOL)==PIN,'PROTOCOL_CHANGED'); integer(index,0,N-1)
    p=ps.Portfolio(market); commitments=[]
    try:
        for j,d in enumerate(dl.DAYS):
            # Only morning information and previous ledger state enter the intent generator.
            snap=market.snapshot(d+'T01:30:00Z'); _,statuses=ps.view(snap,d); old=p.audit()['state']; decisions=[]; intents=[]
            for e in sorted(statuses):
                r=research(market,d,e,arm,index,threshold,isolated); decisions.append(r)
                held=old['holdings'].get(e,{}).get('qty',0)
                if statuses[e]=='trading':
                    if r['stance']=='positive' and not held: intents.append(ps.intent(e,'buy'))
                    elif r['stance']=='nonpositive' and held>=100: intents.append(ps.intent(e,'sell'))
            # This is an internal deterministic commitment, NOT an external timestamp.
            body=dict(protocol=PIN,day=d,arm=arm,threshold=threshold,decision_pin=snap['pin'],previous_head=p.audit()['head'],decisions=decisions,intents=intents)
            commitments.append(dict(body,sha256=digest(body)))
            p.apply(ps.event(market,d,1 if j<2 else 2,intents))
        ledger=p.audit(); s=ledger['state']; require(s['curve'][0]==ps.BASE and len(s['curve'])==6,'CURVE')
        result=dict(index=index,regime=REGIMES[index%4],arm=arm,threshold=threshold,net_cents=s['nav']-ps.BASE,
                    max_drawdown_bp=ledger['events'][-1]['result']['max_drawdown_bp'],fees=s['fees'],slippage=s['slippage'],
                    curve=s['curve'],ledger=ledger,commitments=commitments,
                    valid=all(r['failure'] is None for c in commitments for r in c['decisions']),orders_enabled=False)
        return dict(result,sha256=digest(result))
    finally: p.close()


def choose(scores,spec):
    train,val,test=split(spec)
    require(set(scores)==set(THRESHOLDS),'CANDIDATES')
    def avg(c,ids): return mean(scores[c][i] for i in ids)
    rank=sorted(THRESHOLDS,key=lambda c:(-avg(c,train),c))[:2]
    best=min(rank,key=lambda c:(-avg(c,val),c))
    tr,va=avg(best,train),avg(best,val)
    b=dict(protocol=PIN,spec=spec,train=train,validation=val,test=test,shortlist=rank,threshold=best,
           train_mean=tr,validation_mean=va,overfit_warning=tr>0 and va<=0)
    return dict(b,freeze_sha256=digest(b))


def holm(values):
    require(set(values)==set(FAMILY) and all(type(p) in (int,float) and 0<=p<=1 for p in values.values()),'FAMILY')
    out={}; running=0
    for i,(k,p) in enumerate(sorted(values.items(),key=lambda x:(x[1],x[0]))):
        running=max(running,min(1,(len(values)-i)*p)); out[k]=running
    return out


def experiment():
    verify(); require(digest(PROTOCOL)==PIN,'PROTOCOL_CHANGED'); paths={}; scores={c:{} for c in THRESHOLDS}; frozen=[]
    # Training/validation results are generated only as each chronological block is reached.
    def candidates(i):
        if i in scores[0]: return
        lake,m=scenario(i)
        try:
            for c in THRESHOLDS: scores[c][i]=run_path(m,i,'adaptive_rule',c)['net_cents']
        finally: lake.close()
    for spec in FOLDS:
        tr,va,te=split(spec)
        for i in tr+va: candidates(i)
        model=choose(scores,spec)
        for i in te:
            lake,m=scenario(i)
            try:
                paths[i]={a:run_path(m,i,a,model['threshold'] if a=='adaptive_rule' else 0) for a in ARMS}
            finally: lake.close()
        oos=mean(paths[i]['adaptive_rule']['net_cents'] for i in te)
        frozen.append(dict(frozen=model,oos_mean=oos,oos_warning=model['validation_mean']>0 and oos<=0))
    hold=split(FOLDS[-1])[2]; differences={a:[paths[i]['multi']['net_cents']-paths[i][a]['net_cents'] for i in hold] for a in FAMILY}
    valid=all(paths[i][a]['valid'] for i in hold for a in ARMS)
    raw={a:sign_p(v) for a,v in differences.items()} if valid else None
    adj=holm(raw) if valid else None
    contrasts={a:dict(mean_difference_cents=mean(v),p_raw=raw[a] if valid else None,p_holm=adj[a] if valid else None,reject_at_05=adj[a]<.05 if valid else None) for a,v in differences.items()}
    summary={a:dict(mean_net_cents=mean(paths[i][a]['net_cents'] for i in hold),mean_drawdown_bp=mean(paths[i][a]['max_drawdown_bp'] for i in hold)) for a in ARMS}
    stability={g:{a:mean(paths[i][a]['net_cents'] for i in hold if REGIMES[i%4]==g) for a in ARMS} for g in REGIMES}
    body=dict(version=1,protocol=PROTOCOL,protocol_sha256=PIN,mode='synthetic_only',real_ai_evidence=False,real_model_allowed=False,real_data_allowed=False,orders_enabled=False,
              paths={str(i):v for i,v in paths.items()},freezes=frozen,holdout=hold,holdout_summary=summary,contrasts=contrasts,stability=stability,holdout_valid=valid)
    return dict(body,result_sha256=digest(body))


if __name__=='__main__':
    argparse.ArgumentParser(allow_abbrev=False).parse_args(); print(canonical(experiment()).decode('ascii'))
