"""S08: fixed synthetic chronological validation, not a trading engine."""
import argparse
from dataclasses import dataclass, asdict
from math import comb
from statistics import mean
from gate import Denied, verify
from replay import canonical, digest, integer
from alpha import draw, REGIMES, SEEDS, BASE, BUDGET_BP, DD_BP, LOSS_BP, metrics

N, H, GAP, COST = 180, 3, 2, 10
CANDIDATES = (2, 4, 8)
THRESHOLDS = (0, 50, 100)
FOLDS = ((8, 56, 80, 100), (28, 76, 100, 120), (48, 96, 120, 140))
HOLDOUT = (88, 136, 160, 180)
BENCHMARKS = ('lag1', 'lag4', 'cash')
PROTOCOL = ('S08-v1', N, H, GAP, COST, CANDIDATES, THRESHOLDS, FOLDS, HOLDOUT,
            REGIMES, SEEDS, BASE, BUDGET_BP, DD_BP, LOSS_BP, BENCHMARKS,
            'mean-net-cents', 'exact-two-sided-sign-test', 'Holm-3', 'holdout-only')
PROTOCOL_HASH = digest(PROTOCOL)


def tape(regime, seed):
    if regime not in REGIMES or type(seed) is not int or seed not in SEEDS:
        raise Denied('UNREGISTERED_PATH')
    values = []
    prev = 0
    for t in range(N):
        noise = draw('S08', regime, seed, t, modulus=401)-200
        if regime == 'trend': value = prev//2+noise+40
        elif regime == 'reversal': value = -prev//2+noise
        elif regime == 'stress': value = -1800 if t % 37 == 25 else noise
        else: value = noise
        values.append(value)
        prev = value
    return tuple(values)


def validate(data):
    if type(data) not in (list, tuple) or len(data) != N:
        raise Denied('INVALID_TAPE')
    for value in data: integer(value, -9000, 9000)
    return tuple(data)


def purge(candidates, evaluation, horizon=H, embargo=GAP):
    """Remove overlapping inclusive label intervals plus gap on both sides."""
    integer(horizon, 1, N); integer(embargo, 0, N)
    candidates, evaluation = tuple(candidates), tuple(evaluation)
    for t in candidates: integer(t, 0, N-horizon)
    for t in evaluation: integer(t, 0, N-1)
    if not evaluation or len(set(evaluation)) != len(evaluation) or len(set(candidates)) != len(candidates):
        raise Denied('INVALID_SPLIT')
    return tuple(t for t in sorted(candidates) if all(
        t+horizon-1 < e-embargo or t > e+horizon-1+embargo for e in evaluation))


def split(spec):
    if spec not in FOLDS+(HOLDOUT,): raise Denied('UNREGISTERED_FOLD')
    start, val, test, end = spec
    evaluation = tuple(range(test, end))
    train = purge(range(start, val), range(val, test))
    validation = purge(range(val, test), evaluation)
    return train, validation, evaluation


@dataclass(frozen=True)
class Frozen:
    lookback: int
    threshold: int


def feature(data, t, lookback):
    return sum(data[t-lookback:t])//lookback


def active(data, t, params):
    return feature(data, t, params.lookback) > params.threshold


def fit(data, train, lookback):
    # Fit thresholds on forward H-step labels, net of one assumed round-trip cost.
    # Only training indices whose labels finish before the validation gap are supplied.
    scores = [(sum((sum(data[t:t+H])-COST) for t in train
                   if active(data,t,Frozen(lookback, threshold))), threshold)
              for threshold in THRESHOLDS]
    return Frozen(lookback, max(scores, key=lambda x:(x[0],-x[1]))[1])


def evaluate(data, indices, params):
    nav = peak = BASE; gross = cost = 0; stopped = False; rows = []; equities = [nav]
    for t in indices:
        use = not stopped and params is not None and active(data,t,params)
        notional = nav*BUDGET_BP//10000 if use else 0
        pnl = notional*data[t]//10000; fee = (notional*COST+9999)//10000
        previous = nav; nav += pnl-fee; peak = max(peak,nav)
        gross += pnl; cost += fee
        stopped = stopped or (peak-nav)*10000 >= peak*DD_BP or (previous-nav)*10000 >= previous*LOSS_BP
        rows.append((t,notional,pnl,fee,nav,stopped)); equities.append(nav)
    return dict(net_cents=nav-BASE,gross_cents=gross,cost_cents=cost,rows=rows,**metrics(equities))


def freeze(data, spec):
    train, val, test = split(spec)
    # Only the prefix that may be known before the test is passed into fitting.
    prefix = tuple(data[:test[0]-GAP])
    candidates = []
    for lb in CANDIDATES:
        params = fit(prefix,train,lb)
        tr = evaluate(prefix,train,params)['net_cents']
        va = evaluate(prefix,val,params)['net_cents']
        candidates.append(dict(params=asdict(params),train_net=tr,val_net=va))
    chosen = max(candidates,key=lambda c:(c['val_net'],-c['params']['lookback']))
    # Train/validation rates are normalized by period count; flag is descriptive.
    gap = chosen['train_net']/len(train)-chosen['val_net']/len(val)
    report = dict(spec=spec,train=train,validation=val,test=test,candidates=candidates,
                  chosen=chosen['params'],train_val_gap_cents_per_step=round(gap,8),
                  overfit_warning=chosen['train_net']>0 and chosen['val_net']<=0,
                  prefix_sha256=digest(prefix))
    return dict(report,freeze_sha256=digest(report))


def run_fold(data, spec):
    verify(); data = validate(data)
    frozen = freeze(data,spec)
    test = frozen['test']
    arms = {'adaptive':Frozen(**frozen['chosen']), 'lag1':Frozen(1,0),
            'lag4':Frozen(4,0), 'cash':None}
    results = {name:evaluate(data,test,params) for name,params in arms.items()}
    chosen = next(c for c in frozen['candidates'] if c['params']==frozen['chosen'])
    val_rate = chosen['val_net']/len(frozen['validation'])
    oos_rate = results['adaptive']['net_cents']/len(test)
    return dict(freeze=frozen,results=results,
                val_oos_gap_cents_per_step=round(val_rate-oos_rate,8),
                oos_warning=val_rate>0 and oos_rate<=0,orders_enabled=False)


def sign_p(differences):
    n = sum(v!=0 for v in differences)
    wins = sum(v>0 for v in differences)
    if not n: return 1.0
    return min(1.0,2*sum(comb(n,i) for i in range(min(wins,n-wins)+1))/2**n)


def holm(pvalues):
    """Holm step-down adjustment over the entire fixed hypothesis family."""
    if set(pvalues)!=set(BENCHMARKS) or any(type(p) not in (int,float) or not 0<=p<=1 for p in pvalues.values()):
        raise Denied('INVALID_HYPOTHESIS_FAMILY')
    out = {}; running = 0.0
    for i,(key,p) in enumerate(sorted(pvalues.items(),key=lambda x:(x[1],x[0]))):
        running = max(running,min(1.0,(len(pvalues)-i)*p)); out[key]=round(running,12)
    return out


def experiment():
    verify(); runs = []
    for regime in REGIMES:
        for seed in SEEDS:
            data = tape(regime,seed)
            runs.append(dict(regime=regime,seed=seed,tape_sha256=digest(data),
                             folds=[run_fold(data,spec) for spec in FOLDS],holdout=run_fold(data,HOLDOUT)))
    contrasts = {b:[r['holdout']['results']['adaptive']['net_cents']-r['holdout']['results'][b]['net_cents'] for r in runs] for b in BENCHMARKS}
    raw = {b:sign_p(v) for b,v in contrasts.items()}; adjusted = holm(raw)
    stability = {g:{a:round(mean(r['holdout']['results'][a]['return_pct'] for r in runs if r['regime']==g),8)
                    for a in ('adaptive',)+BENCHMARKS} for g in REGIMES}
    report = dict(version=1,protocol_sha256=PROTOCOL_HASH,mode='synthetic_only',real_ai_evidence=False,
                  orders_enabled=False,runs=runs,holdout_contrasts={b:dict(mean_difference_pp=round(mean(contrasts[b])*100/BASE,8),
                  p_raw=raw[b],p_holm=adjusted[b],reject_at_05=adjusted[b]<0.05) for b in BENCHMARKS},
                  stability=stability)
    return dict(report,result_sha256=digest(report))


if __name__=='__main__':
    argparse.ArgumentParser(allow_abbrev=False).parse_args()
    print(canonical(experiment()).decode('ascii'))
