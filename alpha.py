"""S07: preregistered synthetic paired experiment; never executes orders."""
import argparse
import json
import math
from statistics import mean, stdev
from gate import Denied, verify
from replay import canonical, digest, integer

ARMS = ('rule', 'single_mock', 'multi_mock', 'random', 'without_bull', 'without_bear', 'without_verifier')
REGIMES = ('trend', 'reversal', 'noise', 'stress')
SEEDS = (11, 23, 37, 53, 71, 89)
COSTS = (0, 10, 30)  # round-trip basis points
BASE = 10000000  # virtual cents
STEPS = 32
BUDGET_BP = 2000
DD_BP = 1000
LOSS_BP = 300
PROTOCOL = ('S07-v1', ARMS, REGIMES, SEEDS, COSTS, BASE, STEPS, BUDGET_BP, DD_BP, LOSS_BP,
            'primary:multi_mock-rule@10bp', 'paired_stratified_bootstrap:1000:95%')
PROTOCOL_HASH = digest(PROTOCOL)


def draw(*parts, modulus):
    return int(digest(parts)[:16], 16) % modulus


def path(regime, seed):
    if regime not in REGIMES or seed not in SEEDS:
        raise Denied('UNREGISTERED_PATH')
    result = []
    prev = 0
    for i in range(STEPS):
        noise = draw('market', regime, seed, i, modulus=401)-200
        if regime == 'trend': value = prev//2+noise+40
        elif regime == 'reversal': value = -prev//2+noise
        elif regime == 'stress': value = -1800 if i in (12, 24) else noise
        else: value = noise
        result.append(value); prev = value
    return tuple(result)


def signal(arm, history, seed, step):
    if arm not in ARMS: raise Denied('UNKNOWN_ARM')
    if not history: return False
    last = history[-1]
    avg = sum(history[-3:])
    bull = int(last > 0)
    bear = -int(avg < 0)
    verifier = int(len(history)>=3 and avg>0)
    if arm == 'rule': return last > 0
    if arm == 'single_mock': return avg > 0
    if arm == 'random': return draw('random', seed, step, modulus=2)==1
    score = (0 if arm=='without_bull' else bull)+(0 if arm=='without_bear' else bear)+(0 if arm=='without_verifier' else verifier)
    return score >= 1


def metrics(equities):
    returns = [(b-a)/a for a,b in zip(equities,equities[1:])]
    sigma = stdev(returns) if len(returns)>1 else 0
    peak = equities[0]; dd = 0
    for value in equities:
        peak = max(peak,value); dd = max(dd,(peak-value)/peak)
    return {'return_pct': round(100*(equities[-1]/equities[0]-1),8),
            'max_drawdown_pct':round(dd*100,8),
            'sharpe_per_step':round(mean(returns)/sigma,8) if sigma else None}


def simulate(arm, tape, seed, cost_bp):
    """One-step fully settled notional bets; no shares, quotes or broker orders."""
    verify()
    if arm not in ARMS or cost_bp not in COSTS or type(cost_bp) is not int or seed not in SEEDS:
        raise Denied('UNREGISTERED_EXPERIMENT')
    if type(tape) not in (tuple,list) or len(tape)!=STEPS: raise Denied('INVALID_TAPE')
    for v in tape: integer(v,-9000,9000)
    nav=peak=BASE; gross=cost=trades=0; stopped=False; history=[]; rows=[]; equities=[nav]
    for i,ret in enumerate(tape):
        # Position is decided exclusively from previously settled returns.
        active=not stopped and signal(arm,tuple(history),seed,i)
        notional=nav*BUDGET_BP//10000 if active else 0
        pnl=notional*ret//10000
        fee=(notional*cost_bp+9999)//10000
        previous=nav; nav+=pnl-fee; peak=max(peak,nav)
        gross+=pnl; cost+=fee; trades+=int(active)
        if (peak-nav)*10000>=peak*DD_BP or (previous-nav)*10000>=previous*LOSS_BP: stopped=True
        rows.append({'step':i,'notional':notional,'gross':pnl,'cost':fee,'equity':nav,'stopped':stopped})
        equities.append(nav); history.append(ret)
    return {'arm':arm,'cost_bp':cost_bp,'final_cents':nav,'gross_cents':gross,'cost_cents':cost,
            'net_cents':nav-BASE,'trades':trades,'rows':rows,**metrics(equities),'orders_enabled':False}


def paired_ci(groups):
    """Fixed stratified paired path bootstrap, descriptive for synthetic worlds."""
    if len(groups)!=len(REGIMES) or any(len(g)!=len(SEEDS) for g in groups): raise Denied('INVALID_PAIRS')
    flat=[v for group in groups for v in group]; estimates=[]
    for b in range(1000):
        estimates.append(mean(g[draw('bootstrap',b,j,k,modulus=len(g))] for j,g in enumerate(groups) for k in range(len(g))))
    estimates.sort()
    return {'mean_pp':round(mean(flat),8),'lo_pp':round(estimates[24],8),'hi_pp':round(estimates[974],8),'paired_paths':len(flat)}


def experiment():
    verify()
    runs=[]; primary=[[] for _ in REGIMES]
    for j,regime in enumerate(REGIMES):
        for seed in SEEDS:
            tape=path(regime,seed)
            for cost in COSTS:
                results=[simulate(arm,tape,seed,cost) for arm in ARMS]
                if cost==10: primary[j].append((results[2]['final_cents']-results[0]['final_cents'])*100/BASE)
                for result in results: runs.append({'regime':regime,'seed':seed,'tape_sha256':digest(tape),**result})
    summary=[]
    for arm in ARMS:
        for cost in COSTS:
            subset=[r for r in runs if r['arm']==arm and r['cost_bp']==cost]
            summary.append({'arm':arm,'cost_bp':cost,'paths':len(subset),
                            'mean_return_pct':round(mean(r['return_pct'] for r in subset),8),
                            'mean_gross_cents':round(mean(r['gross_cents'] for r in subset),8),
                            'mean_cost_cents':round(mean(r['cost_cents'] for r in subset),8),
                            'mean_drawdown_pct':round(mean(r['max_drawdown_pct'] for r in subset),8)})
    body={'version':1,'protocol_sha256':PROTOCOL_HASH,'mode':'synthetic_only','real_ai_evidence':False,
          'orders_enabled':False,'primary_contrast':paired_ci(primary),'summary':summary,'runs':runs}
    return {**body,'result_sha256':digest(body)}


if __name__=='__main__':
    argparse.ArgumentParser(allow_abbrev=False).parse_args()
    print(canonical(experiment()).decode('ascii'))
