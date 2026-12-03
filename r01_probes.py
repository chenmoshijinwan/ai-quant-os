"""Reproduce original RC1 findings and verify the same synthetic cases on R01.
No network, broker, real data or actual model execution.
"""
import copy
import json
import sys
import data_lake as dl
import portfolio_sim as ps
import rc2_data as r
from gate import Denied
from replay import digest


def denied(fn):
    try:fn()
    except Denied as e:return str(e)
    raise AssertionError('expected rejection')


def old_lake(rows):
    l=dl.Lake()
    for x in rows:l.append(x)
    return l


def p01(s,rows,states):
    l=old_lake(rows)
    try:
        old=l.snapshot(dl.LATE,dl.IMPORT);v=dl.View(old,old['snapshot_sha256']);d=dl.DAYS[1]
        rc1=[v.finance('DEMO_A',d)['value']['revenue'],len(v.news(d))]
        h=s.at(dl.LATE);rc2=[h.finance('DEMO_A',d)['value']['revenue'],len(h.news(d))]
        assert rc1==[95000,1] and rc2==[100000,0]
        return dict(rc1=rc1,rc2=rc2,fields=['revenue_cents','news_count'])
    finally:l.close()


def p02(s,rows,states):
    subset=[x for x in rows if x['entity']!='DEMO_B'];status=[x for x in states if x['entity']!='DEMO_B'];l=old_lake(subset)
    try:
        old=l.snapshot(dl.EARLY,dl.IMPORT);v=dl.View(old,old['snapshot_sha256']);u=v.universe(dl.DAYS[1]);q=v.quality(dl.DAYS[1])['status'];assert u==['DEMO_A'] and q=='pass'
        a=denied(lambda:r.Source(subset,status,r.DEMO_SOURCE_PIN,r.COVERAGE_PIN));b=denied(lambda:r.Source(subset,status,r.pin_of(subset,status),r.COVERAGE_PIN));assert a=='SOURCE_PIN' and b=='STATUS_COVERAGE'
        return dict(rc1_universe=u,rc1_quality=q,rc2_original_pin=a,rc2_recomputed_pin=b,rc2_correct_universe=s.at(dl.EARLY).universe(dl.DAYS[1]))
    finally:l.close()


def p03(s,rows,states):
    d=dl.DAYS[0];a,b=s.day_packets(d);fake=copy.deepcopy(a);x=fake['snapshot']['states'][0];x.update(available_at=d+'T23:00:00Z',imported_at='2026-02-03T00:00:00Z')
    fake['snapshot']['pin']=digest({k:v for k,v in fake['snapshot'].items() if k!='pin'});fake['sha256']=digest({k:v for k,v in fake.items() if k!='sha256'})
    _,old=ps.view(fake['snapshot'],d);assert old['DEMO_A']=='trading'
    rejected=denied(lambda:s.verify_snapshot(fake,d+'T01:30:00Z'));assert rejected=='UNTRUSTED_SNAPSHOT'
    p=r.BoundPortfolio(s)
    try:
        e=ps.event(s,d,1,[]);blocked=denied(lambda:p.apply(e,fake,b));assert blocked=='UNTRUSTED_SNAPSHOT';assert not p.audit(digest(p.binding))['events']
        accepted=p.apply(e,a,b);assert p.audit(accepted['sha256'])['events'][0]==accepted
        return dict(rc1_forged_state=old['DEMO_A'],rc2_snapshot_rejection=rejected,rc2_portfolio_rejection=blocked,valid_event_head=accepted['sha256'])
    finally:p.close()


if __name__=='__main__':
    rows,states=r.fixture_inputs();s=r.Source(rows,states,r.DEMO_SOURCE_PIN,r.COVERAGE_PIN);fail=0
    for name,fn in [('A01',p01),('A02',p02),('A03',p03)]:
        try:print(json.dumps(dict(id=name,result='PASS',evidence=fn(s,rows,states)),sort_keys=True),flush=True)
        except Exception as e:fail+=1;print(json.dumps(dict(id=name,result='ERROR',error=repr(e))),flush=True)
    sys.exit(bool(fail))
