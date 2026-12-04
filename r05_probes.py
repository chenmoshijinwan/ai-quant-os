"""R05 independent persisted portfolio and staged publication failure probes."""
import tempfile, sqlite3
from pathlib import Path
from unittest.mock import patch
import rc2_release as z
import rc2_research as r
import rc2_risk as p
from gate import Denied
from replay import canonical

def denied(fn):
    try:fn()
    except Denied as e:return str(e)
    raise AssertionError('unexpected acceptance')

def main():
    reg=r.registration();source=r.source_for(16,reg);d0,d1=p.dl.DAYS[:2]
    with tempfile.TemporaryDirectory() as t:
        root=Path(t);db=root/'portfolio.sqlite';q=p.Portfolio(source,db)
        a,b=source.day_packets(d0);v=q.apply(p.event(source,d0,1,[]),a,b,q.initial_head);head=v['sha256'];q.close()
        q=p.Portfolio(source,db);assert q.audit(head)['head']==head
        a,b=source.day_packets(d1);event=p.event(source,d1,1,[]);reason=denied(lambda:q.apply(event,a,b,q.initial_head));assert q.audit(head)['head']==head
        v2=q.apply(event,a,b,head);q.close();db2=sqlite3.connect(db);db2.executescript('DROP TRIGGER r02_d; DELETE FROM r02_events WHERE seq=2;');db2.close()
        q=p.Portfolio(source,db)
        try:rollback=denied(lambda:q.audit(v2['sha256']))
        finally:q.close()
        print(canonical(dict(probe='persisted_R02_reopen_stale_and_rollback',reopened=True,stale=reason,rollback=rollback)).decode())
        dest=root/'run';day=d1;market=r.MorningMarket(source,day,source.day_packets(day)[0]);prep=z.prepare()
        def actual_fault(out):
            out.mkdir();(out/'partial').write_bytes(b'synthetic');z.f.launch(market,day,'DEMO_A','unisolated')
        with patch.object(z.f,'run',side_effect=actual_fault):
            reason=denied(lambda:z.publish(dest,prep['registration_pin']));assert not dest.exists() and not dest.with_name('run.lock').exists() and not list(root.glob('.r05-stage-*'))
        print(canonical(dict(probe='actual_unisolated_worker_stage_abort',reason=reason,published=False,lock_removed=True,partial_removed=True)).decode())
if __name__=='__main__':main()
