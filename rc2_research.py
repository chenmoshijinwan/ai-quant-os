"""RC2-R03 synthetic research provenance. Historical RC1 remains read-only.
No network, real inference, actual market data or broker entrypoint.
"""
import argparse
import hashlib
import json
import os
import platform
import sqlite3
import stat
import sys
from pathlib import Path
from statistics import mean
from gate import verify, Denied
from replay import canonical, digest, unique, integer
import data_lake as dl
import portfolio_sim as ps
import model_gateway as mg
import experiment_engine as x
import research_rc1 as old
import rc2_data as r01
import rc2_risk as r02

ROOT = Path(__file__).resolve().parent
BASE = '78888f0557c03dc7bbcde75f7e24702f4be2c30b'
VERSION = 'RC2-R03'
LIMIT = 32_000_000
STAGES = ('registered', 'historical_candidates', 'strict_candidates', 'completed')
ZERO = '0'*64


def require(ok, code):
    if not ok: raise Denied(code)


def sha(raw): return hashlib.sha256(raw).hexdigest()


def read_file(path, limit=LIMIT):
    p=Path(path); s=p.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=limit,'FILE_TYPE_OR_SIZE')
    return p.read_bytes()


def inventory(root=None):
    """Conservative superset of project-local imports, including dynamically used modules.
    Runtime OS, shared libraries and stdlib are separate trusted prerequisites.
    """
    root=Path(ROOT if root is None else root); names=sorted(p.name for p in root.glob('*.py'))
    require('rc2_research.py' in names and 'rc2_risk.py' in names,'SOURCE_SCOPE')
    names+=['synthetic.json','H3-VM-PLAN.json']
    return {n:sha(read_file(root/n)) for n in names}


def inputs(i):
    integer(i,0,x.N-1); lake,m=x.scenario(i)
    try: return [row for row,t in lake._read()[0]],json.loads(m._states,object_pairs_hook=unique)
    finally: lake.close()


def source_for(i,reg):
    rows,states=inputs(i)
    return r01.Source(rows,states,reg['scenario_pins'][str(i)],reg['coverage_pin'])


def registration():
    verify(); require(digest(x.PROTOCOL)==x.PIN and mg.protocol_hash()==mg.PROTOCOL,'UPSTREAM_PROTOCOL')
    pins={str(i):r01.pin_of(*inputs(i)) for i in range(x.N)}
    return r01.clone(dict(version=VERSION,mode='synthetic_only',base_commit=BASE,files=inventory(),
        runtime=dict(python=platform.python_version(),implementation=platform.python_implementation(),
                     machine=platform.machine(),sqlite=sqlite3.sqlite_version,executable_sha256=sha(Path(sys.executable).read_bytes())),
        scenario_pins=pins,coverage_pin=r01.COVERAGE_PIN,risk_pin=r02.DEFAULT_PIN,risk_config=r02.config(),
        experiment_protocol=x.PROTOCOL,experiment_pin=x.PIN,model_pin=mg.PROTOCOL,
        thresholds=list(x.THRESHOLDS),folds=list(x.FOLDS),arms=list(x.ARMS),
        legacy_report_sha256=old.BASE_SHA,selection='top2-training-then-validation',
        transport='inprocess_mock_not_isolation_attestation',registration_scope='local_fixture_not_external_time',
        real_data_allowed=False,real_model_allowed=False,production_allowed=False,orders_enabled=False))


def check_registration(reg,pin):
    verify(); require(dl.hex64(pin) and type(reg) is dict and digest(reg)==pin,'REGISTRATION_PIN')
    require(canonical(reg)==canonical(registration()),'REGISTRATION_CONTENT')
    # Detect project modules resolved outside the pinned source tree. Not a defense against arbitrary Python execution.
    for name in reg['files']:
        if name.endswith('.py') and name[:-3] in sys.modules:
            mod=sys.modules[name[:-3]]
            require(Path(mod.__file__).resolve()==(ROOT/name).resolve(),'MODULE_ORIGIN')
    return pin


def trace(scores,spec,protocol):
    """Independent selection; exact score set (no test labels in the selection input)."""
    tr,va,te=x.split(tuple(spec)); ids=tr+va
    require(set(scores)=={str(c) for c in x.THRESHOLDS},'CANDIDATES')
    for c in scores:
        require(type(scores[c]) is dict and set(scores[c])=={str(i) for i in ids},'SCORE_SCOPE')
        for v in scores[c].values(): integer(v,-10**12,10**12)
    def avg(c,ix): return mean(scores[str(c)][str(i)] for i in ix)
    shortlist=sorted(x.THRESHOLDS,key=lambda c:(-avg(c,tr),c))[:2]
    best=min(shortlist,key=lambda c:(-avg(c,va),c)); a,b=avg(best,tr),avg(best,va)
    f=dict(protocol=protocol,spec=list(spec),train=list(tr),validation=list(va),test=list(te),shortlist=shortlist,
           threshold=best,train_mean=a,validation_mean=b,overfit_warning=a>0 and b<=0)
    return dict(f,freeze_sha256=digest(f))


def candidate_rows(run,protocol):
    cache={}; out=[]
    for spec in x.FOLDS:
        tr,va,_=x.split(spec); scores={str(c):{} for c in x.THRESHOLDS}
        for i in tr+va:
            for c in x.THRESHOLDS:
                if (i,c) not in cache: cache[i,c]=run(i,c)
                scores[str(c)][str(i)]=cache[i,c]
        out.append(dict(scores=scores,freeze=trace(scores,spec,protocol)))
    return out


def legacy_candidates():
    def run(i,c):
        lake,m=x.scenario(i)
        try: return x.run_path(m,i,'adaptive_rule',c)['net_cents']
        finally: lake.close()
    return candidate_rows(run,x.PIN)


def verify_legacy(rows,raw):
    """Recompute every score, not just selected threshold or a self-reported hash."""
    expected=legacy_candidates(); require(canonical(rows)==canonical(expected),'LEGACY_SCORE_RECOMPUTE')
    return old.accept_report(raw,expected)


class MorningMarket:
    """E03 compatibility adapter, accepts only strict R01 morning snapshot for one day."""
    def __init__(self,source,day,packet):
        self._day=day; self._raw=canonical(source.verify_snapshot(packet,day+'T01:30:00Z'))
    def snapshot(self,as_of,import_cutoff=dl.IMPORT):
        require(as_of==self._day+'T01:30:00Z' and import_cutoff==dl.IMPORT,'MORNING_ONLY')
        return json.loads(self._raw,object_pairs_hook=unique)


def path(source,index,arm,threshold,pin):
    require(type(source) is r01.Source and arm in x.ARMS and threshold in x.THRESHOLDS and dl.hex64(pin),'PATH_SCOPE')
    p=r02.Portfolio(source); commitments=[]
    try:
        head=p.initial_head; state=r02.initial(r02.config())
        for j,d in enumerate(r01.DAYS):
            morning,closing=source.day_packets(d); market=MorningMarket(source,d,morning)
            _,statuses=ps.view(market.snapshot(d+'T01:30:00Z'),d); decisions=[]; intents=[]
            for e in sorted(statuses):
                r=x.research(market,d,e,arm,index,threshold); decisions.append(r)
                held=state['holdings'].get(e,{}).get('qty',0)
                if statuses[e]=='trading':
                    if r['stance']=='positive' and not held: intents.append(ps.intent(e,'buy'))
                    elif r['stance']=='nonpositive' and held>=100: intents.append(ps.intent(e,'sell'))
            b=dict(registration_pin=pin,source_pin=source.source_pin,coverage_pin=source.coverage_pin,
                   config_pin=r02.DEFAULT_PIN,day=d,arm=arm,threshold=threshold,decision_pin=morning['sha256'],
                   previous_head=head,decisions=decisions,intents=intents)
            commitments.append(dict(b,sha256=digest(b)))
            event=r02.request(dict(version=r02.VERSION,mode='synthetic_only',day=d,window=1 if j<2 else 2,intents=intents,
                        decision_pin=morning['sha256'],execution_pin=closing['sha256'],config_pin=r02.DEFAULT_PIN,halt=False))
            row=p.apply(event,morning,closing,head); head=row['sha256']; state=row['state']
        ledger=p.audit(head); require(len(ledger['events'])==5 and len(state['curve'])==6,'PATH_CONTINUITY')
        result=dict(index=index,arm=arm,threshold=threshold,net_cents=state['nav']-r02.BASE,curve=state['curve'],
                    max_drawdown_bp=ledger['events'][-1]['result']['max_drawdown_bp'],ledger=ledger,commitments=commitments,
                    valid=all(r['failure'] is None for c in commitments for r in c['decisions']),orders_enabled=False)
        return dict(result,sha256=digest(result))
    finally: p.close()


def strict_candidates(reg,pin):
    sources={}
    def run(i,c):
        if i not in sources: sources[i]=source_for(i,reg)
        return path(sources[i],i,'adaptive_rule',c,pin)['net_cents']
    return candidate_rows(run,pin)


def verify_strict(rows,reg,pin):
    require(canonical(rows)==canonical(strict_candidates(reg,pin)),'STRICT_SCORE_RECOMPUTE')


def experiment(reg,pin,rows):
    """Fresh R02 paths; never overwrite RC1 or claim an empirical advantage."""
    paths={}
    for spec,record in zip(x.FOLDS,rows):
        f=trace(record['scores'],spec,pin); require(f==record['freeze'],'SELECTION')
        for i in f['test']:
            source=source_for(i,reg)
            paths[str(i)]={a:path(source,i,a,f['threshold'] if a=='adaptive_rule' else 0,pin) for a in x.ARMS}
    hold=x.split(x.FOLDS[-1])[2]
    summary={a:dict(mean_net_cents=mean(paths[str(i)][a]['net_cents'] for i in hold),
                    fills=sum(z['status']=='filled' for i in hold for e in paths[str(i)][a]['ledger']['events'] for z in e['result']['fills'])) for a in x.ARMS}
    body=dict(version=VERSION,registration_pin=pin,mode='synthetic_only',paths=paths,holdout=list(hold),summary=summary,
              candidate_pin=digest(rows),real_ai_evidence=False,real_data_allowed=False,real_model_allowed=False,
              production_allowed=False,orders_enabled=False)
    return dict(body,sha256=digest(body))


def chain(rows):
    head=ZERO; require(1<=len(rows)<=4,'JOURNAL_LENGTH')
    for i,(seq,raw,pin) in enumerate(rows,1):
        b=json.loads(raw,object_pairs_hook=unique)
        require(seq==i and type(raw) is bytes and raw==canonical(b) and set(b)=={'stage','previous','payload'}
                and b['stage']==STAGES[i-1] and b['previous']==head and digest(b)==pin,'JOURNAL_CHAIN')
        head=pin
    return head


def create_journal(path,payloads):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600); os.close(fd)
    db=sqlite3.connect(path)
    try:
        db.executescript("CREATE TABLE evidence(seq INTEGER PRIMARY KEY,body BLOB NOT NULL,head TEXT NOT NULL); CREATE TRIGGER no_update BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT,'append only'); END; CREATE TRIGGER no_delete BEFORE DELETE ON evidence BEGIN SELECT RAISE(ABORT,'append only'); END;")
        head=ZERO
        with db:
            for i,(stage,payload) in enumerate(zip(STAGES,payloads),1):
                b=dict(stage=stage,previous=head,payload=payload);head=digest(b);db.execute('INSERT INTO evidence VALUES(?,?,?)',(i,canonical(b),head))
        return head
    finally: db.close()


def journal_rows(path,head):
    require(dl.hex64(head),'CHECKPOINT_REQUIRED');read_file(path)
    db=sqlite3.connect(Path(path).absolute().as_uri()+'?mode=ro&immutable=1',uri=True)
    try: rows=db.execute('SELECT seq,body,head FROM evidence ORDER BY seq LIMIT 5').fetchall()
    finally: db.close()
    require(len(rows)==4 and chain(rows)==head,'CHECKPOINT')
    return [json.loads(r[1],object_pairs_hook=unique)['payload'] for r in rows]


def completion(report):
    return dict(report_sha256=digest(report),paths=sum(len(v) for v in report['paths'].values()),
                valid_paths=sum(p['valid'] for v in report['paths'].values() for p in v.values()),
                registration_pin=report['registration_pin'],candidate_pin=report['candidate_pin'],
                real_ai_evidence=False,orders_enabled=False,real_data_allowed=False,real_model_allowed=False,production_allowed=False)


def audit(journal,head,registration_pin,legacy_raw,report):
    """Independent semantic verification, including losing scores and entire new report."""
    verify(); reg,historical,strict,done=journal_rows(journal,head); check_registration(reg,registration_pin)
    verify_legacy(historical,legacy_raw); verify_strict(strict,reg,registration_pin)
    expected=experiment(reg,registration_pin,strict)
    require(canonical(report)==canonical(expected) and done==completion(expected),'EXPERIMENT_RECOMPUTE')
    check_registration(reg,registration_pin)
    return done


def write(path,obj):
    with Path(path).open('xb') as f: f.write(canonical(obj)+b'\n')


def run(reg,pin,output):
    check_registration(reg,pin); out=Path(output);out.mkdir(mode=0o700,exist_ok=False)
    write(out/'registration.json',reg)
    # Frozen registration is persisted before computing candidate scores; local ordering only.
    raw=read_file(ROOT/'E05-run'/'experiment.json'); historical=json.loads(read_file(ROOT/'E05-run'/'candidates.json'),object_pairs_hook=unique)
    verify_legacy(historical,raw); write(out/'legacy-candidates.json',historical)
    strict=strict_candidates(reg,pin);write(out/'strict-candidates.json',strict)
    report=experiment(reg,pin,strict);write(out/'experiment.json',report)
    check_registration(reg,pin);done=completion(report)
    head=create_journal(out/'evidence.sqlite',(reg,historical,strict,done));write(out/'acceptance.json',dict(done,checkpoint=head))
    return dict(done,checkpoint=head)


if __name__=='__main__':
    p=argparse.ArgumentParser(allow_abbrev=False); p.add_argument('--prepare',action='store_true');p.add_argument('--registration');p.add_argument('--pin');p.add_argument('--output');p.add_argument('--audit',action='store_true');p.add_argument('--head');a=p.parse_args()
    if a.prepare:
        require(not any((a.registration,a.pin,a.output,a.audit,a.head)),'ARGS'); print(canonical(registration()).decode())
    else:
        require(a.registration and a.pin and a.output,'ARGS'); reg=json.loads(read_file(a.registration),object_pairs_hook=unique)
        if a.audit:
            out=Path(a.output);require(a.head is not None,'CHECKPOINT_REQUIRED');require(canonical(reg)==canonical(journal_rows(out/'evidence.sqlite',a.head)[0]),'REGISTRATION_MISMATCH')
            result=audit(out/'evidence.sqlite',a.head,a.pin,read_file(ROOT/'E05-run'/'experiment.json'),json.loads(read_file(out/'experiment.json'),object_pairs_hook=unique))
        else: result=run(reg,a.pin,a.output)
        print(canonical(result).decode())
