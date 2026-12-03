"""E05 synthetic research registration, evidence journal, exact E04 replay and exports."""
import argparse
import hashlib
import html
import json
import os
import sqlite3
import stat
from datetime import datetime, timezone
from pathlib import Path
from gate import Denied, verify
from replay import canonical, digest, unique, integer
import experiment_engine as x

BASE_SHA='effad1a1b14df96877177d6aa4710ca17b4fd0f720ddde9782d0bd0d5ea2b315'
RESULT_SHA='d7874be8cb0edfe00d2860b9b2930ed307c02288cf7529651b59e7d537882893'
BASE_COMMIT='30e3ec6097bc8a5abb3aff95253d4557a19fc7de'
ROOT=Path(__file__).resolve().parent
STAGES=('registered','candidates','completed')
ZERO='0'*64
LIMIT=16_000_000


def require(ok, code):
    if not ok: raise Denied(code)


def sha(raw): return hashlib.sha256(raw).hexdigest()


def freeze():
    verify(); require(digest(x.PROTOCOL)==x.PIN,'E04_PROTOCOL')
    return dict(version=1,mode='synthetic_only',base_commit=BASE_COMMIT,baseline_sha256=BASE_SHA,
                e04_protocol_sha256=x.PIN,source_sha256={n:sha((ROOT/n).read_bytes()) for n in
                ('data_lake.py','portfolio_sim.py','model_gateway.py','experiment_engine.py','research_rc1.py')},
                hypothesis='multi-vs-single_repeat',candidate_thresholds=list(x.THRESHOLDS),
                registration='local_internal_not_external_timestamp',real_data_allowed=False,
                real_model_allowed=False,production_allowed=False,orders_enabled=False)


def candidates():
    """Recompute every train/validation candidate, no holdout scores consumed."""
    verify(); cache={c:{} for c in x.THRESHOLDS}; out=[]
    for spec in x.FOLDS:
        tr,va,te=x.split(spec)
        for i in tr+va:
            if i in cache[x.THRESHOLDS[0]]: continue
            lake,market=x.scenario(i)
            try:
                for c in x.THRESHOLDS: cache[c][i]=x.run_path(market,i,'adaptive_rule',c)['net_cents']
            finally: lake.close()
        rows={str(c):{str(i):cache[c][i] for i in tr+va} for c in x.THRESHOLDS}
        out.append(dict(scores=rows,freeze=x.choose(cache,spec)))
    return json.loads(canonical(out))


def validate_candidates(rows):
    require(type(rows) is list and len(rows)==len(x.FOLDS),'CANDIDATE_COUNT')
    for row,spec in zip(rows,x.FOLDS):
        tr,va,_=x.split(spec); require(type(row) is dict and set(row)=={'scores','freeze'},'CANDIDATE_SCHEMA')
        s=row['scores']; require(type(s) is dict and set(s)=={str(c) for c in x.THRESHOLDS},'THRESHOLDS')
        for c in s:
            require(type(s[c]) is dict and set(s[c])=={str(i) for i in tr+va},'SCORE_SCOPE')
            for v in s[c].values(): integer(v,-10**12,10**12)
        scores={int(c):{int(i):v for i,v in t.items()} for c,t in s.items()}
        require(canonical(row['freeze'])==canonical(x.choose(scores,spec)),'SELECTION_MISMATCH')


def accept_report(raw,rows):
    """Exact pinned E04 bytes; not an arbitrary external report verifier."""
    verify(); validate_candidates(rows)
    require(type(raw) is bytes and len(raw)<=LIMIT and sha(raw)==BASE_SHA,'BASELINE_BYTES')
    report=json.loads(raw,object_pairs_hook=unique)
    require(raw==canonical(report)+b'\n','CANONICAL_REPORT')
    require(report['result_sha256']==RESULT_SHA==digest({k:v for k,v in report.items() if k!='result_sha256'}),'RESULT_HASH')
    require(report['protocol_sha256']==x.PIN and canonical(report['protocol'])==canonical(x.PROTOCOL),'PROTOCOL')
    require(all(report[k] is False for k in ('real_ai_evidence','real_model_allowed','real_data_allowed','orders_enabled')),'PERMISSIONS')
    for row,old in zip(rows,report['freezes']): require(canonical(row['freeze'])==canonical(old['frozen']),'E04_FREEZE_MISMATCH')
    paths=[p for group in report['paths'].values() for p in group.values()]
    require(len(paths)==120 and all(p['valid'] for p in paths),'PATHS')
    return dict(version=1,source='v45_synthetic_research',mode='synthetic_only',report_sha256=BASE_SHA,
                result_sha256=RESULT_SHA,paths=len(paths),valid_paths=sum(p['valid'] for p in paths),
                decisions=sum(len(p['commitments']) for p in paths),holdout_paths=len(report['holdout']),
                holdout_summary=report['holdout_summary'],contrasts=report['contrasts'],
                candidate_scores_sha256=digest(rows),real_ai_evidence=False,real_model_allowed=False,
                real_data_allowed=False,production_allowed=False,orders_enabled=False)


def chain(records):
    previous=ZERO
    require(1<=len(records)<=len(STAGES),'LENGTH')
    for i,(seq,body_raw,head) in enumerate(records,1):
        require(seq==i and type(body_raw) is bytes and len(body_raw)<=LIMIT,'SEQUENCE')
        body=json.loads(body_raw,object_pairs_hook=unique)
        require(body_raw==canonical(body) and set(body)=={'stage','previous','payload'},'BODY')
        require(body['stage']==STAGES[i-1] and body['previous']==previous and digest(body)==head,'CHAIN')
        if i==1: require(canonical(body['payload'])==canonical(freeze()),'REGISTRATION')
        if i==2: validate_candidates(body['payload'])
        previous=head
    return previous


class Journal:
    """New synthetic journal only; no existing database accepted for writes."""
    def __init__(self,path):
        verify(); fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600); os.close(fd)
        self.db=sqlite3.connect(path)
        self.db.executescript('''CREATE TABLE evidence(seq INTEGER PRIMARY KEY, body BLOB NOT NULL, head TEXT NOT NULL);
            CREATE TRIGGER no_update BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT,'append only'); END;
            CREATE TRIGGER no_delete BEFORE DELETE ON evidence BEGIN SELECT RAISE(ABORT,'append only'); END;''')
    def rows(self): return self.db.execute('SELECT seq,body,head FROM evidence ORDER BY seq').fetchall()
    def append(self,stage,payload):
        verify()
        with self.db:
            self.db.execute('BEGIN IMMEDIATE'); rows=self.rows(); i=len(rows)
            require(i<len(STAGES) and stage==STAGES[i],'TRANSITION')
            body=dict(stage=stage,previous=chain(rows) if rows else ZERO,payload=payload)
            row=(i+1,canonical(body),digest(body)); chain(rows+[row]); self.db.execute('INSERT INTO evidence VALUES(?,?,?)',row)
        return row[2]
    def close(self): self.db.close()


def audit(path,pin,raw):
    """Read-only, trusted dedicated directory; pin must be retained separately."""
    verify(); p=Path(path); s=p.lstat(); require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=LIMIT,'JOURNAL_FILE')
    db=sqlite3.connect(p.absolute().as_uri()+'?mode=ro&immutable=1',uri=True)
    try: rows=db.execute('SELECT seq,body,head FROM evidence ORDER BY seq LIMIT 4').fetchall()
    finally: db.close()
    require(len(rows)==3 and chain(rows)==pin,'CHECKPOINT')
    trace=json.loads(rows[1][1])['payload']; summary=accept_report(raw,trace)
    require(canonical(summary)==canonical(json.loads(rows[2][1])['payload']),'COMPLETION')
    return dict(summary,checkpoint_sha256=pin,registration_scope='local_only',external_security_accepted=False)


def genesis(view,as_of):
    require(datetime.strptime(as_of,'%Y-%m-%dT%H:%M:%SZ').strftime('%Y-%m-%dT%H:%M:%SZ')==as_of,'TIME')
    return dict(version=1,source='quantdesk',mode='demo',as_of=as_of,
                metrics=dict(research_runs=view['paths'],validated_runs=view['valid_paths']))


def render(view):
    lines=[]
    for a in x.ARMS:
        row=view['holdout_summary'][a]; p=view['contrasts'].get(a,{}).get('p_holm')
        lines.append('<tr><th>'+html.escape(a)+'</th><td>'+str(row['mean_net_cents']/100)+'</td><td>'+str(row['mean_drawdown_bp'])+'</td><td>'+html.escape(str(p))+'</td></tr>')
    return ('<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
            '<title>V4.5-SYNTHETIC-RC1</title><style>body{font:16px system-ui;max-width:900px;margin:32px auto;padding:16px;background:#122030;color:#e1edf3}table{border-collapse:collapse;width:100%}td,th{padding:10px;text-align:left;border-bottom:1px solid #41576a}code{overflow-wrap:anywhere}strong{color:#f2cc90}</style>'
            '<h1>V4.5 合成研究控制台</h1><p><strong>NO-GO：真实模型、数据、订单与生产部署关闭</strong></p>'
            '<p>验证路径 '+str(view['valid_paths'])+'/'+str(view['paths'])+'；保留集 '+str(view['holdout_paths'])+'；本地登记，不具备外部时间证明。</p>'
            '<table><tr><th>实验组</th><th>平均净损益(元)</th><th>平均回撤(bp)</th><th>Holm P</th></tr>'+''.join(lines)+'</table><p>检查点 <code>'+html.escape(view['checkpoint_sha256'])+'</code></p></html>')


def write(path,raw):
    with path.open('xb') as f: f.write(raw)


def run(output):
    verify(); out=Path(output); out.mkdir(mode=0o700,exist_ok=False); j=Journal(out/'evidence.sqlite')
    try:
        j.append('registered',freeze()); rows=candidates(); j.append('candidates',rows)
        raw=canonical(x.experiment())+b'\n'; summary=accept_report(raw,rows)
        pin=j.append('completed',summary)
    finally: j.close()
    view=audit(out/'evidence.sqlite',pin,raw)
    write(out/'experiment.json',raw); write(out/'candidates.json',canonical(rows)+b'\n')
    write(out/'quantdesk-research.json',canonical(view)+b'\n')
    write(out/'quantdesk.json',canonical(genesis(view,datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')))+b'\n')
    write(out/'console.html',render(view).encode()); write(out/'checkpoint.txt',(pin+'\n').encode())
    return view


if __name__=='__main__':
    p=argparse.ArgumentParser(allow_abbrev=False); p.add_argument('--output',required=True)
    print(canonical(run(p.parse_args().output)).decode())
