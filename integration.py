"""S09 read-only synthetic report exchange, static HTML, aggregate GENESIS v1."""
import argparse
import html
import json
import math
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from gate import Denied, verify
from replay import canonical, digest, unique, integer
from evidence_core import run
from alpha import experiment as alpha
from walk_forward import experiment as walk
from hard_risk import KillSwitch, demo_inputs, preflight, CUTOFF
from pit import Ledger, timestamp

SOURCES = ('quantdesk', 'evidence', 'risk', 'alpha', 'walk')
VERSIONS = dict(quantdesk='0.3.5', evidence='S03-v1', risk='S05-v1', alpha='S07-v1', walk='S08-v1')
LIMIT = 2_000_000
QD_KEYS = 'symbol ts decision confidence stance capped_position reason key_risks invalidation evidence opinions vetoed veto_reasons degraded degraded_reason n_llm_calls model source context_digest'
STANCE = {'做多':2, '轻仓试多':1, '观望':0, '减仓':-1, '回避':-2}


def exact(obj, keys):
    if type(obj) is not dict or set(obj) != set(keys.split()): raise Denied('SCHEMA')


def number(v, lo, hi):
    if type(v) not in (int,float) or not lo<=v<=hi or not math.isfinite(v): raise Denied('NUMBER')


def text(v, limit=300):
    if type(v) is not str or len(v)>limit or any(ord(c)<32 for c in v): raise Denied('TEXT')


def texts(v):
    if type(v) is not list or len(v)>20: raise Denied('LIST')
    for item in v: text(item)


def flag(v):
    if type(v) is not bool: raise Denied('FLAG')


def qd_demo():
    return dict(symbol='DEMO',ts='2026-04-25T01:00:00Z',decision='观望',confidence='低',stance=0,
                capped_position=0,reason='synthetic fixture',key_risks=[],invalidation='synthetic only',
                evidence=[],opinions=[],vetoed=False,veto_reasons=[],degraded=True,degraded_reason='offline fixture',
                n_llm_calls=0,model='',source='rule_only',context_digest='')


def qd_summary(p):
    # Only the audited Decision.to_dict schema, synthetic subset. No production reports.
    exact(p,QD_KEYS)
    if p['symbol']!='DEMO' or p['source']!='rule_only' or p['n_llm_calls']!=0 or type(p['n_llm_calls']) is not int:
        raise Denied('NOT_SYNTHETIC_SUBSET')
    timestamp(p['ts'])
    if p['decision'] not in STANCE or p['confidence'] not in ('高','中','低','无'): raise Denied('ENUM')
    integer(p['stance'],-2,2)
    if p['stance']!=STANCE[p['decision']]: raise Denied('STANCE')
    number(p['capped_position'],0,1)
    for k in ('vetoed','degraded'): flag(p[k])
    if not p['degraded'] or p['model']!='' or p['context_digest']!='' or p['evidence']!=[] or p['opinions']!=[]:
        raise Denied('NOT_SYNTHETIC_SUBSET')
    if p['vetoed'] and p['capped_position']!=0: raise Denied('VETO_CONFLICT')
    for k in ('reason','invalidation','degraded_reason'): text(p[k])
    for k in ('key_risks','veto_reasons'): texts(p[k])
    return dict(degraded=True,vetoed=p['vetoed'],evidence_count=0,opinion_count=0)


def expected(source, blocked=False):
    if source=='quantdesk': return qd_demo()
    if source=='evidence':
        snapshot=json.loads(Path(__file__).with_name('synthetic.json').read_text())
        if blocked: snapshot['risk_veto']=True
        return run(snapshot)
    if source=='risk':
        l,k=Ledger(),KillSwitch()
        try:
            p,q,i=demo_inputs(l)
            if blocked: k.activate()
            return preflight(l,CUTOFF,p,q,i,k)
        finally: l.close(); k.close()
    if source=='alpha': return alpha()
    if source=='walk': return walk()
    raise Denied('SOURCE')


def envelope(source,payload):
    if source not in SOURCES: raise Denied('SOURCE')
    body=dict(version=1,source=source,producer_version=VERSIONS[source],mode='synthetic_only',payload=payload)
    return dict(body,sha256=digest(body))


def adapt(source, obj):
    verify(); exact(obj,'version source producer_version mode payload sha256')
    if source not in SOURCES or type(obj['version']) is not int or obj['version']!=1 or obj['source']!=source or obj['producer_version']!=VERSIONS[source] or obj['mode']!='synthetic_only': raise Denied('VERSION_OR_SOURCE')
    p=obj['payload']
    if canonical(obj)!=canonical(envelope(source,p)): raise Denied('HASH')
    if source=='quantdesk': summary=qd_summary(p); validation='schema_only'
    else:
        if canonical(p)!=canonical(expected(source)):
            if source not in ('risk','evidence') or canonical(p)!=canonical(expected(source,True)): raise Denied('REPLAY_MISMATCH')
        validation='recomputed'
        if source=='evidence': summary=dict(nodes=len(p['steps']),status=p['status'],chain_sha256=p['chain_sha256'])
        elif source=='risk': summary=dict(status=p['status'],reasons=p['reasons'],policy_sha256=p['policy_sha256'])
        elif source=='alpha': summary=dict(runs=len(p['runs']),comparison=p['primary_contrast'])
        else: summary=dict(paths=len(p['runs']),contrasts=p['holdout_contrasts'],stability=p['stability'])
    return dict(source=source,status='accepted',validation=validation,mode='synthetic_only',orders_enabled=False,summary=summary,sha256=obj['sha256'])


def read(root, source):
    if source not in SOURCES: raise Denied('SOURCE')
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        f=os.open(source+'.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
        with os.fdopen(f,'rb') as stream:
            s=os.fstat(stream.fileno())
            if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_size>LIMIT: raise Denied('FILE')
            raw=stream.read(LIMIT+1)
    finally: os.close(fd)
    if len(raw)>LIMIT: raise Denied('FILE')
    return json.loads(raw.decode('utf-8'),object_pairs_hook=unique)


def collect(root):
    verify(); reports=[]
    for source in SOURCES:
        try: reports.append(adapt(source,read(root,source)))
        except FileNotFoundError: reports.append(dict(source=source,status='missing',summary=None))
        except (OSError,ValueError,TypeError,OverflowError,RecursionError,KeyError): reports.append(dict(source=source,status='rejected',summary=None))
    return dict(version=1,mode='synthetic_only',real_ai_evidence=False,orders_enabled=False,reports=reports)


def demo():
    return dict(version=1,mode='synthetic_only',real_ai_evidence=False,orders_enabled=False,
                reports=[adapt(s,envelope(s,expected(s))) for s in SOURCES])


def genesis(view, as_of):
    timestamp(as_of)
    if not as_of.endswith('Z'): raise Denied('UTC_REQUIRED')
    rows=view['reports']
    return dict(version=1,source='quantdesk',as_of=as_of,mode='demo',metrics=dict(
        research_runs=sum(r['status']=='accepted' for r in rows),
        validated_runs=sum(r['status']=='accepted' and r['validation']=='recomputed' for r in rows)))


def render(view):
    # No scripts, links, external assets, forms or untrusted markup.
    cards=[]
    for row in view['reports']:
        label=html.escape(row['source']); status=html.escape(row['status'])
        value=html.escape(json.dumps(row.get('summary'),ensure_ascii=False,indent=2))
        validation=html.escape(row.get('validation','unavailable'))
        summary=row.get('summary') or {}
        table=''
        if row['source']=='walk' and 'stability' in summary:
            table='<table><tr><th>环境</th><th>自适应</th><th>lag1</th><th>lag4</th></tr>'+''.join(
                '<tr><th>'+html.escape(k)+'</th>'+''.join(f'<td>{v[a]:+.4f}%</td>' for a in ('adaptive','lag1','lag4'))+'</tr>' for k,v in summary['stability'].items())+'</table>'
        cards.append(f'<section><h2>{label}</h2><p>{status} / {validation}</p>{table}<pre>{value}</pre></section>')
    return ('<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
            '<title>V4.4 S09 Research Console</title><style>body{font:16px system-ui;background:#101b29;color:#e1e9f1;margin:32px}main{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:16px}section{background:#1c2b3c;border:1px solid #3a5065;border-radius:12px;padding:18px}pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:13px}h2{color:#8ed9c8}strong{color:#f2cc90}table{border-collapse:collapse;width:100%;font-size:13px}th,td{border-bottom:1px solid #3a5065;padding:6px;text-align:left}</style>'
            '<h1>V4.4 S09 · 研究控制台</h1><p><strong>合成数据 / 真实交易关闭 / 非真实 AI 证据</strong></p><main>'+''.join(cards)+'</main></html>')


def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--inbox',help='dedicated synthetic report directory; never production data')
    parser.add_argument('--format',choices=('json','html','genesis'),default='json')
    args=parser.parse_args(); view=collect(args.inbox) if args.inbox else demo()
    if args.format=='html': print(render(view))
    elif args.format=='genesis': print(canonical(genesis(view,datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))).decode())
    else: print(canonical(view).decode())


if __name__=='__main__': main()
