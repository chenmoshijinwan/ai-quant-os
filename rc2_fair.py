"""RC2-R04: bounded synthetic isolation receipts and exposure-aware research evaluation.
No live inference, network transport, account data, or trading API.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import secrets
import select
import socket
import statistics
import subprocess
import sys
import tempfile
import time
sys.path.insert(0, str(Path(__file__).resolve().parent))
from gate import verify, Denied
from replay import canonical, digest, unique
import h1
import data_lake as dl
import portfolio_sim as ps
import model_gateway as mg
import experiment_engine as x
import rc2_research as r3
import rc2_risk as r2
import rc2_data as r1
from trusted_tools import openssl as openssl_bin

ROOT=Path(__file__).resolve().parent
VERSION='RC2-R04'
ROLES=('single','single','single','bull','bear','verifier')
LIMIT=65536
# Fixed before the experiment; no tuning against outcomes. All paths must qualify.
FAIR=dict(min_fills=2,min_active_days=2,min_mean_gross_bp=10,max_daily_symbol_gap_bp=25,
          max_daily_gross_gap_bp=25,min_paths=8,primary='multi-vs-single_repeat',
          metric='unannualized_daily_mean_over_sample_sd',matching='all_holdout_paths_no_ex_post_selection')
FAULTS=('none','unisolated','timeout','bad_nonce','invented_fact','crash','extra','oversize')

def req(ok,code):
    if not ok: raise Denied(code)

def status(pid):
    fields={k:v.strip() for line in Path(f'/proc/{pid}/status').read_text().splitlines() if ':' in line for k,v in [line.split(':',1)]}
    return {k:fields[k] for k in ('Uid','Gid','Groups','CapEff','CapPrm','CapAmb','NoNewPrivs','Seccomp','Seccomp_filters')}

def check_status(s,parent_filters):
    req(set(s)=={'Uid','Gid','Groups','CapEff','CapPrm','CapAmb','NoNewPrivs','Seccomp','Seccomp_filters'},'PROC_SCHEMA')
    req(s['Uid'].split()==s['Gid'].split()==['65534']*4 and not s['Groups'] and all(int(s[k],16)==0 for k in ('CapEff','CapPrm','CapAmb')),'PRIVILEGE')
    req(s['NoNewPrivs']=='1' and s['Seccomp']=='2' and int(s['Seccomp_filters'])>=parent_filters+2,'SECCOMP')

def probe(canary):
    result={}
    for name,mode in [('read','rb'),('write','wb')]:
        try:
            with open(canary,mode): pass
        except OSError: result[name]=True
        else: result[name]=False
    for name,operation in [('socket',lambda:socket.socket().close()),('signal',lambda:os.kill(os.getpid(),0))]:
        try: operation()
        except PermissionError: result[name]=True
        else: result[name]=False
    Path('/tmp/test').write_text('synthetic');result['scratch']=Path('/tmp/test').read_text()=='synthetic'
    return result

def worker(jail,canary,fault):
    if fault!='unisolated': h1.isolate(jail)
    # Parent inspects /proc while child is blocked awaiting request.
    print('READY',flush=True)
    obj=mg.read_json(sys.stdin.buffer.read(LIMIT+1),LIMIT)
    if fault=='timeout': time.sleep(60)
    if fault=='crash': raise RuntimeError('synthetic crash')
    if fault=='oversize': print('x'*(LIMIT+1),flush=True);return
    reports=[mg.mock(r) for r in obj['requests']]
    if fault=='invented_fact': reports[0]['citations'][0]['value']+=1
    body=dict(nonce='bad' if fault=='bad_nonce' else obj['nonce'],responses=reports,probes=probe(canary))
    if fault=='extra': body['instruction']='invalid'
    print(canonical(body).decode(),flush=True)

def frozen_requests(market,day,entity):
    return [mg.freeze(market,day,entity,role) for role in ROLES]

def exchange(p,raw,timeout):
    """Bound both pipe traffic and wall time; no unbounded communicate capture."""
    deadline=time.monotonic()+timeout;remaining=memoryview(raw);result=bytearray()
    infd=p.stdin.fileno();outfd=p.stdout.fileno();os.set_blocking(infd,False);os.set_blocking(outfd,False)
    eof=False
    while not eof or remaining:
        left=deadline-time.monotonic();req(left>0,'WORKER_TIMEOUT')
        rd,wr,_=select.select([] if eof else [outfd],[infd] if remaining else [],[],left)
        req(bool(rd or wr),'WORKER_TIMEOUT')
        if wr:
            try: n=os.write(infd,remaining);remaining=remaining[n:]
            except (BrokenPipeError,BlockingIOError):
                if p.poll() is not None: raise Denied('WORKER_EXIT') from None
                continue
            if not remaining:p.stdin.close()
        if rd:
            try: b=os.read(outfd,min(8192,LIMIT+1-len(result)))
            except BlockingIOError:continue
            if not b:eof=True
            else:result.extend(b);req(len(result)<=LIMIT,'OUTPUT_LIMIT')
    p.wait(timeout=max(.001,deadline-time.monotonic()));return bytes(result)

def launch(market,day,entity,fault='none'):
    verify();req(fault in FAULTS,'FAULT');req(sys.platform.startswith('linux') and os.geteuid()==0,'ISOLATION_UNAVAILABLE')
    requests=frozen_requests(market,day,entity);nonce=secrets.token_hex(32);before=int(status(os.getpid())['Seccomp_filters'])
    raw=canonical(dict(nonce=nonce,requests=requests));req(len(raw)<=LIMIT,'INPUT_LIMIT')
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp);jail=root/'jail';jail.mkdir();(jail/'tmp').mkdir();(jail/'tmp').chmod(0o1777)
        canary=root/'outside-synthetic';canary.write_bytes(b'synthetic-canary');canary.chmod(0o666)
        args=[sys.executable,'-I','-S','-B',str(ROOT/'rc2_fair.py'),'--worker',str(jail),str(canary),fault]
        with tempfile.TemporaryFile() as output:
            # stdout pipe used for bounded readiness; worker output bounded by fixed trusted code.
            p=subprocess.Popen(args,cwd=tmp,env={'HOME':'/','TMPDIR':'/tmp','PATH':'/usr/bin:/bin','LANG':'C'},stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=output,close_fds=True,start_new_session=True)
            try:
                req(bool(select.select([p.stdout],[],[],8)[0]),'READY_TIMEOUT');req(os.read(p.stdout.fileno(),6)==b'READY\n','READY')
                observed=status(p.pid);check_status(observed,before)
                # /proc/root may be inaccessible after privilege drop; do not assert it was inspected if not.
                try: a=os.stat(f'/proc/{p.pid}/root');b=jail.stat();root_checked=(a.st_dev,a.st_ino)==(b.st_dev,b.st_ino);req(root_checked,'JAIL_ROOT')
                except PermissionError: root_checked=None
                result=exchange(p,raw,.5 if fault=='timeout' else 8)
                req(p.returncode==0,'WORKER_EXIT');req(len(result)<=LIMIT,'OUTPUT_LIMIT')
                obj=mg.read_json(result,LIMIT);dl.exact(obj,'nonce responses probes');req(obj['nonce']==nonce,'NONCE')
                req(obj['probes']==dict(read=True,write=True,socket=True,signal=True,scratch=True) and canary.read_bytes()==b'synthetic-canary','PROBE')
                req(type(obj['responses']) is list and len(obj['responses'])==len(requests),'RESPONSE_COUNT')
                reports=[mg.frozen_report(r,canonical(v)) for r,v in zip(requests,obj['responses'])]
                body=dict(version=VERSION,nonce=nonce,day=day,entity=entity,request_pins=[r['request_sha256'] for r in requests],reports=reports,
                          parent_filters=before,observed=observed,root_checked=root_checked,probes=obj['probes'],exit_code=0,transport='local_supervised_synthetic',orders_enabled=False)
                return dict(body,sha256=digest(body))
            except subprocess.TimeoutExpired: raise Denied('WORKER_TIMEOUT') from None
            finally:
                if p.poll() is None: p.kill();p.wait()
                p.stdin.close();p.stdout.close()

def verify_receipt(market,day,entity,r):
    expected=frozen_requests(market,day,entity)
    req(type(r) is dict and set(r)=={'version','nonce','day','entity','request_pins','reports','parent_filters','observed','root_checked','probes','exit_code','transport','orders_enabled','sha256'},'RECEIPT_SCHEMA')
    req(r['sha256']==digest({k:v for k,v in r.items() if k!='sha256'}) and r['version']==VERSION and r['day']==day and r['entity']==entity and r['transport']=='local_supervised_synthetic' and r['orders_enabled'] is False and type(r['exit_code']) is int and r['exit_code']==0,'RECEIPT')
    req(dl.hex64(r['nonce']) and type(r['parent_filters']) is int and r['parent_filters']>=0,'RECEIPT_NONCE');check_status(r['observed'],r['parent_filters'])
    req(r['root_checked'] is True or r['root_checked'] is None,'ROOT_EVIDENCE');req(r['probes']==dict(read=True,write=True,socket=True,signal=True,scratch=True),'PROBE')
    req(r['request_pins']==[q['request_sha256'] for q in expected] and len(r['reports'])==6,'REQUEST_BINDING')
    for q,report in zip(expected,r['reports']):
        req(canonical(report['request'])==canonical(q),'REQUEST_BINDING');mg.replay(market,report,report['report_sha256'])
    return r

def protocol():
    return dict(version=VERSION,upstream=r3.registration(),fair=FAIR,roles=list(ROLES),real_data_allowed=False,real_model_allowed=False,production_allowed=False,orders_enabled=False)

def check_registration(reg,pin):
    req(dl.hex64(pin) and digest(reg)==pin and canonical(reg)==canonical(protocol()),'REGISTRATION');r3.check_registration(reg['upstream'],digest(reg['upstream']))

def decide(market,d,e,arm,index,threshold,receipt):
    roles=x.ROLES.get('multi' if arm.startswith('without_') else arm,())
    if not roles:return x.research(market,d,e,arm,index,threshold)
    receipt=verify_receipt(market,d,e,receipt); reports=receipt['reports'][:1 if arm=='single' else 3] if arm in ('single','single_repeat') else receipt['reports'][3:]
    reserved=sum(len(canonical(r['request']))+mg.OUTPUT_LIMIT for r in reports);req(reserved<=mg.ARM_LIMIT,'ARM_BUDGET')
    return dict(entity=e,stance=x.vote([r['response']['hypothesis'] for r in reports if arm!='without_'+r['request']['role']]),context=reports[0]['request']['context'],reports=reports,reserved_bytes=reserved,logical_calls=len(roles),completed_calls=len(reports),failure=None,actual_tokens=None,transport='supervised_synthetic',receipt_pin=receipt['sha256'],orders_enabled=False)

def path(source,index,arm,threshold,pin,receipts):
    req(type(source) is r1.Source and arm in x.ARMS and threshold in x.THRESHOLDS,'PATH_SCOPE');p=r2.Portfolio(source);commits=[]
    try:
        head=p.initial_head;state=r2.initial(r2.config())
        for j,d in enumerate(r1.DAYS):
            morning,closing=source.day_packets(d);market=r3.MorningMarket(source,d,morning);_,statuses=ps.view(market.snapshot(d+'T01:30:00Z'),d);decisions=[];intents=[]
            for e in sorted(statuses):
                v=decide(market,d,e,arm,index,threshold,receipts.get((index,d,e)));decisions.append(v);held=state['holdings'].get(e,{}).get('qty',0)
                if statuses[e]=='trading':
                    if v['stance']=='positive' and not held:intents.append(ps.intent(e,'buy'))
                    elif v['stance']=='nonpositive' and held>=100:intents.append(ps.intent(e,'sell'))
            b=dict(registration_pin=pin,source_pin=source.source_pin,coverage_pin=source.coverage_pin,config_pin=r2.DEFAULT_PIN,day=d,arm=arm,threshold=threshold,decision_pin=morning['sha256'],previous_head=head,decisions=decisions,intents=intents);commits.append(dict(b,sha256=digest(b)))
            event=r2.request(dict(version=r2.VERSION,mode='synthetic_only',day=d,window=1 if j<2 else 2,intents=intents,decision_pin=morning['sha256'],execution_pin=closing['sha256'],config_pin=r2.DEFAULT_PIN,halt=False));row=p.apply(event,morning,closing,head);head=row['sha256'];state=row['state']
        ledger=p.audit(head);req(len(ledger['events'])==5 and len(state['curve'])==6,'CONTINUITY')
        body=dict(index=index,arm=arm,threshold=threshold,net_cents=state['nav']-r2.BASE,curve=state['curve'],ledger=ledger,commitments=commits,orders_enabled=False,valid=True);return dict(body,sha256=digest(body))
    finally:p.close()

def metrics(p):
    ev=p['ledger']['events'];curve=p['curve'];req(len(ev)==5 and len(curve)==6 and curve[0]==r2.BASE and all(type(n) is int and n>0 for n in curve),'CURVE')
    exp=[{e:row['result']['exposure_cents'].get(e,0)*10000//curve[j+1] for e in dl.SYMBOLS} for j,row in enumerate(ev)]
    gross=[sum(row.values()) for row in exp];fills=sum(z['status']=='filled' for row in ev for z in row['result']['fills']);returns=[b/a-1 for a,b in zip(curve,curve[1:])];sd=statistics.stdev(returns);st=p['ledger']['state']
    return dict(fills=fills,active_days=sum(v>0 for v in gross),mean_gross_bp=statistics.mean(gross),gross_bp=gross,symbol_bp=exp,net_cents=curve[-1]-curve[0],fees=st['fees'],slippage=st['slippage'],max_drawdown_bp=ev[-1]['result']['max_drawdown_bp'],risk_adjusted=statistics.mean(returns)/sd if sd>0 else None)

def compare(a,b):
    reasons=[]
    for label,m in [('multi',a),('repeat',b)]:
        if m['fills']<FAIR['min_fills']:reasons.append(label+'_FILLS')
        if m['active_days']<FAIR['min_active_days'] or m['mean_gross_bp']<FAIR['min_mean_gross_bp']:reasons.append(label+'_PARTICIPATION')
    if any(abs(i-j)>FAIR['max_daily_gross_gap_bp'] for i,j in zip(a['gross_bp'],b['gross_bp'])):reasons.append('GROSS_MISMATCH')
    if any(abs(i[e]-j[e])>FAIR['max_daily_symbol_gap_bp'] for i,j in zip(a['symbol_bp'],b['symbol_bp']) for e in dl.SYMBOLS):reasons.append('SYMBOL_MISMATCH')
    return dict(eligible=not reasons,reasons=reasons,net_difference_cents=a['net_cents']-b['net_cents'])

def experiment(reg,pin,rows,receipt_rows=None):
    check_registration(reg,pin);up=reg['upstream'];rp=digest(up);paths={}; receipts={};fresh=receipt_rows is None
    if not fresh:
        for r in receipt_rows:
            k=(r['index'],r['receipt']['day'],r['receipt']['entity']);req(k not in receipts,'DUPLICATE_BATCH');receipts[k]=r['receipt']
    used=set()
    for spec,record in zip(x.FOLDS,rows):
        f=r3.trace(record['scores'],spec,rp);req(f==record['freeze'],'SELECTION')
        for i in f['test']:
            source=r3.source_for(i,up)
            for d in r1.DAYS:
                a,_=source.day_packets(d);market=r3.MorningMarket(source,d,a);_,statuses=ps.view(market.snapshot(d+'T01:30:00Z'),d)
                for e in sorted(statuses):
                    k=(i,d,e)
                    if fresh:receipts[k]=launch(market,d,e)
                    req(k in receipts,'MISSING_RECEIPT');verify_receipt(market,d,e,receipts[k]);used.add(k)
            paths[str(i)]={a:path(source,i,a,f['threshold'] if a=='adaptive_rule' else 0,pin,receipts) for a in x.ARMS}
    req(used==set(receipts) and len({r['nonce'] for r in receipts.values()})==len(receipts),'RECEIPT_SCOPE')
    hold=x.split(x.FOLDS[-1])[2];metrics_by={str(i):{a:metrics(paths[str(i)][a]) for a in x.ARMS} for i in hold};pairs={i:compare(m['multi'],m['single_repeat']) for i,m in metrics_by.items()};eligible=len(pairs)>=FAIR['min_paths'] and all(p['eligible'] for p in pairs.values())
    body=dict(version=VERSION,registration_pin=pin,candidate_pin=digest(rows),paths=paths,holdout=list(hold),metrics=metrics_by,pairs=pairs,comparison_eligible=eligible,primary_pvalue=None,reason='DESCRIPTIVE_SYNTHETIC_ONLY' if eligible else 'INSUFFICIENT_OR_UNMATCHED_EXPOSURE',real_ai_evidence=False,orders_enabled=False,real_data_allowed=False,real_model_allowed=False,production_allowed=False)
    return dict(body,sha256=digest(body)),[dict(index=k[0],receipt=r) for k,r in sorted(receipts.items())]

def audit(reg,pin,rows,report,envelope,pub,envelope_pin,key_pin):
    check_registration(reg,pin);payload=h1.authenticated('R04-local-supervisor',envelope,pub,envelope_pin,key_pin)
    dl.exact(payload,'registration_pin candidate_pin report_pin receipts scope');req(payload['scope']=='local_supervisor_not_external_attestation','ATTESTATION_SCOPE')
    req(payload['registration_pin']==pin and payload['candidate_pin']==digest(rows) and payload['report_pin']==report['sha256'],'ATTESTATION_BINDING')
    r3.verify_strict(rows,reg['upstream'],digest(reg['upstream']))
    expected,_=experiment(reg,pin,rows,payload['receipts']);req(canonical(report)==canonical(expected),'RECOMPUTE');return dict(valid=True,comparison_eligible=report['comparison_eligible'],batches=len(payload['receipts']),real_data_allowed=False,real_model_allowed=False,orders_enabled=False,production_allowed=False)

def run(out):
    verify();out=Path(out);out.mkdir(mode=0o700,exist_ok=False);reg=protocol();pin=digest(reg);r3.write(out/'registration.json',reg)
    rows=r3.strict_candidates(reg['upstream'],digest(reg['upstream']));r3.write(out/'candidates.json',rows)
    report,receipts=experiment(reg,pin,rows);r3.write(out/'experiment.json',report)
    # Ephemeral supervisor signing key never enters the worker or delivery package.
    with tempfile.TemporaryDirectory() as d:
        private=Path(d)/'private.pem';pub=out/'supervisor-public.pem'
        subprocess.run([openssl_bin(),'genpkey','-algorithm','ED25519','-out',str(private)],check=True,capture_output=True);private.chmod(0o600)
        subprocess.run([openssl_bin(),'pkey','-in',str(private),'-pubout','-out',str(pub)],check=True,capture_output=True)
        payload=dict(registration_pin=pin,candidate_pin=digest(rows),report_pin=report['sha256'],receipts=receipts,scope='local_supervisor_not_external_attestation')
        envelope=h1.sign('R04-local-supervisor',payload,private)
    pins=dict(registration_pin=pin,envelope_pin=digest(envelope),key_pin=h1.sha(pub.read_bytes()));r3.write(out/'attestation.json',envelope);r3.write(out/'pins.json',pins)
    result=audit(reg,pin,rows,report,envelope,pub,pins['envelope_pin'],pins['key_pin']);r3.write(out/'acceptance.json',result);print(canonical(result).decode())

if __name__=='__main__':
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument('--worker',nargs=3);p.add_argument('--output');a=p.parse_args()
    if a.worker:worker(*a.worker)
    elif a.output:run(Path(a.output).resolve())
    else:p.error('output required')
