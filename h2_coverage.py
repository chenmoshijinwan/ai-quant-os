"""Collect coverage from trusted synthetic H1 workers, not an attestation of isolation."""
import argparse
import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
import coverage
sys.path.insert(0, str(Path(__file__).resolve().parent))
import h1
import rc1
from gate import verify, Denied
from replay import unique

ROOT = Path(__file__).resolve().parent
CORE = ('gate.py','replay.py','evidence_core.py','pit.py','hard_risk.py','paper.py','alpha.py','walk_forward.py','integration.py','rc1.py','h1.py','h2.py','h2_anchor.py')


def worker(task, nonce, jail):
    cov = coverage.Coverage(branch=True, include=[str(ROOT/name) for name in CORE], data_file='/tmp/worker.cov', config_file=False)
    cov.start()
    h1.worker(task, nonce, jail, 'none', '')
    cov.stop()
    cov.save()


def collect(task, output):
    verify(); h1.require(sys.platform=='linux' and os.geteuid()==0,'ISOLATION_UNAVAILABLE')
    h1.require(task in rc1.TASKS,'TASK')
    nonce=os.urandom(16).hex()
    with tempfile.TemporaryDirectory() as d, tempfile.TemporaryFile() as out:
        jail=Path(d)/'jail'; jail.mkdir(mode=0o755)
        fixture=jail/ROOT.relative_to('/')/'synthetic.json'; fixture.parent.mkdir(parents=True); fixture.write_bytes((ROOT/'synthetic.json').read_bytes()); fixture.chmod(0o444)
        tmp=jail/'tmp'; tmp.mkdir(exist_ok=True); tmp.chmod(0o1777)
        cmd=[sys.executable,'-I','-B',str(ROOT/'h2_coverage.py'),'--worker',task,nonce,str(jail)]
        proc=subprocess.run(cmd,cwd=d,env={'PATH':'/usr/bin:/bin','HOME':'/tmp','TMPDIR':'/tmp','LANG':'C'},stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.PIPE,close_fds=True,start_new_session=True,timeout=30)
        h1.require(proc.returncode==0,'COVERAGE_WORKER_FAILED')
        out.seek(0); raw=out.read(rc1.MAX_OUTPUT+1); h1.require(len(raw)<=rc1.MAX_OUTPUT,'OUTPUT_LIMIT')
        row=h1.validate_report(task,nonce,json.loads(raw,object_pairs_hook=unique))
        p=jail/'tmp'/'worker.cov'
        fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as stream:
            s=os.fstat(stream.fileno()); h1.require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and 0<s.st_size<=rc1.MAX_OUTPUT,'COVERAGE_FILE')
            data=stream.read(rc1.MAX_OUTPUT+1)
        dest=output/('.coverage.h1-'+task)
        with dest.open('xb') as stream: stream.write(data)
        cov=coverage.CoverageData(basename=str(dest)); cov.read()
        measured=cov.measured_files(); h1.require(cov.has_arcs() and bool(measured) and measured<=set(str(ROOT/name) for name in CORE),'COVERAGE_SCOPE')
        return dict(task=task,status=row['status'],files=len(measured),arcs=sum(len(cov.arcs(f) or []) for f in measured))


def main():
    p=argparse.ArgumentParser(allow_abbrev=False); p.add_argument('--worker',nargs=3); p.add_argument('--output')
    args=p.parse_args()
    if args.worker:
        h1.require(not args.output,'CONFIG'); worker(*args.worker); return
    h1.require(bool(args.output),'CONFIG'); output=Path(args.output); output.mkdir(mode=0o700)
    for task in rc1.TASKS: print(json.dumps(collect(task,output)),flush=True)


if __name__=='__main__': main()
