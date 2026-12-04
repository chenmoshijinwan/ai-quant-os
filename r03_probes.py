"""Independent original-vs-R03 synthetic counterexamples; no production mutations."""
import copy,json,shutil,tempfile
from pathlib import Path
from unittest.mock import patch
import rc2_research as r
from gate import Denied
from replay import digest,canonical


def denied(fn):
    try:fn()
    except Denied as e:return str(e)
    raise AssertionError('unexpected acceptance')


def main():
    reg=r.registration();pin=digest(reg);rows=json.loads((r.ROOT/'E05-run/candidates.json').read_bytes());raw=(r.ROOT/'E05-run/experiment.json').read_bytes()
    bad=copy.deepcopy(rows);bad[0]['scores']['0']['0']-=1
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/'old.sqlite';j=r.old.Journal(path)
        try:
            j.append('registered',r.old.freeze());j.append('candidates',bad);old_head=j.append('completed',r.old.accept_report(raw,bad))
        finally:j.close()
        assert r.old.audit(path,old_head,raw)['paths']==120
        new=Path(d)/'new.sqlite';new_head=r.create_journal(new,[reg,bad,[],{}])
        reason=denied(lambda:r.audit(new,new_head,pin,raw,{}));assert reason=='LEGACY_SCORE_RECOMPUTE'
        print(json.dumps(dict(id='A08',legacy_rehashed_checkpoint_accepted=True,r03_rehashed_checkpoint_rejected=reason,original=rows[0]['scores']['0']['0'],mutated=bad[0]['scores']['0']['0']),sort_keys=True),flush=True)
    with tempfile.TemporaryDirectory() as d:
        root=Path(d)
        for n in reg['files']:shutil.copyfile(r.ROOT/n,root/n)
        p=root/'replay.py';p.write_bytes(p.read_bytes()+b'\n# synthetic provenance probe\n')
        # Original RC1 registration omits replay.py; original entrypoint source hashes unchanged.
        old_before=r.old.freeze()
        with patch.object(r.old,'ROOT',root):assert r.old.freeze()==old_before
        with patch.object(r,'ROOT',root):reason=denied(lambda:r.check_registration(reg,pin))
        assert reason=='REGISTRATION_CONTENT'
        print(json.dumps(dict(id='A09',legacy_dependency_omitted=True,dependency='replay.py',r03_rejected=reason),sort_keys=True),flush=True)

if __name__=='__main__':main()
