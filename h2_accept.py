"""Offline release acceptance with an explicitly pinned, separately provisioned trust directory."""
import argparse
import json
from pathlib import Path
from gate import Denied
from replay import canonical, unique
import h2
from h2_anchor import Anchor


def accept(root, trust, root_pin, run_workers=False):
    root,trust=Path(root).resolve(),Path(trust).resolve()
    h2.require(root!=trust and root not in trust.parents and trust not in root.parents,'SEPARATE_TRUST_DIRECTORY')
    pins=json.loads((trust/'pins.json').read_bytes(),object_pairs_hook=unique)
    public={role:trust/(role+'.pub') for role in h2.ROLES}
    j=h2.Journal(trust/'registry.db',public,pins,root_pin)
    try:
        anchor=Anchor(trust/'witness',root_pin)
        state=anchor.audit(j)
        release=json.loads((root/'H2-SIGNATURE.json').read_bytes(),object_pairs_hook=unique)
        return h2.acceptance(j,state['head'],release,root,public['operator'],pins['operator'],run_workers)
    finally: j.close()


def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument('--release-dir',required=True); p.add_argument('--trust-dir',required=True)
    p.add_argument('--root-pin',required=True); p.add_argument('--workers',action='store_true')
    a=p.parse_args()
    try: print(canonical(accept(a.release_dir,a.trust_dir,a.root_pin,a.workers)).decode('ascii')); return 0
    except (Denied,OSError,ValueError,TypeError,KeyError):
        print('{"status":"denied","orders_enabled":false,"real_data_allowed":false,"production_allowed":false}')
        return 2


if __name__=='__main__': raise SystemExit(main())
