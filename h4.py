"""H4 synthetic trust migration, recovery rotation and fail-closed acceptance."""
import argparse
import copy
import json
import os
import platform
import sys
import tempfile
from pathlib import Path
import h1
import h3
from gate import Denied, verify
from pit import timestamp
from replay import canonical, digest, integer

BASE = 'fccbc0835871b8383fe5d2cb35538924f99d0faf'
ROLES, RECOVERY = h3.ROLES, h3.RECOVERY
CHECKS = ('mac_host_review', 'arm64_guest_review', 'external_witness_owner',
          'immutable_anchor', 'trusted_time', 'independent_audit', 'hosted_ci')


def migrate(root, root_pin, history, keys, h3_head):
    """Require H3 chain and an independently retained head, not a claimed state."""
    verify(); s = h3.audit(root, root_pin, history, keys, h3_head)
    h3.require(not s['frozen'], 'MIGRATION_FROZEN')
    s.update(root_pin=root_pin, migration_head=h3_head, recovery=dict(root['recovery']),
             recovery_epoch=1, latest=None, h4_sequence=0)
    s['head'] = digest(dict(version=2, base=BASE, root=root_pin, h3_head=h3_head))
    return s


def transition(state, event, keys, now=None, challenge=None):
    """Historical replay omits wall time; witness commit must supply fresh time."""
    verify(); h1.exact(event, 'body active recovery new')
    b = event['body']; h1.exact(b, 'version mode migration previous sequence generation recovery_epoch action subject next_keys nonce issued_at')
    integer(b['version'],2,2); integer(b['sequence'],1,128)
    integer(b['generation'],1,257); integer(b['recovery_epoch'],1,129)
    h3.require(b['mode']=='synthetic_only' and b['migration']==state['migration_head'] and
               b['previous']==state['head'] and b['sequence']==state['h4_sequence']+1 and
               b['generation']==state['generation'] and b['recovery_epoch']==state['recovery_epoch'],'CHAIN')
    nonce=h3.h2.hex64(b['nonce']); issued=timestamp(b['issued_at']); h3.h2.hex64(b['subject'])
    h3.require(nonce not in state['nonces'] and issued>=state['last_time'],'REPLAY')
    if now is not None:
        h3.require(nonce==h3.h2.hex64(challenge) and 0<=timestamp(now)-issued<=60,'FRESHNESS')
    action=b['action']; s=copy.deepcopy(state)
    h3.require(action in ('release','rotate','revoke','recover','recovery_rotate'),'ACTION')
    def sig(role,pins,quorum=None): h3.signatures('H4-'+role,b,event[role],pins,keys,quorum)
    def empty(*fields): h3.require(all(event[k]=={} for k in fields),'UNEXPECTED_SIGNATURE')
    if action=='release':
        h3.require(not s['frozen'] and b['next_keys']=={},'FROZEN_OR_SCHEMA')
        empty('recovery','new'); sig('active',s['active']); s['latest']=b['subject']
    elif action=='revoke':
        h3.require(not s['frozen'] and b['next_keys']=={} and b['subject'] in s['active'].values(),'REVOCATION')
        empty('active','new'); sig('recovery',s['recovery'],2)
        s.update(frozen=True, latest=None, revoked=sorted(set(s['revoked'])|{b['subject']}))
    else:
        is_recovery=action=='recovery_rotate'
        h3.require((action=='recover')==s['frozen'],'ROTATION_STATE')
        h3.keyset(b['next_keys'],RECOVERY if is_recovery else ROLES)
        h3.require(b['subject']==digest(b['next_keys']) and not set(b['next_keys'].values())&set(s['used']),'KEY_REUSE')
        h3.check_keys(s['used']+list(b['next_keys'].values()),keys)
        if action=='recover':
            empty('active'); sig('recovery',s['recovery'],2)
        else:
            sig('active',s['active'])
            if is_recovery: sig('recovery',s['recovery'],2)
            else: empty('recovery')
        sig('new',b['next_keys'])
        s['used']=sorted(s['used']+list(b['next_keys'].values())); s['latest']=None
        if is_recovery: s.update(recovery=dict(b['next_keys']),recovery_epoch=s['recovery_epoch']+1)
        else: s.update(active=dict(b['next_keys']),generation=s['generation']+1,frozen=False)
    s.update(h4_sequence=b['sequence'],head=digest(event),last_time=issued,nonces=s['nonces']+[nonce])
    return s


def audit(initial, events, keys, external_head):
    # initial is the result of migrate() on verified H3 history, never untrusted JSON.
    h3.require(type(events) is list and len(events)<=128,'EVENTS')
    s=copy.deepcopy(initial)
    for e in events: s=transition(s,e,keys)
    h3.require(s['head']==h3.h2.hex64(external_head),'EXTERNAL_HEAD')
    return s


class Witness(h3.Witness):
    """Separate H4 directory; trusted administration, external head mandatory."""
    def commit(self, initial, event, keys, external_head, now, challenge):
        h3.require(type(now) is str,'TIME_REQUIRED')
        with self.locked():
            events=self.events(); s=audit(initial,events,keys,external_head)
            out=transition(s,event,keys,now,challenge); self.save(events+[event]); return out

    def restore(self, initial, backup, keys, external_head):
        with self.locked():
            h3.require(not os.path.lexists(self.path),'RESTORE_REQUIRES_EMPTY_DESTINATION')
            events=h3.load(h3.read_file(backup)); out=audit(initial,events,keys,external_head)
            self.save(events); return out


def assess_guest(run_workers=False):
    """Collect current guest-side evidence; never attest host/hypervisor settings."""
    verify(); h3.require(type(run_workers) is bool,'WORKER_FLAG')
    linux=sys.platform=='linux'; arm=platform.machine() in ('aarch64','arm64')
    interfaces=[]; shared=[]
    if linux:
        interfaces=sorted(p.name for p in Path('/sys/class/net').iterdir())
        for line in Path('/proc/self/mountinfo').read_text().splitlines():
            fields=line.split(' - ',1)
            if len(fields)==2 and fields[1].split()[0] in ('9p','virtiofs','vboxsf','hgfs','cifs','nfs','nfs4','fuse.sshfs'):
                shared.append(fields[1].split()[0])
    result=dict(linux=linux,arm64=arm,nonloopback_interfaces=[x for x in interfaces if x!='lo'],
                known_shared_mount_types=sorted(set(shared)),workers=None,probe=None,
                host_configuration_verified=False,mac_verified=False)
    if run_workers:
        h3.require(linux and os.geteuid()==0,'DEDICATED_LINUX_REQUIRED')
        with tempfile.TemporaryDirectory() as d:
            canary=Path(d)/'synthetic-canary'; canary.write_bytes(b'H4 synthetic canary')
            result['probe']=h1.launch('evidence','probe',canary)
            h3.require(canary.read_bytes()==b'H4 synthetic canary','CANARY_CHANGED')
        result['workers']=h1.run_all(); h3.require(result['workers']['status']=='complete','WORKERS_DENIED')
    result['guest_precheck_pass']=linux and arm and not result['nonloopback_interfaces'] and not shared and run_workers
    return result


def acceptance(guest):
    # Deliberately no externally supplied pass flags or real-data activation path.
    return dict(version=1,mode='synthetic_only',base=BASE,guest=guest,
                outstanding=list(CHECKS),decision='NO-GO',real_data_allowed=False,
                production_allowed=False,orders_enabled=False)


def release_subject(root):
    files=h3.inventory(root)['files']
    h3.require({'h4.py','h4_build.py','e01_contract.py','test_h4.py','H4-README.md','H3-VM-PLAN.json'}<=set(files),'RELEASE_REQUIRED_FILES')
    return digest(dict(version=2,release='RC1-H4',base=BASE,mode='synthetic_only',files=files))


def inspect_release(root, trust, root_pin, h3_head, h4_head):
    verify(); root,trust=Path(root),Path(trust)
    h3.require(not root.is_symlink() and not trust.is_symlink(),'ROOT_SYMLINK')
    root,trust=root.resolve(),trust.resolve()
    h3.require(root!=trust and root not in trust.parents and trust not in root.parents,'SEPARATE_TRUST')
    config=h3.load(h3.read_file(trust/'root.json')); history=h3.load(h3.read_file(trust/'h3-journal.json'))
    keydir=trust/'keys'; h3.require(keydir.is_dir() and not keydir.is_symlink(),'KEY_DIRECTORY')
    keys={p.stem:p for p in keydir.glob('*.pub')}
    initial=migrate(config,root_pin,history,keys,h3_head)
    s=audit(initial,h3.load(h3.read_file(trust/'h4-journal.json')),keys,h4_head)
    h3.require(not s['frozen'] and s['latest']==release_subject(root),'RELEASE_NOT_CURRENT')
    return dict(status='synthetic_inspection_pass',head=s['head'],recovery_epoch=s['recovery_epoch'],
                files=len(h3.inventory(root)['files']),decision='NO-GO',real_data_allowed=False,
                production_allowed=False,orders_enabled=False,external_authority_certified=False)


def main():
    p=argparse.ArgumentParser(allow_abbrev=False); p.add_argument('--workers',action='store_true')
    for name in ('release-dir','trust-dir','root-pin','h3-head','h4-head'): p.add_argument('--'+name)
    a=p.parse_args(); fields=(a.release_dir,a.trust_dir,a.root_pin,a.h3_head,a.h4_head)
    try:
        if any(fields):
            h3.require(all(fields) and not a.workers,'RELEASE_ARGUMENTS'); result=inspect_release(*fields)
        else: result=acceptance(assess_guest(a.workers))
        print(canonical(result).decode()); return 0
    except (OSError,ValueError,TypeError,KeyError,RuntimeError):
        print('{"decision":"NO-GO","status":"denied","real_data_allowed":false,"production_allowed":false,"orders_enabled":false}'); return 2


if __name__=='__main__': raise SystemExit(main())
