import copy
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from gate import Denied
from replay import canonical, digest
import h1
import h3
import h4
import h4_build
import e01_contract as data
from test_h3 import generate, NOW


class H4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        td=tempfile.TemporaryDirectory(); cls.addClassCleanup(td.cleanup)
        cls.keys={}; cls.private={}
        for label,roles in [('active',h3.ROLES),('old',h3.RECOVERY),('new',h3.RECOVERY),('next',h3.ROLES)]:
            d=Path(td.name)/label; d.mkdir(); pins,k,p=generate(d,roles)
            setattr(cls,label,pins); cls.keys.update(k); cls.private.update(p)
        cls.root=dict(version=1,mode='synthetic_only',base=h3.BASE,h2_head='a'*64,h2_root='b'*64,operational=cls.active,recovery=cls.old)
        cls.pin=digest(cls.root); cls.initial=h4.migrate(cls.root,cls.pin,[],cls.keys,cls.pin)
        cls.rotation=cls.make(cls.initial,'recovery_rotate',digest(cls.new),cls.new)
        cls.rotated=h4.transition(cls.initial,cls.rotation,cls.keys)
        cls.revoke=cls.make(cls.rotated,'revoke',cls.active['clock'])
        cls.frozen=h4.transition(cls.rotated,cls.revoke,cls.keys)
        cls.recover=cls.make(cls.frozen,'recover',digest(cls.next),cls.next)

    @classmethod
    def make(cls,s,action,subject,next_keys=None,nonce=None,issued=NOW):
        next_keys=next_keys or {}; seq=s['h4_sequence']+1
        b=dict(version=2,mode='synthetic_only',migration=s['migration_head'],previous=s['head'],sequence=seq,
               generation=s['generation'],recovery_epoch=s['recovery_epoch'],action=action,subject=subject,
               next_keys=next_keys,nonce=nonce or f'{seq:064x}',issued_at=issued)
        def sign(kind,pins): return {r:h1.sign('H3:H4-'+kind,b,cls.private[p])['signature'] for r,p in pins.items()}
        return dict(body=b,active=sign('active',s['active']) if action in ('release','rotate','recovery_rotate') else {},
                    recovery=sign('recovery',dict(list(s['recovery'].items())[:2])) if action in ('recovery_rotate','revoke','recover') else {},new=sign('new',next_keys))

    def bad(self,s,e,**kw):
        with self.assertRaises(Denied): h4.transition(s,e,self.keys,**kw)

    def test_migrate(self): self.assertEqual(self.initial['recovery_epoch'],1); self.assertNotEqual(self.initial['head'],self.pin)
    def test_migration_wrong_pin(self):
        with self.assertRaises(Denied): h4.migrate(self.root,self.pin,[],self.keys,'f'*64)
    def test_migration_signed_history(self):
        b=dict(version=1,mode='synthetic_only',root_pin=self.pin,sequence=1,previous=self.pin,generation=1,action='release',subject='c'*64,next_keys={},nonce='f'*64,issued_at=NOW)
        e=dict(body=b,active={r:h1.sign('H3:active',b,self.private[p])['signature'] for r,p in self.active.items()},recovery={},new={})
        s=h4.migrate(self.root,self.pin,[e],self.keys,digest(e)); self.assertEqual(s['migration_head'],digest(e)); self.assertIsNone(s['latest'])
        self.assertEqual(s['nonces'],['f'*64]); self.assertNotEqual(s['head'],self.initial['head'])
        with self.assertRaises(Denied): h4.migrate(self.root,self.pin,[e],self.keys,self.pin)
    def test_active_rotation(self):
        e=self.make(self.rotated,'rotate',digest(self.next),self.next); s=h4.transition(self.rotated,e,self.keys)
        self.assertEqual(s['active'],self.next); self.assertEqual(s['recovery'],self.new); self.assertEqual(s['generation'],2)
    def test_release_required_files(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/'fixture').write_text('synthetic')
            with self.assertRaises(Denied): h4.release_subject(d)
    def test_rotation(self):
        self.assertEqual(self.rotated['recovery'],self.new); self.assertEqual(self.rotated['recovery_epoch'],2)
        self.assertEqual(self.rotated['active'],self.active); self.assertIsNone(self.rotated['latest'])
    def test_old_custodians_denied(self):
        e=copy.deepcopy(self.revoke); e['recovery']={r:h1.sign('H3:H4-recovery',e['body'],self.private[p])['signature'] for r,p in list(self.old.items())[:2]}; self.bad(self.rotated,e)
    def test_current_custodians_revoke(self): self.assertTrue(self.frozen['frozen'])
    def test_recover(self):
        s=h4.transition(self.frozen,self.recover,self.keys); self.assertFalse(s['frozen']); self.assertEqual(s['active'],self.next)
    def test_frozen_rotation(self): self.bad(self.frozen,self.make(self.frozen,'recovery_rotate',digest(self.old),self.old))
    def test_reuse_retired(self): self.bad(self.rotated,self.make(self.rotated,'recovery_rotate',digest(self.old),self.old))
    def test_wrong_domain(self):
        e=copy.deepcopy(self.rotation); e['body']['migration']='f'*64; self.bad(self.initial,e)
    def test_replay(self): self.bad(self.rotated,self.rotation)
    def test_time_expired(self): self.bad(self.initial,self.rotation,now='2026-12-02T06:01:01Z',challenge=self.rotation['body']['nonce'])
    def test_challenge(self): self.bad(self.initial,self.rotation,now=NOW,challenge='f'*64)
    def test_time_future(self): self.bad(self.initial,self.rotation,now='2026-12-02T05:59:59Z',challenge=self.rotation['body']['nonce'])
    def test_audit(self): self.assertEqual(h4.audit(self.initial,[self.rotation,self.revoke],self.keys,self.frozen['head']),self.frozen)
    def test_audit_rollback(self):
        with self.assertRaises(Denied): h4.audit(self.initial,[self.rotation],self.keys,self.frozen['head'])
    def test_witness(self):
        with tempfile.TemporaryDirectory() as d:
            w=h4.Witness(d); w.save([])
            self.assertEqual(w.commit(self.initial,self.rotation,self.keys,self.initial['head'],NOW,self.rotation['body']['nonce']),self.rotated)
            with self.assertRaises(Denied): w.commit(self.initial,self.rotation,self.keys,self.initial['head'],NOW,self.rotation['body']['nonce'])
    def test_witness_time_required(self):
        with tempfile.TemporaryDirectory() as d:
            w=h4.Witness(d); w.save([])
            with self.assertRaises(Denied): w.commit(self.initial,self.rotation,self.keys,self.initial['head'],None,self.rotation['body']['nonce'])
    def test_restore(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); backup=p/'backup'; backup.write_bytes(canonical([self.rotation])); dest=p/'dest'; dest.mkdir(mode=0o700)
            self.assertEqual(h4.Witness(dest).restore(self.initial,backup,self.keys,self.rotated['head']),self.rotated)
    def test_restore_stale(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); backup=p/'backup'; backup.write_bytes(canonical([self.rotation])); dest=p/'dest'; dest.mkdir(mode=0o700)
            with self.assertRaises(Denied): h4.Witness(dest).restore(self.initial,backup,self.keys,self.frozen['head'])
    def test_atomic_failure(self):
        with tempfile.TemporaryDirectory() as d:
            w=h4.Witness(d); w.save([])
            with patch('h3.os.replace',side_effect=OSError('synthetic')):
                with self.assertRaises(OSError): w.commit(self.initial,self.rotation,self.keys,self.initial['head'],NOW,self.rotation['body']['nonce'])
            self.assertEqual(w.events(),[])
    def test_release(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); root=p/'release'; root.mkdir(); (root/'fixture').write_text('synthetic'); trust=p/'trust'; trust.mkdir(); (trust/'keys').mkdir()
            (trust/'root.json').write_bytes(canonical(self.root)); (trust/'h3-journal.json').write_bytes(canonical([]))
            for pin,key in self.keys.items(): (trust/'keys'/(pin+'.pub')).write_bytes(key.read_bytes())
            for name in ('h4.py','h4_build.py','e01_contract.py','test_h4.py','H4-README.md','H3-VM-PLAN.json'): (root/name).write_text('synthetic fixture')
            e=self.make(self.rotated,'release',h4.release_subject(root)); head=digest(e)
            (trust/'h4-journal.json').write_bytes(canonical([self.rotation,e])); r=h4.inspect_release(root,trust,self.pin,self.pin,head)
            self.assertEqual(r['status'],'synthetic_inspection_pass'); self.assertFalse(r['real_data_allowed'])
            with self.assertRaises(Denied): h4.inspect_release(root,trust,self.pin,self.pin,self.rotated['head'])
            (root/'fixture').write_text('tampered')
            with self.assertRaises(Denied): h4.inspect_release(root,trust,self.pin,self.pin,head)
    def test_no_go(self):
        r=h4.acceptance({'mac_verified':True,'guest_precheck_pass':True}); self.assertEqual(r['decision'],'NO-GO'); self.assertFalse(r['real_data_allowed']); self.assertFalse(r['orders_enabled'])
    def test_guest_static(self):
        r=h4.assess_guest(); self.assertFalse(r['mac_verified']); self.assertFalse(r['guest_precheck_pass'])


def signature_case(role,missing):
    def test(self):
        e=copy.deepcopy(self.rotation); del e[role][missing]; self.bad(self.initial,e)
    return test
for role,roles in [('active',h3.ROLES),('recovery',h3.RECOVERY[:2]),('new',h3.RECOVERY)]:
    for name in roles: setattr(H4Tests,'test_missing_'+role+'_'+name,signature_case(role,name))


def record(**changes):
    r=dict(version=1,mode='synthetic_only',source='synthetic_fixture',entity='DEMO',metric='close_cents',event_at='2026-01-01T00:00:00Z',available_at='2026-01-01T00:01:00Z',imported_at='2026-02-01T00:00:00Z',revision=1,supersedes=None,value=1000,evidence_sha256='a'*64)
    r.update(changes); return r


class ContractTests(unittest.TestCase):
    def test_distinct_times(self):
        r=data.validate(record()); self.assertLess(r['historical_available_epoch'],r['actual_import_epoch']); self.assertFalse(r['real_data_allowed'])
    def test_future_revision(self):
        a=record(); b=record(revision=2,supersedes=digest(a),available_at='2026-02-02T00:00:00Z',imported_at='2026-03-01T00:00:00Z',value=1100)
        cutoff='2026-01-02T00:00:00Z'; self.assertEqual(data.as_of([a],cutoff),data.as_of([a,b],cutoff))
        self.assertEqual(data.as_of([a,b],'2026-02-03T00:00:00Z')['visible'],[digest(b)])
    def test_bad_chain(self):
        a=record(); b=record(revision=2,supersedes='b'*64,available_at='2026-02-02T00:00:00Z',imported_at='2026-03-01T00:00:00Z')
        with self.assertRaises(Denied): data.as_of([a,b],'2026-03-02T00:00:00Z')
    def test_missing_initial(self):
        with self.assertRaises(Denied): data.as_of([record(revision=2,supersedes='a'*64)],'2026-03-02T00:00:00Z')
    def test_before_available(self): self.assertEqual(data.as_of([record()],'2026-01-01T00:00:00Z')['visible'],[])


def invalid(field,value):
    def test(self):
        with self.assertRaises(Denied): data.validate(record(**{field:value}))
    return test
for field,value in [('mode','real'),('source','external'),('entity','REAL'),('metric','unknown'),('version',True),('value',1.5),('available_at','2025-01-01T00:00:00Z'),('imported_at','2025-01-01T00:00:00Z'),('revision',0),('supersedes','a'*64),('evidence_sha256','bad'),('account','fake')]:
    setattr(ContractTests,'test_invalid_'+field,invalid(field,value))


class BuildTests(unittest.TestCase):
    def test_reproducible(self):
        with tempfile.TemporaryDirectory() as a,tempfile.TemporaryDirectory() as b:
            for d in (a,b):
                for name in ('a','b'): (Path(d)/name).write_text(name)
            m=h3.inventory(a)['files']; self.assertEqual(h4_build.build(a,m),h4_build.build(b,dict(reversed(list(m.items())))))
    def test_tampered(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'a'; p.write_text('one'); m=h3.inventory(d)['files']; p.write_text('two')
            with self.assertRaises(Denied): h4_build.build(d,m)
    def test_extra(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/'a').write_text('one'); m=h3.inventory(d)['files']; (Path(d)/'b').write_text('extra')
            with self.assertRaises(Denied): h4_build.build(d,m)
    def test_key_file(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/'dummy.pem').write_text('not a real key'); m=h3.inventory(d)['files']
            with self.assertRaises(Denied): h4_build.build(d,m)

if __name__=='__main__': unittest.main()
