import copy
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from gate import Denied
from replay import canonical,digest
import h1
import h3
from trusted_tools import openssl as openssl_bin

NOW='2026-12-02T06:00:00Z'


def generate(directory,names):
    public={}; private={}; pins={}
    for role in names:
        sk=directory/(role+'.pem'); pk=directory/(role+'.pub')
        subprocess.run([openssl_bin(),'genpkey','-algorithm','ED25519','-out',str(sk)],check=True)
        subprocess.run([openssl_bin(),'pkey','-in',str(sk),'-pubout','-out',str(pk)],check=True)
        pin=h1.sha(pk.read_bytes()); public[pin]=pk; private[pin]=sk; pins[role]=pin
    return pins,public,private


class H3Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        d=tempfile.TemporaryDirectory(); cls.addClassCleanup(d.cleanup); cls.keys={}; cls.private={}
        for names,label in [(h3.ROLES,'old'),(h3.RECOVERY,'recovery'),(h3.ROLES,'new')]:
            p=Path(d.name)/label; p.mkdir(); pins,keys,private=generate(p,names)
            setattr(cls,label,pins); cls.keys.update(keys); cls.private.update(private)
        cls.root=dict(version=1,mode='synthetic_only',base=h3.BASE,h2_head='a'*64,h2_root='b'*64,operational=cls.old,recovery=cls.recovery)
        cls.pin=digest(cls.root); cls.initial=h3.genesis(cls.root,cls.pin)
        cls.first=cls.make(cls.initial,'release','c'*64)
        cls.s1=h3.step(cls.root,cls.initial,cls.first,cls.keys)
        cls.rotate=cls.make(cls.s1,'rotate',digest(cls.new),cls.new)
        cls.s2=h3.step(cls.root,cls.s1,cls.rotate,cls.keys)
        cls.revoke=cls.make(cls.s1,'revoke',cls.old['clock'])
        cls.frozen=h3.step(cls.root,cls.s1,cls.revoke,cls.keys)
        cls.recover=cls.make(cls.frozen,'recover',digest(cls.new),cls.new)
        cls.after_recovery=h3.step(cls.root,cls.frozen,cls.recover,cls.keys)

    @classmethod
    def make(cls,s,action,subject,next_keys=None,issued=NOW,nonce=None):
        next_keys=next_keys or {}; seq=s['sequence']+1
        b=dict(version=1,mode='synthetic_only',root_pin=cls.pin,sequence=seq,previous=s['head'],generation=s['generation'],action=action,subject=subject,next_keys=next_keys,nonce=nonce or f'{seq:064x}',issued_at=issued)
        def sign(kind,pins): return {r:h1.sign('H3:'+kind,b,cls.private[p])['signature'] for r,p in pins.items()}
        return dict(body=b,active=sign('active',s['active']) if action in ('release','rotate') else {},recovery=sign('recovery',dict(list(cls.recovery.items())[:2])) if action in ('revoke','recover') else {},new=sign('new',next_keys))

    def audit(self,events,head): return h3.audit(self.root,self.pin,events,self.keys,head)
    def check(self,s,e,**kw): return h3.step(self.root,s,e,self.keys,**kw)
    def bad(self,s,e,**kw):
        with self.assertRaises(Denied): self.check(s,e,**kw)

    def test_rotation(self):
        s=self.audit([self.first,self.rotate],self.s2['head']); self.assertEqual(s['generation'],2); self.assertEqual(s['active'],self.new); self.assertIsNone(s['latest'])
    def test_revocation(self):
        s=self.audit([self.first,self.revoke],self.frozen['head']); self.assertTrue(s['frozen']); self.assertIsNone(s['latest']); self.assertIn(self.old['clock'],s['revoked'])
    def test_recovery(self):
        s=self.audit([self.first,self.revoke,self.recover],self.after_recovery['head']); self.assertFalse(s['frozen']); self.assertEqual(s['active'],self.new); self.assertIsNone(s['latest'])
    def test_republish_new(self):
        e=self.make(self.s2,'release','d'*64); self.assertEqual(self.check(self.s2,e)['latest'],'d'*64)
    def test_old_release_denied(self): self.bad(self.s2,self.first)
    def test_frozen_release_denied(self): self.bad(self.frozen,self.make(self.frozen,'release','d'*64))
    def test_recover_without_freeze(self): self.bad(self.s1,self.make(self.s1,'recover',digest(self.new),self.new))
    def test_rotate_while_frozen(self): self.bad(self.frozen,self.make(self.frozen,'rotate',digest(self.new),self.new))
    def test_reuse_old_key(self): self.bad(self.s2,self.make(self.s2,'rotate',digest(self.old),self.old))
    def test_wrong_root(self):
        with self.assertRaises(Denied): h3.genesis(self.root,'f'*64)
    def test_root_role_reuse(self):
        r=copy.deepcopy(self.root); r['recovery']['custodian1']=r['operational']['operator']
        with self.assertRaises(Denied): h3.genesis(r,digest(r))
    def test_truncated_log(self):
        with self.assertRaises(Denied): self.audit([self.first],self.s2['head'])
    def test_old_external_pin(self):
        with self.assertRaises(Denied): self.audit([self.first,self.rotate],self.s1['head'])
    def test_expired_time(self): self.bad(self.initial,self.first,now='2026-12-02T06:01:01Z',challenge=self.first['body']['nonce'])
    def test_future_time(self): self.bad(self.initial,self.first,now='2026-12-02T05:59:59Z',challenge=self.first['body']['nonce'])
    def test_wrong_challenge(self): self.bad(self.initial,self.first,now=NOW,challenge='f'*64)
    def test_fresh_time(self): self.assertEqual(self.check(self.initial,self.first,now=NOW,challenge=self.first['body']['nonce']),self.s1)
    def test_nonce_reuse(self): self.bad(self.s1,self.make(self.s1,'release','d'*64,nonce=self.first['body']['nonce']))
    def test_time_reverse(self): self.bad(self.s1,self.make(self.s1,'release','d'*64,issued='2026-12-02T05:59:59Z'))
    def test_rotation_missing_new(self):
        e=copy.deepcopy(self.rotate); del e['new']['clock']; self.bad(self.s1,e)
    def test_rotation_missing_old(self):
        e=copy.deepcopy(self.rotate); del e['active']['operator']; self.bad(self.s1,e)
    def test_revoke_one_custodian(self):
        e=copy.deepcopy(self.revoke); del e['recovery']['custodian1']; self.bad(self.s1,e)
    def test_recovery_one_custodian(self):
        e=copy.deepcopy(self.recover); del e['recovery']['custodian1']; self.bad(self.frozen,e)
    def test_tamper(self):
        e=copy.deepcopy(self.first); e['body']['subject']='d'*64; self.bad(self.initial,e)
    def test_witness_persistence(self):
        with tempfile.TemporaryDirectory() as d:
            w=h3.Witness(d); w.save([]); s=w.commit(self.root,self.pin,self.first,self.keys,self.pin,NOW,self.first['body']['nonce']); self.assertEqual(s,self.s1)
            self.assertEqual(h3.Witness(d).events(),[self.first])
            with self.assertRaises(Denied): w.commit(self.root,self.pin,self.first,self.keys,self.pin,NOW,self.first['body']['nonce'])
    def test_recovery_backup(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); backup=p/'backup'; backup.write_bytes(canonical([self.first,self.rotate])); dest=p/'dest'; dest.mkdir(mode=0o700); w=h3.Witness(dest)
            self.assertEqual(w.restore(self.root,self.pin,backup,self.keys,self.s2['head']),self.s2)
            with self.assertRaises(Denied): w.restore(self.root,self.pin,backup,self.keys,self.s2['head'])
    def test_stale_backup(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); backup=p/'backup'; backup.write_bytes(canonical([self.first])); dest=p/'dest'; dest.mkdir(mode=0o700); w=h3.Witness(dest)
            with self.assertRaises(Denied): w.restore(self.root,self.pin,backup,self.keys,self.s2['head'])
            self.assertFalse(w.path.exists())
    def test_atomic_failure(self):
        with tempfile.TemporaryDirectory() as d:
            w=h3.Witness(d); w.save([])
            with patch('h3.os.replace',side_effect=OSError('synthetic failure')):
                with self.assertRaises(OSError): w.commit(self.root,self.pin,self.first,self.keys,self.pin,NOW,self.first['body']['nonce'])
            self.assertEqual(w.events(),[])
    def test_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d).chmod(0o755)
            with self.assertRaises(Denied): h3.Witness(d)
    def test_inventory_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); (p/'file').write_text('synthetic'); (p/'link').symlink_to(p/'file')
            with self.assertRaises(Denied): h3.inventory(p)
    def test_inventory_hardlink(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); (p/'file').write_text('synthetic'); os.link(p/'file',p/'link')
            with self.assertRaises(Denied): h3.inventory(p)
    def test_acceptance(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); release=p/'release'; release.mkdir(); trust=p/'trust'; trust.mkdir(); keys=trust/'keys'; keys.mkdir()
            (release/'fixture').write_text('synthetic'); (trust/'root.json').write_bytes(canonical(self.root))
            for pin,path in self.keys.items(): (keys/(pin+'.pub')).write_bytes(path.read_bytes())
            event=self.make(self.initial,'release',digest(h3.inventory(release))); (trust/'journal.json').write_bytes(canonical([event])); head=digest(event)
            result=h3.accept(release,trust,self.pin,head); self.assertEqual(result['status'],'synthetic_inspection_pass'); self.assertFalse(result['real_data_allowed']); self.assertFalse(result['mac_verified'])
            if os.geteuid()==0 and __import__('sys').platform=='linux':
                with self.assertRaisesRegex(Denied,'WORKER_RELEASE_MISMATCH'): h3.accept(release,trust,self.pin,head,True)
            with self.assertRaises(Denied): h3.accept(release,trust,self.pin,head,1)
            link=p/'link'; link.symlink_to(release,target_is_directory=True)
            with self.assertRaises(Denied): h3.accept(link,trust,self.pin,head)
            (release/'fixture').write_text('tampered')
            with self.assertRaises(Denied): h3.accept(release,trust,self.pin,head)
    def test_old_signatures_on_current_generation(self):
        e=self.make(self.s2,'release','d'*64)
        for role,pin in self.old.items(): e['active'][role]=h1.sign('H3:active',e['body'],self.private[pin])['signature']
        self.bad(self.s2,e)
    def test_recovery_cannot_reuse_revoked_key(self):
        self.bad(self.frozen,self.make(self.frozen,'recover',digest(self.old),self.old))
    def test_restore_frozen(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); backup=p/'backup'; backup.write_bytes(canonical([self.first,self.revoke])); dest=p/'dest'; dest.mkdir(mode=0o700)
            s=h3.Witness(dest).restore(self.root,self.pin,backup,self.keys,self.frozen['head'])
            self.assertTrue(s['frozen']); self.assertIsNone(s['latest'])
    def test_vm_plan(self): self.assertEqual(h3.vm_contract(h3.VM_PLAN),dict(config_valid=True,mac_verified=False,vm_deployed=False,guest_isolation_verified=False))
    def test_gate(self):
        with patch.dict(os.environ,{'QUANT_MODE':'live'}):
            with self.assertRaises(Denied): h3.genesis(self.root,self.pin)


def invalid_vm(field,value):
    def test(self):
        p=dict(h3.VM_PLAN); p[field]=value
        with self.assertRaises(Denied): h3.vm_contract(p)
    return test

for field in ('network','shared_folders','clipboard','host_credentials','usb_passthrough'):
    setattr(H3Tests,'test_vm_'+field,invalid_vm(field,True))
for field in ('immutable_input','export_only','disposable_guest'):
    setattr(H3Tests,'test_vm_'+field,invalid_vm(field,False))
setattr(H3Tests,'test_vm_wrong_guest',invalid_vm('guest','linux_x86_64'))

if __name__=='__main__': unittest.main()
