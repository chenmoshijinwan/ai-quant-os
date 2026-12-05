"""RC2 deployment reference tests. No actual Mac execution, no real inputs."""
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch
import deploy_vm as v
import deploy_trust as t
import h1
from replay import digest

class VMTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.p=Path(self.tmp.name)
        self.paths={k:str(self.p/k) for k in ('qemu','firmware','image','media')}
        for k,p in self.paths.items():Path(p).write_bytes(k.encode())
        self.pins={k:v.sha(p) for k,p in self.paths.items()}
    def test_fixed_args(self):
        a=v.vm_args(self.paths,self.p/'disk');self.assertIn('hvf',a);self.assertEqual(a[a.index('-nic')+1],'none');self.assertEqual(a[a.index('-monitor')+1],'none');self.assertIn('-nodefaults',a);self.assertIn('-no-user-config',a);self.assertTrue(any('readonly=on' in x for x in a));self.assertFalse(any(x in a for x in ('-virtfs','-netdev','-usb','-spice','-qmp')))
    def test_resource_bounds(self):
        for cpus,memory in [(1,8192),(9,8192),(4,2048),(4,32768),(True,8192)]:
            with self.subTest(cpus=cpus,memory=memory),self.assertRaises(v.Refused):v.vm_args(self.paths,self.p/'disk',cpus,memory)
    def test_path_alias(self):
        with self.assertRaisesRegex(v.Refused,'VM_PATH_ALIAS'):v.vm_args(self.paths,self.paths['media'])
    def test_path_injection(self):
        with self.assertRaisesRegex(v.Refused,'QEMU_PATH'):v.vm_args(self.paths,self.p/'bad,readonly=off')
    def test_pins_match(self): self.assertEqual(v.check_inputs(**self.paths,pins=self.pins),{k:str(Path(p).resolve()) for k,p in self.paths.items()})
    def test_symlinked_parent_alias(self):
        # macOS tempdirs live behind /var -> /private/var; the same file via two spellings must still alias.
        real=Path(self.paths['media']).resolve();link=self.p/'parent-link';link.symlink_to(real.parent,target_is_directory=True)
        with self.assertRaisesRegex(v.Refused,'VM_PATH_ALIAS'):v.vm_args({**self.paths,'media':str(real)},link/'media')
    def test_pin_wrong(self):
        Path(self.paths['firmware']).write_bytes(b'changed')
        with self.assertRaisesRegex(v.Refused,'FILE_PIN'):v.check_inputs(**self.paths,pins=self.pins)
    def test_pin_missing(self):
        with self.assertRaisesRegex(v.Refused,'VM_INPUT_PINS'):v.check_inputs(**self.paths,pins={})
    def test_symlink_input(self):
        p=self.p/'link';p.symlink_to(self.paths['image'])
        with self.assertRaisesRegex(v.Refused,'REGULAR_FILE_REQUIRED'):v.sha(p)
    def test_hardlink_input(self):
        p=self.p/'hard';os.link(self.paths['image'],p)
        with self.assertRaises(v.Refused):v.sha(p)
    def test_no_linux_launch(self):
        with patch.object(v.sys,'platform','linux'),self.assertRaisesRegex(v.Refused,'MAC_ARM64_NONROOT_REQUIRED'):v.vm_prepare(self.p/'work',**self.paths,pins=self.pins)
    def test_prepare_copy_and_plan_logic(self):
        # Mock only host identification; no QEMU launched. Verify real file operations.
        with patch.object(v,'mac_host'):
            plan=v.vm_prepare(self.p/'work',**self.paths,pins=self.pins)
            self.assertEqual(v.sha(self.p/'work'/'guest.raw'),self.pins['image']);self.assertEqual(v.load(self.p/'work'/'vm-plan.json'),plan)
            with self.assertRaisesRegex(v.Refused,'VM_WORK_EXISTS'):v.vm_prepare(self.p/'work',**self.paths,pins=self.pins)
    def test_changed_disk_launch_denied(self):
        with patch.object(v,'mac_host'):
            v.vm_prepare(self.p/'work',**self.paths,pins=self.pins);p=self.p/'work'/'vm-plan.json';pin=v.sha(p);(self.p/'work'/'guest.raw').write_bytes(b'changed')
            with self.assertRaisesRegex(v.Refused,'FILE_PIN'):v.vm_launch(self.p/'work',pin)
    def test_changed_plan_denied(self):
        with patch.object(v,'mac_host'):
            plan=v.vm_prepare(self.p/'work',**self.paths,pins=self.pins);p=self.p/'work'/'vm-plan.json';plan['command']+=['-nic','user'];p.write_bytes(v.canonical(plan))
            with self.assertRaisesRegex(v.Refused,'VM_COMMAND'):v.vm_launch(self.p/'work',v.sha(p))
    def test_guest_precheck_positive_logic(self):
        self.assertTrue(v.guest_precheck(dict(linux=True,machine='aarch64',uid=0,interfaces=['lo'],mount_types=['ext4','proc'])))
    def test_guest_precheck_negatives(self):
        g=dict(linux=True,machine='aarch64',uid=0,interfaces=['lo'],mount_types=['ext4'])
        for change in [dict(linux=False),dict(machine='x86_64'),dict(uid=1000),dict(interfaces=['eth0','lo']),dict(interfaces=[]),dict(mount_types=['virtiofs']),dict(mount_types=['fuse.other'])]:
            with self.subTest(change=change):self.assertFalse(v.guest_precheck(dict(g,**change)))
    def test_actual_guest_denial_on_wrong_arch(self):
        with patch.object(v,'observed_guest',return_value=dict(linux=True,machine='x86_64',uid=0,interfaces=['lo'],mount_types=[])),self.assertRaisesRegex(v.Refused,'ARM64_OFFLINE_GUEST_REQUIRED'):v.guest_accept(None,None,None,None,self.p/'result')
        self.assertFalse((self.p/'result').exists())
    def test_test_count_exact(self):
        v.check_test_log('a\nRan 1311 tests in 1.1s\n\nOK\n')
        for s in ('Ran 1310 tests in 1.0s\n\nOK','Ran 1311 tests in 1.0s\n\nOK (skipped=1)','Ran 1311 tests in 1.0s\n\nFAILED (failures=1)','Ran 1311 tests in 1.0s\nRan 1311 tests in 1.0s\nOK'):
            with self.subTest(s=s),self.assertRaises(v.Refused):v.check_test_log(s)
    def test_archive_wrong_pin(self):
        p=self.p/'a.zip';p.write_bytes(b'not archive')
        with self.assertRaisesRegex(v.Refused,'RC2_BASE_PIN'):v.release_extract(p,self.p/'out',v.sha(p))
        self.assertFalse((self.p/'out').exists())
    def test_duplicate_json(self):
        p=self.p/'bad.json';p.write_text('{"a":1,"a":2}')
        with self.assertRaisesRegex(v.Refused,'DUPLICATE_KEY'):v.load(p)
    def test_toolkit_inventory(self):
        for n in v.TOOLKIT_FILES:(self.p/n).write_bytes(n.encode())
        m={n:v.sha(self.p/n) for n in v.TOOLKIT_FILES};p=self.p/'manifest';v.write(p,m)
        self.assertEqual(v.toolkit_inventory(self.p,p,v.sha(p)),m)
    def test_toolkit_dependency_tamper(self):
        for n in v.TOOLKIT_FILES:(self.p/n).write_bytes(n.encode())
        m={n:v.sha(self.p/n) for n in v.TOOLKIT_FILES};p=self.p/'manifest';v.write(p,m);(self.p/'deploy_trust.py').write_bytes(b'changed')
        with self.assertRaisesRegex(v.Refused,'FILE_PIN'):v.toolkit_inventory(self.p,p,v.sha(p))
    def test_status_never_grants(self):
        s=v.status();self.assertEqual(s['decision'],'NO-GO');self.assertTrue(all(s[k] is False for k in v.FLAGS));self.assertFalse(s['mac_host_verified'])

class WitnessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys=tempfile.TemporaryDirectory();cls.addClassCleanup(cls.keys.cleanup);p=Path(cls.keys.name)
        cls.o=p/'operator';cls.w=p/'witness';t.keygen(cls.o);t.keygen(cls.w);cls.op=cls.o/'public.pem';cls.wp=cls.w/'public.pem';cls.ok=cls.o/'private.pem';cls.wk=cls.w/'private.pem'
        cls.trust=t.root(cls.op,cls.wp,v.sha(cls.op),v.sha(cls.wp));cls.gen=digest(cls.trust)
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.p=Path(self.tmp.name);self.store=self.p/'store';t.initialize(self.store,self.trust,self.gen)
        self.subject=dict(archive_sha256=v.RC2_SHA,guest_report_sha256='1'*64,research_anchor_sha256='2'*64,release_envelope_pin='3'*64)
    def req(self,head=None,seq=1,nonce='4'*64,subject=None):return t.signed_request(self.trust,head or self.gen,seq,nonce,subject or self.subject,self.ok,self.op)
    def add(self,req=None,head=None):return t.append(self.store,self.trust,self.op,self.wp,self.wk,head or self.gen,req or self.req())
    def audit(self,head):return t.audit(self.store,self.trust,self.op,self.wp,head)
    def test_actual_two_signatures(self):
        a=self.add();self.assertEqual(self.audit(a['head'])['events'],1);self.assertFalse(a['external_publication_verified']);self.assertFalse(a['trusted_time_verified']);self.assertEqual(a['decision'],'NO-GO')
    def test_actual_two_events(self):
        a=self.add();b=self.add(self.req(a['head'],2,'5'*64),a['head']);self.assertEqual(self.audit(b['head'])['events'],2)
    def test_root_alias(self):
        with self.assertRaisesRegex(v.Refused,'DISTINCT_CUSTODIANS'):t.root(self.op,self.op,v.sha(self.op),v.sha(self.op))
    def test_wrong_root_pin(self):
        with self.assertRaisesRegex(v.Refused,'ROOT_KEY_PIN'):t.root(self.op,self.wp,'0'*64,v.sha(self.wp))
    def test_wrong_private_role(self):
        with self.assertRaises(Exception):t.signed_request(self.trust,self.gen,1,'4'*64,self.subject,self.wk,self.op)
    def test_wrong_witness_role(self):
        with self.assertRaises(Exception):t.append(self.store,self.trust,self.op,self.wp,self.ok,self.gen,self.req())
        self.assertEqual(self.audit(self.gen)['events'],0)
    def test_replay_stale_request(self):
        req=self.req();a=self.add(req)
        with self.assertRaises(Exception):self.add(req,a['head'])
        self.assertEqual(self.audit(a['head'])['events'],1)
    def test_stale_checkpoint(self):
        a=self.add()
        with self.assertRaisesRegex(v.Refused,'LATEST_HEAD_MISMATCH'):self.audit(self.gen)
        self.assertEqual(self.audit(a['head'])['events'],1)
    def test_nonce_reuse(self):
        a=self.add()
        with self.assertRaisesRegex(v.Refused,'NONCE_REUSE'):self.add(self.req(a['head'],2),a['head'])
    def test_forged_subject(self):
        req=self.req();req['payload']['subject']['guest_report_sha256']='9'*64
        with self.assertRaises(Exception):self.add(req)
        self.assertEqual(self.audit(self.gen)['events'],0)
    def test_signed_real_flag(self):
        payload=self.req()['payload'];payload['real_data_allowed']=True;req=h1.sign(t.REQ,payload,self.ok)
        with self.assertRaisesRegex(v.Refused,'REQUEST_CONTENT'):self.add(req)
    def test_wrong_archive(self):
        with self.assertRaisesRegex(v.Refused,'SUBJECT'):self.req(subject=dict(self.subject,archive_sha256='0'*64))
    def test_private_key_permissions(self):
        p=self.p/'keys';p.mkdir(mode=0o700);k=p/'key';shutil.copyfile(self.ok,k);k.chmod(0o644)
        with self.assertRaisesRegex(v.Refused,'PRIVATE_KEY_PERMISSIONS'):t.private_key(k)
    def test_store_permissions(self):
        self.store.chmod(0o755)
        with self.assertRaisesRegex(v.Refused,'PRIVATE_DIRECTORY'):self.audit(self.gen)
    def test_backup_restore_latest(self):
        a=self.add();backup=self.p/'backup.json';t.backup(self.store,backup,self.trust,self.op,self.wp,a['head']);p=self.p/'restored';r=t.restore(backup,p,self.trust,self.op,self.wp,a['head']);self.assertEqual(r['events'],1);self.assertEqual((p/'journal.json').read_bytes(),(self.store/'journal.json').read_bytes())
        with self.assertRaisesRegex(v.Refused,'RESTORE_EXISTS'):t.restore(backup,p,self.trust,self.op,self.wp,a['head'])
    def test_rollback_backup_denied(self):
        backup=self.p/'old.json';t.backup(self.store,backup,self.trust,self.op,self.wp,self.gen);a=self.add();p=self.p/'restored'
        with self.assertRaisesRegex(v.Refused,'LATEST_HEAD_MISMATCH'):t.restore(backup,p,self.trust,self.op,self.wp,a['head'])
        self.assertFalse(p.exists())
    def test_corrupt_backup_denied(self):
        a=self.add();backup=self.p/'backup.json';t.backup(self.store,backup,self.trust,self.op,self.wp,a['head']);j=v.load(backup);j['receipts'][0]['signature']='A'*88;backup.write_bytes(v.canonical(j))
        with self.assertRaises(Exception):t.restore(backup,self.p/'restored',self.trust,self.op,self.wp,a['head'])
    def test_atomic_failure_old_head(self):
        req=self.req()
        with patch.object(t.os,'replace',side_effect=OSError('synthetic interruption')),self.assertRaises(OSError):self.add(req)
        self.assertEqual(self.audit(self.gen)['events'],0);self.assertFalse(list(self.store.glob('.witness-*')))
    def test_no_reset(self):
        with self.assertRaisesRegex(v.Refused,'STORE_EXISTS'):t.initialize(self.store,self.trust,self.gen)
    def test_keygen_no_overwrite(self):
        with self.assertRaisesRegex(v.Refused,'KEY_DIRECTORY_EXISTS'):t.keygen(self.o)

if __name__=='__main__':unittest.main()
