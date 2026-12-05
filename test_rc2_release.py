import copy,json,sqlite3,tempfile,unittest,zipfile,subprocess
from pathlib import Path
from unittest.mock import patch
import rc2_release as r
from gate import Denied
from replay import canonical,digest
from trusted_tools import openssl as openssl_bin

class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.p=Path(self.tmp.name);self.items=[{'x':i} for i in range(4)]
    def test_journal(self):
        p=self.p/'db';h=r.journal(p,self.items);before=p.read_bytes();self.assertEqual(r.verify_journal(p,self.items,h),h);self.assertEqual(p.read_bytes(),before)
    def test_rollback(self):
        p=self.p/'db';h=r.journal(p,self.items);db=sqlite3.connect(p);db.executescript('DROP TRIGGER no_d; DELETE FROM evidence WHERE seq=4;');db.close()
        with self.assertRaises(Denied):r.verify_journal(p,self.items,h)
    def test_wrong_head(self):
        p=self.p/'db';r.journal(p,self.items)
        with self.assertRaises(Denied):r.verify_journal(p,self.items,'0'*64)
    def test_rehash_semantics(self):
        p=self.p/'db';z=copy.deepcopy(self.items);z[1]['x']=999;h=r.journal(p,z)
        with self.assertRaises(Denied):r.verify_journal(p,self.items,h)
    def test_no_overwrite(self):
        p=self.p/'db';r.journal(p,self.items)
        with self.assertRaises(FileExistsError):r.journal(p,self.items)
    def test_no_update(self):
        p=self.p/'db';r.journal(p,self.items);db=sqlite3.connect(p)
        try:
            with self.assertRaises(sqlite3.IntegrityError):db.execute('UPDATE evidence SET head="a"')
        finally:db.close()
    def test_zip_reproducible(self):
        a=self.p/'a';b=self.p/'b';r.build(a,{'b':b'2','a':b'1'});r.build(b,{'a':b'1','b':b'2'});self.assertEqual(a.read_bytes(),b.read_bytes());self.assertEqual(r.zip_files(a),{'a':b'1','b':b'2'})
    def test_traversal(self):
        p=self.p/'bad';z=zipfile.ZipFile(p,'w');z.writestr('../x',b'x');z.close()
        with self.assertRaises(Denied):r.zip_files(p)
    def test_duplicate(self):
        import warnings
        p=self.p/'bad'
        with warnings.catch_warnings():
            warnings.simplefilter('ignore');z=zipfile.ZipFile(p,'w');z.writestr('x',b'a');z.writestr('x',b'b');z.close()
        with self.assertRaises(Denied):r.zip_files(p)
    def test_symlink(self):
        p=self.p/'bad';i=zipfile.ZipInfo('x');i.create_system=3;i.external_attr=0o120777<<16
        with zipfile.ZipFile(p,'w') as z:z.writestr(i,'target')
        with self.assertRaises(Denied):r.zip_files(p)
    def test_symlink_read(self):
        p=self.p/'x';p.symlink_to(self.p/'absent')
        with self.assertRaises(Denied):r.read(p)
    def test_release_signature(self):
        key=self.p/'key';pub=self.p/'pub';p=self.p/'archive';files={'x':b'abc'};r.build(p,files)
        subprocess.run([openssl_bin(),'genpkey','-algorithm','ED25519','-out',str(key)],check=True,capture_output=True);subprocess.run([openssl_bin(),'pkey','-in',str(key),'-pubout','-out',str(pub)],check=True,capture_output=True)
        e=r.h1.sign(r.KIND,r.manifest(files),key);kp=r.sha(pub.read_bytes());self.assertEqual(r.verify_release(p,e,pub,digest(e),kp)['files'],1)
        bad=self.p/'bad';r.build(bad,{'x':b'def'})
        with self.assertRaises(Denied):r.verify_release(bad,e,pub,digest(e),kp)
        with self.assertRaises(Denied):r.verify_release(p,e,pub,digest(e),'0'*64)
        e['payload']['files']['x']=r.sha(b'def')
        with self.assertRaises(Denied):r.verify_release(bad,e,pub,digest(e),kp)
    def test_legacy_cli_denied(self):
        with self.assertRaises(SystemExit) as e:r.main(['legacy','portfolio_sim'])
        self.assertEqual(e.exception.code,2)
    def test_real_flag_denied(self):
        with self.assertRaises(SystemExit):r.main(['run','--real-model'])
    def test_lock(self):
        p=self.p/'run';p.with_name('run.lock').touch()
        with patch.object(r,'check_registration'):
            with self.assertRaises(FileExistsError):r.publish(p,'0'*64)
    def test_failure_cleanup_and_retry(self):
        p=self.p/'run'
        def fail(out):out.mkdir();(out/'partial').write_text('synthetic');raise Denied('WORKER')
        with patch.object(r,'check_registration'),patch.object(r.f,'run',side_effect=fail):
            for _ in range(2):
                with self.assertRaisesRegex(Denied,'WORKER'):r.publish(p,'0'*64)
                self.assertFalse(p.exists());self.assertEqual(list(self.p.iterdir()),[])
    def test_existing_output_untouched(self):
        p=self.p/'run';p.mkdir();(p/'old').write_bytes(b'x')
        with patch.object(r,'check_registration'):
            with self.assertRaises(Denied):r.publish(p,'0'*64)
        self.assertEqual((p/'old').read_bytes(),b'x')
    def test_invalid_registration(self):
        with self.assertRaises(Denied):r.check_registration('0'*64)
    def test_wrong_anchor(self):
        with self.assertRaises(Denied):r.audit(self.p,{})
    def test_flags(self):self.assertTrue(all(v is False for v in r.manifest({'a':b'x'}).values() if type(v) is bool))
if __name__=='__main__':unittest.main()
