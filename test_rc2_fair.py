"""Independent synthetic adversarial controls; no real accounts or models."""
import copy
import unittest
import tempfile
from pathlib import Path
import rc2_fair as f
import rc2_research as r
from replay import digest
from gate import Denied
from trusted_tools import openssl as openssl_bin
from trusted_tools import requires_linux_isolation

@requires_linux_isolation
class FairTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reg=r.registration();cls.source=r.source_for(16,cls.reg);cls.day=f.dl.DAYS[1];cls.market=r.MorningMarket(cls.source,cls.day,cls.source.day_packets(cls.day)[0]);cls.receipt=f.launch(cls.market,cls.day,'DEMO_A')
    def test_live_receipt(self): self.assertEqual(f.verify_receipt(self.market,self.day,'DEMO_A',self.receipt),self.receipt)
    def test_privilege(self): self.assertEqual(self.receipt['observed']['Uid'].split(),['65534']*4)
    def test_probes(self): self.assertTrue(all(self.receipt['probes'].values()))
    def test_root_unknown_not_asserted(self): self.assertIn(self.receipt['root_checked'],(True,None))
    def test_unisolated(self):
        with self.assertRaises(Denied): f.launch(self.market,self.day,'DEMO_A','unisolated')
    def test_bad_nonce(self):
        with self.assertRaisesRegex(Denied,'NONCE'): f.launch(self.market,self.day,'DEMO_A','bad_nonce')
    def test_timeout(self):
        with self.assertRaisesRegex(Denied,'WORKER_TIMEOUT'): f.launch(self.market,self.day,'DEMO_A','timeout')
    def test_invented(self):
        with self.assertRaises(Denied): f.launch(self.market,self.day,'DEMO_A','invented_fact')
    def test_crash(self):
        with self.assertRaises(Denied): f.launch(self.market,self.day,'DEMO_A','crash')
    def test_extra(self):
        with self.assertRaises(Denied): f.launch(self.market,self.day,'DEMO_A','extra')
    def test_oversize(self):
        with self.assertRaisesRegex(Denied,'OUTPUT_LIMIT'): f.launch(self.market,self.day,'DEMO_A','oversize')
    def test_signed_receipt_tamper(self):
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            priv=Path(d)/'key';pub=Path(d)/'pub'
            subprocess.run([openssl_bin(),'genpkey','-algorithm','ED25519','-out',str(priv)],check=True,capture_output=True)
            subprocess.run([openssl_bin(),'pkey','-in',str(priv),'-pubout','-out',str(pub)],check=True,capture_output=True)
            z=f.h1.sign('R04-local-supervisor',self.receipt,priv);pin=f.h1.sha(pub.read_bytes())
            self.assertEqual(f.h1.authenticated('R04-local-supervisor',z,pub,digest(z),pin),self.receipt)
            z['payload']=self.tamper('nonce','f'*64)
            with self.assertRaises(Denied): f.h1.authenticated('R04-local-supervisor',z,pub,digest(z),pin)
    def test_wrong_subject(self):
        with self.assertRaises(Denied): f.verify_receipt(self.market,self.day,'DEMO_B',self.receipt)
    def test_inprocess_report_not_receipt(self):
        q=self.receipt['reports'][0]
        with self.assertRaises(Denied): f.verify_receipt(self.market,self.day,'DEMO_A',q)
    def tamper(self,k,v):
        z=copy.deepcopy(self.receipt);z[k]=v;z['sha256']=digest({k:v for k,v in z.items() if k!='sha256'});return z
    def test_forged_request(self):
        with self.assertRaises(Denied): f.verify_receipt(self.market,self.day,'DEMO_A',self.tamper('request_pins',['0'*64]*6))
    def test_forged_uid(self):
        s=dict(self.receipt['observed'],Uid='0 0 0 0')
        with self.assertRaises(Denied): f.verify_receipt(self.market,self.day,'DEMO_A',self.tamper('observed',s))
    def test_forged_probe(self):
        with self.assertRaises(Denied): f.verify_receipt(self.market,self.day,'DEMO_A',self.tamper('probes',{}))
    def test_missing_receipt(self):
        with self.assertRaises(Denied): f.decide(self.market,self.day,'DEMO_A','multi',16,0,None)
    def test_same_slots(self):
        a=f.decide(self.market,self.day,'DEMO_A','multi',16,0,self.receipt);b=f.decide(self.market,self.day,'DEMO_A','single_repeat',16,0,self.receipt);self.assertEqual(a['logical_calls'],b['logical_calls']);self.assertEqual(a['receipt_pin'],b['receipt_pin'])
    def test_ablation_reuse(self):
        a=f.decide(self.market,self.day,'DEMO_A','multi',16,0,self.receipt);b=f.decide(self.market,self.day,'DEMO_A','without_bear',16,0,self.receipt);self.assertEqual(a['reports'],b['reports'])
    def metric(self,**kw):
        return dict(dict(fills=2,active_days=3,mean_gross_bp=60,gross_bp=[100,100,100,0,0],symbol_bp=[dict(DEMO_A=100,DEMO_B=0,DEMO_C=0)]*3+[dict(DEMO_A=0,DEMO_B=0,DEMO_C=0)]*2,net_cents=-100),**kw)
    def test_match(self): self.assertTrue(f.compare(self.metric(),self.metric())['eligible'])
    def test_zero(self): self.assertFalse(f.compare(self.metric(fills=0,active_days=0,mean_gross_bp=0,net_cents=0),self.metric())['eligible'])
    def test_fills(self): self.assertFalse(f.compare(self.metric(fills=1),self.metric())['eligible'])
    def test_participation(self): self.assertFalse(f.compare(self.metric(active_days=1),self.metric())['eligible'])
    def test_mean_exposure(self): self.assertFalse(f.compare(self.metric(mean_gross_bp=0),self.metric())['eligible'])
    def test_gross(self): self.assertIn('GROSS_MISMATCH',f.compare(self.metric(gross_bp=[200]*5),self.metric())['reasons'])
    def test_symbols(self):
        z=self.metric();z['symbol_bp']=[dict(DEMO_A=0,DEMO_B=100,DEMO_C=0)]*3+z['symbol_bp'][3:];self.assertIn('SYMBOL_MISMATCH',f.compare(z,self.metric())['reasons'])
    def test_cash_risk_adjusted(self):
        p=f.path(self.source,16,'cash',0,'0'*64,{});m=f.metrics(p);self.assertIsNone(m['risk_adjusted']);self.assertEqual(m['fills'],0)
    def test_protocol_pin(self):
        z=f.protocol();z['fair']=dict(z['fair'],min_fills=0)
        with self.assertRaises(Denied): f.check_registration(z,digest(z))
    def test_receipt_hash(self):
        z=dict(self.receipt,sha256='0'*64)
        with self.assertRaises(Denied): f.verify_receipt(self.market,self.day,'DEMO_A',z)

if __name__=='__main__':unittest.main()
