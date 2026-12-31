"""R03 semantic provenance tests; all data synthetic, no live model."""
import copy
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import rc2_research as r
from gate import Denied
from replay import canonical,digest


class Provenance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reg=r.registration();cls.pin=digest(cls.reg)
        cls.oldrows=json.loads((r.ROOT/'E05-run/candidates.json').read_bytes())
        cls.raw=(r.ROOT/'E05-run/experiment.json').read_bytes()
        cls.path=r.path(r.source_for(0,cls.reg),0,'single_repeat',0,cls.pin)
    def test_registration(self): self.assertEqual(r.check_registration(self.reg,self.pin),self.pin)
    def test_pin_required(self):
        with self.assertRaisesRegex(Denied,'REGISTRATION_PIN'):r.check_registration(self.reg,'0'*64)
    def test_rehashed_protocol_change(self):
        bad=copy.deepcopy(self.reg);bad['thresholds']=[0,800,1101]
        with self.assertRaisesRegex(Denied,'REGISTRATION_CONTENT'):r.check_registration(bad,digest(bad))
    def test_rehashed_config_change(self):
        bad=copy.deepcopy(self.reg);bad['risk_config']['policy']['slip']=0
        with self.assertRaisesRegex(Denied,'REGISTRATION_CONTENT'):r.check_registration(bad,digest(bad))
    def test_rehashed_source_change(self):
        bad=copy.deepcopy(self.reg);bad['scenario_pins']['0']='0'*64
        with self.assertRaisesRegex(Denied,'REGISTRATION_CONTENT'):r.check_registration(bad,digest(bad))
    def test_source_pin(self):
        bad=copy.deepcopy(self.reg);bad['scenario_pins']['0']='0'*64
        with self.assertRaisesRegex(Denied,'SOURCE_PIN'):r.source_for(0,bad)
    def test_all_local_sources(self):
        self.assertEqual({n for n in self.reg['files'] if n.endswith('.py')},{p.name for p in r.ROOT.glob('*.py')})
        self.assertTrue({'gate.py','replay.py','pit.py','alpha.py','walk_forward.py','h1.py','rc2_data.py','rc2_risk.py'}<=set(self.reg['files']))
    def test_dependency_mutation(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for n in self.reg['files']:shutil.copyfile(r.ROOT/n,root/n)
            (root/'replay.py').write_bytes((root/'replay.py').read_bytes()+b'\n# synthetic audit mutation\n')
            with patch.object(r,'ROOT',root):
                with self.assertRaisesRegex(Denied,'REGISTRATION_CONTENT'):r.check_registration(self.reg,self.pin)
    def test_inventory_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for n in self.reg['files']:shutil.copyfile(r.ROOT/n,root/n)
            (root/'replay.py').unlink();(root/'replay.py').symlink_to(r.ROOT/'replay.py')
            with self.assertRaisesRegex(Denied,'FILE_TYPE_OR_SIZE'):r.inventory(root)
    def test_candidate_scope(self):
        row=self.oldrows[0];self.assertEqual(r.trace(row['scores'],r.x.FOLDS[0],r.x.PIN),row['freeze'])
        bad=copy.deepcopy(row['scores']);bad['0']['8']=0
        with self.assertRaisesRegex(Denied,'SCORE_SCOPE'):r.trace(bad,r.x.FOLDS[0],r.x.PIN)
    def test_legacy_all_scores(self):
        self.assertEqual(r.verify_legacy(self.oldrows,self.raw)['paths'],120)
    def test_unselected_score_attack(self):
        bad=copy.deepcopy(self.oldrows);bad[0]['scores']['0']['0']-=1
        self.assertEqual(r.old.accept_report(self.raw,bad)['paths'],120)
        with self.assertRaisesRegex(Denied,'LEGACY_SCORE_RECOMPUTE'):r.verify_legacy(bad,self.raw)
    def test_strict_path_binding(self):
        p=self.path;self.assertEqual(p['ledger']['binding']['config_pin'],r.r02.DEFAULT_PIN)
        self.assertEqual(p['ledger']['binding']['source_pin'],self.reg['scenario_pins']['0'])
        self.assertEqual(len(p['curve']),6);self.assertEqual(len(p['commitments']),5)
        for c,e in zip(p['commitments'],p['ledger']['events']):
            self.assertEqual(c['decision_pin'],e['event']['decision_pin']);self.assertEqual(c['previous_head'],e['previous']);self.assertEqual(c['registration_pin'],self.pin)
    def test_morning_only(self):
        s=r.source_for(0,self.reg);d=r.r01.DAYS[0];a,b=s.day_packets(d)
        m=r.MorningMarket(s,d,a)
        with self.assertRaisesRegex(Denied,'MORNING_ONLY'):m.snapshot(d+'T07:01:00Z')
        with self.assertRaisesRegex(Denied,'UNTRUSTED_SNAPSHOT'):r.MorningMarket(s,d,b)
    def test_path_replay(self):self.assertEqual(self.path,r.path(r.source_for(0,self.reg),0,'single_repeat',0,self.pin))
    def test_journal_checkpoint(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'journal.sqlite';payloads=[self.reg,self.oldrows,[],{}];head=r.create_journal(p,payloads);before=p.read_bytes()
            self.assertEqual(r.journal_rows(p,head),payloads);self.assertEqual(p.read_bytes(),before)
            with self.assertRaisesRegex(Denied,'CHECKPOINT'):r.journal_rows(p,'0'*64)
            with self.assertRaises(FileExistsError):r.create_journal(p,payloads)
    def test_journal_stage(self):
        b=dict(stage='completed',previous=r.ZERO,payload={})
        with self.assertRaisesRegex(Denied,'JOURNAL_CHAIN'):r.chain([(1,canonical(b),digest(b))])
    def test_permissions(self):
        for k in ('real_data_allowed','real_model_allowed','production_allowed','orders_enabled'):self.assertIs(self.reg[k],False)
        self.assertIs(self.path['orders_enabled'],False)

if __name__=='__main__':unittest.main()
