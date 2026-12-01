import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from gate import Denied
from replay import digest
from pit import Ledger, fixture, normalize, news_decision_time, research, seed, timestamp, verify_research

T = '2026-04-25T01:00:00Z'
EARLY = '2026-04-25T00:01:59Z'
LATE = '2026-04-26T01:00:00Z'
P2 = '2026-04-25T02:00:00Z'
I2 = '2026-04-25T02:01:00Z'
SESSIONS = [('2026-04-24T01:30:00Z', '2026-04-24T07:00:00Z'),
            ('2026-04-27T01:30:00Z', '2026-04-27T07:00:00Z')]


class PITTests(unittest.TestCase):
    def setUp(self):
        self.ledger = Ledger()
        self.addCleanup(self.ledger.close)
        self.r = fixture('revenue_cny', 100)

    def test_timestamp_offset(self):
        self.assertEqual(timestamp('2026-04-25T09:00:00+08:00'), timestamp(T))

    def test_timestamp_naive(self):
        with self.assertRaises(Denied): timestamp('2026-04-25T01:00:00')

    def test_timestamp_invalid(self):
        for v in ('2026-02-30T01:00:00Z', '2026-04-25T01:00:00-00:00', '2026-04-25T01:00:00.5Z', 123, '2026-04-25T01:00:60Z', '2026-04-25T01:00:00+08:99', '2026-04-25T01:00:00+24:00'):
            with self.subTest(v=v), self.assertRaises(Denied): timestamp(v)

    def test_contract_unknown(self):
        with self.assertRaises(Denied): normalize({**self.r, 'order': 'buy'})

    def test_contract_missing(self):
        del self.r['ingested_at']
        with self.assertRaises(Denied): normalize(self.r)

    def test_contract_id(self):
        with self.assertRaises(Denied): normalize({**self.r, 'record_id': '../x'})

    def test_contract_source(self):
        with self.assertRaises(Denied): normalize({**self.r, 'source': 'live'})

    def test_contract_metric(self):
        with self.assertRaises(Denied): normalize({**self.r, 'metric': 'unknown'})

    def test_contract_types(self):
        for v in (True, 1.5, '100', None, -1):
            with self.subTest(v=v), self.assertRaises(Denied): normalize({**self.r, 'value': v})

    def test_contract_revision(self):
        with self.assertRaises(Denied): normalize({**self.r, 'revision': True})

    def test_contract_time_order(self):
        with self.assertRaises(Denied): normalize({**self.r, 'published_at': '2026-04-24T00:00:00Z'})

    def test_contract_ingest_order(self):
        with self.assertRaises(Denied): normalize({**self.r, 'ingested_at': self.r['event_at']})

    def test_contract_withdrawal(self):
        with self.assertRaises(Denied): normalize({**self.r, 'withdrawn': True})

    def test_contract_veto(self):
        with self.assertRaises(Denied): normalize(fixture('risk_veto', 1))

    def test_before_publish(self):
        self.ledger.append(self.r)
        self.assertEqual(self.ledger.snapshot(self.r['event_at'])['records'], [])

    def test_before_ingest(self):
        self.ledger.append(self.r)
        self.assertEqual(self.ledger.snapshot(EARLY)['records'], [])

    def test_exact_ingest(self):
        self.ledger.append(self.r)
        self.assertEqual(len(self.ledger.snapshot(self.r['ingested_at'])['records']), 1)

    def test_revision_history(self):
        self.ledger.append(self.r)
        self.ledger.append({**self.r, 'revision': 2, 'value': 95, 'published_at': P2, 'ingested_at': I2})
        self.assertEqual(self.ledger.snapshot(T)['records'][0]['value'], 100)
        self.assertEqual(self.ledger.snapshot(I2)['records'][0]['value'], 95)

    def test_withdrawal(self):
        self.ledger.append(self.r)
        self.ledger.append({**self.r, 'revision': 2, 'withdrawn': True, 'value': None, 'published_at': P2, 'ingested_at': I2})
        self.assertFalse(self.ledger.snapshot(T)['records'][0]['withdrawn'])
        self.assertIsNone(self.ledger.snapshot(I2)['records'][0]['value'])

    def test_duplicate_revision(self):
        self.ledger.append(self.r)
        with self.assertRaises(Denied): self.ledger.append(self.r)

    def test_revision_gap(self):
        self.ledger.append(self.r)
        with self.assertRaises(Denied): self.ledger.append({**self.r, 'revision': 3, 'published_at': P2, 'ingested_at': I2})

    def test_first_revision(self):
        with self.assertRaises(Denied): self.ledger.append({**self.r, 'revision': 2})

    def test_revision_backdating(self):
        self.ledger.append(self.r)
        with self.assertRaises(Denied): self.ledger.append({**self.r, 'revision': 2})

    def test_revision_identity(self):
        self.ledger.append(self.r)
        with self.assertRaises(Denied): self.ledger.append({**self.r, 'entity': 'OTHER', 'revision': 2, 'published_at': P2, 'ingested_at': I2})

    def test_sqlite_persistence(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'test.db'
            a = Ledger(p)
            a.append(self.r)
            expected = a.snapshot(T)
            a.close()
            b = Ledger(p)
            try: self.assertEqual(b.snapshot(T), expected)
            finally: b.close()

    def test_sqlite_immutable(self):
        self.ledger.append(self.r)
        for sql in ('UPDATE records SET known=1', 'DELETE FROM records'):
            with self.subTest(sql=sql), self.assertRaises(sqlite3.IntegrityError): self.ledger.db.execute(sql)

    def test_snapshot_order(self):
        self.ledger.append(fixture('macro_bp', 1, 'z'))
        self.ledger.append(fixture('macro_bp', 2, 'a'))
        self.assertEqual([r['record_id'] for r in self.ledger.snapshot(T)['records']], ['a', 'z'])

    def test_snapshot_digest(self):
        self.ledger.append(self.r)
        s = self.ledger.snapshot(T)
        self.assertEqual(s['snapshot_sha256'], digest({k:v for k,v in s.items() if k != 'snapshot_sha256'}))
        self.assertTrue(self.ledger.verify_snapshot(T, s))

    def test_snapshot_tamper(self):
        self.ledger.append(self.r)
        s = self.ledger.snapshot(T)
        s['records'][0]['value'] = 0
        s['snapshot_sha256'] = digest({k:v for k,v in s.items() if k != 'snapshot_sha256'})
        self.assertFalse(self.ledger.verify_snapshot(T, s))

    def test_news_weekend(self):
        r = fixture('news_code', 1)
        self.assertEqual(news_decision_time(r, SESSIONS), timestamp(SESSIONS[1][0]))

    def test_news_at_close(self):
        r = fixture('news_code', 1, event_at=SESSIONS[0][1], published_at=SESSIONS[0][1], ingested_at=SESSIONS[0][1])
        self.assertEqual(news_decision_time(r, SESSIONS), timestamp(SESSIONS[1][0]))

    def test_news_intraday(self):
        t = '2026-04-24T03:00:00Z'
        r = fixture('news_code', 1, event_at=SESSIONS[0][0], published_at=SESSIONS[0][0], ingested_at=t)
        self.assertEqual(news_decision_time(r, SESSIONS), timestamp(t))

    def test_news_lunch_break(self):
        morning = ('2026-04-24T01:30:00Z', '2026-04-24T03:30:00Z')
        afternoon = ('2026-04-24T05:00:00Z', '2026-04-24T07:00:00Z')
        t = '2026-04-24T04:00:00Z'
        r = fixture('news_code', 1, event_at=t, published_at=t, ingested_at=t)
        self.assertEqual(news_decision_time(r, [morning, afternoon]), timestamp(afternoon[0]))

    def test_news_calendar_invalid(self):
        with self.assertRaises(Denied): news_decision_time(fixture('news_code', 1), list(reversed(SESSIONS)))

    def test_news_no_session(self):
        with self.assertRaises(Denied): news_decision_time(fixture('news_code', 1), SESSIONS[:1])

    def test_integration(self):
        seed(self.ledger)
        r = research(self.ledger, T, env={})
        self.assertEqual(r['pit_sha256'], self.ledger.snapshot(T)['snapshot_sha256'])
        self.assertEqual(len(r['s03_report']['steps']), 10)
        self.assertFalse(r['orders_enabled'])
        self.assertTrue(verify_research(self.ledger, T, r, env={}))

    def test_integration_missing(self):
        with self.assertRaises(Denied): research(self.ledger, T, env={})

    def test_integration_stale(self):
        seed(self.ledger)
        with self.assertRaises(Denied): research(self.ledger, LATE, env={})

    def test_integration_ambiguous(self):
        seed(self.ledger)
        self.ledger.append(fixture('quant_bp', 100, 'duplicate'))
        with self.assertRaises(Denied): research(self.ledger, T, env={})

    def test_integration_veto(self):
        seed(self.ledger)
        self.ledger.append(fixture('risk_veto', True, revision=2, published_at='2026-04-25T00:03:00Z', ingested_at='2026-04-25T00:04:00Z'))
        self.assertEqual(research(self.ledger, T, env={})['status'], 'blocked')

    def test_integration_fault(self):
        seed(self.ledger)
        self.assertEqual(research(self.ledger, T, overrides={'A06':None}, env={})['status'], 'blocked')

    def test_integration_env(self):
        seed(self.ledger)
        with self.assertRaises(Denied): research(self.ledger, T, env={'QUANT_MODE':'live'})

    def test_integration_withdrawn(self):
        seed(self.ledger)
        self.ledger.append(fixture('bull_bp', None, revision=2, withdrawn=True, published_at='2026-04-25T00:03:00Z', ingested_at='2026-04-25T00:04:00Z'))
        with self.assertRaises(Denied): research(self.ledger, T, env={})

    def test_future_mutations_100(self):
        seed(self.ledger)
        snap = self.ledger.snapshot(T)
        expected = research(self.ledger, T, env={})
        for i in range(100):
            with self.subTest(i=i):
                other = Ledger()
                try:
                    seed(other)
                    other.append(fixture('quant_bp', i-50, revision=2, published_at=P2, ingested_at=I2))
                    if i % 2: other.append(fixture('news_code', i, 'future', published_at=P2, ingested_at=I2))
                    self.assertEqual(other.snapshot(T), snap)
                    self.assertEqual(research(other, T, env={}), expected)
                finally: other.close()

    def test_future_revision_later_visible(self):
        seed(self.ledger)
        a = research(self.ledger, T, env={})
        self.ledger.append(fixture('quant_bp', -500, revision=2, published_at=P2, ingested_at=I2))
        self.assertEqual(research(self.ledger, T, env={}), a)
        self.assertNotEqual(research(self.ledger, I2, env={})['pit_sha256'], a['pit_sha256'])

    def test_envelope_tamper(self):
        seed(self.ledger)
        r = research(self.ledger, T, env={})
        r['pit_sha256'] = 'bad'
        r['result_sha256'] = digest({k:v for k,v in r.items() if k != 'result_sha256'})
        self.assertFalse(verify_research(self.ledger, T, r, env={}))

    def test_cli(self):
        for args, code in (([],0), (['--risk-veto'],2), (['--mode','live'],2)):
            p = subprocess.run([sys.executable, 'pit.py', *args], env={}, capture_output=True, text=True)
            self.assertEqual(p.returncode, code)
            if not args or args[0] == '--risk-veto': self.assertFalse(json.loads(p.stdout)['orders_enabled'])


if __name__ == '__main__':
    unittest.main()
