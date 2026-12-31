"""S04 offline synthetic point-in-time ledger; no market feed or order interface."""
import argparse
from datetime import datetime, timezone
import json
import re
import sqlite3
from gate import Denied, verify
from replay import canonical, digest, integer
from evidence_core import run

FIELDS = {'version', 'record_id', 'entity', 'metric', 'source', 'event_at',
          'published_at', 'ingested_at', 'revision', 'withdrawn', 'value'}
SCORES = ('quant_bp', 'bull_bp', 'bear_bp', 'verifier_bp')
REQUIRED = SCORES + ('risk_veto',)
METRICS = REQUIRED + ('revenue_cny', 'news_code', 'close_cents', 'macro_bp')
TIME = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})', re.ASCII)
ID = re.compile(r'[A-Za-z0-9_-]{1,64}', re.ASCII)
MAX_TIME = 253402300799


def timestamp(value):
    if type(value) is not str or not TIME.fullmatch(value) or value.endswith('-00:00'):
        raise Denied('INVALID_TIMESTAMP')
    if not value.endswith('Z') and (int(value[-5:-3]) > 23 or int(value[-2:]) > 59):
        raise Denied('INVALID_TIMESTAMP')
    try:
        dt = datetime.fromisoformat(value.replace('Z', '+00:00'))
        utc = dt.astimezone(timezone.utc)
        delta = utc - datetime(1970, 1, 1, tzinfo=timezone.utc)
        return integer(delta.days * 86400 + delta.seconds, 1, MAX_TIME)
    except (ValueError, OverflowError):
        raise Denied('INVALID_TIMESTAMP') from None


def normalize(raw):
    if type(raw) is not dict or set(raw) != FIELDS:
        raise Denied('INVALID_RECORD_SCHEMA')
    integer(raw['version'], 1, 1)
    integer(raw['revision'], 1, 1000000)
    for key in ('record_id', 'entity'):
        if type(raw[key]) is not str or not ID.fullmatch(raw[key]):
            raise Denied('INVALID_ID')
    if raw['source'] != 'synthetic_fixture' or raw['metric'] not in METRICS:
        raise Denied('UNSUPPORTED_SOURCE_OR_METRIC')
    r = dict(raw)
    for key in ('event_at', 'published_at', 'ingested_at'):
        r[key] = timestamp(raw[key])
    if not r['event_at'] <= r['published_at'] <= r['ingested_at']:
        raise Denied('INVALID_TIME_ORDER')
    r['available_at'] = max(r['published_at'], r['ingested_at'])
    if type(r['withdrawn']) is not bool:
        raise Denied('INVALID_WITHDRAWAL')
    v = r['value']
    if r['withdrawn']:
        if v is not None:
            raise Denied('WITHDRAWAL_HAS_VALUE')
    elif r['metric'] == 'risk_veto':
        if type(v) is not bool:
            raise Denied('INVALID_VETO')
    elif r['metric'] in SCORES or r['metric'] == 'macro_bp':
        integer(v, -10000, 10000)
    else:
        integer(v, 0, 10**15)
    return r


class Ledger:
    """Append-only revisions; caller supplies a trusted local synthetic database."""
    def __init__(self, path=':memory:'):
        self.db = sqlite3.connect(path)
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS records (
          id TEXT NOT NULL, revision INTEGER NOT NULL, known INTEGER NOT NULL,
          event INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY(id, revision));
        CREATE INDEX IF NOT EXISTS records_known ON records(known, id, revision);
        CREATE TRIGGER IF NOT EXISTS no_update BEFORE UPDATE ON records
          BEGIN SELECT RAISE(ABORT, 'append only'); END;
        CREATE TRIGGER IF NOT EXISTS no_delete BEFORE DELETE ON records
          BEGIN SELECT RAISE(ABORT, 'append only'); END;
        ''')

    def close(self):
        self.db.close()

    def append(self, raw):
        r = normalize(raw)
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            row = self.db.execute('SELECT body FROM records WHERE id=? ORDER BY revision DESC LIMIT 1', (r['record_id'],)).fetchone()
            if row is None:
                if r['revision'] != 1 or r['withdrawn']:
                    raise Denied('INVALID_FIRST_REVISION')
            else:
                prev = json.loads(row[0])
                if r['revision'] != prev['revision'] + 1 or r['available_at'] <= prev['available_at']:
                    raise Denied('REVISION_CONFLICT')
                if any(r[k] != prev[k] for k in ('entity', 'metric', 'event_at', 'source')):
                    raise Denied('IDENTITY_CONFLICT')
            self.db.execute('INSERT INTO records VALUES (?,?,?,?,?)',
                            (r['record_id'], r['revision'], r['available_at'], r['event_at'], canonical(r).decode('ascii')))

    def snapshot(self, cutoff):
        t = timestamp(cutoff)
        rows = self.db.execute('''SELECT r.body FROM records r JOIN
          (SELECT id, MAX(revision) AS rev FROM records WHERE known<=? AND event<=? GROUP BY id) s
          ON r.id=s.id AND r.revision=s.rev ORDER BY r.id''', (t, t)).fetchall()
        visible = [json.loads(row[0]) for row in rows]
        for r in visible:
            if not r['event_at'] <= r['published_at'] <= r['ingested_at'] == r['available_at'] <= t:
                raise Denied('LOOKAHEAD_DETECTED')
        body = {'version': 1, 'as_of': t, 'records': visible}
        return {**body, 'snapshot_sha256': digest(body)}

    def verify_snapshot(self, cutoff, snapshot):
        try:
            return canonical(self.snapshot(cutoff)) == canonical(snapshot)
        except (ValueError, TypeError, OverflowError, RecursionError):
            return False


def news_decision_time(raw, sessions):
    """First eligible decision instant in supplied synthetic [open, close) sessions."""
    r = normalize(raw)
    if r['metric'] != 'news_code' or r['withdrawn']:
        raise Denied('INVALID_NEWS')
    if type(sessions) not in (list, tuple) or not sessions:
        raise Denied('INVALID_CALENDAR')
    windows = []
    for pair in sessions:
        if type(pair) not in (list, tuple) or len(pair) != 2:
            raise Denied('INVALID_CALENDAR')
        start, end = map(timestamp, pair)
        if start >= end or (windows and start < windows[-1][1]):
            raise Denied('INVALID_CALENDAR')
        windows.append((start, end))
    for start, end in windows:
        if max(start, r['available_at']) < end:
            return max(start, r['available_at'])
    raise Denied('NO_KNOWN_SESSION')


def research(ledger, cutoff, entity='DEMO', overrides=None, env=None):
    """Bind PIT snapshot to unchanged S03 via a reproducible outer envelope."""
    verify(env=env)
    if type(entity) is not str or not ID.fullmatch(entity):
        raise Denied('INVALID_ID')
    snap = ledger.snapshot(cutoff)
    selected = {}
    for r in snap['records']:
        if r['entity'] == entity and r['metric'] in REQUIRED and not r['withdrawn']:
            if r['metric'] in selected:
                raise Denied('AMBIGUOUS_METRIC')
            selected[r['metric']] = r
    if set(selected) != set(REQUIRED):
        raise Denied('MISSING_REQUIRED_METRIC')
    # Staleness is conservative: oldest event, not newest ingestion or revision.
    inputs = {'version': 1, 'as_of': snap['as_of'],
              'observed_at': min(r['event_at'] for r in selected.values()),
              'score_bp': selected['quant_bp']['value'], 'risk_veto': selected['risk_veto']['value'],
              'evidence': {k: selected[k+'_bp']['value'] for k in ('bull', 'bear', 'verifier')}}
    report = run(inputs, overrides=overrides, env=env)
    result = {'version': 1, 'entity': entity, 'pit_sha256': snap['snapshot_sha256'],
              's03_input': inputs, 's03_report': report, 'status': report['status'],
              'orders_enabled': False}
    return {**result, 'result_sha256': digest(result)}


def verify_research(ledger, cutoff, report, entity='DEMO', overrides=None, env=None):
    try:
        return canonical(research(ledger, cutoff, entity, overrides, env)) == canonical(report)
    except (ValueError, TypeError, OverflowError, RecursionError):
        return False


def fixture(metric, value, record_id=None, **changes):
    r = {'version': 1, 'record_id': record_id or metric, 'entity': 'DEMO',
         'metric': metric, 'source': 'synthetic_fixture', 'event_at': '2026-04-25T00:00:00Z',
         'published_at': '2026-04-25T00:01:00Z', 'ingested_at': '2026-04-25T00:02:00Z',
         'revision': 1, 'withdrawn': False, 'value': value}
    return {**r, **changes}


def seed(ledger):
    for metric, value in zip(REQUIRED, (120, 80, -50, 10, False)):
        ledger.append(fixture(metric, value))


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--risk-veto', action='store_true')
    args = parser.parse_args()
    ledger = Ledger()
    try:
        verify()
        seed(ledger)
        if args.risk_veto:
            ledger.append(fixture('risk_veto', True, revision=2, published_at='2026-04-25T00:03:00Z', ingested_at='2026-04-25T00:04:00Z'))
        report = research(ledger, '2026-04-25T01:00:00Z')
        print(canonical(report).decode('ascii'))
        return 2 if report['status'] == 'blocked' else 0
    except (Denied, sqlite3.Error, ValueError):
        print('{"status":"denied","orders_enabled":false}')
        return 2
    finally:
        ledger.close()


if __name__ == '__main__':
    raise SystemExit(main())
