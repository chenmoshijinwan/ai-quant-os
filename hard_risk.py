"""S05 synthetic preflight; no broker, orders, account or external feed."""
import argparse
import json
import sqlite3
from gate import Denied, verify
from replay import canonical, digest, integer
from pit import Ledger, fixture, seed, research, timestamp, ID

# Fixed policy v1; basis points (10000 = 100%); money in integer cents.
POLICY = (('single', 2000), ('sector', 3500), ('gross', 8000),
          ('intent', 500), ('drawdown', 1000), ('day_loss', 300),
          ('participation', 100), ('quote_age_seconds', 300))


def fields(obj, names):
    if type(obj) is not dict or set(obj) != set(names.split()):
        raise Denied('INVALID_SCHEMA')


def ident(value):
    if type(value) is not str or not ID.fullmatch(value):
        raise Denied('INVALID_ID')
    return value


def num(v, low=0, high=10**12):
    return integer(v, low, high)


def flag(v):
    if type(v) is not bool:
        raise Denied('INVALID_FLAG')
    return v


class KillSwitch:
    """One-way local latch. Use a trusted persistent path in repeated runs."""
    def __init__(self, path=':memory:'):
        self.db = sqlite3.connect(path)
        with self.db:
            self.db.execute('CREATE TABLE IF NOT EXISTS stopped (id INTEGER PRIMARY KEY CHECK(id=1))')
            self.db.execute("CREATE TRIGGER IF NOT EXISTS no_clear BEFORE DELETE ON stopped BEGIN SELECT RAISE(ABORT,'latched'); END")
            self.db.execute("CREATE TRIGGER IF NOT EXISTS no_change BEFORE UPDATE ON stopped BEGIN SELECT RAISE(ABORT,'latched'); END")

    def activate(self):
        with self.db:
            self.db.execute('INSERT OR IGNORE INTO stopped VALUES (1)')

    def active(self):
        return self.db.execute('SELECT 1 FROM stopped WHERE id=1').fetchone() is not None

    def close(self):
        self.db.close()


def validated(portfolio, quote, intent, t):
    fields(portfolio, 'as_of cash peak day_start holdings')
    if timestamp(portfolio['as_of']) != t:
        raise Denied('PORTFOLIO_TIME_MISMATCH')
    for key in ('cash', 'peak', 'day_start'):
        num(portfolio[key], 0 if key == 'cash' else 1, 10**16)
    h = portfolio['holdings']
    if type(h) is not dict or len(h) > 1000:
        raise Denied('INVALID_HOLDINGS')
    for symbol, p in h.items():
        ident(symbol)
        fields(p, 'sector qty sellable price')
        ident(p['sector'])
        num(p['qty'], 1, 10**9)
        num(p['sellable'], 0, p['qty'])
        num(p['price'], 1, 10**8)
    fields(intent, 'entity side qty')
    ident(intent['entity'])
    if intent['side'] not in ('buy', 'sell'):
        raise Denied('INVALID_SIDE')
    num(intent['qty'], 1, 10**9)
    fields(quote, 'entity sector observed_at price lower upper adv suspended session_open')
    ident(quote['entity']); ident(quote['sector'])
    if quote['entity'] != intent['entity']:
        raise Denied('ENTITY_MISMATCH')
    for k in ('price', 'lower', 'upper'):
        num(quote[k], 1, 10**8)
    if not quote['lower'] < quote['upper'] or not quote['lower'] <= quote['price'] <= quote['upper']:
        raise Denied('INVALID_PRICE_BAND')
    num(quote['adv'], 0, 10**12)
    flag(quote['suspended']); flag(quote['session_open'])
    observed = timestamp(quote['observed_at'])
    p = h.get(intent['entity'])
    if p and (p['sector'] != quote['sector'] or p['price'] != quote['price']):
        raise Denied('MARK_MISMATCH')
    equity = portfolio['cash'] + sum(p['qty']*p['price'] for p in h.values())
    if not 0 < equity <= portfolio['peak']:
        raise Denied('INVALID_EQUITY')
    return equity, observed


def preflight(ledger, cutoff, portfolio, quote, intent, switch, overrides=None, env=None):
    """Recompute S04 from trusted synthetic ledger; fail closed, never authorize orders."""
    out = {'version': 1, 'mode': 'synthetic_preflight', 'policy_sha256': digest(POLICY),
           'orders_enabled': False, 'pit_sha256': None, 'research_sha256': None,
           'input_sha256': None, 'kill_latched': None, 'metrics': None}
    reasons = []
    try:
        verify(env=env)
        t = timestamp(cutoff)
        stopped = switch.active()
        flag(stopped)
        out['kill_latched'] = stopped
        if stopped:
            reasons.append('KILL_SWITCH')
        equity, observed = validated(portfolio, quote, intent, t)
        out['input_sha256'] = digest([portfolio, quote, intent, t, stopped])
        report = research(ledger, cutoff, intent['entity'], overrides, env)
        snap = ledger.snapshot(cutoff)
        if report['pit_sha256'] != snap['snapshot_sha256']:
            raise Denied('PIT_CHANGED')
        out['pit_sha256'] = snap['snapshot_sha256']
        out['research_sha256'] = report['result_sha256']
        marks = [r for r in snap['records'] if r['entity'] == intent['entity'] and r['metric'] == 'close_cents' and not r['withdrawn']]
        if len(marks) != 1 or marks[0]['value'] != quote['price'] or marks[0]['event_at'] != observed:
            raise Denied('PIT_MARK_MISMATCH')
        if report['status'] != 'research_complete': reasons.append('RESEARCH_BLOCKED')
        limits = dict(POLICY)
        if observed > t or t-observed > limits['quote_age_seconds']: reasons.append('QUOTE_TIME')
        if quote['suspended']: reasons.append('SUSPENDED')
        if not quote['session_open']: reasons.append('SESSION_CLOSED')
        if (portfolio['peak']-equity)*10000 >= portfolio['peak']*limits['drawdown']: reasons.append('DRAWDOWN')
        if (portfolio['day_start']-equity)*10000 >= portfolio['day_start']*limits['day_loss']: reasons.append('DAY_LOSS')
        h = portfolio['holdings']; entity = intent['entity']; qty = intent['qty']; price = quote['price']
        p = h.get(entity, {'qty':0, 'sellable':0})
        buy = intent['side'] == 'buy'
        amount = qty*price
        if amount*10000 > equity*limits['intent']: reasons.append('INTENT_SIZE')
        if not quote['adv'] or qty*10000 > quote['adv']*limits['participation']: reasons.append('LIQUIDITY')
        if buy:
            if qty % 100: reasons.append('LOT_SIZE')
            if price == quote['upper']: reasons.append('PRICE_LIMIT')
            if amount > portfolio['cash']: reasons.append('CASH')
        else:
            if qty > p['sellable']: reasons.append('T_PLUS_ONE_OR_HOLDINGS')
            if qty % 100 and qty != p['qty']: reasons.append('LOT_SIZE')
            if price == quote['lower']: reasons.append('PRICE_LIMIT')
        delta = amount if buy else -amount
        single = p['qty']*price + delta
        sector = sum(v['qty']*v['price'] for v in h.values() if v['sector']==quote['sector']) + delta
        gross = equity-portfolio['cash']+delta
        for k, v in (('single',single), ('sector',sector), ('gross',gross)):
            if v*10000 > equity*limits[k]: reasons.append(k.upper()+'_LIMIT')
        out['metrics'] = {'equity_cents':equity, 'intent_cents':amount, 'projected_single_cents':single,
                          'projected_sector_cents':sector, 'projected_gross_cents':gross}
        # Check the trusted latch again at result construction. No execution authorization.
        if switch.active():
            out['kill_latched'] = True
            if 'KILL_SWITCH' not in reasons: reasons.append('KILL_SWITCH')
    except (Denied, ValueError, TypeError, KeyError, OverflowError, RecursionError, sqlite3.Error, OSError, AttributeError):
        reasons.append('INPUT_OR_DEPENDENCY_DENIED')
    out.update(status='blocked' if reasons else 'preflight_pass', reasons=reasons)
    return {**out, 'result_sha256': digest(out)}


def verify_preflight(report, *args, **kwargs):
    try:
        return canonical(report) == canonical(preflight(*args, **kwargs))
    except (ValueError, TypeError, OverflowError, RecursionError):
        return False


CUTOFF = '2026-04-25T01:00:00Z'


def demo_inputs(ledger):
    seed(ledger)
    ledger.append(fixture('close_cents', 1000, event_at=CUTOFF, published_at=CUTOFF, ingested_at=CUTOFF))
    portfolio = {'as_of':CUTOFF, 'cash':9000000, 'peak':10000000, 'day_start':10000000,
                 'holdings':{'DEMO':{'sector':'TECH','qty':1000,'sellable':800,'price':1000}}}
    quote = {'entity':'DEMO','sector':'TECH','observed_at':CUTOFF,'price':1000,'lower':900,'upper':1100,
             'adv':100000,'suspended':False,'session_open':True}
    return portfolio, quote, {'entity':'DEMO','side':'buy','qty':100}


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--kill-switch', action='store_true')
    args = parser.parse_args()
    ledger, switch = Ledger(), KillSwitch()
    try:
        p,q,i = demo_inputs(ledger)
        if args.kill_switch: switch.activate()
        result = preflight(ledger,CUTOFF,p,q,i,switch)
        print(canonical(result).decode('ascii'))
        return 2 if result['status']=='blocked' else 0
    finally:
        ledger.close(); switch.close()


if __name__ == '__main__':
    raise SystemExit(main())
