"""S06: isolated synthetic event ledger. No external execution or market adapters."""
import argparse
import json
import sqlite3
from copy import deepcopy
from gate import Denied, verify
from replay import canonical, digest, integer
from pit import Ledger, fixture, REQUIRED
from hard_risk import preflight, POLICY, fields, ident

# Immutable, deliberately artificial tape: time, day, mark cents, band, capacity,
# suspension, session open, research veto. Not a real exchange calendar.
TAPE = (
    ('2026-04-27T01:30:00Z', 1, 1000, 900, 1100, 100, False, True, False),
    ('2026-04-27T01:31:00Z', 1, 1000, 900, 1100, 100, False, True, False),
    ('2026-04-27T01:32:00Z', 1, 1005, 900, 1100, 100, False, True, False),
    ('2026-04-27T01:33:00Z', 1, 1010, 900, 1100, 200, False, True, True),
    ('2026-04-28T01:30:00Z', 2, 1000, 900, 1100, 200, False, True, False),
    ('2026-04-28T01:31:00Z', 2, 1000, 900, 1100, 200, True, True, False),
    ('2026-04-28T01:32:00Z', 2, 1000, 900, 1100, 200, False, False, False),
    ('2026-04-28T05:00:00Z', 2, 1000, 900, 1100, 200, False, True, False),
    ('2026-04-29T01:30:00Z', 3, 500, 450, 550, 200, False, True, False),
    ('2026-04-30T01:30:00Z', 4, 1000, 900, 1100, 200, False, True, False),
)
ADV = 100000
CONFIG_HASH = digest([1, TAPE, ADV, POLICY, 5, 3, 5, 500])
OPEN = ('pending', 'partial')


def initial():
    return dict(tick=0, cash=9000000, qty=1000, sellable=1000, basis=1000000,
                realized=0, fees=0, slippage=0, peak=10000000, day_start=10000000,
                tick_used=0, day_used=0, stopped=False, stop_reasons=[], orders={})


def equity(s):
    return s['cash'] + s['qty'] * TAPE[s['tick']][2]


def loss_reasons(s):
    e = equity(s)
    return [name for name, base, bp in (('DRAWDOWN', s['peak'], 1000),
            ('DAY_LOSS', s['day_start'], 300)) if (base-e)*10000 >= base*bp]


def latch(s):
    for reason in loss_reasons(s):
        s['stopped'] = True
        if reason not in s['stop_reasons']: s['stop_reasons'].append(reason)
    if s['stopped']:
        for o in s['orders'].values():
            if o['status'] in OPEN:
                o['status'] = 'cancelled'


def ceildiv(a, b):
    return (a+b-1)//b


def costs(side, mark, qty):
    price = ceildiv(mark*10005,10000) if side=='buy' else mark*9995//10000
    amount = price*qty
    fee = max(500,ceildiv(amount*3,10000)) + (ceildiv(amount*5,10000) if side=='sell' else 0)
    return price, fee, abs(price-mark)*qty


class LatchView:
    def __init__(self, s): self.s=s
    def active(self): return self.s['stopped']


def risk(s, side, qty):
    """Rebuild S04 from the trusted fixture tick, not from caller or AI data."""
    t, _, mark, lo, hi, _, suspended, opened, veto = TAPE[s['tick']]
    l = Ledger()
    try:
        for metric, value in zip(REQUIRED, (120,80,-50,10,veto)):
            l.append(fixture(metric,value,event_at=t,published_at=t,ingested_at=t))
        l.append(fixture('close_cents',mark,event_at=t,published_at=t,ingested_at=t))
        p = dict(as_of=t,cash=s['cash'],peak=s['peak'],day_start=s['day_start'],holdings={})
        if s['qty']:
            p['holdings']['DEMO']=dict(sector='TECH',qty=s['qty'],sellable=s['sellable'],price=mark)
        q = dict(entity='DEMO',sector='TECH',observed_at=t,price=mark,lower=lo,upper=hi,
                 adv=ADV,suspended=suspended,session_open=opened)
        return preflight(l,t,p,q,dict(entity='DEMO',side=side,qty=qty),LatchView(s))
    finally:
        l.close()


def request(e):
    if type(e) is not dict or e.get('kind') not in ('advance','stop','submit','match','cancel'):
        raise Denied('INVALID_EVENT')
    k=e['kind']
    fields(e, 'id kind' + (' order_id side qty limit' if k=='submit' else ' order_id' if k in ('match','cancel') else ''))
    ident(e['id'])
    if k in ('submit','match','cancel'): ident(e['order_id'])
    if k=='submit':
        if e['side'] not in ('buy','sell'): raise Denied('INVALID_SIDE')
        integer(e['qty'],1,1000000); integer(e['limit'],1,100000000)
    return json.loads(canonical(e))


def transition(old, e):
    s=deepcopy(old); k=e['kind']; rr=None; fill=None; reasons=[]
    if k=='advance':
        if s['tick']+1>=len(TAPE): reasons=['END_OF_TAPE']
        else:
            before=equity(s); day=TAPE[s['tick']][1]; s['tick']+=1; s['tick_used']=0
            if TAPE[s['tick']][1]!=day:
                s.update(sellable=s['qty'],day_used=0,day_start=before)
                for o in s['orders'].values():
                    if o['status'] in OPEN: o['status']='expired'
            s['peak']=max(s['peak'],equity(s)); latch(s)
    elif k=='stop':
        s['stopped']=True
        if 'MANUAL_STOP' not in s['stop_reasons']: s['stop_reasons'].append('MANUAL_STOP')
        latch(s)
    elif k=='cancel':
        o=s['orders'].get(e['order_id'])
        if not o or o['status'] not in OPEN: reasons=['NOT_OPEN']
        else: o['status']='cancelled'
    elif k=='submit':
        oid=e['order_id']
        if oid in s['orders']: reasons=['ORDER_ID_EXISTS']
        elif s['stopped']: reasons=['KILL_SWITCH']
        elif any(o['status'] in OPEN for o in s['orders'].values()): reasons=['ONE_OPEN_ORDER']
        elif e['qty']%100: reasons=['LOT_SIZE']
        else:
            rr=risk(s,e['side'],e['qty'])
            if rr['status']!='preflight_pass': reasons=rr['reasons']
            else: s['orders'][oid]=dict(side=e['side'],qty=e['qty'],remaining=e['qty'],limit=e['limit'],submitted=s['tick'],status='pending')
    else:
        o=s['orders'].get(e['order_id'])
        if s['stopped']: reasons=['KILL_SWITCH']
        elif not o or o['status'] not in OPEN: reasons=['NOT_OPEN']
        elif s['tick']<=o['submitted']: reasons=['NO_SAME_TICK_FILL']
        else:
            _,_,mark,lo,hi,capacity,*_=TAPE[s['tick']]
            qty=min(o['remaining'],capacity-s['tick_used'],ADV//100-s['day_used'])//100*100
            if qty<=0: reasons=['NO_LIQUIDITY']
            else:
                rr=risk(s,o['side'],qty)
                if rr['status']!='preflight_pass': reasons=rr['reasons']
                else:
                    price,fee,slip=costs(o['side'],mark,qty); amount=price*qty; buy=o['side']=='buy'
                    if not lo<=price<=hi or (buy and price>o['limit']) or (not buy and price<o['limit']): reasons=['LIMIT_OR_BAND']
                    else:
                        projected=deepcopy(s)
                        if buy:
                            projected['cash']-=amount+fee; projected['qty']+=qty; projected['basis']+=amount+fee
                        else:
                            cost=s['basis']*qty//s['qty']
                            projected['cash']+=amount-fee; projected['qty']-=qty; projected['sellable']-=qty
                            projected['basis']-=cost; projected['realized']+=amount-fee-cost
                        projected['fees']+=fee; projected['slippage']+=slip
                        pe=equity(projected); exposure=projected['qty']*mark
                        if projected['cash']<0 or pe<=0: reasons.append('CASH_AFTER_COST')
                        if exposure*10000>pe*2000: reasons.append('EXPOSURE_AFTER_COST')
                        if (amount+fee)*10000>equity(s)*500: reasons.append('SIZE_AFTER_COST')
                        reasons+=loss_reasons(projected)
                        if not reasons:
                            projected['peak']=max(projected['peak'],pe)
                            projected['tick_used']+=qty; projected['day_used']+=qty
                            p=projected['orders'][e['order_id']]; p['remaining']-=qty
                            p['status']='partial' if p['remaining'] else 'filled'
                            s=projected; fill=dict(qty=qty,price=price,fee=fee,slippage=slip,side=o['side'])
    if (s['cash']<0 or not 0<=s['sellable']<=s['qty'] or s['basis']<0
            or s['cash']+s['basis']-s['realized']!=10000000
            or s['qty']==0 and s['basis']!=0):
        raise Denied('LEDGER_INVARIANT')
    return s, dict(status='blocked' if reasons else 'accepted',reasons=reasons,fill=fill,
                   risk=rr,orders_enabled=False)


class Paper:
    """One SQLite write transaction per event; replay-verifiable append-only ledger."""
    def __init__(self,path=':memory:'):
        verify()
        self.db=sqlite3.connect(path,timeout=5)
        try:
            self.db.executescript('''CREATE TABLE IF NOT EXISTS paper_events (
              seq INTEGER PRIMARY KEY, id TEXT UNIQUE NOT NULL, body TEXT NOT NULL);
              CREATE TRIGGER IF NOT EXISTS paper_no_update BEFORE UPDATE ON paper_events
              BEGIN SELECT RAISE(ABORT,'append only'); END;
              CREATE TRIGGER IF NOT EXISTS paper_no_delete BEFORE DELETE ON paper_events
              BEGIN SELECT RAISE(ABORT,'append only'); END;''')
            self.audit()
        except Exception:
            self.db.close(); raise

    def close(self): self.db.close()

    def audit(self):
        s=initial(); prev=CONFIG_HASH; n=0
        for seq, eid, body in self.db.execute('SELECT seq,id,body FROM paper_events ORDER BY seq'):
            n+=1; actual=json.loads(body); e=request(actual['event'])
            s,out=transition(s,e)
            expected=self.envelope(n,prev,e,s,out)
            if seq!=n or eid!=e['id'] or body!=canonical(expected).decode('ascii'): raise Denied('AUDIT_MISMATCH')
            prev=expected['sha256']
        return dict(count=n,state=s,sha256=prev,orders_enabled=False)

    @staticmethod
    def envelope(n,prev,e,s,out):
        body=dict(version=1,seq=n,previous_sha256=prev,event=e,state=s,result=out,config_sha256=CONFIG_HASH)
        return dict(body,sha256=digest(body))

    def apply(self,e):
        verify(); e=request(e)
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            # Full replay is intentional for this small synthetic prototype.
            head=self.audit()
            row=self.db.execute('SELECT body FROM paper_events WHERE id=?',(e['id'],)).fetchone()
            if row:
                old=json.loads(row[0])
                if old['event']!=e: raise Denied('EVENT_ID_CONFLICT')
                return old
            s,out=transition(head['state'],e)
            report=self.envelope(head['count']+1,head['sha256'],e,s,out)
            self.db.execute('INSERT INTO paper_events VALUES (?,?,?)',(report['seq'],e['id'],canonical(report).decode('ascii')))
            return report


def demo():
    p=Paper()
    try:
        for e in (dict(id='e1',kind='submit',order_id='o1',side='buy',qty=200,limit=1100),
                  dict(id='e2',kind='advance'),dict(id='e3',kind='match',order_id='o1'),
                  dict(id='e4',kind='advance'),dict(id='e5',kind='match',order_id='o1')):
            p.apply(e)
        return p.audit()
    finally: p.close()


if __name__=='__main__':
    argparse.ArgumentParser(allow_abbrev=False).parse_args()
    print(canonical(demo()).decode('ascii'))
