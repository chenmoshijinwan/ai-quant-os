"""Predevelopment only: synthetic PIT data contract, no real ingestion API."""
from gate import Denied, verify
from replay import integer, digest
from pit import timestamp
import h1


def validate(record):
    verify(); h1.exact(record,'version mode source entity metric event_at available_at imported_at revision supersedes value evidence_sha256')
    integer(record['version'],1,1)
    if record['mode']!='synthetic_only' or record['source']!='synthetic_fixture' or record['entity']!='DEMO': raise Denied('SYNTHETIC_ONLY')
    if record['metric'] not in ('close_cents','revenue_cents','corporate_action_code','news_code'): raise Denied('METRIC')
    event,available,imported=(timestamp(record[k]) for k in ('event_at','available_at','imported_at'))
    if not event<=available<=imported: raise Denied('PIT_TIME_ORDER')
    revision=integer(record['revision'],1,1000000)
    if revision==1 and record['supersedes'] is not None: raise Denied('FIRST_REVISION')
    def hex64(s): return type(s) is str and len(s)==64 and all(c in '0123456789abcdef' for c in s)
    if revision>1 and not hex64(record['supersedes']): raise Denied('REVISION_LINK')
    if not hex64(record['evidence_sha256']): raise Denied('EVIDENCE')
    integer(record['value'],0,10**15)
    return dict(record_sha256=digest(record),historical_available_epoch=available,actual_import_epoch=imported,
                provenance='synthetic_unverified',real_data_allowed=False,orders_enabled=False)


def as_of(records, cutoff):
    verify(); cutoff=timestamp(cutoff); last={}; visible={}
    for record in records:
        result=validate(record); key=(record['entity'],record['metric'],timestamp(record['event_at']))
        prior=last.get(key)
        if prior is None:
            if record['revision']!=1: raise Denied('MISSING_REVISION')
        elif record['revision']!=prior[0]['revision']+1 or record['supersedes']!=prior[1]['record_sha256'] or result['historical_available_epoch']<=prior[1]['historical_available_epoch'] or result['actual_import_epoch']<prior[1]['actual_import_epoch']:
            raise Denied('REVISION_CHAIN')
        last[key]=(record,result)
        if result['historical_available_epoch']<=cutoff: visible[key]=result['record_sha256']
    body=dict(mode='synthetic_only',cutoff=cutoff,visible=[visible[k] for k in sorted(visible)],
              historical_availability_is_claimed=True,real_data_allowed=False,orders_enabled=False)
    return dict(body,snapshot_sha256=digest(body))
