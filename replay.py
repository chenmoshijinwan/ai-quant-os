"""S02: deterministic research-only replay of frozen synthetic evidence."""
import hashlib
import json
from pathlib import Path
from gate import Denied, verify


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')


def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()


def integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise Denied('INVALID_INTEGER')
    return value


def replay(snapshot, env=None):
    verify(env=env)
    if type(snapshot) is not dict or set(snapshot) != {'version', 'as_of', 'observed_at', 'score_bp', 'risk_veto', 'evidence'}:
        raise Denied('INVALID_SCHEMA')
    integer(snapshot['version'], 1, 1)
    now = integer(snapshot['as_of'], 1, 2**63-1)
    observed = integer(snapshot['observed_at'], 1, now)
    if now - observed > 86400:
        raise Denied('STALE_DATA')
    score = integer(snapshot['score_bp'], -10000, 10000)
    veto = snapshot['risk_veto']
    if type(veto) is not bool:
        raise Denied('INVALID_VETO')
    evidence = snapshot['evidence']
    if type(evidence) is not dict or set(evidence) != {'bull', 'bear', 'verifier'}:
        raise Denied('INVALID_EVIDENCE')
    for opinion in evidence.values():
        integer(opinion, -10000, 10000)
    total = score + sum(evidence.values())
    stance = 'blocked' if veto else ('positive_hypothesis' if total > 0 else 'nonpositive_hypothesis')
    result = {'version': 1, 'input_sha256': digest(snapshot), 'stance': stance,
              'score_total_bp': total, 'orders_enabled': False, 'reason': 'RISK_VETO' if veto else 'RESEARCH_ONLY'}
    return {**result, 'result_sha256': digest(result)}


def unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise Denied('DUPLICATE_KEY')
        obj[key] = value
    return obj


def main():
    # Only the bundled synthetic fixture is read; no arbitrary paths or live data.
    try:
        snapshot = json.loads(Path(__file__).with_name('synthetic.json').read_text(encoding='utf-8'), object_pairs_hook=unique)
        print(canonical(replay(snapshot)).decode('ascii'))
        return 0
    except (Denied, OSError, ValueError):
        print('{"status":"denied"}')
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
