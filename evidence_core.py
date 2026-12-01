"""S03: deterministic offline evidence pipeline; research only."""
import argparse
import json
from pathlib import Path
from gate import Denied, verify
from replay import canonical, digest, replay, unique

VERSION = 1
REGISTRY = (
    ('A01', 'Scout'), ('A02', 'DataGuard'), ('A03', 'Macro'),
    ('A04', 'Fundamental'), ('A05', 'Quant'), ('A06', 'Bull'),
    ('A07', 'Bear'), ('A08', 'Verifier'), ('A09', 'RiskGuard'),
    ('A10', 'Arbiter'),
)
ROLE_IDS = tuple(role for role, _ in REGISTRY)
MAX_OUTPUT_BYTES = 4096


def mock_values(snapshot, baseline):
    """No external data or model; unsupported research is explicitly unmodeled."""
    return (
        ('scope', 'synthetic_only'), ('data_check', 'valid'),
        ('macro', 'not_modeled'), ('fundamental', 'not_modeled'),
        ('quant_bp', snapshot['score_bp']), ('bull_bp', snapshot['evidence']['bull']),
        ('bear_bp', snapshot['evidence']['bear']), ('verifier_bp', snapshot['evidence']['verifier']),
        ('risk_veto', snapshot['risk_veto']), ('stance', baseline['stance']),
    )


def expected_handoff(role, prior, snapshot, input_hash, kind, value):
    return {
        'version': VERSION, 'producer': role, 'requires': prior,
        'evidence': {'source': 'synthetic_snapshot', 'snapshot_sha256': input_hash,
                     'as_of': snapshot['as_of'], 'observed_at': snapshot['observed_at'],
                     'kind': kind, 'value': value},
    }


def validate_handoff(raw, expected):
    """Strict JSON, bounded size, exact synthetic semantics and dependency binding."""
    if type(raw) is not str:
        raise Denied('AGENT_UNAVAILABLE')
    try:
        if len(raw) > MAX_OUTPUT_BYTES or len(raw.encode('utf-8')) > MAX_OUTPUT_BYTES:
            raise Denied('INVALID_HANDOFF')
        obj = json.loads(raw, object_pairs_hook=unique)
        if canonical(obj) != canonical(expected):
            raise Denied('INVALID_HANDOFF')
    except (ValueError, TypeError, OverflowError, RecursionError, UnicodeError):
        raise Denied('INVALID_HANDOFF') from None
    return obj


def run(snapshot, overrides=None, env=None):
    """Frozen serial state machine. Any failed role blocks every dependent role."""
    verify(env=env)
    baseline = replay(snapshot, env=env)
    snapshot = json.loads(canonical(snapshot))
    if overrides is None:
        overrides = {}
    if type(overrides) is not dict or not set(overrides).issubset(ROLE_IDS):
        raise Denied('INVALID_OVERRIDE_REGISTRY')
    input_hash = baseline['input_sha256']
    prior = input_hash
    failed = False
    steps = []
    for (role, name), (kind, value) in zip(REGISTRY, mock_values(snapshot, baseline)):
        step = {'role': role, 'name': name, 'previous_sha256': prior}
        if failed:
            step.update(status='skipped', reason='UPSTREAM_FAILED')
        else:
            expected = expected_handoff(role, prior, snapshot, input_hash, kind, value)
            raw = overrides.get(role, canonical(expected).decode('ascii'))
            try:
                step.update(status='accepted', handoff=validate_handoff(raw, expected))
            except Denied as exc:
                failed = True
                step.update(status='failed', reason=str(exc))
        step['step_sha256'] = digest(step)
        prior = step['step_sha256']
        steps.append(step)
    blocked = failed or snapshot['risk_veto']
    result = {
        'version': VERSION, 'mode': 'offline_synthetic', 'input_sha256': input_hash,
        's02_sha256': baseline['result_sha256'], 'steps': steps, 'chain_sha256': prior,
        'status': 'blocked' if blocked else 'research_complete',
        'reason': 'AGENT_FAILURE' if failed else baseline['reason'],
        'stance': 'blocked' if blocked else baseline['stance'], 'orders_enabled': False,
    }
    return {**result, 'result_sha256': digest(result)}


def verify_report(snapshot, report, overrides=None, env=None):
    """Recompute from trusted inputs; hashes alone are not signatures."""
    try:
        return canonical(run(snapshot, overrides, env)) == canonical(report)
    except (ValueError, TypeError, OverflowError, RecursionError):
        return False


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--fail-role', choices=ROLE_IDS)
    parser.add_argument('--risk-veto', action='store_true')
    args = parser.parse_args()
    try:
        verify()
        snapshot = json.loads(Path(__file__).with_name('synthetic.json').read_text(encoding='utf-8'), object_pairs_hook=unique)
        if args.risk_veto:
            snapshot['risk_veto'] = True
        result = run(snapshot, {args.fail_role: None} if args.fail_role else None)
        print(canonical(result).decode('ascii'))
        return 2 if result['status'] == 'blocked' else 0
    except (Denied, OSError, ValueError):
        print('{"status":"denied","orders_enabled":false}')
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
