"""S01: fail-closed research startup. No broker or order interface."""
import argparse
import json
import os
from dataclasses import dataclass


class Denied(ValueError):
    pass


@dataclass(frozen=True)
class Startup:
    mode: str = 'paper'
    orders_enabled: bool = False


def verify(mode='paper', orders_enabled=False, env=None):
    env = os.environ if env is None else env
    if mode != 'paper' or orders_enabled is not False:
        raise Denied('STARTUP_POLICY_DENIED')
    if any(k.startswith(('QUANT_', 'AI_QUANT_')) for k in env):
        raise Denied('UNSUPPORTED_ENV_OVERRIDE')
    return Startup()


def main():
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument('--mode', default='paper')
    p.add_argument('--enable-orders', action='store_true')
    a = p.parse_args()
    try:
        s = verify(a.mode, a.enable_orders)
    except Denied as e:
        print(json.dumps({'status': 'denied', 'reason': str(e)}))
        return 2
    print(json.dumps({'status': 'ready', 'mode': s.mode, 'orders_enabled': s.orders_enabled}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
