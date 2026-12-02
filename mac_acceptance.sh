#!/bin/sh
# Run explicitly from an extracted RC1 package, not from QuantDesk.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
[ "$(uname -s)" = Darwin ] || { echo 'macOS required'; exit 2; }
[ -x /usr/bin/sandbox-exec ] || { echo 'macOS isolation unavailable; RC1 acceptance blocked'; exit 2; }
python3 -B release_manifest.py
python3 -B -m unittest -v
python3 -B rc1.py --format json
printf '%s\n' 'RC1 local macOS synthetic acceptance passed'
