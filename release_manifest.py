"""S10 package inventory validation (hashes, not digital signatures)."""
import hashlib
import json
import re
import sys
from pathlib import Path
from gate import Denied, verify
from replay import unique

EXCLUDED = {'RC1-MANIFEST.json','S10-BASELINE-RESULTS.txt','S10-NEW-RESULTS.txt','S10-TEST-RESULTS.txt'}
SAFE = re.compile(r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*',re.ASCII)


def file_hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inventory(root):
    root=Path(root); found={}
    if root.is_symlink() or not root.is_dir(): raise Denied('ROOT')
    for p in root.rglob('*'):
        name=p.relative_to(root).as_posix()
        if p.is_symlink(): raise Denied('SYMLINK')
        if p.is_dir(): continue
        if not p.is_file(): raise Denied('SPECIAL_FILE')
        if name in EXCLUDED or '__pycache__' in p.relative_to(root).parts and p.suffix=='.pyc': continue
        if not SAFE.fullmatch(name) or any(x in ('.','..') for x in name.split('/')): raise Denied('PATH')
        found[name]=file_hash(p)
    return found


def verify_manifest(root, manifest):
    verify()
    if type(manifest) is not dict or set(manifest)!={'version','release','base','files'} or type(manifest['version']) is not int or manifest['version']!=1 or manifest['release']!='V4.4-RC1' or manifest['base']!='12b778fab79545da84e3c5f685eadd1b34c098da': raise Denied('MANIFEST_SCHEMA')
    files=manifest['files']
    if type(files) is not dict or not files or any(type(v) is not str or not re.fullmatch('[0-9a-f]{64}',v) for v in files.values()): raise Denied('MANIFEST_HASH')
    if inventory(root)!=files: raise Denied('MANIFEST_MISMATCH')
    return len(files)


if __name__=='__main__':
    root=Path(__file__).resolve().parent
    try:
        count=verify_manifest(root,json.loads((root/'RC1-MANIFEST.json').read_text(),object_pairs_hook=unique))
        print(f'RC1 manifest OK: {count} files')
    except (OSError,ValueError,TypeError):
        print('RC1 manifest rejected',file=sys.stderr); raise SystemExit(2)
