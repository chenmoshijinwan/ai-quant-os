"""Reproducible stored ZIP of an explicit reviewed inventory; no signing keys."""
import argparse
import hashlib
import io
import zipfile
from pathlib import Path
import h3
from gate import verify
from replay import canonical


def build(root, manifest):
    verify(); actual=h3.inventory(root)['files']
    h3.require(type(manifest) is dict and actual==manifest,'INVENTORY_MISMATCH')
    out=io.BytesIO()
    with zipfile.ZipFile(out,'w',compression=zipfile.ZIP_STORED) as z:
        for name,want in sorted(manifest.items()):
            h3.require(not any(part.lower().endswith(('.pem','.key','.p12','.pfx')) for part in Path(name).parts),'KEY_FILE')
            raw=h3.read_file(Path(root)/name); h3.require(hashlib.sha256(raw).hexdigest()==want,'FILE_CHANGED')
            info=zipfile.ZipInfo(name,(1980,1,1,0,0,0)); info.create_system=3; info.external_attr=0o100644<<16
            z.writestr(info,raw)
    return out.getvalue()


def main():
    p=argparse.ArgumentParser(allow_abbrev=False); p.add_argument('root'); p.add_argument('manifest'); p.add_argument('output'); a=p.parse_args()
    root=Path(a.root).resolve(); output=Path(a.output).resolve(); manifest=Path(a.manifest).resolve()
    h3.require(root not in output.parents and root not in manifest.parents,'OUTPUT_MUST_BE_EXTERNAL')
    raw=build(root,h3.load(h3.read_file(manifest))); output.write_bytes(raw)
    print(hashlib.sha256(raw).hexdigest())


if __name__=='__main__': main()
