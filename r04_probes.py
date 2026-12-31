"""Independent A07/A10 controls using the frozen R03 scenario only."""
import json
import rc2_fair as f
import rc2_research as r
from gate import Denied
from replay import canonical

def main():
    reg=r.registration();src=r.source_for(16,reg);d=f.dl.DAYS[1];m=r.MorningMarket(src,d,src.day_packets(d)[0]);receipt=f.launch(m,d,'DEMO_A');f.verify_receipt(m,d,'DEMO_A',receipt)
    print(canonical(dict(probe='A10',observed=receipt['observed'],probes=receipt['probes'],root_checked=receipt['root_checked'],receipt_pin=receipt['sha256'])).decode())
    for fault in f.FAULTS[1:]:
        try: f.launch(m,d,'DEMO_A',fault)
        except Denied as e: print(canonical(dict(probe='A10-'+fault,blocked=True,reason=str(e))).decode())
        else: raise AssertionError(fault)
    a=f.metrics(f.path(src,16,'cash',0,'0'*64,{}));b=f.metrics(f.path(src,16,'rule',0,'0'*64,{}));comparison=f.compare(a,b)
    assert not comparison['eligible'];print(canonical(dict(probe='A07-zero-exposure',zero=a,active=b,comparison=comparison)).decode())
    assert f.compare(b,b)['eligible'];print(canonical(dict(probe='A07-matched-positive-control',comparison=f.compare(b,b))).decode())
if __name__=='__main__':main()
