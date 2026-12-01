#!/usr/bin/env python3
"""Build independent parity vectors from pinned upstream Python codecs."""
import argparse,hashlib,json,sys,urllib.request
from pathlib import Path
COMMIT="9b98b51a4930b9bd86db119fac09c68210002baf"
PINS={"acnh303_item_record_codec.py":"298ac735c54c2c9257d6ed14ec7897aa454ed4a7","acnh303_tool_counter_codec.py":"0dd5a003f4e8b5b5238f80fe80147ea26e3a95b5","acnh303_remake_codec.py":"4f7868d38140010e47c9a48dbe10677f2fac9dae","acnh303_flower_instance_codec.py":"a846a0c34b28434ba30fc0ba312bbb3a7d0b7093"}
def main():
    p=argparse.ArgumentParser();p.add_argument("--out",type=Path,required=True);a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True)
    for name,h in PINS.items():
        raw=urllib.request.urlopen(f"https://raw.githubusercontent.com/969981/ACNH_Resources/{COMMIT}/Scripts/{name}",timeout=30).read()
        assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==h,name
        (a.out/name).write_bytes(raw)
    sys.path.insert(0,str(a.out))
    from acnh303_item_record_codec import ItemRecord
    from acnh303_tool_counter_codec import add_count
    from acnh303_remake_codec import vectors
    from acnh303_flower_instance_codec import FlowerRecord,decode_genes
    counts={}
    with (a.out/"vectors.ndjson").open("w",encoding="utf8",newline="\n") as f:
        def emit(op,**row):
            counts[op]=counts.get(op,0)+1
            f.write(json.dumps({"op":op,**row},separators=(",",":"))+"\n")
        for r in vectors():emit("remake",**r)
        for half in range(65536):
            r=ItemRecord(2100,165,90,(half<<16)|0xabcd)
            for delta in (0,1,2,10,999):
                emit("counter",word=r.free_param,delta=delta,expected=add_count(r,delta,eligible=True).free_param)
        for limit in (3,5,10,30,50,99):
            r=ItemRecord(2100,165,90,0xfc00aa00)
            for q in range(1,limit+1):
                emit("quantity",word=r.free_param,limit=limit,value=q,expected=r.with_ordinary_quantity(q,limit,instance_eligible=True).free_param)
        for b in range(256):emit("genes",byte=b,expected=decode_genes(b))
        for c in range(32):
            for slot in range(10):
                r=FlowerRecord(60279,165,90,0xfe00003f|(c<<8))
                z=r.increment_counter().set_slot(slot)
                emit("flower",word=r.free_param,slot=slot,expected=z.free_param)
    print(json.dumps({"source_commit":COMMIT,"counts":counts,"total":sum(counts.values()),"vector_sha256":hashlib.sha256((a.out/"vectors.ndjson").read_bytes()).hexdigest()}))
if __name__=="__main__":main()
