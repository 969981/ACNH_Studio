"""ACNH 3.0.3 offline item record reference codec (static evidence only).
No live-memory, network, save or map writes. Never infer instance eligibility
from a ROM category flag. Unknown bits are preserved.
"""
from dataclasses import dataclass, replace
import struct

RECORD = struct.Struct("<HBBI")
EMPTY_ID = 0xfffe
STACK_LIMITS = frozenset((3,5,10,30,50,99))

@dataclass(frozen=True)
class ItemRecord:
    item_id: int
    flag2: int
    flag3: int
    free_param: int

    @classmethod
    def decode(cls, data):
        if len(data)!=8:
            raise ValueError("item record must be exactly 8 bytes")
        return cls(*RECORD.unpack(data))

    def encode(self):
        return RECORD.pack(self.item_id,self.flag2,self.flag3,self.free_param)

    def ordinary_quantity(self, limit, *, instance_eligible=False):
        if instance_eligible is not True or self.item_id==EMPTY_ID or limit not in STACK_LIMITS:
            raise ValueError("ordinary stack instance eligibility required")
        quantity=(self.free_param & 255)+1
        if quantity>limit:
            raise ValueError("encoded quantity exceeds category limit")
        return quantity

    def with_ordinary_quantity(self, quantity, limit, *, instance_eligible=False):
        # 01AF2BC0 writes only the low byte at context+0xC / record+4.
        self.ordinary_quantity(limit,instance_eligible=instance_eligible)
        if type(quantity) is not int or not 1<=quantity<=limit:
            raise ValueError("invalid ordinary quantity")
        return replace(self,free_param=(self.free_param & 0xffffff00)|(quantity-1))

    def raw_fields(self):
        return {"item_id":self.item_id,"flag2":self.flag2,"flag3":self.flag3,
                "free_param":self.free_param,"flag2_low2_raw":self.flag2&3,
                "flag2_bit2_raw":(self.flag2>>2)&1,"flag2_bit5_raw":(self.flag2>>5)&1}

def denomination_index(rows):
    idx={}
    for row in rows:
        k=(row["nominal_unit"],row["nominal_amount"])
        if k[0] not in ("bell","turnip") or type(k[1]) is not int or k[1]<=0 or k in idx:
            raise ValueError("invalid or duplicate denomination")
        idx[k]=row["item_id"]
    return idx

def denomination_item_id(index,unit,amount):
    # ID lookup only. No arbitrary FreeParam construction, no fallback IDs.
    if type(amount) is not int:
        raise ValueError("integer denomination required")
    try:return index[(unit,amount)]
    except KeyError:raise ValueError("no exact denomination in catalog") from None

def selftest():
    r=ItemRecord.decode(bytes.fromhex("3412a55a00abcdef"))
    assert r.encode().hex()=="3412a55a00abcdef"
    for limit in STACK_LIMITS:
        for q in range(1,limit+1):
            x=r.with_ordinary_quantity(q,limit,instance_eligible=True)
            assert x.ordinary_quantity(limit,instance_eligible=True)==q
            assert x.encode()[:4]==r.encode()[:4] and x.encode()[5:]==r.encode()[5:]
    for args in [(0,10,True),(11,10,True),(1,-1,True),(1,10,False)]:
        try:r.with_ordinary_quantity(args[0],args[1],instance_eligible=args[2])
        except ValueError:pass
        else:raise AssertionError("unsafe quantity accepted")
    for raw in (b"",bytes(7),bytes(9)):
        try:ItemRecord.decode(raw)
        except ValueError:pass
        else:raise AssertionError("invalid record size accepted")
    assert ItemRecord.decode(bytes.fromhex("feff000000000000")).item_id==EMPTY_ID
    i=denomination_index([{"nominal_unit":"turnip","nominal_amount":10,"item_id":2632}])
    assert denomination_item_id(i,"turnip",10)==2632
    try:denomination_item_id(i,"turnip",11)
    except ValueError:pass
    else:raise AssertionError("unsupported denomination accepted")

if __name__=="__main__":
    selftest()
    print("offline item codec tests passed")
