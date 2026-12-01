"""Independent normal-path body reference from pinned 01AF1F00, not a live setter."""
from dataclasses import replace
def with_body(record,index,count,kind,*,context):
    if context is not True or record.item_id==0xfffe or kind not in ("Ftr","Tool","Smartphone","SettingLadder"):
        raise ValueError("static body gate")
    if type(count) is not int or not 1<=count<=8 or type(index) is not int or not 0<=index<count:
        raise ValueError("body range")
    return replace(record,free_param=(record.free_param&0xfffffff8)|index)
