//! Transport-independent offline editor preview. No file or game writes.
use crate::{Result, instance_catalog::InstanceCatalog, item_instance::{ItemRecord, CodecError, USE_MASK, REMAKE_MASK, GENE_MASK, FLOWER_COUNTER_MASK, FLOWER_SLOT_MASK}};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all="snake_case")]
pub enum InstanceContext { Inventory, FieldFlower }

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag="kind", rename_all="snake_case", deny_unknown_fields)]
pub enum EditOperation {
    Quantity { value:u16 },
    SetCounter { value:u16 },
    AddCounter { delta:u32 },
    ClearCounter {},
    Remake { mode:i32, value:i32, special:bool },
    SetBody { index:u8 },
    RemakeCombined { body:u8, mode:i32, value:i32, special:bool },
    FlowerGenes { genes:[u8;4] },
    IncrementFlowerCounter {},
    SetFlowerSlot { slot:u8 },
    ClearFlowerScore {},
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreviewRequest {
    pub record_hex:String,
    pub context:InstanceContext,
    pub operation:EditOperation,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteChange { pub offset:u8, pub before:u8, pub after:u8 }
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PreviewResult {
    pub context:InstanceContext,
    pub before:ItemRecord,
    pub after:ItemRecord,
    pub before_hex:String,
    pub after_hex:String,
    pub allowed_mask:u32,
    pub changed_mask:u32,
    pub changes:Vec<ByteChange>,
    pub runtime_verified:bool,
    pub write_allowed:bool,
}
pub(crate) fn parse_hex(s:&str)->Result<ItemRecord>{
    if s.len()!=16 || !s.bytes().all(|b|b.is_ascii_hexdigit()){return Err(CodecError::Length.into());}
    let mut data=[0u8;8];
    for (i,b) in data.iter_mut().enumerate(){*b=u8::from_str_radix(&s[i*2..i*2+2],16)?;}
    Ok(ItemRecord::decode(&data)?)
}
fn hex(bytes:[u8;8])->String{bytes.iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join("")}
pub(crate) fn result(before:ItemRecord,after:ItemRecord,context:InstanceContext,allowed_mask:u32)->Result<PreviewResult>{
    let a=before.encode();let b=after.encode();
    let changed_mask=before.free_param^after.free_param;
    if a[..4]!=b[..4] || changed_mask & !allowed_mask !=0{return Err("edit modified protected bits".into());}
    let changes=a.iter().zip(b.iter()).enumerate().filter(|(_, (x,y))|x!=y)
        .map(|(i,(&x,&y))|ByteChange{offset:i as u8,before:x,after:y}).collect();
    Ok(PreviewResult{context,before,after,before_hex:hex(a),after_hex:hex(b),allowed_mask,changed_mask,changes,
        runtime_verified:false,write_allowed:false})
}
impl InstanceCatalog {
    /// Separate body-only offline preview, not part of the previously frozen three-language protocol.
    pub fn preview_body(&self,record_hex:&str,index:u8,context:InstanceContext)->Result<PreviewResult>{
        let before=parse_hex(record_hex)?;
        let after=self.with_body(before,index,context==InstanceContext::Inventory)?;
        result(before,after,context,7)
    }
    pub fn diagnose_remake_hex(&self,record_hex:&str,context:InstanceContext,state:crate::remake_selectors::SpecialDesignState)->Result<crate::remake_selectors::SelectorDiagnostic>{
        self.diagnose_remake(parse_hex(record_hex)?,context==InstanceContext::Inventory,state)
    }
    /// Read-only field projection for an explicit caller context; no live-game claims.
    pub fn inspect_record(&self, record_hex:&str, context:InstanceContext)->Result<serde_json::Value>{
        let r=parse_hex(record_hex)?;
        use serde_json::json;
        let mut fields=serde_json::Map::new();
        let profile=match context {
            InstanceContext::Inventory=>{
                let p=self.profile(r.item_id)?;
                if let Some(limit)=p.ordinary_stack_limit(){
                    let value=self.quantity(r,true).ok();
                    fields.insert("quantity".into(),json!({"value":value,"limit":limit,"valid":value.is_some()}));
                }
                if p.counter_eligible{
                    fields.insert("counter".into(),json!({"value":self.counter(r,true)?,"effective_limit":p.effective_limit,"remaining":self.remaining(r,true).ok()}));
                }
                if p.remake_candidate(){
                    let (body,mode,value,unknown)=self.remake(r,true)?;
                    fields.insert("remake".into(),json!({"body":body,"mode":mode,"value":value,"unknown":unknown,"ability":p.remake_ability,"body_count":p.remake_count_a,"fabric_count":p.remake_count_b}));
                }
                serde_json::to_value(p)?
            },
            InstanceContext::FieldFlower=>{
                let f=self.flower(r,true)?;
                let mut v=serde_json::to_value(f)?;
                v["genes"]=json!(crate::item_instance::decode_genes(f.gene_byte));
                fields.insert("flower".into(),v);
                json!({"plant_id":r.item_id})
            }
        };
        Ok(json!({"record":r,"record_hex":hex(r.encode()),"context":context,"profile":profile,"fields":fields,"runtime_verified":false,"write_allowed":false}))
    }
    /// Context is explicitly selected by the caller, not inferred from an ID or proven live.
    pub fn preview_edit(&self, request:PreviewRequest)->Result<PreviewResult>{
        let before=parse_hex(&request.record_hex)?;
        use EditOperation::*;
        use InstanceContext::*;
        let (after,mask)=match (request.context,request.operation){
            (Inventory,Quantity{value})=>(self.with_quantity(before,value,true)?,0xff),
            (Inventory,SetCounter{value})=>(self.with_counter(before,value,true)?,USE_MASK),
            (Inventory,AddCounter{delta})=>(self.add_counter(before,delta,true)?,USE_MASK),
            (Inventory,ClearCounter{})=>(self.clear_counter(before,true)?,USE_MASK),
            (Inventory,SetBody{index})=>(self.with_body(before,index,true)?,7),
            (Inventory,RemakeCombined{body,mode,value,special})=>{
                let intermediate=self.with_body(before,body,true)?;
                (self.with_remake(intermediate,mode,value,true,special)?,REMAKE_MASK|7)
            },
            (Inventory,Remake{mode,value,special})=>(self.with_remake(before,mode,value,true,special)?,REMAKE_MASK),
            (FieldFlower,FlowerGenes{genes})=>(self.with_flower_genes(before,genes,true)?,GENE_MASK),
            (FieldFlower,IncrementFlowerCounter{})=>(self.increment_flower_counter(before,true)?,FLOWER_COUNTER_MASK),
            (FieldFlower,SetFlowerSlot{slot})=>(self.set_flower_slot(before,slot,true)?,FLOWER_SLOT_MASK),
            (FieldFlower,ClearFlowerScore{})=>(self.clear_flower_score(before,true)?,FLOWER_COUNTER_MASK|FLOWER_SLOT_MASK),
            _=>return Err(CodecError::Gate.into()),
        };
        result(before,after,request.context,mask)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]fn strict_operation_json(){
        for (kind,context) in [("clear_counter","inventory"),("increment_flower_counter","field_flower"),("clear_flower_score","field_flower")] {
            let valid=serde_json::json!({"record_hex":"3408a55a00000580","context":context,"operation":{"kind":kind}});
            assert!(serde_json::from_value::<PreviewRequest>(valid.clone()).is_ok(),"{kind}");
            let mut invalid=valid;
            invalid["operation"]["extra"]=serde_json::json!(1);
            assert!(serde_json::from_value::<PreviewRequest>(invalid).is_err(),"{kind}");
        }
    }
    #[test]fn strict_hex_and_protected_bits(){
        let r=parse_hex("3408A55A00000580").unwrap();
        assert_eq!(r.free_param,0x80050000);
        assert!(parse_hex("3408 A55A00000580").is_err());
        assert!(parse_hex("3408A55A0000058中").is_err());
        let z=r.with_use_count(7,true).unwrap();
        let p=result(r,z,InstanceContext::Inventory,USE_MASK).unwrap();
        assert_eq!(p.after_hex,"3408a55a00000780");
        assert_eq!(p.changes,vec![ByteChange{offset:6,before:5,after:7}]);
        assert_eq!(p.changed_mask,0x00020000);
        assert!(!p.write_allowed && !p.runtime_verified);
        assert!(result(r,ItemRecord{flag2:0,..r},InstanceContext::Inventory,USE_MASK).is_err());
        assert!(result(r,ItemRecord{free_param:0,..r},InstanceContext::Inventory,USE_MASK).is_err());
    }
    #[test]
    #[ignore="requires immutable candidate; release benchmark invoked explicitly"]
    fn real_candidate_benchmark(){
        use std::{hint::black_box,time::Instant};
        let start=Instant::now();
        let cat=crate::Catalog::open(std::env::var("ACNH_INSTANCE_DB").unwrap(),std::env::var("ACNH_INSTANCE_MANIFEST").unwrap()).unwrap();
        let c=cat.instance().unwrap();
        let open_ms=start.elapsed().as_secs_f64()*1000.;
        let r=ItemRecord{item_id:2100,flag2:165,flag3:90,free_param:0x80050000};
        for _ in 0..100 {black_box(c.with_counter(r,7,true).unwrap());}
        let n=10000;
        let t=Instant::now();
        for _ in 0..n {black_box(c.with_counter(black_box(r),7,true).unwrap());}
        let ns=t.elapsed().as_secs_f64()*1e9/n as f64;
        let t=Instant::now();
        for _ in 0..n {black_box(r.with_use_count(7,true).unwrap());}
        let codec_ns=t.elapsed().as_secs_f64()*1e9/n as f64;
        println!("Instance benchmark Rust: open_ms={open_ms:.3}, dispatch_ns={ns:.3}, codec_ns={codec_ns:.3}, iterations={n}");
    }
    #[test]
    #[ignore="requires immutable candidate; dedicated CI executes this test"]
    fn real_candidate_dispatch_preview(){
        let cat=crate::Catalog::open(std::env::var("ACNH_INSTANCE_DB").unwrap(),std::env::var("ACNH_INSTANCE_MANIFEST").unwrap()).unwrap();
        let c=cat.instance().unwrap();
        let req=|record_hex:&str,context,operation|PreviewRequest{record_hex:record_hex.into(),context,operation};
        let p=c.preview_edit(req("3408a55a00000580",InstanceContext::Inventory,EditOperation::SetCounter{value:7})).unwrap();
        assert_eq!(p.after_hex,"3408a55a00000780");
        assert!(c.preview_edit(req("3408a55a00000580",InstanceContext::FieldFlower,EditOperation::SetCounter{value:7})).is_err());
        assert!(c.preview_edit(req("3408a55a00000580",InstanceContext::Inventory,EditOperation::SetCounter{value:1024})).is_err());
        assert!(c.preview_edit(req("feffa55a00000000",InstanceContext::Inventory,EditOperation::Quantity{value:1})).is_err());
        let f=c.preview_edit(req(&hex(ItemRecord{item_id:60279,flag2:165,flag3:90,free_param:0xfe00003f}.encode()),InstanceContext::FieldFlower,EditOperation::SetFlowerSlot{slot:9})).unwrap();
        assert_eq!(f.after.free_param,0xfe40003f);
        assert_eq!(f.changes,vec![ByteChange{offset:6,before:0,after:64}]);
        assert!(!f.write_allowed);
    }
}
