//! Database-backed static eligibility, separate from caller-supplied record context.
use crate::{Catalog, Result};
use crate::item_instance::{ItemRecord, FlowerFields, EMPTY_ID, CodecError};
use rusqlite::Connection;
use std::collections::{HashMap,HashSet};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceProfile {
    pub item_id: u16,
    pub quantity_model: String,
    pub stack_limit: Option<u16>,
    pub counter_eligible: bool,
    pub effective_limit: Option<i32>,
    pub remake_count_a: Option<i32>,
    pub remake_count_b: Option<i32>,
    pub remake_ability: Option<i32>,
    pub native_parameter_type: Option<String>,
}
impl InstanceProfile {
    pub fn ordinary_stack_limit(&self) -> Option<u16> {
        self.stack_limit.filter(|n| self.quantity_model == "ordinary_count_low_byte_conditional"
            && [3,5,10,30,50,99].contains(n))
    }
    pub fn remake_candidate(&self) -> bool {
        self.remake_count_b.is_some_and(|n| n >= 1)
            && matches!(self.native_parameter_type.as_deref(),
                Some("Ftr" | "Tool" | "Smartphone" | "SettingLadder"))
    }
}

/// Read-only snapshot of digest-checked static eligibility. No game I/O.
pub struct InstanceCatalog {
    inventory: HashMap<u16,InstanceProfile>,
    flowers: HashSet<u16>,
    denominations: HashMap<String,HashMap<i64,Vec<u16>>>,
}
impl Catalog {
    pub fn instance(&self) -> Result<InstanceCatalog> {
        if self.manifest["item_instance_scope_gate"] != true {
            return Err("instance scope not accepted".into());
        }
        let db=self.connection()?;
        let snapshot=InstanceCatalog::from_connection(&db)?;
        drop(db);
        if self.manifest["sqlite_sha256"].as_str()!=Some(crate::sha(&self.path)?.as_str()){
            return Err("instance database changed while loading".into());
        }
        Ok(snapshot)
    }
}
impl InstanceCatalog {
    fn from_connection(db:&Connection)->Result<Self>{
        let mut inventory=HashMap::new();
        let mut flowers=HashSet::new();
        let mut denominations:HashMap<String,HashMap<i64,Vec<u16>>>=HashMap::new();
        let mut stmt=db.prepare("SELECT item_id,quantity_model,stack_limit,counter_eligible,effective_limit,remake_count_b,remake_ability,native_parameter_type,nominal_unit,nominal_amount,remake_count_a FROM item_instance_profile ORDER BY item_id")?;
        let mut rows=stmt.query([])?;
        while let Some(r)=rows.next()?{
            let p=InstanceProfile{item_id:r.get(0)?,quantity_model:r.get(1)?,stack_limit:r.get(2)?,counter_eligible:r.get(3)?,effective_limit:r.get(4)?,remake_count_b:r.get(5)?,remake_ability:r.get(6)?,native_parameter_type:r.get(7)?,remake_count_a:r.get(10)?};
            let unit:Option<String>=r.get(8)?;
            let amount:Option<i64>=r.get(9)?;
            if let (Some(u),Some(a))=(unit,amount){
                denominations.entry(u).or_default().entry(a).or_default().push(p.item_id);
            }
            if inventory.insert(p.item_id,p).is_some(){return Err("duplicate inventory ID".into());}
        }
        let mut stmt=db.prepare("SELECT plant_id FROM field_flower_instance_profile")?;
        let mut rows=stmt.query([])?;
        while let Some(r)=rows.next()?{
            if !flowers.insert(r.get(0)?){return Err("duplicate field plant ID".into());}
        }
        Ok(Self{inventory,flowers,denominations})
    }
    fn profile_ref(&self,id:u16)->Result<&InstanceProfile>{
        if id==EMPTY_ID{return Err(CodecError::Unsupported.into());}
        Ok(self.inventory.get(&id).ok_or(CodecError::Unsupported)?)
    }
    pub fn profile(&self,id:u16)->Result<InstanceProfile>{Ok(self.profile_ref(id)?.clone())}
    fn stack(&self, r: ItemRecord) -> Result<u16> {
        Ok(self.profile_ref(r.item_id)?.ordinary_stack_limit().ok_or(CodecError::Unsupported)?)
    }
    pub fn quantity(&self,r:ItemRecord,context:bool)->Result<u16>{
        Ok(r.quantity(self.stack(r)?,context)?)
    }
    pub fn with_quantity(&self,r:ItemRecord,value:u16,context:bool)->Result<ItemRecord>{
        Ok(r.with_quantity(value,self.stack(r)?,context)?)
    }
    fn counter_profile(&self,r:ItemRecord)->Result<&InstanceProfile>{
        let p=self.profile_ref(r.item_id)?;
        if !p.counter_eligible {return Err(CodecError::Unsupported.into());}
        Ok(p)
    }
    pub fn counter(&self,r:ItemRecord,context:bool)->Result<u16>{
        self.counter_profile(r)?;Ok(r.use_count(context)?)
    }
    pub fn with_counter(&self,r:ItemRecord,value:u16,context:bool)->Result<ItemRecord>{
        self.counter(r,context)?;Ok(r.with_use_count(value,context)?)
    }
    pub fn add_counter(&self,r:ItemRecord,delta:u32,context:bool)->Result<ItemRecord>{
        self.counter(r,context)?;Ok(r.add_use_count(delta,context)?)
    }
    pub fn clear_counter(&self,r:ItemRecord,context:bool)->Result<ItemRecord>{
        self.counter(r,context)?;Ok(r.clear_use_count(context)?)
    }
    pub fn remaining(&self,r:ItemRecord,context:bool)->Result<i32>{
        let p=self.counter_profile(r)?;
        Ok(r.remaining(p.effective_limit.ok_or(CodecError::Unsupported)?,context)?)
    }
    fn remake_profile(&self,r:ItemRecord,context:bool)->Result<&InstanceProfile>{
        if !context {return Err(CodecError::Gate.into());}
        let p=self.profile_ref(r.item_id)?;
        if !p.remake_candidate(){return Err(CodecError::Unsupported.into());} Ok(p)
    }
    pub fn remake(&self,r:ItemRecord,context:bool)->Result<(u8,u8,u8,u8)>{
        self.remake_profile(r,context)?;Ok(r.remake(context)?)
    }
    pub fn with_remake(&self,r:ItemRecord,mode:i32,value:i32,context:bool,special:bool)->Result<ItemRecord>{
        let p=self.remake_profile(r,context)?;
        Ok(r.with_remake(mode,value,p.remake_count_b.ok_or(CodecError::Unsupported)?,
            p.remake_ability.ok_or(CodecError::Unsupported)?,context,special)?)
    }
    /// Static normal-path body setter preview (01AF1F00). Negative raw native inputs are deliberately excluded.
    pub fn with_body(&self,r:ItemRecord,index:u8,context:bool)->Result<ItemRecord>{
        if !context{return Err(CodecError::Gate.into());}
        let p=self.profile_ref(r.item_id)?;
        if !matches!(p.native_parameter_type.as_deref(),Some("Ftr"|"Tool"|"Smartphone"|"SettingLadder")){
            return Err(CodecError::Unsupported.into());
        }
        let count=p.remake_count_a.ok_or(CodecError::Unsupported)?;
        if !(1..=8).contains(&count){return Err(CodecError::Unsupported.into());}
        if i32::from(index)>=count{return Err(CodecError::Range.into());}
        Ok(ItemRecord{free_param:(r.free_param&!7)|u32::from(index),..r})
    }
    pub fn diagnose_remake(&self,r:ItemRecord,context:bool,state:crate::remake_selectors::SpecialDesignState)->Result<crate::remake_selectors::SelectorDiagnostic>{
        if !context{return Err(CodecError::Gate.into());}
        let p=self.profile_ref(r.item_id)?;
        if !matches!(p.native_parameter_type.as_deref(),Some("Ftr"|"Tool"|"Smartphone"|"SettingLadder")){
            return Err(CodecError::Unsupported.into());
        }
        let a=u8::try_from(p.remake_count_a.ok_or(CodecError::Unsupported)?)?;
        let b=u8::try_from(p.remake_count_b.ok_or(CodecError::Unsupported)?)?;
        let ability=u8::try_from(p.remake_ability.ok_or(CodecError::Unsupported)?)?;
        if a==0 && b==0{return Err(CodecError::Unsupported.into());}
        crate::remake_selectors::diagnose_selectors(r,a,b,ability,state)
    }
    pub fn denomination(&self,unit:&str,amount:i64)->Result<u16>{
        if amount<=0 || !matches!(unit,"bell"|"turnip") {return Err(CodecError::Range.into());}
        let ids=self.denominations.get(unit).and_then(|m|m.get(&amount)).ok_or(CodecError::Unsupported)?;
        if ids.len()!=1 || ids[0]==EMPTY_ID{return Err(CodecError::Unsupported.into());}
        Ok(ids[0])
    }
    fn field(&self,r:ItemRecord,context:bool)->Result<()>{
        if !context{return Err(CodecError::Gate.into());}
        if r.item_id==EMPTY_ID || !self.flowers.contains(&r.item_id){return Err(CodecError::Unsupported.into());}
        Ok(())
    }
    pub fn flower(&self,r:ItemRecord,context:bool)->Result<FlowerFields>{
        self.field(r,context)?;Ok(r.flower(context)?)
    }
    pub fn with_flower_genes(&self,r:ItemRecord,genes:[u8;4],context:bool)->Result<ItemRecord>{
        self.field(r,context)?;Ok(r.with_flower_genes(genes,context)?)
    }
    pub fn increment_flower_counter(&self,r:ItemRecord,context:bool)->Result<ItemRecord>{
        self.field(r,context)?;Ok(r.increment_flower_counter(context)?)
    }
    pub fn set_flower_slot(&self,r:ItemRecord,slot:u8,context:bool)->Result<ItemRecord>{
        self.field(r,context)?;Ok(r.set_flower_slot(slot,context)?)
    }
    pub fn clear_flower_score(&self,r:ItemRecord,context:bool)->Result<ItemRecord>{
        self.field(r,context)?;Ok(r.clear_flower_score(context)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rec(id:u16,word:u32)->ItemRecord {ItemRecord{item_id:id,flag2:0xa5,flag3:0x5a,free_param:word}}
    fn fixture()->InstanceCatalog {
        let db=Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE item_instance_profile(item_id INTEGER PRIMARY KEY, quantity_model TEXT,stack_limit INTEGER,counter_eligible INTEGER,effective_limit INTEGER,remake_count_b INTEGER,remake_ability INTEGER,native_parameter_type TEXT,nominal_unit TEXT,nominal_amount INTEGER,remake_count_a INTEGER);
        INSERT INTO item_instance_profile VALUES
        (1,'ordinary_count_low_byte_conditional',10,0,NULL,NULL,NULL,NULL,NULL,NULL,NULL),
        (2,'opaque',NULL,1,100,NULL,NULL,'Tool',NULL,NULL,NULL),
        (3,'opaque',NULL,0,NULL,3,2,'Ftr',NULL,NULL,4),
        (4,'opaque',10,0,NULL,3,2,'Unknown',NULL,NULL,4),
        (5,'opaque',NULL,0,NULL,NULL,NULL,NULL,'bell',100,NULL);
        CREATE TABLE field_flower_instance_profile(plant_id INTEGER PRIMARY KEY);
        INSERT INTO field_flower_instance_profile VALUES(60279);").unwrap();
        InstanceCatalog::from_connection(&db).unwrap()
    }
    #[test]fn static_and_context_gates(){
        let c=fixture();
        assert_eq!(c.with_quantity(rec(1,0xaabbcc00),10,true).unwrap().free_param,0xaabbcc09);
        assert!(c.with_quantity(rec(1,0),1,false).is_err());
        assert!(c.quantity(rec(4,0),true).is_err());
        assert!(c.quantity(rec(EMPTY_ID,0),true).is_err());
        assert!(c.quantity(rec(999,0),true).is_err());
        assert_eq!(c.remaining(rec(2,0x00050000),true).unwrap(),95);
        assert_eq!(c.add_counter(rec(2,0x80050000),2,true).unwrap().free_param,0x80070000);
        assert!(c.counter(rec(1,0),true).is_err());
        assert!(c.counter(rec(2,0),false).is_err());
        assert!(c.with_remake(rec(3,0),0,2,true,false).is_ok());
        assert!(c.with_remake(rec(3,0),0,3,true,false).is_err());
        assert!(c.remake(rec(4,0),true).is_err());
        assert_eq!(c.with_body(rec(3,0xabcdefa7),2,true).unwrap().free_param,0xabcdefa2);
        assert!(c.with_body(rec(3,0),4,true).is_err());
        assert!(c.with_body(rec(3,0),1,false).is_err());
        assert!(c.with_body(rec(4,0),1,true).is_err());
        let d=c.diagnose_remake(rec(3,0x0d90),true,crate::remake_selectors::SpecialDesignState::Unknown).unwrap();
        assert_eq!(d.value_raw,108);assert_eq!(d.value_resolved,Some(0));
        assert!(c.remake(rec(3,0),false).is_err());
        assert_eq!(c.denomination("bell",100).unwrap(),5);
        assert!(c.denomination("bell",101).is_err());
        assert!(c.flower(rec(60279,0),false).is_err());
        assert!(c.flower(rec(1,0),true).is_err());
        assert!(c.profile(60279).is_err());
        let r=c.set_flower_slot(rec(60279,0xfe00003f),9,true).unwrap();
        assert_eq!(r.free_param,0xfe40003f);
        assert_eq!((r.flag2,r.flag3),(0xa5,0x5a));
    }
    #[test]
    #[ignore="requires digest-pinned candidate; explicit CI invocation"]
    fn real_candidate_dispatch_body(){
        let cat=Catalog::open(std::env::var("ACNH_INSTANCE_DB").unwrap(),std::env::var("ACNH_INSTANCE_MANIFEST").unwrap()).unwrap();
        let c=cat.instance().unwrap();
        let db=cat.connection().unwrap();
        let mut stmt=db.prepare("SELECT item_id,remake_count_a,native_parameter_type FROM item_instance_profile ORDER BY item_id").unwrap();
        let mut rows=stmt.query([]).unwrap();
        let (mut items,mut accepted,mut rejected)=(0,0,0);
        while let Some(row)=rows.next().unwrap(){
            let id:u16=row.get(0).unwrap();
            let count:Option<i32>=row.get(1).unwrap();
            let ty:Option<String>=row.get(2).unwrap();
            let eligible=id!=EMPTY_ID && count.is_some_and(|n|(1..=8).contains(&n)) && matches!(ty.as_deref(),Some("Ftr"|"Tool"|"Smartphone"|"SettingLadder"));
            if eligible{items+=1;}
            for index in 0..=8u8{
                let before=rec(id,0xa5a5ffff);
                let result=c.with_body(before,index,true);
                if eligible && i32::from(index)<count.unwrap(){
                    let after=result.unwrap();
                    assert_eq!(after.free_param,(before.free_param&0xfffffff8)|u32::from(index));
                    assert_eq!(before.encode()[..4],after.encode()[..4]);
                    accepted+=1;
                }else{
                    assert!(result.is_err(),"id={id},index={index}");
                    rejected+=1;
                }
            }
            assert!(c.with_body(rec(id,0),0,false).is_err());
        }
        assert!(items>0 && accepted>0 && rejected>0);
        println!("Body setter static audit: {items} candidates, {accepted} accepted, {rejected} rejected");
    }
    #[test]
    #[ignore="requires digest-pinned Studio V1.4 candidate; explicit CI invocation"]
    fn real_candidate_dispatch(){
        let cat=Catalog::open(std::env::var("ACNH_INSTANCE_DB").unwrap(),
            std::env::var("ACNH_INSTANCE_MANIFEST").unwrap()).unwrap();
        let c=cat.instance().unwrap();
        let db=cat.connection().unwrap();
        let count:i64=db.query_row("SELECT count(*) FROM item_instance_profile",[],|r|r.get(0)).unwrap();
        assert_eq!(count,11178);
        let flower_count:i64=db.query_row("SELECT count(*) FROM field_flower_instance_profile",[],|r|r.get(0)).unwrap();
        assert_eq!(flower_count,184);
        assert_eq!(c.inventory.len(),11178);
        assert_eq!(c.flowers.len(),184);
        let mut stmt=db.prepare("SELECT item_id, quantity_model, stack_limit, counter_eligible FROM item_instance_profile ORDER BY item_id").unwrap();
        let mut rows=stmt.query([]).unwrap();
        let (mut n,mut counters,mut stacks)=(0,0,0);
        while let Some(row)=rows.next().unwrap(){
            let id:u16=row.get(0).unwrap();
            let model:String=row.get(1).unwrap();
            let limit:Option<u16>=row.get(2).unwrap();
            let counter:bool=row.get(3).unwrap();
            if id==EMPTY_ID {assert!(c.profile(id).is_err());continue;}
            let r=rec(id,0);
            let stack=model=="ordinary_count_low_byte_conditional" && limit.is_some_and(|v|[3,5,10,30,50,99].contains(&v));
            assert_eq!(c.quantity(r,true).is_ok(),stack,"quantity id={id}");
            assert!(c.quantity(r,false).is_err());
            assert_eq!(c.counter(r,true).is_ok(),counter,"counter id={id}");
            assert!(c.counter(r,false).is_err());
            n+=1; counters+=i32::from(counter);stacks+=i32::from(stack);
        }
        assert_eq!(counters,82);
        assert_eq!(c.remaining(rec(2100,5<<16),true).unwrap(),95);
        assert!(c.flower(rec(60279,0),true).is_ok());
        assert!(c.flower(rec(60279,0),false).is_err());
        assert!(c.flower(rec(2100,0),true).is_err());
        println!("Real candidate dispatch: {n} inventory IDs, {counters} counter candidates, {stacks} stack candidates, {flower_count} field profiles");
    }
}
