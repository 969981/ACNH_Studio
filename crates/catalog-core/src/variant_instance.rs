//! Ordinary variant identity mapping, deliberately separate from native mutation permissions.
use crate::{Catalog,Result,item_instance::ItemRecord};
use serde::Serialize;

#[derive(Debug,Clone,PartialEq,Eq,Serialize)]
pub struct OrdinaryVariant {
    pub variant_key:String,
    pub item_id:u16,
    pub body_index:u8,
    pub fabric_index:u8,
    pub body_count:u8,
    pub fabric_count:u8,
    pub parameter_word_candidate:u16,
    pub runtime_verified:bool,
    pub sku_enabled:bool,
}
impl OrdinaryVariant {
    fn validate(&self)->Result<()>{
        if self.body_count>8 || self.fabric_count>8 ||
           self.body_index>=self.body_count.max(1) || self.fabric_index>=self.fabric_count.max(1) ||
           self.parameter_word_candidate!=(u16::from(self.body_index)|(u16::from(self.fabric_index)<<5)) ||
           self.runtime_verified || self.sku_enabled {
            return Err("ordinary variant evidence mismatch".into());
        }
        Ok(())
    }
}
impl Catalog {
    fn ordinary_variant_lookup(&self,item_id:u16,body:u8,fabric:u8)->Result<OrdinaryVariant>{
        let db=self.connection()?;
        Self::lookup_in(&db,item_id,body,fabric)
    }
    fn lookup_in(db:&rusqlite::Connection,item_id:u16,body:u8,fabric:u8)->Result<OrdinaryVariant>{
        let mut stmt=db.prepare_cached("SELECT v.variant_key,v.item_id,v.body_index,v.fabric_index,p.body_count,p.fabric_count,v.parameter_word_candidate,v.runtime_verified,v.sku_enabled FROM variant_variant_candidate v JOIN variant_variant_parent p USING(item_id) WHERE v.item_id=?1 AND v.body_index=?2 AND v.fabric_index=?3")?;
        let mut rows=stmt.query(rusqlite::params![item_id,body,fabric])?;
        let r=rows.next()?.ok_or("no ordinary variant candidate")?;
        let v=OrdinaryVariant{variant_key:r.get(0)?,item_id:r.get(1)?,body_index:r.get(2)?,fabric_index:r.get(3)?,body_count:r.get(4)?,fabric_count:r.get(5)?,parameter_word_candidate:r.get(6)?,runtime_verified:r.get(7)?,sku_enabled:r.get(8)?};
        if rows.next()?.is_some(){return Err("ambiguous ordinary variant".into());}
        v.validate()?;
        Ok(v)
    }
    pub fn ordinary_variant(&self,item_id:u16,body:u8,fabric:u8)->Result<OrdinaryVariant>{
        self.ordinary_variant_lookup(item_id,body,fabric)
    }
    /// Exact ordinary mode only. Never normalize invalid raw values into valid variants.
    pub fn variant_from_record(&self,record:ItemRecord)->Result<OrdinaryVariant>{
        if (record.free_param>>3)&3!=0{return Err("not ordinary mode".into());}
        self.ordinary_variant_lookup(record.item_id,(record.free_param&7) as u8,((record.free_param>>5)&255) as u8)
    }
    /// Conservative offline preview: require exact ordinary identity and matching static counts.
    pub fn preview_selected_variant(&self,instances:&crate::instance_catalog::InstanceCatalog,record_hex:&str,item_id:u16,body:u8,fabric:u8,context:crate::instance_preview::InstanceContext)->Result<crate::instance_preview::PreviewResult>{
        use crate::instance_preview::{parse_hex,result,InstanceContext};
        if context!=InstanceContext::Inventory{return Err("inventory context required".into());}
        let before=parse_hex(record_hex)?;
        if before.item_id!=item_id{return Err("selected item does not match record".into());}
        let db=self.connection()?;
        self.preview_selected_in(&db,instances,before,body,fabric)
    }
    fn preview_selected_in(&self,db:&rusqlite::Connection,instances:&crate::instance_catalog::InstanceCatalog,before:ItemRecord,body:u8,fabric:u8)->Result<crate::instance_preview::PreviewResult>{
        use crate::instance_preview::{result,InstanceContext};
        if (before.free_param>>3)&3!=0{return Err("current record is not ordinary mode".into());}
        Self::lookup_in(db,before.item_id,(before.free_param&7) as u8,((before.free_param>>5)&255) as u8)?;
        let v=Self::lookup_in(db,before.item_id,body,fabric)?;
        let p=instances.profile(before.item_id)?;
        if p.remake_count_a!=Some(i32::from(v.body_count)) || p.remake_count_b!=Some(i32::from(v.fabric_count)){
            return Err("variant and instance counts disagree".into());
        }
        let mut after=before;
        let mut mask=0;
        if v.body_count>0{after=instances.with_body(after,body,true)?;mask|=7;}
        if v.fabric_count>0{after=instances.with_remake(after,0,i32::from(fabric),true,false)?;mask|=0x1ff8;}
        if mask==0 || after.free_param&0x1fff!=u32::from(v.parameter_word_candidate){
            return Err("candidate setter roundtrip mismatch".into());
        }
        result(before,after,InstanceContext::Inventory,mask)
    }
    /// Candidate projection, not a native setter. Preserve all bits outside body/mode/fabric.
    pub fn project_variant(&self,record:ItemRecord,body:u8,fabric:u8)->Result<serde_json::Value>{
        let variant=self.ordinary_variant_lookup(record.item_id,body,fabric)?;
        // Require the original record to be an exact ordinary variant too.
        self.variant_from_record(record)?;
        let after=ItemRecord{free_param:(record.free_param&!0x1fff)|u32::from(variant.parameter_word_candidate),..record};
        let decoded=self.variant_from_record(after)?;
        if decoded!=variant || record.encode()[..4]!=after.encode()[..4] ||
            (record.free_param^after.free_param)&!0x1fff!=0{
            return Err("candidate roundtrip mismatch".into());
        }
        Ok(serde_json::json!({"variant":variant,"before":record,"after":after,
            "changed_mask":record.free_param^after.free_param,"allowed_mask":0x1fff,
            "scope":"static_ordinary_candidate_projection","runtime_verified":false,"write_allowed":false,"sku_enabled":false}))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore="requires immutable candidate; explicit CI invocation"]
    fn real_candidate_variant_mapping(){
        let cat=Catalog::open(std::env::var("ACNH_INSTANCE_DB").unwrap(),std::env::var("ACNH_INSTANCE_MANIFEST").unwrap()).unwrap();
        let db=cat.connection().unwrap();
        let mut stmt=db.prepare("SELECT v.item_id,v.body_index,v.fabric_index,v.parameter_word_candidate FROM variant_variant_candidate v ORDER BY v.variant_key").unwrap();
        let mut rows=stmt.query([]).unwrap();
        let instances=cat.instance().unwrap();
        let (mut count,mut eligible,mut rejected)=(0,0,0);
        while let Some(r)=rows.next().unwrap(){
            let (id,b,f,w):(u16,u8,u8,u16)=(r.get(0).unwrap(),r.get(1).unwrap(),r.get(2).unwrap(),r.get(3).unwrap());
            let variant=Catalog::lookup_in(&db,id,b,f).unwrap();
            assert_eq!(variant.parameter_word_candidate,w);
            let rec=ItemRecord{item_id:id,flag2:0xa5,flag3:0x5a,free_param:0xabcde000|u32::from(w)};
            assert_eq!(Catalog::lookup_in(&db,rec.item_id,(rec.free_param&7) as u8,((rec.free_param>>5)&255) as u8).unwrap(),variant);
            let before=ItemRecord{free_param:0xabcde000,..rec};
            let p=instances.profile(id).unwrap();
            let supported=matches!(p.native_parameter_type.as_deref(),Some("Ftr"|"Tool"|"Smartphone"|"SettingLadder")) &&
                p.remake_count_a==Some(i32::from(variant.body_count)) && p.remake_count_b==Some(i32::from(variant.fabric_count)) &&
                (variant.body_count>0 || variant.fabric_count>0) &&
                (variant.fabric_count==0 || p.remake_ability.is_some_and(|a|(0..=2).contains(&a)));
            let preview=cat.preview_selected_in(&db,&instances,before,b,f);
            if supported{
                let preview=preview.unwrap();
                assert_eq!(preview.after.free_param,rec.free_param);
                assert!(!preview.write_allowed && !preview.runtime_verified);
                eligible+=1;
            }else{assert!(preview.is_err());rejected+=1;}
            count+=1;
        }
        assert_eq!(count,13056);
        let original=cat.ordinary_variant(79,0,0).unwrap();
        let rec=ItemRecord{item_id:79,flag2:165,flag3:90,free_param:0xabcde000|u32::from(original.parameter_word_candidate)};
        let result=cat.project_variant(rec,1,1).unwrap();
        assert_eq!(result["after"]["free_param"],0xabcde021u32);
        assert_eq!(result["write_allowed"],false);
        assert!(cat.project_variant(rec,8,0).is_err());
        assert!(cat.variant_from_record(ItemRecord{free_param:rec.free_param|8,..rec}).is_err());
        println!("Ordinary candidate roundtrip: {count} exact static variant words; {eligible} setter-qualified previews, {rejected} rejected; no SKU/runtime promotion");
    }
}
