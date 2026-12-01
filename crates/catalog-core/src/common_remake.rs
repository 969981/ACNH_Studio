//! Pinned original common-remake catalog; display data is not a live game permission.
use crate::{Result,LOCALES,instance_catalog::InstanceCatalog,instance_preview::{InstanceContext,PreviewRequest,PreviewResult,EditOperation}};
use serde_json::{Value,json};
use std::sync::OnceLock;
const SOURCE:&str=include_str!("../data/common_remake.json");
const TEXTURES:&str=include_str!("../data/common_fabric_textures.json");
fn textures()->&'static Value{
    static DATA:OnceLock<Value>=OnceLock::new();
    DATA.get_or_init(||serde_json::from_str(TEXTURES).expect("checked embedded texture evidence"))
}
#[derive(Debug,serde::Serialize)]
pub struct CommonFabricPng {
    pub pattern_id:u16, pub resource_name:String, pub sha256:String, pub native_name:String,
    pub bytes:Vec<u8>,
}
pub fn common_fabric_png(root:&std::path::Path,index:u16)->Result<CommonFabricPng>{
    let row=textures()["rows"].get(index as usize).ok_or("unknown common pattern ID")?;
    let pattern=data()["patterns"].get(index as usize).ok_or("unknown common pattern ID")?;
    if row["pattern_id"]!=index || pattern["pattern_id"]!=index || row["resource_name"]!=pattern["resource_name"]{
        return Err("common pattern texture identity mismatch".into());
    }
    let path=row["path"].as_str().ok_or("missing PNG path")?;
    let sha=row["sha256"].as_str().ok_or("missing PNG digest")?;
    let bytes=crate::variant_image::read_verified_png(root,path,sha)?;
    Ok(CommonFabricPng{pattern_id:index,resource_name:row["resource_name"].as_str().ok_or("missing resource name")?.into(),sha256:sha.into(),native_name:row["native_name"].as_str().ok_or("missing native texture name")?.into(),bytes})
}
fn data()->&'static Value{
    static DATA:OnceLock<Value>=OnceLock::new();
    DATA.get_or_init(||serde_json::from_str(SOURCE).expect("checked embedded common remake data"))
}
pub fn common_remake(locale:&str)->Result<Value>{
    if !LOCALES.contains(&locale){return Err("unsupported locale".into());}
    let d=data();
    let texts=d["texts"].as_array().ok_or("missing original texts")?;
    let local:Vec<&Value>=texts.iter().filter(|t|t["locale"]==locale).collect();
    let categories=d["categories"].as_array().ok_or("missing categories")?.iter().map(|c|{
        let id=c["category_id"].as_u64().unwrap();
        let label=format!("Cmn_{id:04}");
        let found=local.iter().find(|r|r["member"]=="Remake/STR_Remake_CmnFabricCategory.msbt"&&r["label"]==label&&r["malformed_controls"]==0);
        json!({"category_id":id,"label":c["label"],"name":found.map(|r|&r["text_plain"]),"name_evidence":found.map(|r|&r["label"])})
    }).collect::<Vec<_>>();
    Ok(json!({"source_commit":d["source_commit"],"locale":locale,"patterns":d["patterns"],"categories":categories,"colors":d["colors"],"shared_texts":local,"runtime_verified":false,"texture_verified":true,"texture_archive_commit":textures()["archive_commit"],"texture_kind":"original_raw_texture","material_render_verified":false}))
}
/// Common pattern selector intentionally requires a real catalog index (0..219),
/// unlike the raw mode-1 codec, which preserves its wider native setter domain.
pub fn preview_common_pattern(c:&InstanceCatalog,record_hex:&str,context:InstanceContext,index:u16)->Result<PreviewResult>{
    if index>=220{return Err("unknown common pattern ID".into());}
    let row=&data()["patterns"][index as usize];
    if row["pattern_id"]!=index{return Err("common pattern identity mismatch".into());}
    c.preview_edit(PreviewRequest{record_hex:record_hex.into(),context,operation:EditOperation::Remake{mode:1,value:i32::from(index),special:false}})
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn embedded_catalog_identity(){
        let d=data();
        let patterns=d["patterns"].as_array().unwrap();
        assert_eq!(patterns.len(),220);
        assert_eq!(d["categories"].as_array().unwrap().len(),12);
        assert_eq!(d["colors"].as_array().unwrap().len(),15);
        assert_eq!(d["texts"].as_array().unwrap().len(),1498);
        for (i,p) in patterns.iter().enumerate(){assert_eq!(p["pattern_id"],i);}
        for locale in LOCALES{
            let v=common_remake(locale).unwrap();
            let cats=v["categories"].as_array().unwrap();
            assert_eq!(cats.iter().filter(|x|!x["name"].is_null()).count(),11);
            assert_eq!(v["shared_texts"].as_array().unwrap().len(),107);
        }
        assert!(common_remake("xx").is_err());
        let rows=textures()["rows"].as_array().unwrap();
        assert_eq!(rows.len(),220);
        for (i,r) in rows.iter().enumerate(){
            assert_eq!(r["pattern_id"],i);
            assert_eq!(r["resource_name"],patterns[i]["resource_name"]);
            assert_eq!(r["path"],format!("derived/studio/3.0.3/remake-common/textures/{i:03}/bntx_00_texture_000.png"));
            assert_eq!(r["sha256"].as_str().unwrap().len(),64);
        }
        assert!(common_fabric_png(std::path::Path::new("."),220).is_err());
    }
    #[test]
    #[ignore="requires archived original PNG files"]
    fn all_archived_common_fabric_pngs(){
        let root=std::env::var("ACNH_COMMON_FABRIC_ROOT").unwrap();
        for i in 0..220{
            let png=common_fabric_png(std::path::Path::new(&root),i).unwrap();
            assert_eq!(png.pattern_id,i);
            let row=&textures()["rows"][i as usize];
            assert_eq!(png.resource_name,row["resource_name"].as_str().unwrap());
            assert_eq!(png.sha256,row["sha256"].as_str().unwrap());
            assert!(png.bytes.len()>=24);
            assert_eq!(u32::from_be_bytes(png.bytes[16..20].try_into().unwrap()) as u64,row["width"].as_u64().unwrap());
            assert_eq!(u32::from_be_bytes(png.bytes[20..24].try_into().unwrap()) as u64,row["height"].as_u64().unwrap());
        }
        println!("Verified 220/220 archive PNG loads, identity, digest and dimensions");
    }
    #[test]
    #[ignore="requires immutable candidate; explicit CI invocation"]
    fn real_candidate_dispatch_common_pattern(){
        let cat=crate::Catalog::open(std::env::var("ACNH_INSTANCE_DB").unwrap(),std::env::var("ACNH_INSTANCE_MANIFEST").unwrap()).unwrap();
        let instances=cat.instance().unwrap();
        let db=cat.connection().unwrap();
        let mut stmt=db.prepare("SELECT item_id FROM item_instance_profile WHERE remake_count_b BETWEEN 1 AND 8 AND remake_ability=2 AND native_parameter_type IN ('Ftr','Tool','Smartphone','SettingLadder') ORDER BY item_id").unwrap();
        let mut rows=stmt.query([]).unwrap();
        let mut count=0;
        while let Some(r)=rows.next().unwrap(){
            let id:u16=r.get(0).unwrap();
            let before=crate::item_instance::ItemRecord{item_id:id,flag2:165,flag3:90,free_param:0xabcde007};
            let hex=before.encode().iter().map(|b|format!("{b:02x}")).collect::<String>();
            for index in 0..220{
                let p=preview_common_pattern(&instances,&hex,InstanceContext::Inventory,index).unwrap();
                assert_eq!(p.after.free_param,0xabcde00f|(u32::from(index)<<5));
                assert_eq!(p.allowed_mask,0x1ff8);
                assert!(!p.runtime_verified&&!p.write_allowed);
            }
            assert!(preview_common_pattern(&instances,&hex,InstanceContext::Inventory,220).is_err());
            assert!(preview_common_pattern(&instances,&hex,InstanceContext::FieldFlower,0).is_err());
            count+=1;
        }
        assert!(count>0);
        println!("Common pattern static selector: {count} qualifying items, {} valid previews",count*220);
    }
}
