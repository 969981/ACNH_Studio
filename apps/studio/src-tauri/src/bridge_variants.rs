//! Optional, separately scoped derived bridge previews. Never promote to native models.
use acnh_catalog_core::Result;
use serde_json::{Value,json};
use sha2::{Digest,Sha256};
use std::{collections::HashMap,fs::File,io::Read,path::Path};
const PREFIX:&str="derived/studio/3.0.3/bridge-variants-v1";
const CATALOG_SHA:&str="c31581392da829cf33a232d00425ac6759690f081ce32adaab399f109cc7d8fc";
const FAMILIES:[&str;8]=["BridgeStone","BridgeSuspension","BridgeWood","BridgeBricks","BridgeJapanese","BridgeLog","BridgeRed","BridgeIron"];
const VARIANTS:[&str;6]=["03","04","05","Diagonal025","Diagonal030","Diagonal035"];
#[derive(Default)]
pub struct BridgeVariants{groups:HashMap<i64,Value>}
fn sha(b:&[u8])->String{format!("{:x}",Sha256::digest(b))}
fn read(root:&Path,path:&str,cap:u64)->Result<Vec<u8>>{
    let p=root.join(path).canonicalize()?;
    if !p.starts_with(root)||!p.is_file(){return Err("bridge preview path outside catalog".into());}
    let mut b=Vec::new();File::open(p)?.take(cap+1).read_to_end(&mut b)?;
    if b.len() as u64>cap{return Err("bridge preview size limit".into());}Ok(b)
}
fn verify_glb(b:&[u8],digest:&str)->Result<()>{
    if b.len()<20||&b[..4]!=b"glTF"||u32::from_le_bytes(b[4..8].try_into()?)!=2||u32::from_le_bytes(b[8..12].try_into()?) as usize!=b.len()||sha(b)!=digest{return Err("bridge preview GLB mismatch".into());}Ok(())
}
impl BridgeVariants{
    pub fn open(root:&Path)->Result<Self>{
        if !root.join(PREFIX).exists(){return Ok(Self::default());}
        let raw=read(root,&format!("{PREFIX}/bridge-variants.json"),256*1024)?;
        if sha(&raw)!=CATALOG_SHA{return Err("bridge variant catalog digest mismatch".into());}
        let m:Value=serde_json::from_slice(&raw)?;
        if m["schema"]!="acnh-studio-bridge-variant-catalog-v1"||m["summary"]!=json!({"bridge_families":8,"bridge_variants":48,"nonbridge_records":8})||m["runtime_selection_verified"]!=false||m["client_integrated"]!=false{return Err("bridge catalog identity".into());}
        let groups=m["groups"].as_array().ok_or("bridge groups")?;
        if groups.len()!=8{return Err("bridge group count".into());}
        let mut out=Self::default();
        for g in groups{
            let id=g["item_id"].as_i64().filter(|x|(5912..=5919).contains(x)).ok_or("bridge item ID")?;
            let family=FAMILIES[(id-5912) as usize];
            if g["family"]!=family||g["default_preview_variant"]!="03"||g["default_is_derived_ui_choice"]!=true{return Err("bridge family identity".into());}
            let variants=g["variants"].as_array().ok_or("bridge variants")?;
            if variants.len()!=6{return Err("bridge variant count".into());}
            for key in VARIANTS{
                let matches:Vec<_>=variants.iter().filter(|v|v["variant_id"]==key).collect();
                if matches.len()!=1{return Err("bridge variant key partition".into());}
                let v=matches[0];let name=format!("{family}{key}");
                let path=format!("models/{id}/{name}.glb");
                let digest=v["glb_sha256"].as_str().ok_or("bridge GLB digest")?;
                if v["name"]!=name||v["source_path"]!=path||v["native_runtime_selection_verified"]!=false||digest.len()!=64||!digest.bytes().all(|b|b.is_ascii_hexdigit()){return Err("bridge variant identity".into());}
            }
            if out.groups.insert(id,g.clone()).is_some(){return Err("duplicate bridge ID".into());}
        }
        Ok(out)
    }
    pub fn info(&self,id:i64)->Result<Option<Value>>{
        if id<0{return Err("negative bridge item ID".into());}
        Ok(self.groups.get(&id).map(|g|json!({"kind":"derived_snow_filtered","native_material_verified":false,"group":g})))
    }
    pub fn bytes(&self,root:&Path,id:i64,key:&str)->Result<Vec<u8>>{
        if !VARIANTS.contains(&key){return Err("unknown bridge variant".into());}
        let g=self.groups.get(&id).ok_or("no derived bridge variants for item")?;
        let v=g["variants"].as_array().ok_or("bridge variants")?.iter().find(|v|v["variant_id"]==key).ok_or("missing bridge variant")?;
        let path=v["source_path"].as_str().ok_or("bridge path")?;
        let digest=v["glb_sha256"].as_str().ok_or("bridge digest")?;
        let b=read(root,&format!("{PREFIX}/{path}"),64*1024*1024)?;
        verify_glb(&b,digest)?;Ok(b)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn optional_missing(){let d=tempfile::tempdir().unwrap();let root=d.path().canonicalize().unwrap();let b=BridgeVariants::open(&root).unwrap();assert!(b.info(5912).unwrap().is_none());assert!(b.info(-1).is_err());assert!(b.bytes(&root,5912,"../03").is_err());assert!(b.bytes(&root,5912,"03").is_err());}
    #[test]fn corrupt_index_rejected(){let d=tempfile::tempdir().unwrap();let root=d.path().canonicalize().unwrap();let p=root.join(PREFIX);std::fs::create_dir_all(&p).unwrap();std::fs::write(p.join("bridge-variants.json"),b"{}").unwrap();assert!(BridgeVariants::open(&root).is_err());}
    #[test]fn rejects_invalid_glb(){assert!(verify_glb(b"not glb","").is_err());}
}
