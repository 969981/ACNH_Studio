//! Optional verified original photo sidecar. Not a native NPC icon.
use acnh_catalog_core::Result;
use serde_json::{Value,json};
use sha2::{Sha256,Digest};
use std::{collections::{HashMap,HashSet},fs::File,io::Read,path::Path};
const PREFIX:&str="derived/studio/3.0.3/npc-photo-media-v1";
const SOURCE:&str="dc8920277a6a7b5435afe66800f7e3dedfd711bb597c23921b189f85ab7017cb";
const UPSTREAM:&str="8070bdffdaf57066e76b022e2f0b18d8220510f5";
const MANIFEST_SHA:&str="08f87d945049dae0a6d81e7a998e4cc681202064ba2df7afb98a5365d0b1825a";
// Actual source audit 46807182013; do not accept arbitrary manifest-provided digests.
const PHOTOS:&[(i64,&str)]=&[
(377,"b6c43b5537bed274980fb69393f01afa330dcfbf6754be5f65b65348abf0fefa"),
(378,"7e650757a460161159b90a610ede603f7b1d1f9751333924cbfe11e5ef4312c7"),
(415,"6af2c1d0846600674377db892c203aa2802d1ddadf9d68e1dca3226b31ea5004"),
(416,"7715036a8e03a7daf68870ba3742fcdb6aecca1a648ee0ace5942b3476da0413"),
(423,"c8479b13e1d56879c3f99cee9c2443e4cefd930bdd41a8795c0d394559b1fc72"),
(14611,"e8ee322ca3b8279697b3610c9a21f627f21a8d15ed97ddbb613b4d14cbfae79c")];
const ROWS:&[(i64,&str,&str,i64)]=&[(8,"NpcSpTkk","tkkA",378),(53,"NpcSpOtgA","otg",416),(60,"NpcSpGstB","gstB",415),(61,"NpcSpTkk","tkkB",423),(66,"NpcSpOtgB","otgB",416),(67,"NpcSpCmlB","cmlB",377),(68,"NpcSpPgeB","pgeB",14611)];
#[derive(Default)]
pub struct NpcPhotos { pub by_npc:HashMap<String,Vec<Value>>,pub digests:HashMap<String,String> }
fn read(root:&Path,path:&Path,limit:u64)->Result<Vec<u8>>{
    let p=path.canonicalize()?;
    if !p.starts_with(root)||!p.is_file(){return Err("NPC photo outside resource root".into());}
    let mut data=Vec::new();File::open(p)?.take(limit+1).read_to_end(&mut data)?;
    if data.len() as u64>limit{return Err("NPC photo size limit".into());}Ok(data)
}
impl NpcPhotos{
    pub fn open(root:&Path)->Result<Self>{
        let dir=root.join(PREFIX);
        if !dir.exists(){return Ok(Self::default());}
        let manifest=read(root,&dir.join("manifest.json"),1024*1024)?;
        if format!("{:x}",Sha256::digest(&manifest))!=MANIFEST_SHA{return Err("NPC photo manifest digest mismatch".into());}
        let m:Value=serde_json::from_slice(&manifest)?;
        if m["schema"]!="acnh-npc-photo-media-v1"||m["source_sha256"]!=SOURCE||m["upstream_commit"]!=UPSTREAM||m["native_icon_verified"]!=false||m["runtime_verified"]!=false{return Err("NPC photo manifest identity".into());}
        let photos=m["photos"].as_array().ok_or("NPC photo array")?;
        let records=m["records"].as_array().ok_or("NPC source rows")?;
        if photos.len()!=6||records.len()!=7{return Err("NPC photo partition".into());}
        let mut out=Self::default();let mut seen=HashSet::new();
        for p in photos{
            let id=p["photo_item_id"].as_i64().ok_or("NPC photo ID")?;
            let digest=PHOTOS.iter().find(|(i,_)|*i==id).map(|(_,d)|*d).ok_or("unknown photo ID")?;
            let rel=format!("photos/{id}.png");let path=format!("{PREFIX}/{rel}");
            if !seen.insert(id)||p["path"]!=rel||p["sha256"]!=digest||p["width"]!=256||p["height"]!=256||p["native_icon_verified"]!=false||p["runtime_verified"]!=false{return Err("NPC photo metadata mismatch".into());}
            let bytes=read(root,&root.join(&path),1024*1024)?;
            if bytes.len()<24||!bytes.starts_with(b"\x89PNG\r\n\x1a\n")||&bytes[12..16]!=b"IHDR"||bytes[16..24]!=[0,0,1,0,0,0,1,0]||format!("{:x}",Sha256::digest(&bytes))!=digest{return Err("NPC photo PNG mismatch".into());}
            out.digests.insert(path,digest.to_owned());
        }
        let mut seen_rows=HashSet::new();
        for r in records{
            let ix=r["source_index"].as_i64().ok_or("NPC source index")?;
            let &(_,res,label,id)=ROWS.iter().find(|(i,_,_,_)|*i==ix).ok_or("unknown NPC source")?;
            let rel=format!("photos/{id}.png");let path=format!("{PREFIX}/{rel}");
            let digest=out.digests.get(&path).ok_or("missing photo media")?;
            if !seen_rows.insert(ix)||r["source_table"]!="SpNpcParam"||r["res_name"]!=res||r["label"]!=label||r["photo_item_id"]!=id||r["path"]!=rel||r["sha256"]!=digest.as_str()||r["evidence"]!="native_bromide_item_static_photo"||r["native_icon_verified"]!=false||r["runtime_verified"]!=false{return Err("NPC source identity mismatch".into());}
            out.by_npc.entry(res.to_owned()).or_default().push(json!({"source_table":"SpNpcParam","source_index":ix,"res_name":res,"label":label,"photo_item_id":id,"path":path,"sha256":digest,"evidence":"native_bromide_item_static_photo","native_icon_verified":false,"runtime_verified":false}));
        }
        for rows in out.by_npc.values_mut(){rows.sort_by_key(|r|r["source_index"].as_i64());}
        if out.by_npc.len()!=6{return Err("NPC photo identity partition".into());}
        Ok(out)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn absent_sidecar_is_optional(){
        let root=tempfile::tempdir().unwrap();let index=NpcPhotos::open(&root.path().canonicalize().unwrap()).unwrap();assert!(index.by_npc.is_empty());
    }
    #[test]fn malformed_present_sidecar_rejected(){
        let root=tempfile::tempdir().unwrap();let dir=root.path().join(PREFIX);std::fs::create_dir_all(&dir).unwrap();std::fs::write(dir.join("manifest.json"),b"{}").unwrap();assert!(NpcPhotos::open(&root.path().canonicalize().unwrap()).is_err());
    }
}
