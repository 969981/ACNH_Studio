//! Independently verified optional model media, with thumbnail and model coverage separated.
use acnh_catalog_core::Result;
use serde_json::{Value,json};
use sha2::{Sha256,Digest};
use std::{collections::HashMap,fs::File,io::Read,path::Path};

const PREFIX:&str="derived/studio/3.0.3/model-media-v1";
const SOURCE:&str="dc8920277a6a7b5435afe66800f7e3dedfd711bb597c23921b189f85ab7017cb";
const UPSTREAM:&str="8070bdffdaf57066e76b022e2f0b18d8220510f5";
const MANIFEST_SHA:&str="39f6548196093822ee5878e1110cd8891ce275a61d273ead5a8165092870f90f";
#[derive(Default)]
pub struct ModelMedia{
    pub models:HashMap<i64,Value>,
    pub previews:HashMap<i64,Value>,
    pub digests:HashMap<String,String>,
}
fn read(root:&Path,path:&str,cap:u64)->Result<Vec<u8>>{
    let p=root.join(path).canonicalize()?;
    if !p.starts_with(root)||!p.is_file(){return Err("model media outside catalog root".into());}
    let mut bytes=Vec::new();File::open(p)?.take(cap+1).read_to_end(&mut bytes)?;
    if bytes.len() as u64>cap{return Err("model media size limit".into());}Ok(bytes)
}
fn sha(data:&[u8])->String{format!("{:x}",Sha256::digest(data))}
impl ModelMedia{
    pub fn open(root:&Path)->Result<Self>{
        if !root.join(PREFIX).exists(){return Ok(Self::default());}
        let raw=read(root,&format!("{PREFIX}/manifest.json"),2*1024*1024)?;
        if sha(&raw)!=MANIFEST_SHA{return Err("model media manifest digest mismatch".into());}
        let m:Value=serde_json::from_slice(&raw)?;
        if m["schema"]!="acnh-studio-model-media-v1"||m["source_sha256"]!=SOURCE||m["upstream_commit"]!=UPSTREAM||
            m["count"]!=119||m["new_thumbnail_candidates"]!=113||m["furniture_samples"]!=6||
            m["native_icon_verified"]!=false||m["native_material_binding_verified"]!=false||m["runtime_verified"]!=false{return Err("model media manifest identity".into());}
        let records=m["records"].as_array().ok_or("model media records")?;
        if records.len()!=119{return Err("model media record count".into());}
        let mut out=Self::default();let mut gaps=0;
        for r in records{
            let id=r["item_id"].as_i64().filter(|v|*v>=0).ok_or("model item ID")?;
            let scope=r["scope"].as_str().ok_or("model scope")?;
            if !matches!(scope,"remaining_gap"|"furniture_pilot")||r["kind"]!="derived_blender_model_preview"||
                r["native_icon_verified"]!=false||r["native_material_binding_verified"]!=false||r["runtime_verified"]!=false{return Err("model evidence scope".into());}
            let preview=format!("{PREFIX}/previews/{id}.png");let model=format!("{PREFIX}/models/{id}.glb");
            let ps=r["sha256"].as_str().ok_or("preview digest")?;let ms=r["source_glb_sha256"].as_str().ok_or("model digest")?;
            if r["path"]!=preview||r["model_path"]!=model{return Err("model media path identity".into());}
            let pb=read(root,&preview,1024*1024)?;
            if pb.len()<24||!pb.starts_with(b"\x89PNG\r\n\x1a\n")||&pb[12..16]!=b"IHDR"||pb[16..24]!=[0,0,1,0,0,0,1,0]||sha(&pb)!=ps{return Err("model preview PNG mismatch".into());}
            let mb=read(root,&model,64*1024*1024)?;
            if mb.len()<20||&mb[..4]!=b"glTF"||u32::from_le_bytes(mb[4..8].try_into()?)!=2||u32::from_le_bytes(mb[8..12].try_into()?) as usize!=mb.len()||sha(&mb)!=ms{return Err("model GLB mismatch".into());}
            if out.models.insert(id,json!({"item_id":id,"path":model,"sha256":ms,"geometry_kind":"verified_textured_archive","scope":scope,"runtime_verified":0,"native_icon_verified":0})).is_some(){return Err("duplicate model ID".into());}
            out.previews.insert(id,json!({"item_id":id,"path":preview,"sha256":ps,"kind":"derived_blender_model_preview","evidence":"derived_blender_model_preview","scope":scope,"source_glb_sha256":ms,"runtime_verified":0,"native_icon_verified":0,"wall_state_verified":0}));
            out.digests.insert(preview,ps.to_owned());
            if scope=="remaining_gap"{gaps+=1;}
        }
        if gaps!=113||out.models.len()!=119||out.previews.len()!=119||out.digests.len()!=119{return Err("model media partition".into());}
        Ok(out)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn optional_missing(){let d=tempfile::tempdir().unwrap();assert!(ModelMedia::open(&d.path().canonicalize().unwrap()).unwrap().models.is_empty());}
    #[test]fn corrupt_manifest_rejected(){let d=tempfile::tempdir().unwrap();let p=d.path().join(PREFIX);std::fs::create_dir_all(&p).unwrap();std::fs::write(p.join("manifest.json"),b"{}").unwrap();assert!(ModelMedia::open(&d.path().canonicalize().unwrap()).is_err());}
}
