use acnh_catalog_core::{Catalog,HybridSearch,Query,Result};
use crate::npc_photos::NpcPhotos;
use crate::model_media::ModelMedia;
use crate::bridge_variants::BridgeVariants;
use base64::{engine::general_purpose::STANDARD,Engine};
use serde_json::Value;
use sha2::{Sha256,Digest};
use std::{collections::HashMap,fs::{self,File},io::{Read,BufReader},path::{Path,PathBuf,Component},sync::{Mutex,atomic::{AtomicU8,Ordering}}};

const RELEASE:&str="derived/studio/3.0.3/final-release";
const DATABASE_SHA:&str="dc8920277a6a7b5435afe66800f7e3dedfd711bb597c23921b189f85ab7017cb";
const COMPRESSED_SHA:&str="49bf1da77d46581ac71aaab37d334d92b28aadd51455a758035a53ed8c5a1e36";
const MAX_IMAGE_BYTES:u64=8*1024*1024;
const OUTFIT_PREVIEWS:&str="derived/studio/3.0.3/npc-outfit-previews-v1";
const OUTFIT_MEDIA_V2:&str="derived/studio/3.0.3/npc-outfit-media-v2";
const OUTFIT_V2_SHA:&str="978c78fc296a24cf6e19776829396a8d8f666ccfaa3e1d2d2f425c929a4053e8";
const OUTFIT_MANIFEST_SHA:&str="38e755566e6518cac0dc4c0493925f2fc4f67bb030d5fb8cb9f9fed4b7a81a9d";

pub struct Session {bridge_variants:BridgeVariants,model_media:ModelMedia,npc_photos:NpcPhotos,root:PathBuf,catalog:Catalog,item_thumbs:HashMap<i64,Value>,npc_thumbs:HashMap<String,Value>,clothing_pairs:HashMap<i64,Vec<Value>>,static_previews:HashMap<i64,Vec<Value>>,outfit_digests:HashMap<String,String>,outfit_models:HashMap<i64,Value>,search:Mutex<Option<HybridSearch>>,search_status:AtomicU8,search_report:Mutex<Value>}
fn sha_file(path:&Path)->Result<String>{
    let mut r=BufReader::new(File::open(path)?);
    let mut h=Sha256::new();let mut buf=[0u8;65536];
    loop {let n=r.read(&mut buf)?;if n==0{break;}h.update(&buf[..n]);}
    Ok(format!("{:x}",h.finalize()))
}
fn within(root:&Path,path:&Path)->Result<PathBuf>{
    let p=path.canonicalize()?;
    if !p.starts_with(root) || !p.is_file(){return Err("resource path is outside catalog root or is not a file".into());}
    Ok(p)
}
fn safe_image_path(path:&str)->bool{
    path.len()<=2048 && !path.contains('\\') && path.ends_with(".png") &&
    (path.starts_with("assets/images/") || path.starts_with("derived/studio/3.0.3/")) &&
    !path.split('/').any(|p|p.is_empty()||p=="."||p=="..") &&
    Path::new(path).components().all(|p|matches!(p,Component::Normal(_)))
}
impl Session {
    fn new(root:PathBuf,catalog:Catalog)->Result<Self>{
        let (items,npcs)=catalog.browser_thumbnails()?;
        let mut item_thumbs=HashMap::new();
        let mut npc_thumbs=HashMap::new();
        for row in items{
            let id=row["item_id"].as_i64().ok_or("invalid thumbnail item ID")?;
            if item_thumbs.insert(id,row).is_some(){return Err("duplicate item thumbnail".into());}
        }
        let mut clothing_pairs:HashMap<i64,Vec<Value>>=HashMap::new();
        for row in catalog.clothing_texture_pairs(None)?{
            let id=row["item_id"].as_i64().ok_or("invalid clothing item ID")?;
            if row["runtime_verified"]!=0{return Err("clothing runtime promotion".into());}
            if row["family"]=="FtrIcon"{
                let thumb=serde_json::json!({"item_id":id,"path":row["path"],"sha256":row["sha256"],
                    "evidence":"clothing_ftr_static_family","family":"FtrIcon","runtime_verified":0});
                if item_thumbs.insert(id,thumb).is_some(){return Err("clothing thumbnail overlaps baseline".into());}
            }
            clothing_pairs.entry(id).or_default().push(row);
        }
        if clothing_pairs.len()!=606||clothing_pairs.values().any(|v|v.len()!=2){return Err("clothing pair scope".into());}
        // Preserve the existing index. Prefer body 0 photo evidence to a name-only candidate.
        let mut static_previews:HashMap<i64,Vec<Value>>=HashMap::new();
        for row in catalog.static_preview_evidence(None)?{
            let id=row["item_id"].as_i64().ok_or("invalid static preview item ID")?;
            if row["runtime_verified"]!=0||row["wall_state_verified"]!=0{return Err("static preview promotion".into());}
            static_previews.entry(id).or_default().push(row);
        }
        for (id,rows) in &static_previews{
            let selected=rows.iter().find(|r|r["kind"]=="photo_static_preview"&&r["body_index"]==0)
                .or_else(||rows.iter().find(|r|r["kind"]=="unique_name_candidate"));
            if let Some(row)=selected{
                let evidence=if row["kind"]=="photo_static_preview"{"photo_body0_static_preview"}else{"unique_name_static_candidate"};
                let thumb=serde_json::json!({"item_id":id,"path":row["path"],"sha256":row["sha256"],
                    "evidence":evidence,"body_index":row["body_index"],"runtime_verified":0,"wall_state_verified":0});
                item_thumbs.entry(*id).or_insert(thumb);
            }
        }
        let remake=catalog.remake_zero_previews(None)?;
        if remake.len()!=43{return Err("remake zero scope".into());}
        for row in remake{
            let id=row["item_id"].as_i64().ok_or("invalid remake item ID")?;
            if row["runtime_verified"]!=0||row["wall_state_verified"]!=0{return Err("remake promotion".into());}
            let thumb=serde_json::json!({"item_id":id,"path":row["path"],"sha256":row["sha256"],
                "evidence":"remake_zero_static_preview","body_index":0,"fabric_index":0,"runtime_verified":0,"wall_state_verified":0});
            if item_thumbs.insert(id,thumb).is_some()||static_previews.insert(id,vec![row]).is_some(){return Err("remake overlaps prior evidence".into());}
        }
        // Optional, independently pinned derived preview pack; no base database edits.
        let mut outfit_digests=HashMap::new();
        let mut outfit_models=HashMap::new();
        let v2=root.join(OUTFIT_MEDIA_V2).exists();
        let (prefix,manifest_sha,schema,count)=if v2{(OUTFIT_MEDIA_V2,OUTFIT_V2_SHA,"acnh-npc-outfit-media-bundle-v2",165)}else{(OUTFIT_PREVIEWS,OUTFIT_MANIFEST_SHA,"acnh-npc-outfit-preview-sidecar-v1",128)};
        let outfit_dir=root.join(prefix);
        if outfit_dir.exists(){
            let manifest=within(&root,&outfit_dir.join("manifest.json"))?;
            if sha_file(&manifest)?!=manifest_sha{return Err("outfit preview manifest digest mismatch".into());}
            let m:Value=serde_json::from_reader(File::open(manifest)?)?;
            if m["schema"]!=schema||m["source_sha256"]!=DATABASE_SHA||m["count"]!=count{
                return Err("unsupported outfit preview pack".into());
            }
            let records=m["records"].as_array().ok_or("outfit preview records")?;
            if records.len()!=count{return Err("outfit preview scope".into());}
            for row in records{
                let id=row["item_id"].as_i64().ok_or("outfit item ID")?;
                let path=row["path"].as_str().ok_or("outfit path")?;
                let digest=row["sha256"].as_str().ok_or("outfit digest")?;
                let expected_path=if v2{format!("{prefix}/previews/{id}.png")}else{format!("{prefix}/{id}.png")};
                if id<0||path!=expected_path||!safe_image_path(path)||
                    row["kind"]!="derived_blender_npc_outfit_preview"||row["native_icon_verified"]!=false||row["runtime_verified"]!=false{
                    return Err("invalid outfit preview evidence".into());
                }
                let local=within(&root,&root.join(path))?;
                if fs::metadata(&local)?.len()>MAX_IMAGE_BYTES||sha_file(&local)?!=digest{return Err("invalid outfit preview PNG bytes".into());}
                if v2{
                    let model=row["model_path"].as_str().ok_or("outfit GLB path")?;
                    if model!=format!("{prefix}/models/{id}.glb"){return Err("invalid outfit model path".into());}
                    let local_model=within(&root,&root.join(model))?;
                    if fs::metadata(&local_model)?.len()>64*1024*1024||sha_file(&local_model)?!=row["source_glb_sha256"].as_str().ok_or("model digest")?{return Err("outfit GLB digest mismatch".into());}
                    let kind=row["geometry_kind"].as_str().ok_or("model geometry kind")?;
                    if !matches!(kind,"native_form_composite"|"independent_archive"){return Err("unsupported model kind".into());}
                    if outfit_models.insert(id,serde_json::json!({"item_id":id,"path":model,"sha256":row["source_glb_sha256"],"geometry_kind":kind,"runtime_verified":0,"native_icon_verified":0})).is_some(){return Err("duplicate outfit model".into());}
                }
                if outfit_digests.insert(path.to_owned(),digest.to_owned()).is_some(){return Err("duplicate outfit preview path".into());}
                let thumb=serde_json::json!({"item_id":id,"path":path,"sha256":digest,"evidence":"derived_blender_npc_outfit_preview","runtime_verified":0,"native_icon_verified":0,"source_glb_sha256":row["source_glb_sha256"]});
                let detail=serde_json::json!({"item_id":id,"path":path,"sha256":digest,"kind":"derived_blender_npc_outfit_preview","runtime_verified":0,"native_icon_verified":0,"wall_state_verified":0,"source_glb_sha256":row["source_glb_sha256"]});
                if item_thumbs.insert(id,thumb).is_some()||static_previews.insert(id,vec![detail]).is_some(){return Err("outfit preview overlaps prior evidence".into());}
            }
        }
        for row in npcs{
            let id=row["res_name"].as_str().ok_or("invalid thumbnail NPC ID")?.to_owned();
            if npc_thumbs.insert(id,row).is_some(){return Err("duplicate NPC thumbnail".into());}
        }
        let bridge_variants=BridgeVariants::open(&root)?;
        let model_media=ModelMedia::open(&root)?;
        if !model_media.models.is_empty(){
            for (&id,preview) in &model_media.previews{
                if outfit_models.contains_key(&id){return Err("model media overlaps outfit model".into());}
                if preview["scope"]=="remaining_gap"{
                    if item_thumbs.insert(id,preview.clone()).is_some(){return Err("new model preview overlaps existing thumbnail".into());}
                }else if !item_thumbs.contains_key(&id){return Err("furniture sample lacks existing thumbnail".into());}
                static_previews.entry(id).or_default().push(preview.clone());
            }
        }
        let npc_photos=NpcPhotos::open(&root)?;
        Ok(Self{bridge_variants,model_media,npc_photos,root,catalog,item_thumbs,npc_thumbs,clothing_pairs,static_previews,outfit_digests,outfit_models,search:Mutex::new(None),search_status:AtomicU8::new(0),search_report:Mutex::new(Value::Null)})
    }
    /// Run from a blocking worker. Do not hold the search mutex while building.
    pub fn initialize_search(&self,cache:&Path){
        if self.search_status.compare_exchange(0,1,Ordering::AcqRel,Ordering::Acquire).is_err(){return;}
        match HybridSearch::open_cached(&self.catalog,cache){
            Ok(search)=>{
                let report=search.report.clone();
                if let (Ok(mut slot),Ok(mut info))=(self.search.lock(),self.search_report.lock()){
                    *slot=Some(search);*info=report;
                    self.search_status.store(2,Ordering::Release);
                    return;
                }
            },
            Err(e)=>{
                if let Ok(mut info)=self.search_report.lock(){*info=serde_json::json!({"error":e.to_string()});}
            }
        }
        self.search_status.store(3,Ordering::Release);
    }
    pub fn search_state(&self)->Value{
        let state=match self.search_status.load(Ordering::Acquire){0=>"pending",1=>"building",2=>"ready",_=>"fallback"};
        let report=self.search_report.lock().map(|v|v.clone()).unwrap_or(Value::Null);
        serde_json::json!({"state":state,"report":report})
    }
    fn query_plan(&self,route:&str,q:&Query)->Result<(Value,&'static str)>{
        if route=="/v1/items"&&!q.q.trim().is_empty()&&self.search_status.load(Ordering::Acquire)==2{
            if let Ok(slot)=self.search.try_lock(){
                if let Some(index)=slot.as_ref(){
                    match index.query(route,q){
                        Ok(result)=>return Ok(result),
                        Err(_)=>return Ok((self.catalog.query(route,q)?,"like_index_error"))
                    }
                }
            }
        }
        Ok((self.catalog.query(route,q)?,"reference"))
    }
    pub fn thumbnail_coverage(&self)->Result<Value>{
        let count=self.catalog.query("/v1/catalog",&Query::default())?;
        let items=count["counts"]["item_metadata"].as_u64().ok_or("item total")?;
        let npcs=count["counts"]["npc_npc_identity"].as_u64().ok_or("NPC total")?;
        let mut native=0u64;let mut derived=0u64;let mut candidate=0u64;let mut clothing=0u64;let mut photo=0u64;let mut unique=0u64;let mut remake=0u64;let mut outfit=0u64;let mut model=0u64;
        for v in self.item_thumbs.values(){
            match v["evidence"].as_str(){
                Some("native_layout")=>native+=1,
                Some("derived_blender_preview")=>derived+=1,
                Some("exact_stem_candidate_not_native_binding")=>candidate+=1,
                Some("clothing_ftr_static_family")=>clothing+=1,
                Some("photo_body0_static_preview")=>photo+=1,
                Some("unique_name_static_candidate")=>unique+=1,
                Some("remake_zero_static_preview")=>remake+=1,
                Some("derived_blender_npc_outfit_preview")=>outfit+=1,
                Some("derived_blender_model_preview")=>model+=1,
                _=>return Err("unexpected thumbnail evidence".into())
            }
        }
        let mapped=native+derived+candidate+clothing+photo+unique+remake+outfit+model;
        let npc_mapped=self.npc_thumbs.len() as u64;
        if mapped>items||npc_mapped>npcs||self.npc_thumbs.values().any(|v|v["evidence"]!="npc_exact"){return Err("invalid thumbnail coverage".into());}
        Ok(serde_json::json!({"items":{"total":items,"mapped":mapped,"missing":items-mapped,
            "native_layout":native,"derived_blender_preview":derived,"exact_stem_candidate_not_native_binding":candidate,"clothing_ftr_static_family":clothing,"photo_body0_static_preview":photo,"unique_name_static_candidate":unique,"remake_zero_static_preview":remake,"derived_blender_npc_outfit_preview":outfit,"derived_blender_model_preview":model},
            "models":{"outfit":self.outfit_models.len(),"general":self.model_media.models.len(),"total":self.outfit_models.len()+self.model_media.models.len()},
            "npcs":{"total":npcs,"mapped":npc_mapped,"missing":npcs-npc_mapped,"npc_exact":npc_mapped,"original_photo_res_names":self.npc_photos.by_npc.len(),"original_photo_source_rows":self.npc_photos.by_npc.values().map(|v|v.len()).sum::<usize>()},
            "scope":"catalog association coverage only; not all local file bytes verified"}))
    }
    pub fn browser_page(&self,route:&str,q:&Query)->Result<Value>{
        if !matches!(route,"/v1/items"|"/v1/npcs"|"/v1/recipes"){return Err("invalid browser list route".into());}
        let mut result=self.query_plan(route,q)?.0;
        let list=result["items"].as_array_mut().ok_or("invalid list response")?;
        for item in list{
            let thumb=match route{
                "/v1/items"=>item["item_id"].as_i64().and_then(|id|self.item_thumbs.get(&id)),
                "/v1/npcs"=>item["res_name"].as_str().and_then(|id|self.npc_thumbs.get(id)),
                _=>None
            };
            item["thumbnail"]=thumb.cloned().unwrap_or(Value::Null);
        }
        Ok(result)
    }
    pub fn open(root:&Path,cache:&Path)->Result<Self>{
        let root=root.canonicalize()?;
        let release=root.join(RELEASE);
        let manifest=within(&root,&release.join("static-release-manifest.json"))?;
        let input=within(&root,&release.join("unified-v1.3.sqlite3.zst"))?;
        let m:Value=serde_json::from_reader(File::open(&manifest)?)?;
        if m["sqlite_sha256"]!=DATABASE_SHA || m["compressed_sqlite_sha256"]!=COMPRESSED_SHA ||
           m["static_catalog_scope_gate"]!=true || sha_file(&input)?!=COMPRESSED_SHA{
            return Err("unsupported or corrupted static release V1.3".into());
        }
        fs::create_dir_all(cache)?;
        let target=cache.join(format!("{DATABASE_SHA}.sqlite3"));
        if target.is_file() {
            if let Ok(catalog)=Catalog::open(&target,&manifest){return Self::new(root,catalog);}
        }
        let mut temp=tempfile::NamedTempFile::new_in(cache)?;
        zstd::stream::copy_decode(File::open(input)?,temp.as_file_mut())?;
        temp.as_file().sync_all()?;
        if sha_file(temp.path())?!=DATABASE_SHA{return Err("decompressed database SHA256 mismatch".into());}
        temp.persist(&target)?;
        let catalog=Catalog::open(&target,&manifest)?;
        Self::new(root,catalog)
    }
    pub fn query(&self,route:&str,q:&Query)->Result<Value>{
        let mut result=self.query_plan(route,q)?.0;
        if let Some(res)=route.strip_prefix("/v1/npcs/"){
            result["original_photos"]=serde_json::json!(self.npc_photos.by_npc.get(res).cloned().unwrap_or_default());
        }
        Ok(result)
    }
    pub fn outfit_model_info(&self,item_id:i64)->Result<Option<Value>>{
        if item_id<0{return Err("invalid item ID".into());}
        Ok(self.outfit_models.get(&item_id).cloned())
    }
    pub fn bridge_variant_info(&self,item_id:i64)->Result<Option<Value>>{self.bridge_variants.info(item_id)}
    pub fn bridge_variant_bytes(&self,item_id:i64,variant_id:&str)->Result<Vec<u8>>{self.bridge_variants.bytes(&self.root,item_id,variant_id)}
    pub fn model_info(&self,item_id:i64)->Result<Option<Value>>{
        if item_id<0{return Err("invalid item ID".into());}
        Ok(self.outfit_models.get(&item_id).or_else(||self.model_media.models.get(&item_id)).cloned())
    }
    pub fn model_bytes(&self,item_id:i64)->Result<Vec<u8>>{
        let row=self.outfit_models.get(&item_id).or_else(||self.model_media.models.get(&item_id)).ok_or("no verified model for item")?;
        self.read_model(row)
    }
    pub fn outfit_model_bytes(&self,item_id:i64)->Result<Vec<u8>>{
        let row=self.outfit_models.get(&item_id).ok_or("no verified outfit model for item")?;
        self.read_model(row)
    }
    fn read_model(&self,row:&Value)->Result<Vec<u8>>{
        let path=row["path"].as_str().ok_or("model path")?;
        let local=within(&self.root,&self.root.join(path))?;
        let mut data=Vec::new();File::open(local)?.take(64*1024*1024+1).read_to_end(&mut data)?;
        if data.len()<20||data.len()>64*1024*1024||&data[..4]!=b"glTF"||
            u32::from_le_bytes(data[4..8].try_into()?)!=2||
            u32::from_le_bytes(data[8..12].try_into()?) as usize!=data.len()||
            format!("{:x}",Sha256::digest(&data))!=row["sha256"].as_str().ok_or("model digest")?{
            return Err("invalid or modified verified GLB".into());
        }
        Ok(data)
    }
    pub fn static_preview(&self,item_id:i64)->Result<Vec<Value>>{
        if item_id<0{return Err("invalid item ID".into());}
        Ok(self.static_previews.get(&item_id).cloned().unwrap_or_default())
    }
    pub fn clothing_textures(&self,item_id:i64)->Result<Vec<Value>>{
        if item_id<0{return Err("invalid item ID".into());}
        Ok(self.clothing_pairs.get(&item_id).cloned().unwrap_or_default())
    }
    fn verified_image_digest(&self,path:&str)->Result<String>{
        if let Some(d)=self.outfit_digests.get(path).or_else(||self.npc_photos.digests.get(path)).or_else(||self.model_media.digests.get(path)){Ok(d.clone())}else{self.catalog.verified_image_digest(path)}
    }
    pub fn image(&self,path:&str)->Result<String>{
        if !safe_image_path(path){return Err("invalid image path".into());}
        let digest=self.verified_image_digest(path)?;
        let local=within(&self.root,&self.root.join(path))?;
        let mut data=Vec::new();File::open(local)?.take(MAX_IMAGE_BYTES+1).read_to_end(&mut data)?;
        if data.len() as u64>MAX_IMAGE_BYTES || !data.starts_with(b"\x89PNG\r\n\x1a\n") ||
           format!("{:x}",Sha256::digest(&data))!=digest{return Err("invalid or modified catalog PNG".into());}
        Ok(format!("data:image/png;base64,{}",STANDARD.encode(data)))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn path_policy(){
        assert!(safe_image_path("assets/images/items/test.png"));
        assert!(!safe_image_path("assets/images/../../README.md"));
        assert!(!safe_image_path("assets/images/../test.png"));
        assert!(!safe_image_path("C:/Windows/test.png"));
        assert!(!safe_image_path("assets/images/a\\b.png"));
    }
    #[test] fn real_snapshot_and_preview(){
        let root=PathBuf::from(std::env::var("ACNH_RESOURCE_ROOT").expect("set ACNH_RESOURCE_ROOT to the audited checkout"));
        let cache=tempfile::tempdir().unwrap();
        let s=Session::open(&root,cache.path()).unwrap();
        let summary=s.query("/v1/catalog",&Query::default()).unwrap();
        assert_eq!(summary["counts"]["item_metadata"],11178);
        let item=s.query("/v1/items/14735",&Query::default()).unwrap();
        let variants=item["variants"].as_array().unwrap();
        assert_eq!(variants.len(),2);
        for v in variants{
            assert_eq!(v["kind"],"derived_blender_preview");
            assert_eq!(v["native_icon_verified"],0);
            let image=s.image(v["path"].as_str().unwrap()).unwrap();
            assert!(image.starts_with("data:image/png;base64,"));
        }
        let evidence=s.catalog.static_preview_evidence(None).unwrap();
        assert_eq!(evidence.len(),4329);
        let photo=evidence.iter().find(|v|v["kind"]=="photo_static_preview").unwrap();
        let id=photo["item_id"].as_i64().unwrap();
        let selected=s.static_preview(id).unwrap();
        assert_eq!(selected.iter().filter(|v|v["kind"]=="photo_static_preview").count(),8);
        assert!(selected.iter().all(|v|v["runtime_verified"]==0&&v["wall_state_verified"]==0));
        assert!(s.static_preview(-1).is_err());
        let page=s.browser_page("/v1/items",&Query{q:"14735".into(),limit:50,..Default::default()}).unwrap();
        let row=page["items"].as_array().unwrap().iter().find(|v|v["item_id"]==14735).unwrap();
        assert_eq!(row["thumbnail"]["evidence"],"derived_blender_preview");
        assert!(s.image(row["thumbnail"]["path"].as_str().unwrap()).is_ok());
        assert!(s.item_thumbs.len()>1700 && s.item_thumbs.len()<=11178);
        assert!(s.npc_thumbs.len()>0 && s.npc_thumbs.len()<=489);
        // Every selected path must have a matching verified source digest.
        for thumb in s.item_thumbs.values().chain(s.npc_thumbs.values()){
            assert!(safe_image_path(thumb["path"].as_str().unwrap()));
        }
        for thumb in s.item_thumbs.values().take(10).chain(s.npc_thumbs.values().take(10)){
            assert_eq!(s.verified_image_digest(thumb["path"].as_str().unwrap()).unwrap(),thumb["sha256"].as_str().unwrap());
        }
        assert!(s.browser_page("/v1/catalog",&Query::default()).is_err());
        let coverage=s.thumbnail_coverage().unwrap();
        let model_gaps=if s.model_media.models.is_empty(){0}else{113};
        if std::env::var("ACNH_REQUIRE_GENERAL_MODELS").as_deref()==Ok("1"){assert_eq!(s.model_media.models.len(),119);assert_eq!(coverage["models"]["total"],284);}
        for path in s.model_media.digests.keys(){assert!(s.image(path).is_ok());}
        assert_eq!(coverage["items"]["derived_blender_model_preview"],model_gaps);
        for (&id,row) in &s.model_media.models{assert_eq!(s.model_info(id).unwrap().as_ref(),Some(row));assert!(s.model_bytes(id).is_ok());assert!(s.outfit_model_info(id).unwrap().is_none());}
        assert!(s.model_info(-1).is_err());assert!(s.model_bytes(-1).is_err());
        assert_eq!(coverage["items"]["mapped"],s.item_thumbs.len() as u64);
        assert_eq!(coverage["npcs"]["mapped"],s.npc_thumbs.len() as u64);
        let (baseline,_)=s.catalog.browser_thumbnails().unwrap();
        let prior:std::collections::HashSet<i64>=baseline.iter().map(|v|v["item_id"].as_i64().unwrap()).chain(s.clothing_pairs.keys().copied()).collect();
        assert_eq!(prior.len(),9772);
        let photos:std::collections::HashSet<i64>=evidence.iter().filter(|v|v["kind"]=="photo_static_preview"&&v["body_index"]==0).map(|v|v["item_id"].as_i64().unwrap()).collect();
        let uniques:std::collections::HashSet<i64>=evidence.iter().filter(|v|v["kind"]=="unique_name_candidate").map(|v|v["item_id"].as_i64().unwrap()).collect();
        assert_eq!(photos.len(),479);
        assert_eq!(uniques.len(),497);
        let new_photos=photos.difference(&prior).count();
        let new_unique=uniques.iter().filter(|id|!prior.contains(id)&&!photos.contains(id)).count();
        assert_eq!(coverage["items"]["photo_body0_static_preview"],new_photos);
        assert_eq!(coverage["items"]["unique_name_static_candidate"],new_unique);
        let outfits=s.outfit_digests.len();
        assert!(outfits==0||outfits==128||outfits==165);
        if std::env::var("ACNH_REQUIRE_OUTFIT_PREVIEWS").as_deref()==Ok("1"){assert_eq!(outfits,165);}
        assert_eq!(coverage["items"]["derived_blender_npc_outfit_preview"],outfits);
        assert_eq!(coverage["items"]["mapped"],9772+new_photos+new_unique+43+outfits+model_gaps);
        assert_eq!(coverage["items"]["missing"],1406-new_photos-new_unique-43-outfits-model_gaps);
        assert_eq!(coverage["items"]["remake_zero_static_preview"],43);
        assert_eq!(coverage["items"]["mapped"],10791+outfits+model_gaps);
        assert_eq!(coverage["items"]["missing"],387-outfits-model_gaps);
        assert_eq!(s.static_previews.values().map(Vec::len).sum::<usize>(),4372+outfits+s.model_media.previews.len());
        for (id,rows) in &s.static_previews{
            if prior.contains(id){continue;}
            // Furniture pilot previews must never displace an existing thumbnail.
            if s.model_media.previews.get(id).is_some_and(|v|v["scope"]=="furniture_pilot"){assert_ne!(s.item_thumbs[id]["evidence"],"derived_blender_model_preview");continue;}
            let expected=rows.iter().find(|r|r["kind"]=="photo_static_preview"&&r["body_index"]==0)
                .or_else(||rows.iter().find(|r|r["kind"]=="unique_name_candidate"))
                .or_else(||rows.iter().find(|r|r["kind"]=="remake_zero_static_preview"))
                .or_else(||rows.iter().find(|r|r["kind"]=="derived_blender_npc_outfit_preview"))
                .or_else(||rows.iter().find(|r|r["kind"]=="derived_blender_model_preview")).unwrap();
            let thumb=&s.item_thumbs[id];
            assert_eq!(thumb["path"],expected["path"]);
            assert_eq!(thumb["sha256"],expected["sha256"]);
            assert_eq!(thumb["runtime_verified"],0);
            assert_eq!(s.verified_image_digest(thumb["path"].as_str().unwrap()).unwrap(),thumb["sha256"].as_str().unwrap());
        }
        for row in baseline{
            let id=row["item_id"].as_i64().unwrap();
            assert_eq!(s.item_thumbs[&id],row);
        }
        println!("STATIC_GRID_COVERAGE photos={} unique={} photo_unique_overlap={} total={}",new_photos,new_unique,photos.intersection(&uniques).count(),9772+new_photos+new_unique);
        assert_eq!(coverage["items"]["clothing_ftr_static_family"],606);
        assert_eq!(coverage["items"]["native_layout"],1261);
        assert_eq!(coverage["items"]["derived_blender_preview"],1);
        assert_eq!(coverage["items"]["exact_stem_candidate_not_native_binding"],7904);
        assert_eq!(s.clothing_pairs.len(),606);
        for (id,pair) in &s.clothing_pairs{
            let ftr=pair.iter().find(|v|v["family"]=="FtrIcon").unwrap();
            let thumb=&s.item_thumbs[id];
            assert_eq!(thumb["path"],ftr["path"]);
            assert_eq!(thumb["sha256"],ftr["sha256"]);
            assert_eq!(thumb["runtime_verified"],0);
            assert_eq!(s.verified_image_digest(thumb["path"].as_str().unwrap()).unwrap(),thumb["sha256"].as_str().unwrap());
        }
        let q=Query{q:"148".into(),limit:50,..Default::default()};
        let row=s.browser_page("/v1/items",&q).unwrap()["items"].as_array().unwrap().iter().find(|v|v["item_id"]==148).unwrap().clone();
        assert_eq!(row["thumbnail"]["evidence"],"clothing_ftr_static_family");
        assert_eq!(s.clothing_textures(148).unwrap(),s.catalog.clothing_texture_pairs(Some(148)).unwrap());
        for row in s.catalog.remake_zero_previews(None).unwrap(){
            let id=row["item_id"].as_i64().unwrap();
            assert_eq!(s.static_preview(id).unwrap().iter().filter(|r|r["kind"]=="remake_zero_static_preview").cloned().collect::<Vec<_>>(),vec![row.clone()]);
            assert_eq!(s.item_thumbs[&id]["evidence"],"remake_zero_static_preview");
            assert_eq!(s.item_thumbs[&id]["sha256"],row["sha256"]);
        }
        for path in s.outfit_digests.keys(){assert!(s.image(path).is_ok());}
        if outfits==165{
            assert_eq!(s.outfit_models.len(),165);
            assert_eq!(s.outfit_models.values().filter(|r|r["geometry_kind"]=="native_form_composite").count(),37);
            for id in s.outfit_models.keys(){assert!(s.outfit_model_bytes(*id).is_ok());}
        }else{assert!(s.outfit_models.is_empty());}
        assert!(s.outfit_model_info(-1).is_err());
        assert!(s.outfit_model_bytes(-1).is_err());
        assert!(s.outfit_model_info(14735).unwrap().is_none());
        println!("STUDIO_THUMBNAIL_COVERAGE {}",coverage);
        assert!(s.image("assets/images/../../README.md").is_err());
        assert!(s.image("assets/images/unverified-nonexistent.png").is_err());
        // Verify identical decorated results before and after search activation.
        let q=Query{q:"家具".into(),limit:50,..Default::default()};
        let before=s.browser_page("/v1/items",&q).unwrap();
        assert_eq!(s.search_state()["state"],"pending");
        s.initialize_search(&cache.path().join("search"));
        assert_eq!(s.search_state()["state"],"ready");
        assert_eq!(s.query_plan("/v1/items",&q).unwrap().1,"short_grams");
        assert_eq!(before,s.browser_page("/v1/items",&q).unwrap());
        let q=Query{q:"14735".into(),..Default::default()};
        assert_eq!(s.query_plan("/v1/items",&q).unwrap().1,"fts5_trigram");
        let second=Session::open(&root,cache.path()).unwrap();
        second.initialize_search(&cache.path().join("search"));
        assert_eq!(second.search_state()["report"]["cache_status"],"hit");
        assert_eq!(s.browser_page("/v1/items",&q).unwrap(),second.browser_page("/v1/items",&q).unwrap());
        assert_eq!(summary,second.query("/v1/catalog",&Query::default()).unwrap());
    }
}
