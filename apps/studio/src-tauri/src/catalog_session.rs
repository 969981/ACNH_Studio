use acnh_catalog_core::{Catalog,Query,Result};
use base64::{engine::general_purpose::STANDARD,Engine};
use serde_json::Value;
use sha2::{Sha256,Digest};
use std::{fs::{self,File},io::{Read,BufReader},path::{Path,PathBuf,Component}};

const RELEASE:&str="derived/studio/3.0.3/final-release";
const DATABASE_SHA:&str="dc8920277a6a7b5435afe66800f7e3dedfd711bb597c23921b189f85ab7017cb";
const COMPRESSED_SHA:&str="49bf1da77d46581ac71aaab37d334d92b28aadd51455a758035a53ed8c5a1e36";
const MAX_IMAGE_BYTES:u64=8*1024*1024;

pub struct Session {root:PathBuf,catalog:Catalog}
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
            if let Ok(catalog)=Catalog::open(&target,&manifest){return Ok(Self{root,catalog});}
        }
        let mut temp=tempfile::NamedTempFile::new_in(cache)?;
        zstd::stream::copy_decode(File::open(input)?,temp.as_file_mut())?;
        temp.as_file().sync_all()?;
        if sha_file(temp.path())?!=DATABASE_SHA{return Err("decompressed database SHA256 mismatch".into());}
        temp.persist(&target)?;
        let catalog=Catalog::open(&target,&manifest)?;
        Ok(Self{root,catalog})
    }
    pub fn query(&self,route:&str,q:&Query)->Result<Value>{self.catalog.query(route,q)}
    pub fn image(&self,path:&str)->Result<String>{
        if !safe_image_path(path){return Err("invalid image path".into());}
        let digest=self.catalog.verified_image_digest(path)?;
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
        assert!(s.image("assets/images/../../README.md").is_err());
        assert!(s.image("assets/images/unverified-nonexistent.png").is_err());
        let second=Session::open(&root,cache.path()).unwrap();
        assert_eq!(summary,second.query("/v1/catalog",&Query::default()).unwrap());
    }
}
