//! Resolve only database-bound PNGs from a caller-selected local resource root.
use crate::{Catalog,Result};
use serde::Serialize;
use sha2::{Digest,Sha256};
use std::{path::{Path,Component},fs::File,io::Read};

const MAX_PNG:usize=8*1024*1024;
#[derive(Debug,Serialize)]
pub struct VariantPng {
    pub path:String,
    pub sha256:String,
    pub kind:String,
    pub native_icon_verified:bool,
    pub bytes:Vec<u8>,
}
pub(crate) fn read_verified_png(root:&Path,relative:&str,expected:&str)->Result<Vec<u8>>{
    let p=Path::new(relative);
    if relative.is_empty() || relative.contains('\\') || relative.contains(':') ||
        p.components().any(|c|!matches!(c,Component::Normal(_))){
        return Err("invalid relative PNG path".into());
    }
    if !p.extension().and_then(|x|x.to_str()).is_some_and(|x|x.eq_ignore_ascii_case("png")){
        return Err("not a PNG resource".into());
    }
    let root=root.canonicalize()?;
    let target=root.join(p).canonicalize()?;
    if !target.starts_with(&root)||!target.is_file(){return Err("resource outside selected root".into());}
    let f=File::open(target)?;
    let mut bytes=Vec::new();
    f.take((MAX_PNG+1) as u64).read_to_end(&mut bytes)?;
    if bytes.len()>MAX_PNG || !bytes.starts_with(b"\x89PNG\r\n\x1a\n"){
        return Err("invalid or oversized PNG resource".into());
    }
    let actual=format!("{:x}",Sha256::digest(&bytes));
    if !actual.eq_ignore_ascii_case(expected){return Err("PNG SHA256 mismatch".into());}
    Ok(bytes)
}
impl Catalog {
    pub fn variant_png(&self,root:&Path,item_id:u16,variant_key:&str,path:&str)->Result<VariantPng>{
        let db=self.connection()?;
        let mut stmt=db.prepare("SELECT i.path,i.sha256,i.kind,i.native_icon_verified FROM variant_variant_candidate v JOIN variant_display_image i USING(variant_key) WHERE v.item_id=?1 AND v.variant_key=?2 AND i.path=?3")?;
        let mut rows=stmt.query(rusqlite::params![item_id,variant_key,path])?;
        let r=rows.next()?.ok_or("no database-bound display PNG")?;
        let (path,sha256,kind,native_icon_verified):(String,String,String,bool)=(r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?);
        if rows.next()?.is_some(){return Err("ambiguous display PNG".into());}
        let bytes=read_verified_png(root,&path,&sha256)?;
        Ok(VariantPng{path,sha256,kind,native_icon_verified,bytes})
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn verified_png_path_and_digest(){
        let root=std::env::temp_dir().join(format!("acnh-image-fixture-{}",std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let data=b"\x89PNG\r\n\x1a\nfixture";
        std::fs::write(root.join("test.png"),data).unwrap();
        let digest=format!("{:x}",Sha256::digest(data));
        let result=(||{
            assert_eq!(read_verified_png(&root,"test.png",&digest).unwrap(),data);
            assert!(read_verified_png(&root,"test.png",&"0".repeat(64)).is_err());
            assert!(read_verified_png(&root,"../test.png",&digest).is_err());
            assert!(read_verified_png(&root,"C:/test.png",&digest).is_err());
            assert!(read_verified_png(&root,"missing.png",&digest).is_err());
        })();
        std::fs::remove_dir_all(root).unwrap();
        result
    }
}
