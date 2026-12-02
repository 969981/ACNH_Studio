//! Read-only name evidence sidecar. Names never grant instance editing permissions.
use crate::{Result,LOCALES,sha,rows};
use rusqlite::{Connection,OpenFlags};
use serde_json::{Value,json};
use std::{fs::File,path::{Path,PathBuf}};
const PINNED_SHA:&str="97b4a86cae86305ce44e914998a0228f4785cb43ed6d4d8f2b2b18e689011768";
pub struct RemakeNameCore{path:PathBuf}
impl RemakeNameCore{
    pub fn open(path:impl AsRef<Path>,manifest:impl AsRef<Path>)->Result<Self>{
        let path=path.as_ref().canonicalize()?;
        let m:Value=serde_json::from_reader(File::open(manifest)?)?;
        if m["schema"]!="acnh-native-remake-name-evidence-v1" || m["sqlite_sha256"]!=PINNED_SHA ||
           m["runtime_verified"]!=false || m["item_count"]!=11178 || m["slot_count"]!=11985 ||
           sha(&path)?!=PINNED_SHA {return Err("unaccepted remake-name evidence identity".into());}
        let core=Self{path};let db=core.connection()?;
        let counts:(i64,i64,i64,i64)=db.query_row("SELECT (SELECT count(*) FROM native_kind),(SELECT count(*) FROM item_kind),(SELECT count(*) FROM remake_slot),(SELECT count(*) FROM body_name)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
        if counts!=(189,11178,11985,92078){return Err("remake-name evidence counts mismatch".into());}
        Ok(core)
    }
    fn connection(&self)->Result<Connection>{
        let db=Connection::open_with_flags(&self.path,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")?;Ok(db)
    }
    /// Ordinary catalog identity only; does not project special instance flags.
    pub fn query(&self,item_id:u16,locale:&str)->Result<Value>{
        if !LOCALES.contains(&locale){return Err("unsupported locale".into());}
        let db=self.connection()?;
        let id=i64::from(item_id);
        let kind=crate::one(rows(&db,"SELECT i.item_id,i.native_index,k.english AS kind FROM item_kind i JOIN native_kind k USING(native_index) WHERE i.item_id=?",&[&id])?)?;
        let body=rows(&db,"SELECT s.index_value AS selector_index,s.status,n.text AS name,n.label,n.member,n.msbt_sha256 FROM remake_slot s LEFT JOIN body_name n ON n.item_id=s.item_id AND n.selector=s.selector AND n.index_value=s.index_value AND n.locale=? WHERE s.item_id=? AND s.selector='body' ORDER BY s.index_value",&[&locale,&id])?;
        let fabric=rows(&db,"SELECT s.index_value AS selector_index,s.status,CASE WHEN n.malformed_controls=0 AND n.text<>'' THEN n.text END AS candidate_name,n.label,n.member,n.msbt_sha256 FROM remake_slot s LEFT JOIN fabric_name_candidate n ON n.item_id=s.item_id AND n.selector=s.selector AND n.index_value=s.index_value AND n.locale=? WHERE s.item_id=? AND s.selector='fabric' ORDER BY s.index_value",&[&locale,&id])?;
        let representative=if kind["native_index"]==116 && id!=6426{
            rows(&db,"SELECT s.index_value AS selector_index,n.text AS candidate_name,n.label,n.member,n.msbt_sha256,6426 AS representative_item_id FROM remake_slot s JOIN body_name n ON n.item_id=6426 AND n.selector='body' AND n.index_value=s.index_value AND n.locale=? WHERE s.item_id=? AND s.selector='body' AND s.status='missing_expected_body_label' ORDER BY s.index_value",&[&locale,&id])?
        }else{Vec::new()};
        // Pinned original ItemRemake 1157 has parents 4086 and 13352.
        // The original reverse ID is 4086; caller selection is not yet proven.
        let shared=if id==13352 && kind["kind"]=="EventObjFtr"{
            rows(&db,"SELECT s.index_value AS selector_index,n.text AS candidate_name,n.label,n.member,n.msbt_sha256,4086 AS representative_item_id,1157 AS remake_id FROM remake_slot s JOIN body_name n ON n.item_id=4086 AND n.selector='body' AND n.index_value=s.index_value AND n.locale=? WHERE s.item_id=? AND s.selector='body' AND s.status='missing_expected_body_label' ORDER BY s.index_value",&[&locale,&id])?
        }else{Vec::new()};
        Ok(json!({"item_id":id,"locale":locale,"kind":kind,"body":body,"fabric":fabric,"photo_representative_candidates":representative,"shared_remake_candidates":shared,"scope":"ordinary_static_identity","runtime_verified":false,"write_allowed":false,"evidence_sqlite_sha256":PINNED_SHA}))
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    #[ignore="requires pinned GitHub evidence artifact"]
    fn original_evidence(){
        let root=PathBuf::from(std::env::var("ACNH_REMAKE_NAME_ROOT").unwrap());
        let path=root.join("native-remake-names.sqlite3");
        let manifest=root.join("manifest.json");
        let core=RemakeNameCore::open(&path,&manifest).unwrap();
        let mut total=0;
        for locale in LOCALES{
            let r=core.query(6426,locale).unwrap();
            assert_eq!(r["kind"]["kind"],"Bromide");
            assert_eq!(r["body"].as_array().unwrap().len(),8);
            assert!(r["body"].as_array().unwrap().iter().all(|v|v["name"].is_string()));
            assert_eq!(r["write_allowed"],false);
            let r=core.query(79,locale).unwrap();
            assert!(r["fabric"].as_array().unwrap().iter().any(|v|v["candidate_name"].is_string()));
            let r=core.query(13352,locale).unwrap();
            assert_eq!(r["kind"]["kind"],"EventObjFtr");
            assert_eq!(r["shared_remake_candidates"].as_array().unwrap().len(),4);
            assert!(r["body"].as_array().unwrap().iter().all(|v|v["name"].is_null()));
            assert!(r["shared_remake_candidates"].as_array().unwrap().iter().all(|v|v["representative_item_id"]==4086 && v["remake_id"]==1157));
            if locale=="CNzh"{assert_eq!(r["shared_remake_candidates"][0]["candidate_name"],"橘色");}
            total+=1;
        }
        assert_eq!(total,14);
        let db=core.connection().unwrap();
        let missing:i64=db.query_row("SELECT s.item_id FROM remake_slot s JOIN item_kind k USING(item_id) WHERE k.native_index=116 AND s.status='missing_expected_body_label' LIMIT 1",[],|r|r.get(0)).unwrap();
        let r=core.query(missing as u16,"CNzh").unwrap();
        assert!(!r["photo_representative_candidates"].as_array().unwrap().is_empty());
        assert!(r["body"].as_array().unwrap().iter().any(|v|v["name"].is_null()));
        assert!(core.query(6426,"invalid").is_err());
        assert!(RemakeNameCore::open(&manifest,&manifest).is_err());
        assert!(db.execute("DELETE FROM body_name",[]).is_err());
        println!("Pinned names: 14 locales, photo candidates separate, fabric candidates separate, read-only database");
    }
}
