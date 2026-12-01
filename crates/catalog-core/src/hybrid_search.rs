//! Opt-in, in-memory search research. The verified catalog is never modified.
use super::{Catalog,Query,Result,rows,sha,PAGE_FIRST_COUNT,PAGE_FIRST_ITEMS,PAGE_FIRST_SNAPSHOT};
use rusqlite::{Connection,OpenFlags,params,params_from_iter,ToSql};
use serde_json::{json,Value};
use std::{collections::BTreeSet,fs,path::Path,time::{Instant,SystemTime,UNIX_EPOCH}};

const MAX_CANDIDATES:usize=2000;
const CTE:&str="WITH candidates AS MATERIALIZED (SELECT CAST(value AS INTEGER) AS item_id FROM json_each(?))";
const BASE_FROM:&str="FROM item_metadata m";
const CANDIDATE_FROM:&str="FROM item_metadata m JOIN candidates hit ON hit.item_id=m.item_id";
fn grams(name:&str)->BTreeSet<String>{
    let chars:Vec<char>=name.to_ascii_lowercase().chars().collect();
    let mut out:BTreeSet<String>=chars.iter().map(|c|c.to_string()).collect();
    out.extend(chars.windows(2).map(|s|s.iter().collect::<String>()));
    out
}
fn phrase(s:&str)->String{format!("\"{}\"",s.replace('"',"\"\""))}
fn pattern(s:&str)->String{format!("%{}%",s.replace('\\',"\\\\").replace('%',"\\%").replace('_',"\\_"))}
enum Selection {Fallback(&'static str),Indexed(&'static str,Vec<i64>)}

pub struct HybridSearch{
    catalog:Catalog,
    index:Connection,
    pub report:Value,
}
impl HybridSearch{
    pub fn build(catalog:&Catalog)->Result<Self>{
        Self::build_with(catalog,Connection::open_in_memory()?)
    }
    fn build_with(catalog:&Catalog,mut index:Connection)->Result<Self>{
        if catalog.manifest["sqlite_sha256"].as_str()!=Some(PAGE_FIRST_SNAPSHOT){
            return Err("hybrid index requires the audited V1.3 snapshot".into());
        }
        let started=Instant::now();
        let source=catalog.connection()?;
        index.execute_batch("PRAGMA temp_store=MEMORY;
            CREATE VIRTUAL TABLE fts_names USING fts5(item_id UNINDEXED,locale UNINDEXED,name,tokenize='trigram');
            CREATE TABLE short_grams(gram TEXT NOT NULL,locale TEXT NOT NULL,item_id INTEGER NOT NULL,PRIMARY KEY(gram,locale,item_id)) WITHOUT ROWID;")?;
        let mut total=0u64;
        {
            let tx=index.transaction()?;
            let mut fts=tx.prepare("INSERT INTO fts_names VALUES(?,?,?)")?;
            let mut short=tx.prepare("INSERT OR IGNORE INTO short_grams VALUES(?,?,?)")?;
            let mut stmt=source.prepare("SELECT item_id,'_internal',internal_name FROM item_metadata WHERE internal_name IS NOT NULL UNION ALL SELECT item_id,locale,name FROM item_name WHERE name IS NOT NULL")?;
            let mut iter=stmt.query([])?;
            while let Some(r)=iter.next()?{
                let id:i64=r.get(0)?;let locale:String=r.get(1)?;let name:String=r.get(2)?;
                if name.contains('\0'){return Err("embedded NUL in indexed source".into());}
                fts.execute(params![id,locale,name])?;
                for gram in grams(&name){short.execute(params![gram,locale,id])?;}
                total+=1;
            }
            drop(fts);drop(short);
            tx.execute("INSERT INTO fts_names(fts_names) VALUES('optimize')",[])?;
            tx.execute("INSERT INTO fts_names(fts_names) VALUES('integrity-check')",[])?;
            tx.commit()?;
        }
        let postings:i64=index.query_row("SELECT count(*) FROM short_grams",[],|r|r.get(0))?;
        let names:i64=index.query_row("SELECT count(*) FROM fts_names",[],|r|r.get(0))?;
        if total!=158899||names!=158899||postings!=3499191{return Err("hybrid index source/count mismatch".into());}
        if index.query_row("PRAGMA integrity_check",[],|r|r.get::<_,String>(0))?!="ok"{return Err("hybrid index integrity".into());}
        let pages:i64=index.query_row("PRAGMA page_count",[],|r|r.get(0))?;
        let size:i64=index.query_row("PRAGMA page_size",[],|r|r.get(0))?;
        index.execute_batch("PRAGMA query_only=ON;")?;
        let report=json!({"schema":"catalog-native-hybrid-index-v1","source_sha256":PAGE_FIRST_SNAPSHOT,"indexed_names":names,
            "short_postings":postings,"sqlite_page_bytes":pages*size,"build_ms":started.elapsed().as_secs_f64()*1000.0,
            "max_candidates":MAX_CANDIDATES});
        Ok(Self{catalog:catalog.clone(),index,report})
    }
    /// A local derived cache, never a published resource database.
    /// An invalid cache is left untouched and queries fall back to a freshly built in-memory index.
    pub fn open_cached(catalog:&Catalog,cache:&Path)->Result<Self>{
        if catalog.manifest["sqlite_sha256"].as_str()!=Some(PAGE_FIRST_SNAPSHOT){
            return Err("hybrid cache requires the audited V1.3 snapshot".into());
        }
        let start=Instant::now();
        fs::create_dir_all(cache)?;
        // A tokenizer/schema or SQLite version change invalidates this generation.
        let version=rusqlite::version();
        let target=cache.join(format!("hybrid-v1-{version}-{PAGE_FIRST_SNAPSHOT}"));
        if target.exists(){
            return match Self::read_cached(catalog,&target,start){
                Ok(v)=>Ok(v),
                Err(_)=>{
                    let mut v=Self::build(catalog)?;
                    v.report["cache_status"]=json!("invalid_cache_memory_fallback");
                    v.report["cache_open_ms"]=json!(start.elapsed().as_secs_f64()*1000.0);
                    Ok(v)
                }
            };
        }
        // Build in a unique sibling directory, then atomically publish the whole pair.
        let nonce=SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let tmp=cache.join(format!(".hybrid-building-{}-{nonce}",std::process::id()));
        fs::create_dir(&tmp)?;
        let result=(||->Result<Self>{
            let db=tmp.join("index.sqlite3");
            let built=Self::build_with(catalog,Connection::open(&db)?)?;
            let mut metadata=built.report.clone();
            drop(built);
            metadata["cache_schema"]=json!("catalog-native-hybrid-cache-v1");
            metadata["sqlite_version"]=json!(version);
            metadata["index_sha256"]=json!(sha(&db)?);
            metadata["index_bytes"]=json!(fs::metadata(&db)?.len());
            fs::OpenOptions::new().read(true).write(true).open(&db)?.sync_all()?;
            let manifest=tmp.join("manifest.json");
            fs::write(&manifest,serde_json::to_vec_pretty(&metadata)?)?;
            fs::OpenOptions::new().read(true).write(true).open(&manifest)?.sync_all()?;
            match fs::rename(&tmp,&target){
                Ok(())=>{},
                Err(e)=>if !target.exists(){return Err(e.into());}
            }
            let mut opened=Self::read_cached(catalog,&target,start)?;
            opened.report["cache_status"]=json!("built_or_concurrent_publish");
            Ok(opened)
        })();
        if tmp.exists(){let _=fs::remove_dir_all(&tmp);}
        result
    }
    fn read_cached(catalog:&Catalog,dir:&Path,start:Instant)->Result<Self>{
        let root=dir.canonicalize()?;
        let manifest=root.join("manifest.json");
        let db=root.join("index.sqlite3");
        if !manifest.is_file()||!db.is_file()||manifest.canonicalize()?.parent()!=Some(root.as_path())||db.canonicalize()?.parent()!=Some(root.as_path()){
            return Err("invalid cache layout".into());
        }
        let mut report:Value=serde_json::from_reader(fs::File::open(manifest)?)?;
        if report["cache_schema"]!="catalog-native-hybrid-cache-v1"||report["sqlite_version"]!=rusqlite::version()||
            report["source_sha256"]!=PAGE_FIRST_SNAPSHOT||report["indexed_names"]!=158899||
            report["short_postings"]!=3499191||report["index_bytes"].as_u64()!=Some(fs::metadata(&db)?.len())||
            report["index_sha256"].as_str()!=Some(sha(&db)?.as_str()){
            return Err("cache provenance or digest mismatch".into());
        }
        let index=Connection::open_with_flags(db,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        index.execute_batch("PRAGMA query_only=ON; PRAGMA cache_size=-16384;")?;
        // Read the expected schema before use; full integrity was checked during construction.
        index.prepare("SELECT item_id FROM fts_names WHERE fts_names MATCH ? LIMIT 1")?;
        index.prepare("SELECT item_id FROM short_grams WHERE gram=? LIMIT 1")?;
        report["cache_status"]=json!("hit");
        report["cache_open_ms"]=json!(start.elapsed().as_secs_f64()*1000.0);
        Ok(Self{catalog:catalog.clone(),index,report})
    }
    fn select(&self,q:&Query)->Result<Selection>{
        q.validate()?;
        let term=q.q.trim();let n=term.chars().count();
        if n==0||term.contains('\0'){return Ok(Selection::Fallback("like_empty_or_nul"));}
        // High-frequency single ASCII letters are intentionally routed directly to LIKE.
        if n==1&&term.bytes().all(|b|b.is_ascii_alphabetic()){return Ok(Selection::Fallback("like_ascii_single"));}
        let (label,sql,key)=if n<=2{
            ("short_grams","SELECT DISTINCT item_id FROM short_grams WHERE gram=? AND locale IN (?,'_internal') LIMIT ?",term.to_ascii_lowercase())
        }else{
            ("fts5_trigram","SELECT DISTINCT CAST(item_id AS INTEGER) FROM fts_names WHERE fts_names MATCH ? AND locale IN (?,'_internal') LIMIT ?",phrase(term))
        };
        let mut stmt=self.index.prepare_cached(sql)?;
        let mut hits=stmt.query(params![key,q.locale,(MAX_CANDIDATES+1) as i64])?;
        let mut ids=BTreeSet::new();
        while let Some(row)=hits.next()?{ids.insert(row.get::<_,i64>(0)?);}
        if let Ok(id)=term.parse::<i64>(){if id.to_string()==term{ids.insert(id);}}
        if ids.len()>MAX_CANDIDATES{return Ok(Selection::Fallback("like_broad"));}
        Ok(Selection::Indexed(label,ids.into_iter().collect()))
    }
    pub fn query(&self,route:&str,q:&Query)->Result<(Value,&'static str)>{
        if route!="/v1/items"{return Ok((self.catalog.query(route,q)?,"reference_route"));}
        let (plan,ids)=match self.select(q)?{
            Selection::Fallback(plan)=>return Ok((self.catalog.query(route,q)?,plan)),
            Selection::Indexed(plan,ids)=>(plan,ids)
        };
        let payload=serde_json::to_string(&ids)?;
        let db=self.catalog.connection()?;
        let term=q.q.trim();let pat=pattern(term);
        let count_sql=format!("{CTE} {}",PAGE_FIRST_COUNT.replace(BASE_FROM,CANDIDATE_FROM));
        let page_sql=PAGE_FIRST_ITEMS.replacen("WITH selected AS (",&format!("{CTE}, selected AS ("),1).replace(BASE_FROM,CANDIDATE_FROM);
        let args:&[&dyn ToSql]=&[&payload,&q.locale,&term,&pat,&pat,&term,&q.kind,&q.kind];
        let total:i64=db.query_row(&count_sql,params_from_iter(args.iter().copied()),|r|r.get(0))?;
        let mut bound=args.to_vec();bound.push(&q.limit);bound.push(&q.offset);
        Ok((json!({"total":total,"limit":q.limit,"offset":q.offset,"items":rows(&db,&page_sql,&bound)?}),plan))
    }
    /// Research-only full ordered ID set, used to test beyond the first page.
    pub fn matching_ids(&self,q:&Query)->Result<(Value,&'static str)>{
        let db=self.catalog.connection()?;
        let term=q.q.trim();let pat=pattern(term);
        let sql=PAGE_FIRST_COUNT.replacen("SELECT count(*)","SELECT m.item_id",1);
        let standard:&[&dyn ToSql]=&[&q.locale,&term,&pat,&pat,&term,&q.kind,&q.kind];
        let (result,plan)=match self.select(q)?{
            Selection::Fallback(plan)=>(rows(&db,&format!("{sql} ORDER BY m.item_id"),standard)?,plan),
            Selection::Indexed(plan,ids)=>{
                let payload=serde_json::to_string(&ids)?;
                let args:&[&dyn ToSql]=&[&payload,&q.locale,&term,&pat,&pat,&term,&q.kind,&q.kind];
                let sql=format!("{CTE} {} ORDER BY m.item_id",sql.replace(BASE_FROM,CANDIDATE_FROM));
                (rows(&db,&sql,args)?,plan)
            }
        };
        Ok((Value::Array(result.into_iter().map(|v|v["item_id"].clone()).collect()),plan))
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn grams_are_literal(){
        assert_eq!(grams("A伞É"),["a","a伞","伞","伞É","É"].iter().map(|s|s.to_string()).collect());
        assert_eq!(phrase("a\"b"),"\"a\"\"b\"");
    }
}
