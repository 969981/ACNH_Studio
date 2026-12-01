//! Local read-only SQLite query core, independent of any HTTP/UI transport.
use rusqlite::{Connection, OpenFlags, params_from_iter, types::ValueRef, ToSql};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{fs::File, io::{Read, BufReader}, path::{Path, PathBuf}};

mod hybrid_search;
mod static_preview;
pub use hybrid_search::HybridSearch;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const LOCALES: [&str; 14] = ["CNzh","TWzh","JPja","USen","EUen","KRko","EUde","EUfr","EUes","EUit","EUnl","EUru","USes","USfr"];
const ITEM_LIST: &str = "SELECT m.item_id,m.internal_name,m.original_kind,m.base_kind,m.kind_zh,l.name,l.status AS name_status,m.width_tiles,m.depth_or_height_tiles,u.policy,u.max_stack_candidate,u.quantity_model FROM item_metadata m JOIN unified_item u USING(item_id) LEFT JOIN item_name l ON l.item_id=m.item_id AND l.locale=? WHERE (?='' OR m.internal_name LIKE ? ESCAPE '\\' OR l.name LIKE ? ESCAPE '\\' OR CAST(m.item_id AS TEXT)=?) AND (?='' OR m.base_kind=?)";
const PAGE_FIRST_SNAPSHOT: &str = "dc8920277a6a7b5435afe66800f7e3dedfd711bb597c23921b189f85ab7017cb";
const PAGE_FIRST_COUNT: &str = r#"SELECT count(*) FROM item_metadata m LEFT JOIN item_name l ON l.item_id=m.item_id AND l.locale=?
WHERE (?='' OR m.internal_name LIKE ? ESCAPE '\' OR l.name LIKE ? ESCAPE '\' OR CAST(m.item_id AS TEXT)=?)
AND (?='' OR m.base_kind=?)"#;
const PAGE_FIRST_ITEMS: &str = r#"WITH selected AS (
SELECT m.item_id,m.internal_name,m.original_kind,m.base_kind,m.kind_zh,l.name,l.status AS name_status,
m.width_tiles,m.depth_or_height_tiles FROM item_metadata m LEFT JOIN item_name l ON l.item_id=m.item_id AND l.locale=?
WHERE (?='' OR m.internal_name LIKE ? ESCAPE '\' OR l.name LIKE ? ESCAPE '\' OR CAST(m.item_id AS TEXT)=?)
AND (?='' OR m.base_kind=?)
ORDER BY m.item_id LIMIT ? OFFSET ?
)
SELECT s.*,c.policy,p.max_stack_candidate,p.quantity_model
FROM selected s JOIN cap_item_capability p USING(item_id)
JOIN cap_item_delivery_policy c USING(item_id)
ORDER BY s.item_id"#;
const NPC_LIST: &str = "SELECT n.res_name,l.name,l.status AS name_status,(SELECT count(*) FROM npc_npc_source s WHERE s.res_name=n.res_name) AS source_rows FROM npc_npc_identity n LEFT JOIN npc_npc_locale l ON l.res_name=n.res_name AND l.locale=? WHERE (?='' OR n.res_name LIKE ? ESCAPE '\\' OR l.name LIKE ? ESCAPE '\\')";
const RECIPE_LIST: &str = "SELECT r.recipe_id,r.output_item_id,r.material_slot_count,l.name FROM recipe r LEFT JOIN item_name l ON r.output_item_id=l.item_id AND l.locale=? WHERE (?='' OR l.name LIKE ? ESCAPE '\\' OR CAST(r.recipe_id AS TEXT)=?)";

#[derive(Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Query {
    pub locale: String,
    pub q: String,
    pub kind: String,
    pub limit: u32,
    pub offset: u32,
}
impl Default for Query {
    fn default() -> Self { Self {locale:"CNzh".into(),q:String::new(),kind:String::new(),limit:50,offset:0} }
}
impl Query {
    fn validate(&self) -> Result<()> {
        if !LOCALES.contains(&self.locale.as_str()) { return Err("unsupported locale".into()); }
        if self.q.trim().chars().count()>128 || self.kind.chars().count()>128 { return Err("query too long".into()); }
        if !(1..=200).contains(&self.limit) || self.offset>1_000_000 { return Err("pagination out of range".into()); }
        Ok(())
    }
}
fn sha(path: &Path) -> Result<String> {
    let mut reader=BufReader::new(File::open(path)?);
    let mut hash=Sha256::new();
    let mut buf=[0_u8;65536];
    loop { let n=reader.read(&mut buf)?; if n==0 {break;} hash.update(&buf[..n]); }
    Ok(format!("{:x}",hash.finalize()))
}
fn rows(db:&Connection, sql:&str, args:&[&dyn ToSql]) -> Result<Vec<Value>> {
    let mut stmt=db.prepare(sql)?;
    let columns: Vec<String>=stmt.column_names().iter().map(|n|n.to_string()).collect();
    let mut iter=stmt.query(params_from_iter(args.iter().copied()))?;
    let mut out=Vec::new();
    while let Some(row)=iter.next()? {
        let mut map=Map::new();
        for (i,name) in columns.iter().enumerate() {
            let value=match row.get_ref(i)? {
                ValueRef::Null=>Value::Null,
                ValueRef::Integer(v)=>json!(v),
                ValueRef::Real(v)=>json!(v),
                ValueRef::Text(v)=>json!(std::str::from_utf8(v)?),
                ValueRef::Blob(_)=>return Err("unexpected blob in query projection".into()),
            };
            if map.insert(name.clone(),value).is_some() {return Err("duplicate query column".into());}
        }
        out.push(Value::Object(map));
    }
    Ok(out)
}
fn page(db:&Connection,sql:&str,args:&[&dyn ToSql],order:&str,q:&Query)->Result<Value>{
    let count:i64=db.query_row(&format!("SELECT count(*) FROM ({sql})"),params_from_iter(args.iter().copied()),|r|r.get(0))?;
    let mut bound=args.to_vec();
    bound.push(&q.limit);bound.push(&q.offset);
    Ok(json!({"total":count,"limit":q.limit,"offset":q.offset,"items":rows(db,&format!("SELECT * FROM ({sql}) ORDER BY {order} LIMIT ? OFFSET ?"),&bound)?}))
}
fn one(mut r:Vec<Value>)->Result<Value>{
    if r.len()!=1 {return Err("record not found or ambiguous".into());}
    Ok(r.remove(0))
}
fn decode_field(v:&mut Value,key:&str,target:&str)->Result<()> {
    let map=v.as_object_mut().ok_or("expected object")?;
    let raw=map.remove(key).ok_or("missing JSON field")?;
    map.insert(target.to_string(),serde_json::from_str(raw.as_str().ok_or("invalid JSON field")?)?);
    Ok(())
}
#[derive(Clone)]
pub struct Catalog { path:PathBuf, manifest:Value }
impl Catalog {
    pub fn open(path:impl AsRef<Path>,manifest:impl AsRef<Path>)->Result<Self>{
        let path=path.as_ref().canonicalize()?;
        let manifest:Value=serde_json::from_reader(File::open(manifest)?)?;
        if manifest["static_catalog_scope_gate"]!=true || manifest["sqlite_sha256"].as_str()!=Some(sha(&path)?.as_str()) {return Err("catalog SHA256 mismatch or scope not accepted".into());}
        let cat=Self{path,manifest};cat.connection()?;Ok(cat)
    }
    fn connection(&self)->Result<Connection>{
        let db=Connection::open_with_flags(&self.path,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")?;
        Ok(db)
    }
    /// Resolve only images with actual recorded source or preview provenance.
    pub fn verified_image_digest(&self,path:&str)->Result<String>{
        let db=self.connection()?;
        let row=one(rows(&db,"SELECT png_sha256 AS digest FROM fresh_image_source WHERE canonical_png_path=? UNION SELECT sha256 AS digest FROM special_variant_preview WHERE path=? UNION SELECT png_sha256 AS digest FROM npc_image_asset WHERE png_path=? AND status='exact'",&[&path,&path,&path])?)?;
        let digest=row["digest"].as_str().ok_or("missing image digest")?;
        if digest.len()!=64 || !digest.bytes().all(|b|b.is_ascii_hexdigit()){return Err("invalid image digest".into());}
        Ok(digest.to_owned())
    }
    /// One bulk read per catalog session. An exact filename candidate is NOT a native binding.
    pub fn browser_thumbnails(&self)->Result<(Vec<Value>,Vec<Value>)>{
        let db=self.connection()?;
        let items=rows(&db,r#"
          WITH candidates AS (
            SELECT v.item_id,d.path,d.sha256,d.kind AS evidence,
                   CASE WHEN d.native_icon_verified=1 THEN 0 ELSE 1 END AS priority,
                   v.body_index AS body_index,v.fabric_index AS fabric_index
            FROM variant_variant_candidate v JOIN variant_display_image d USING(variant_key)
            UNION ALL
            SELECT c.item_id,f.canonical_png_path,f.png_sha256,'exact_stem_candidate_not_native_binding',2,0,0
            FROM item_image_candidate c
            JOIN historical_image_evidence h ON h.png_path=c.path
            JOIN fresh_image_source f ON f.source_path=h.source_path AND f.png_sha256=h.png_sha256
          ), ranked AS (
            SELECT *,row_number() OVER(PARTITION BY item_id ORDER BY priority,body_index,fabric_index,path,sha256) AS rank
            FROM candidates
          ) SELECT item_id,path,sha256,evidence FROM ranked WHERE rank=1 ORDER BY item_id
        "#,&[])?;
        let npcs=rows(&db,r#"
          WITH ranked AS (
            SELECT res_name,png_path AS path,png_sha256 AS sha256,'npc_exact' AS evidence,
              row_number() OVER(PARTITION BY res_name ORDER BY CASE WHEN category='NpcIcon' THEN 0 ELSE 1 END,png_path) AS rank
            FROM npc_image_asset WHERE status='exact' AND res_name IS NOT NULL
          ) SELECT res_name,path,sha256,evidence FROM ranked WHERE rank=1 ORDER BY res_name
        "#,&[])?;
        Ok((items,npcs))
    }
    pub fn query(&self,route:&str,q:&Query)->Result<Value>{
        q.validate()?;
        let db=self.connection()?;
        let term=q.q.trim();
        let pattern=format!("%{}%",term.replace('\\',"\\\\").replace('%',"\\%").replace('_',"\\_"));
        let locale=&q.locale;
        match route {
            "/v1/catalog"=>{
                let mut counts=Map::new();
                for t in ["item_metadata","npc_npc_identity","recipe","fresh_image_source","variant_variant_candidate","extra_png_reference"]{
                    let n:i64=db.query_row(&format!("SELECT count(*) FROM {t}"),[],|r|r.get(0))?;
                    counts.insert(t.into(),json!(n));
                }
                let mut scope=Map::new();
                for k in ["static_catalog_scope_gate","native_composite_icon_gate","geometry_and_rooms_verified","runtime_verified","publication_ready"]{
                    scope.insert(k.into(),self.manifest[k].clone());
                }
                Ok(json!({"version":"1.3","game_version":"3.0.3","locales":LOCALES,"counts":counts,"scope":scope}))
            }
            "/v1/items"=>{
                let args: &[&dyn ToSql]=&[locale,&term,&pattern,&pattern,&term,&q.kind,&q.kind];
                // Only the exact snapshot proven to have total one-to-one joins can use the rewrite.
                if self.manifest["sqlite_sha256"].as_str()==Some(PAGE_FIRST_SNAPSHOT){
                    let count:i64=db.query_row(PAGE_FIRST_COUNT,params_from_iter(args.iter().copied()),|r|r.get(0))?;
                    let mut bound=args.to_vec();bound.push(&q.limit);bound.push(&q.offset);
                    Ok(json!({"total":count,"limit":q.limit,"offset":q.offset,"items":rows(&db,PAGE_FIRST_ITEMS,&bound)?}))
                }else{page(&db,ITEM_LIST,args,"item_id",q)}
            },
            "/v1/npcs"=>page(&db,NPC_LIST,&[locale,&term,&pattern,&pattern],"res_name",q),
            "/v1/recipes"=>page(&db,RECIPE_LIST,&[locale,&term,&pattern,&term],"recipe_id",q),
            _ if route.starts_with("/v1/items/")=>{
                let key=route.trim_start_matches("/v1/items/");
                let id=parse_id(key)?;
                let item=one(rows(&db,"SELECT * FROM unified_item WHERE item_id=?",&[&id])?)?;
                let mut meta=one(rows(&db,"SELECT original_kind,base_kind,kind_zh,width_tiles,depth_or_height_tiles,flags_json,data_json FROM item_metadata WHERE item_id=?",&[&id])?)?;
                decode_field(&mut meta,"flags_json","flags")?;decode_field(&mut meta,"data_json","data")?;
                Ok(json!({"item":item,"metadata":meta,
                    "names":rows(&db,"SELECT locale,name,status FROM item_name WHERE item_id=? ORDER BY locale",&[&id])?,
                    "variants":rows(&db,"SELECT v.variant_key,v.body_index,v.fabric_index,i.path,i.sha256,i.kind,i.native_icon_verified FROM variant_variant_candidate v LEFT JOIN variant_display_image i USING(variant_key) WHERE v.item_id=? ORDER BY v.body_index,v.fabric_index,i.path",&[&id])?,
                    "image_candidates":rows(&db,"SELECT path,evidence FROM item_image_candidate WHERE item_id=? ORDER BY path",&[&id])?,
                    "recipes":rows(&db,"SELECT recipe_id,material_slot_count FROM recipe WHERE output_item_id=? ORDER BY recipe_id",&[&id])?}))
            }
            _ if route.starts_with("/v1/npcs/")=>{
                let key=route.trim_start_matches("/v1/npcs/");
                if key.is_empty()||key.chars().count()>128||key.contains('/') {return Err("invalid NPC key".into());}
                one(rows(&db,"SELECT res_name FROM npc_npc_identity WHERE res_name=?",&[&key])?)?;
                let mut sources=rows(&db,"SELECT source_table,source_index,npc_type,unique_id,data_json FROM npc_npc_source WHERE res_name=? ORDER BY source_table,source_index",&[&key])?;
                for s in &mut sources {decode_field(s,"data_json","data")?;}
                Ok(json!({"res_name":key,"sources":sources,"names":rows(&db,"SELECT locale,name,status FROM npc_npc_locale WHERE res_name=? ORDER BY locale",&[&key])?,"images":rows(&db,"SELECT png_path,png_sha256,category,status FROM npc_image_asset WHERE res_name=? ORDER BY category,png_path",&[&key])?}))
            }
            _ if route.starts_with("/v1/recipes/")=>{
                let id=parse_id(route.trim_start_matches("/v1/recipes/"))?;
                let rec=one(rows(&db,"SELECT recipe_id,output_item_id,material_slot_count FROM recipe WHERE recipe_id=?",&[&id])?)?;
                Ok(json!({"recipe":rec,"materials":rows(&db,"SELECT m.slot,m.item_id,m.quantity,l.name FROM recipe_material m LEFT JOIN item_name l ON l.item_id=m.item_id AND l.locale=? WHERE m.recipe_id=? ORDER BY m.slot",&[locale,&id])?}))
            }
            _=>Err("route not found".into()),
        }
    }
}
fn parse_id(key:&str)->Result<i64>{
    if key.is_empty()||key.len()>10||!key.bytes().all(|b|b.is_ascii_digit()){return Err("invalid numeric ID".into());}
    Ok(key.parse()?)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn input_validation(){
        assert!(Query{limit:201,..Default::default()}.validate().is_err());
        assert!(Query{locale:"bad".into(),..Default::default()}.validate().is_err());
        assert!(parse_id("-1").is_err());
        assert_eq!(parse_id("14735").unwrap(),14735);
    }
}
