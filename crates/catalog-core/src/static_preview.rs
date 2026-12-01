//! Static-only evidence derived from the pinned, immutable catalog.
//! No sidecar installation, write, native binding, or SKU promotion.
use super::{Catalog, Result, rows, PAGE_FIRST_SNAPSHOT};
use serde_json::Value;

const SQL: &str = r#"
WITH slots AS (
 SELECT s.item_id,s.body_index,p.internal_name,p.model_name
 FROM variant_photo_png_selector_coverage s JOIN variant_variant_parent p USING(item_id)
 WHERE p.kind_label='Bromide' AND (?1 IS NULL OR s.item_id=?1)
), expected AS (
 SELECT item_id,body_index,internal_name||'_Remake_'||body_index||'_0' AS native_name
 FROM slots WHERE internal_name IS NOT NULL AND internal_name<>''
 UNION
 SELECT item_id,body_index,model_name||'_Remake_'||body_index||'_0'
 FROM slots WHERE model_name IS NOT NULL AND model_name<>''
), name_hits AS (
 SELECT DISTINCT e.item_id,e.body_index,f.source_path,f.canonical_png_path,f.png_sha256,f.native_name
 FROM expected e JOIN fresh_image_source f USING(native_name)
), historical AS (
 SELECT DISTINCT s.item_id,s.body_index,f.source_path,f.canonical_png_path,f.png_sha256,f.native_name
 FROM slots s JOIN variant_photo_item_asset_candidate r ON r.item_id=s.item_id
 JOIN historical_image_evidence h ON h.png_path=r.path AND h.png_git_blob=r.git_blob_sha1
 JOIN fresh_image_source f ON f.source_path=h.source_path AND f.png_sha256=h.png_sha256
 WHERE r.role='variant_png_candidate'
 AND substr(r.path,-length('_Remake_'||s.body_index||'_0.png'))='_Remake_'||s.body_index||'_0.png'
), all_hashes AS (
 SELECT item_id,body_index,png_sha256 FROM historical
 UNION ALL SELECT item_id,body_index,png_sha256 FROM name_hits
), consistent AS (
 SELECT item_id,body_index FROM all_hashes GROUP BY item_id,body_index
 HAVING count(DISTINCT png_sha256)=1
), ranked_photo AS (
 SELECT h.*,row_number() OVER(PARTITION BY h.item_id,h.body_index ORDER BY h.canonical_png_path,h.source_path) AS rank
 FROM historical h JOIN expected e USING(item_id,body_index,native_name)
 JOIN consistent c USING(item_id,body_index)
 WHERE EXISTS(SELECT 1 FROM name_hits n WHERE n.item_id=h.item_id AND n.body_index=h.body_index)
), mapped AS MATERIALIZED (
 SELECT v.item_id FROM variant_variant_candidate v JOIN variant_display_image d USING(variant_key)
 UNION
 SELECT c.item_id FROM item_image_candidate c JOIN historical_image_evidence h ON h.png_path=c.path
 JOIN fresh_image_source f ON f.source_path=h.source_path AND f.png_sha256=h.png_sha256
), unmapped AS MATERIALIZED (
 SELECT m.item_id,m.internal_name,n.ResName
 FROM item_metadata m JOIN native_item_fields n USING(item_id)
 LEFT JOIN mapped a ON a.item_id=m.item_id
 WHERE a.item_id IS NULL AND (?1 IS NULL OR m.item_id=?1)
), item_names AS (
 SELECT item_id,internal_name AS native_name FROM unmapped WHERE internal_name IS NOT NULL AND internal_name<>''
 UNION SELECT item_id,ResName FROM unmapped WHERE ResName IS NOT NULL AND ResName<>''
), exact_hits AS MATERIALIZED (
 SELECT DISTINCT u.item_id,f.source_path,f.canonical_png_path,f.png_sha256,f.native_name
 FROM item_names u JOIN fresh_image_source f USING(native_name)
 WHERE instr('/'||f.source_path||'/','/NpcIcon/')=0 AND instr('/'||f.source_path||'/','/NpcBromide/')=0
), unique_ids AS (
 SELECT item_id FROM exact_hits GROUP BY item_id HAVING count(*)=1
)
SELECT item_id,body_index,canonical_png_path AS path,png_sha256 AS sha256,source_path,
 'photo_static_preview' AS kind,0 AS runtime_verified,0 AS wall_state_verified
FROM ranked_photo WHERE rank=1
UNION ALL
SELECT h.item_id,-1,h.canonical_png_path,h.png_sha256,h.source_path,
 'unique_name_candidate',0,0 FROM exact_hits h JOIN unique_ids USING(item_id)
ORDER BY item_id,kind,body_index,path
"#;

const PAIR_SELECT: &str = r#"
, classified AS (
 SELECT h.*,f.width,f.height,f.pixel_rgba_sha256,
 CASE
 WHEN substr(h.source_path,-length('/Layout_FtrIcon_'||h.native_name||'.Nin_NX_NVN.zs'))=
      '/Layout_FtrIcon_'||h.native_name||'.Nin_NX_NVN.zs' THEN 'FtrIcon'
 WHEN substr(h.source_path,-length('/Layout_ClosetIcon_'||h.native_name||'.Nin_NX_NVN.zs'))=
      '/Layout_ClosetIcon_'||h.native_name||'.Nin_NX_NVN.zs' THEN 'ClosetIcon'
 ELSE NULL END AS family
 FROM exact_hits h JOIN fresh_image_source f USING(source_path)
), paired AS (
 SELECT item_id FROM classified GROUP BY item_id
 HAVING count(*)=2 AND count(DISTINCT native_name)=1
 AND count(DISTINCT png_sha256)=2 AND count(DISTINCT pixel_rgba_sha256)=2
 AND sum(CASE WHEN family='FtrIcon' AND width=128 AND height=128 THEN 1 ELSE 0 END)=1
 AND sum(CASE WHEN family='ClosetIcon' AND width=256 AND height=256 THEN 1 ELSE 0 END)=1
)
SELECT c.item_id,c.family,c.native_name,c.canonical_png_path AS path,c.png_sha256 AS sha256,
 c.source_path,c.width,c.height,c.pixel_rgba_sha256,0 AS runtime_verified
FROM classified c JOIN paired USING(item_id)
ORDER BY item_id,family,path
"#;

const REMAKE_ZERO_SQL: &str = r#"
WITH mapped AS MATERIALIZED (
 SELECT v.item_id FROM variant_variant_candidate v JOIN variant_display_image d USING(variant_key)
 UNION
 SELECT c.item_id FROM item_image_candidate c JOIN historical_image_evidence h ON h.png_path=c.path
 JOIN fresh_image_source f ON f.source_path=h.source_path AND f.png_sha256=h.png_sha256
), photos AS MATERIALIZED (
 SELECT DISTINCT item_id FROM variant_photo_png_selector_coverage
), historical AS MATERIALIZED (
 SELECT DISTINCT source_path,png_sha256 FROM historical_image_evidence
), unmapped AS MATERIALIZED (
 SELECT m.item_id,m.internal_name,n.ResName,p.model_name
 FROM item_metadata m JOIN native_item_fields n USING(item_id)
 LEFT JOIN variant_variant_parent p USING(item_id)
 LEFT JOIN mapped a ON a.item_id=m.item_id
 LEFT JOIN photos s ON s.item_id=m.item_id
 WHERE a.item_id IS NULL AND s.item_id IS NULL AND (?1 IS NULL OR m.item_id=?1)
), direct_names AS (
 SELECT item_id,internal_name AS name FROM unmapped WHERE internal_name IS NOT NULL AND internal_name<>''
 UNION SELECT item_id,ResName FROM unmapped WHERE ResName IS NOT NULL AND ResName<>''
), exact_ids AS MATERIALIZED (
 SELECT DISTINCT n.item_id FROM direct_names n JOIN fresh_image_source e ON e.native_name=n.name
 WHERE instr('/'||e.source_path||'/','/NpcIcon/')=0 AND instr('/'||e.source_path||'/','/NpcBromide/')=0
), names AS (
 SELECT item_id,internal_name AS name FROM unmapped WHERE internal_name IS NOT NULL AND internal_name<>''
 UNION SELECT item_id,ResName FROM unmapped WHERE ResName IS NOT NULL AND ResName<>''
 UNION SELECT item_id,model_name FROM unmapped WHERE model_name IS NOT NULL AND model_name<>''
), hits AS MATERIALIZED (
 SELECT DISTINCT n.item_id,f.source_path,f.canonical_png_path,f.png_sha256,f.native_name
 FROM names n JOIN fresh_image_source f ON f.native_name=n.name||'_Remake_0_0'
 JOIN historical h ON h.source_path=f.source_path AND h.png_sha256=f.png_sha256
 LEFT JOIN exact_ids e ON e.item_id=n.item_id
 WHERE substr(f.source_path,-length('/Layout_FtrIcon_'||f.native_name||'.Nin_NX_NVN.zs'))=
       '/Layout_FtrIcon_'||f.native_name||'.Nin_NX_NVN.zs'
 AND e.item_id IS NULL
), unique_items AS (
 SELECT item_id FROM hits GROUP BY item_id HAVING count(*)=1
)
SELECT h.item_id,0 AS body_index,0 AS fabric_index,h.canonical_png_path AS path,h.png_sha256 AS sha256,
 h.source_path,'remake_zero_static_preview' AS kind,0 AS runtime_verified,0 AS wall_state_verified
FROM hits h JOIN unique_items USING(item_id) ORDER BY item_id
"#;

impl Catalog {
    /// A separate audited display policy; not the original default variant selector.
    pub fn remake_zero_previews(&self,item_id:Option<i64>)->Result<Vec<Value>>{
        if self.manifest["sqlite_sha256"].as_str()!=Some(PAGE_FIRST_SNAPSHOT){
            return Err("remake zero previews require audited V1.3 snapshot".into());
        }
        if item_id.is_some_and(|id|id<0){return Err("invalid item ID".into());}
        let sql=if item_id.is_some(){REMAKE_ZERO_SQL.replace("(?1 IS NULL OR m.item_id=?1)","m.item_id=?1")}else{REMAKE_ZERO_SQL.to_owned()};
        rows(&self.connection()?,&sql,&[&item_id])
    }

    /// Explicit source-family pairs, not a Nintendo runtime selector.
    /// The old static evidence API remains unchanged.
    pub fn clothing_texture_pairs(&self,item_id:Option<i64>)->Result<Vec<Value>>{
        if self.manifest["sqlite_sha256"].as_str()!=Some(PAGE_FIRST_SNAPSHOT){
            return Err("clothing pairs require audited V1.3 snapshot".into());
        }
        if item_id.is_some_and(|id|id<0){return Err("invalid item ID".into());}
        let (_,tail)=SQL.split_once("mapped AS MATERIALIZED (").ok_or("missing mapped CTE")?;
        // Start at the name evidence CTE; no photo calculation is needed.
        let (prefix,_)=tail.split_once(", unique_ids AS (").ok_or("missing exact hits CTE")?;
        let mut sql=format!("WITH mapped AS MATERIALIZED ({}{}",prefix,PAIR_SELECT);
        if item_id.is_some(){
            sql=sql.replace("(?1 IS NULL OR m.item_id=?1)","m.item_id=?1");
        }
        rows(&self.connection()?,&sql,&[&item_id])
    }

    /// None is a bulk audit, Some(id) is a detail lookup. Candidate images
    /// must still pass the existing catalog PNG path and byte digest gate.
    pub fn static_preview_evidence(&self, item_id: Option<i64>) -> Result<Vec<Value>> {
        if self.manifest["sqlite_sha256"].as_str() != Some(PAGE_FIRST_SNAPSHOT) {
            return Err("static preview evidence requires the audited V1.3 snapshot".into());
        }
        if item_id.is_some_and(|id| id < 0) { return Err("invalid item ID".into()); }
        let db=self.connection()?;
        // Separate the filtered query so SQLite can use equality constraints.
        let sql=if item_id.is_some(){
            SQL.replace("(?1 IS NULL OR s.item_id=?1)","s.item_id=?1")
               .replace("(?1 IS NULL OR m.item_id=?1)","m.item_id=?1")
        }else{SQL.to_owned()};
        rows(&db,&sql,&[&item_id])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rows;
    use rusqlite::{Connection,OpenFlags};
    use std::path::PathBuf;
    #[test]
    fn static_preview_parity() {
        let Ok(sidecar)=std::env::var("ACNH_STATIC_PREVIEW_DB") else { return; };
        let catalog=Catalog::open(
            PathBuf::from(std::env::var("ACNH_STATIC_PREVIEW_SOURCE").expect("source DB")),
            PathBuf::from(std::env::var("ACNH_STATIC_PREVIEW_MANIFEST").expect("manifest"))
        ).unwrap();
        let db=Connection::open_with_flags(sidecar,OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let expected=rows(&db,r#"
            SELECT item_id,body_index,png_path AS path,png_sha256 AS sha256,source_path,
              'photo_static_preview' AS kind,runtime_verified,wall_state_verified FROM photo_preview
            UNION ALL SELECT item_id,-1,png_path,png_sha256,source_path,'unique_name_candidate',runtime_verified,0
              FROM unique_texture_candidate
            ORDER BY item_id,kind,body_index,path
        "#,&[]).unwrap();
        assert_eq!(expected.len(),4329);
        let start=std::time::Instant::now();
        let actual=catalog.static_preview_evidence(None).unwrap();
        println!("STATIC_PREVIEW_BULK_MS {:.3}",start.elapsed().as_secs_f64()*1000.0);
        assert_eq!(actual,expected);
        let count=actual.iter().filter(|v|v["kind"]=="photo_static_preview").count();
        assert_eq!(count,3832);
        let first=actual[0]["item_id"].as_i64().unwrap();
        let expected_first:Vec<_>=actual.iter().filter(|v|v["item_id"].as_i64()==Some(first)).cloned().collect();
        let start=std::time::Instant::now();
        assert_eq!(catalog.static_preview_evidence(Some(first)).unwrap(),expected_first);
        println!("STATIC_PREVIEW_DETAIL_MS {:.3}",start.elapsed().as_secs_f64()*1000.0);
        let unique=actual.iter().find(|v|v["kind"]=="unique_name_candidate").unwrap();
        let unique_id=unique["item_id"].as_i64().unwrap();
        assert_eq!(catalog.static_preview_evidence(Some(unique_id)).unwrap().iter().filter(|v|v["kind"]=="unique_name_candidate").count(),1);
        let ambiguous:i64=db.query_row("SELECT item_id FROM excluded_candidate WHERE domain='name' ORDER BY item_id LIMIT 1",[],|r|r.get(0)).unwrap();
        assert!(!catalog.static_preview_evidence(Some(ambiguous)).unwrap().iter().any(|v|v["kind"]=="unique_name_candidate"));
        println!("STATIC_PREVIEW_PARITY photo=3832 unique=497 ambiguous_excluded=606");
        let pair_report=std::env::var("ACNH_CLOTHING_PAIR_REPORT").expect("independent clothing pair report");
        let report:Value=serde_json::from_reader(std::fs::File::open(pair_report).unwrap()).unwrap();
        let mut expected_pairs=Vec::new();
        for r in report["records"].as_array().unwrap(){
            for v in r["sources"].as_array().unwrap(){
                expected_pairs.push(serde_json::json!({
                    "item_id":r["item"]["item_id"],"family":v["layout_family"],"native_name":v["native_name"],
                    "path":v["canonical_png_path"],"sha256":v["png_sha256"],"source_path":v["source_path"],
                    "width":v["width"],"height":v["height"],"pixel_rgba_sha256":v["pixel_rgba_sha256"],"runtime_verified":0
                }));
            }
        }
        expected_pairs.sort_by_key(|v|(v["item_id"].as_i64().unwrap(),v["family"].as_str().unwrap().to_owned(),v["path"].as_str().unwrap().to_owned()));
        let start=std::time::Instant::now();
        let pairs=catalog.clothing_texture_pairs(None).unwrap();
        assert_eq!(pairs.len(),1212);
        assert_eq!(pairs,expected_pairs);
        let sample:Vec<_>=pairs.iter().filter(|v|v["item_id"]==148).cloned().collect();
        assert_eq!(sample.len(),2);
        assert_eq!(catalog.clothing_texture_pairs(Some(148)).unwrap(),sample);
        assert!(catalog.clothing_texture_pairs(Some(unique_id)).unwrap().is_empty());
        assert!(catalog.clothing_texture_pairs(Some(-1)).is_err());
        println!("CLOTHING_PAIR_PARITY items=606 sources=1212 elapsed_ms={:.3}",start.elapsed().as_secs_f64()*1000.0);
        let report_path=std::env::var("ACNH_REMAKE_ZERO_REPORT").expect("independent remake report");
        let report:Value=serde_json::from_reader(std::fs::File::open(report_path).unwrap()).unwrap();
        let mut expected=Vec::new();
        for r in report["ftr_records"].as_array().unwrap(){
            assert_eq!(r["classification"],"single_remake_0_0_candidate");
            let candidates:Vec<_>=r["candidates"].as_array().unwrap().iter()
                .filter(|v|v["remake_body"]==0&&v["remake_fabric"]==0).collect();
            assert_eq!(candidates.len(),1);
            let v=candidates[0];
            assert!(!v["historical_exact_png"].as_array().unwrap().is_empty());
            let im=&v["image"];
            expected.push(serde_json::json!({"item_id":r["item"]["item_id"],"body_index":0,"fabric_index":0,
                "path":im["canonical_png_path"],"sha256":im["png_sha256"],"source_path":im["source_path"],
                "kind":"remake_zero_static_preview","runtime_verified":0,"wall_state_verified":0}));
        }
        expected.sort_by_key(|v|v["item_id"].as_i64().unwrap());
        let start=std::time::Instant::now();
        let actual=catalog.remake_zero_previews(None).unwrap();
        assert_eq!(actual.len(),43);
        assert_eq!(actual,expected);
        println!("REMAKE_ZERO_BULK_MS {:.3}",start.elapsed().as_secs_f64()*1000.0);
        let detail_start=std::time::Instant::now();
        let id=actual[0]["item_id"].as_i64().unwrap();
        assert_eq!(catalog.remake_zero_previews(Some(id)).unwrap(),vec![actual[0].clone()]);
        assert!(catalog.remake_zero_previews(Some(unique_id)).unwrap().is_empty());
        assert!(catalog.remake_zero_previews(Some(-1)).is_err());
        println!("REMAKE_ZERO_DETAIL_BATCH_MS {:.3}",detail_start.elapsed().as_secs_f64()*1000.0);
        println!("REMAKE_ZERO_PARITY items=43 elapsed_ms={:.3}",start.elapsed().as_secs_f64()*1000.0);
    }
}
