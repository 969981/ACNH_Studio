use acnh_catalog_core::{Catalog,HybridSearch,Query,Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{self, BufRead};
use std::time::Instant;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    route: String,
    #[serde(default)]
    query: Query,
}
fn main()->Result<()>{
    let args:Vec<String>=std::env::args().collect();
    if args.len()!=4 && args.len()!=5 {return Err("usage: acnh-catalog-core DATABASE MANIFEST [--batch | --timed-batch | --hybrid-batch | --hybrid-cache-batch CACHE_DIR | ROUTE QUERY_JSON]".into());}
    let catalog=Catalog::open(&args[1],&args[2])?;
    if (args.len()==4 && matches!(args[3].as_str(),"--timed-batch"|"--hybrid-batch"))||(args.len()==5&&args[3]=="--hybrid-cache-batch"){
        let hybrid=match args[3].as_str(){
            "--hybrid-batch"=>Some(HybridSearch::build(&catalog)?),
            "--hybrid-cache-batch"=>Some(HybridSearch::open_cached(&catalog,std::path::Path::new(&args[4]))?),
            _=>None
        };
        if let Some(h)=&hybrid{eprintln!("{}",serde_json::to_string(&h.report)?);}
        for line in io::stdin().lock().lines(){
            let line=line?;let started=Instant::now();
            let result=(||->Result<(Value,&'static str)>{
                let r:Request=serde_json::from_str(&line)?;
                match &hybrid{
                    Some(h) if r.route=="/research/ids"=>h.matching_ids(&r.query),
                    Some(h)=>h.query(&r.route,&r.query),
                    None=>Ok((catalog.query(&r.route,&r.query)?,"reference"))
                }
            })();
            let us=started.elapsed().as_secs_f64()*1_000_000.0;
            let output=match result {Ok((v,plan))=>json!({"ok":true,"result":v,"plan":plan,"elapsed_us":us}),Err(e)=>json!({"ok":false,"error":e.to_string()})};
            println!("{}",serde_json::to_string(&output)?);
        }
    } else if args.len()==4 && args[3]=="--batch" {
        // Verify the snapshot only once, not once per query.
        for line in io::stdin().lock().lines(){
            let line=line?;
            let result=(||->Result<Value>{
                let r:Request=serde_json::from_str(&line)?;
                catalog.query(&r.route,&r.query)
            })();
            let output=match result {Ok(v)=>json!({"ok":true,"result":v}),Err(e)=>json!({"ok":false,"error":e.to_string()})};
            println!("{}",serde_json::to_string(&output)?);
        }
    } else if args.len()==5 {
        let q:Query=serde_json::from_str(&args[4])?;
        println!("{}",serde_json::to_string(&catalog.query(&args[3],&q)?)?);
    } else {return Err("invalid command".into());}
    Ok(())
}
