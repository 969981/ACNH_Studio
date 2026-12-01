use acnh_catalog_core::{Catalog,Query,Result};
use serde::Deserialize;
use acnh_catalog_core::instance_preview::PreviewRequest;
use serde_json::{json, Value};
use std::io::{self, BufRead};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    route: String,
    #[serde(default)]
    query: Query,
}
fn main()->Result<()>{
    let args:Vec<String>=std::env::args().collect();
    if args.len()!=4 && args.len()!=5 {return Err("usage: acnh-catalog-core DATABASE MANIFEST [--batch | --instance-preview-batch | ROUTE QUERY_JSON]".into());}
    let catalog=Catalog::open(&args[1],&args[2])?;
    if args.len()==4 && args[3]=="--instance-preview-batch" {
        let instance=catalog.instance()?;
        for line in io::stdin().lock().lines(){
            let line=line?;
            let result=(||->Result<Value>{
                let request:PreviewRequest=serde_json::from_str(&line)?;
                Ok(serde_json::to_value(instance.preview_edit(request)?)?)
            })();
            let output=match result {
                Ok(v)=>json!({"ok":true,"result":v}),
                Err(e)=>json!({"ok":false,"error":e.to_string()})
            };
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
