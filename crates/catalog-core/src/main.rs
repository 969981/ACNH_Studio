use acnh_catalog_core::{Catalog,Query,Result};
fn main()->Result<()>{
    let args:Vec<String>=std::env::args().collect();
    if args.len()!=5 {return Err("usage: acnh-catalog-core DATABASE MANIFEST ROUTE QUERY_JSON".into());}
    let catalog=Catalog::open(&args[1],&args[2])?;
    let q:Query=serde_json::from_str(&args[4])?;
    println!("{}",serde_json::to_string(&catalog.query(&args[3],&q)?)?);
    Ok(())
}
