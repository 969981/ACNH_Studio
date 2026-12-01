use acnh_catalog_core::item_instance::*;
use serde_json::Value;
use std::{fs::File,io::{BufRead,BufReader}};
fn rec(word:u32)->ItemRecord{ItemRecord{item_id:2100,flag2:165,flag3:90,free_param:word}}
#[test]
#[ignore = "requires pinned Python vectors; dedicated parity CI runs explicitly"]
fn pinned_python_parity(){
    let path=std::env::var("ACNH_INSTANCE_VECTORS").expect("generate pinned Python vectors first");
    let mut count=0;
    for line in BufReader::new(File::open(path).unwrap()).lines(){
        let v:Value=serde_json::from_str(&line.unwrap()).unwrap();
        let u=|k:&str|v[k].as_u64().unwrap() as u32;
        let i=|k:&str|v[k].as_i64().unwrap() as i32;
        let b=|k:&str|v[k].as_bool().unwrap();
        match v["op"].as_str().unwrap(){
            "remake"=>assert_eq!(encode_remake(u("word") as u16,i("mode"),i("value"),i("count"),i("cap"),b("eligible"),b("special")).ok().map(u64::from),v["expected"].as_u64(),"{v}"),
            "counter"=>assert_eq!(rec(u("word")).add_use_count(u("delta"),true).unwrap().free_param,u("expected"),"{v}"),
            "quantity"=>assert_eq!(rec(u("word")).with_quantity(u("value") as u16,u("limit") as u16,true).unwrap().free_param,u("expected"),"{v}"),
            "genes"=>assert_eq!(serde_json::to_value(decode_genes(u("byte") as u8)).unwrap(),v["expected"],"{v}"),
            "flower"=>assert_eq!(rec(u("word")).increment_flower_counter(true).unwrap().set_flower_slot(u("slot") as u8,true).unwrap().free_param,u("expected"),"{v}"),
            _=>panic!("unknown operation")
        }
        count+=1;
    }
    assert_eq!(count,329806);
    println!("Pinned Python parity: {count} cases");
}
