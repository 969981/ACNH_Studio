#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
use acnh_catalog_core::{Catalog, Query, instance_catalog::InstanceCatalog, instance_preview::{InstanceContext, PreviewRequest, PreviewResult}};
use std::sync::{Arc, Mutex};
use tauri::State;

struct Loaded { catalog: Catalog, instance: InstanceCatalog, names: Option<acnh_catalog_core::remake_name::RemakeNameCore> }
type Shared = Arc<Mutex<Option<Loaded>>>;

#[tauri::command]
async fn load_candidate(db_path:String, manifest_path:String, state:State<'_,Shared>)->Result<(),String>{
    let shared=Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move ||{
        let cat=Catalog::open(db_path,manifest_path).map_err(|e|e.to_string())?;
        let instance=cat.instance().map_err(|e|e.to_string())?;
        *shared.lock().map_err(|e|e.to_string())?=Some(Loaded{catalog:cat,instance,names:None});
        Ok(())
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
fn inspect_instance(record_hex:String, context:InstanceContext,state:State<'_,Shared>)->Result<serde_json::Value,String>{
    let guard=state.lock().map_err(|e|e.to_string())?;
    guard.as_ref().ok_or("Load a verified candidate first")?
        .instance.inspect_record(&record_hex,context).map_err(|e|e.to_string())
}
#[tauri::command]
fn preview_instance(request:PreviewRequest,state:State<'_,Shared>)->Result<PreviewResult,String>{
    let guard=state.lock().map_err(|e|e.to_string())?;
    guard.as_ref().ok_or("Load a verified candidate first")?
        .instance.preview_edit(request).map_err(|e|e.to_string())
}
#[tauri::command]
fn search_items(q:String, locale:String, offset:u32,state:State<'_,Shared>)->Result<serde_json::Value,String>{
    let guard=state.lock().map_err(|e|e.to_string())?;
    let loaded=guard.as_ref().ok_or("Load a verified candidate first")?;
    loaded.catalog.query("/v1/items",&Query{q,locale,offset,limit:30,..Query::default()}).map_err(|e|e.to_string())
}
#[tauri::command]
fn item_detail(item_id:u16,locale:String,state:State<'_,Shared>)->Result<serde_json::Value,String>{
    let guard=state.lock().map_err(|e|e.to_string())?;
    let loaded=guard.as_ref().ok_or("Load a verified candidate first")?;
    loaded.catalog.query(&format!("/v1/items/{item_id}"),&Query{locale,..Query::default()}).map_err(|e|e.to_string())
}
#[tauri::command]
fn load_variant_png(resource_root:String,item_id:u16,variant_key:String,path:String,state:State<'_,Shared>)->Result<acnh_catalog_core::variant_image::VariantPng,String>{
    let guard=state.lock().map_err(|e|e.to_string())?;
    let loaded=guard.as_ref().ok_or("Load a verified candidate first")?;
    loaded.catalog.variant_png(std::path::Path::new(&resource_root),item_id,&variant_key,&path).map_err(|e|e.to_string())
}
#[tauri::command]
fn ordinary_variant(item_id:u16,body:u8,fabric:u8,state:State<'_,Shared>)->Result<acnh_catalog_core::variant_instance::OrdinaryVariant,String>{
    let guard=state.lock().map_err(|e|e.to_string())?;
    let loaded=guard.as_ref().ok_or("Load a verified candidate first")?;
    loaded.catalog.ordinary_variant(item_id,body,fabric).map_err(|e|e.to_string())
}
#[tauri::command]
fn preview_body(record_hex:String,index:u8,context:InstanceContext,state:State<'_,Shared>)->Result<PreviewResult,String>{
    let guard=state.lock().map_err(|e|e.to_string())?;
    guard.as_ref().ok_or("Load a verified candidate first")?.instance.preview_body(&record_hex,index,context).map_err(|e|e.to_string())
}
#[tauri::command]
fn diagnose_remake(record_hex:String,context:InstanceContext,special_state:acnh_catalog_core::remake_selectors::SpecialDesignState,state:State<'_,Shared>)->Result<acnh_catalog_core::remake_selectors::SelectorDiagnostic,String>{
    let guard=state.lock().map_err(|e|e.to_string())?;
    guard.as_ref().ok_or("Load a verified candidate first")?.instance.diagnose_remake_hex(&record_hex,context,special_state).map_err(|e|e.to_string())
}
#[tauri::command]
fn preview_selected_variant(record_hex:String,item_id:u16,body:u8,fabric:u8,context:InstanceContext,state:State<'_,Shared>)->Result<PreviewResult,String>{
    let guard=state.lock().map_err(|e|e.to_string())?;
    let loaded=guard.as_ref().ok_or("Load a verified candidate first")?;
    loaded.catalog.preview_selected_variant(&loaded.instance,&record_hex,item_id,body,fabric,context).map_err(|e|e.to_string())
}
#[tauri::command]
fn common_remake(locale:String)->Result<serde_json::Value,String>{
    acnh_catalog_core::common_remake::common_remake(&locale).map_err(|e|e.to_string())
}
#[tauri::command]
fn preview_common_pattern(record_hex:String,context:InstanceContext,index:u16,state:State<'_,Shared>)->Result<PreviewResult,String>{
    let guard=state.lock().map_err(|e|e.to_string())?;
    let loaded=guard.as_ref().ok_or("Load a verified candidate first")?;
    acnh_catalog_core::common_remake::preview_common_pattern(&loaded.instance,&record_hex,context,index).map_err(|e|e.to_string())
}
#[tauri::command]
async fn load_common_fabric_png(resource_root:String,index:u16)->Result<acnh_catalog_core::common_remake::CommonFabricPng,String>{
    tauri::async_runtime::spawn_blocking(move ||{
        acnh_catalog_core::common_remake::common_fabric_png(std::path::Path::new(&resource_root),index).map_err(|e|e.to_string())
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn load_remake_names(db_path:String,manifest_path:String,state:State<'_,Shared>)->Result<(),String>{
    let shared=Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move ||{
        let mut guard=shared.lock().map_err(|e|e.to_string())?;
        let loaded=guard.as_mut().ok_or("Load a verified candidate first")?;
        loaded.names=None;
        loaded.names=Some(acnh_catalog_core::remake_name::RemakeNameCore::open(db_path,manifest_path).map_err(|e|e.to_string())?);
        Ok(())
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
fn remake_names(item_id:u16,locale:String,state:State<'_,Shared>)->Result<serde_json::Value,String>{
    let guard=state.lock().map_err(|e|e.to_string())?;
    let loaded=guard.as_ref().ok_or("Load a verified candidate first")?;
    loaded.names.as_ref().ok_or("Load verified remake-name evidence first")?.query(item_id,&locale).map_err(|e|e.to_string())
}
fn main(){
    tauri::Builder::default()
        .manage(Arc::new(Mutex::new(None::<Loaded>)))
        .invoke_handler(tauri::generate_handler![load_candidate,inspect_instance,preview_instance,search_items,item_detail,load_variant_png,ordinary_variant,preview_body,diagnose_remake,preview_selected_variant,common_remake,preview_common_pattern,load_common_fabric_png,load_remake_names,remake_names])
        .run(tauri::generate_context!()).expect("failed to run offline instance editor");
}
