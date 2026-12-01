#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
use acnh_catalog_core::{Catalog, instance_catalog::InstanceCatalog, instance_preview::{InstanceContext, PreviewRequest, PreviewResult}};
use std::sync::{Arc, Mutex};
use tauri::State;

type Shared = Arc<Mutex<Option<InstanceCatalog>>>;

#[tauri::command]
async fn load_candidate(db_path:String, manifest_path:String, state:State<'_,Shared>)->Result<(),String>{
    let shared=Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move ||{
        let cat=Catalog::open(db_path,manifest_path).map_err(|e|e.to_string())?;
        let instance=cat.instance().map_err(|e|e.to_string())?;
        *shared.lock().map_err(|e|e.to_string())?=Some(instance);
        Ok(())
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
fn inspect_instance(record_hex:String, context:InstanceContext,state:State<'_,Shared>)->Result<serde_json::Value,String>{
    let guard=state.lock().map_err(|e|e.to_string())?;
    guard.as_ref().ok_or("Load a verified candidate first")?
        .inspect_record(&record_hex,context).map_err(|e|e.to_string())
}
#[tauri::command]
fn preview_instance(request:PreviewRequest,state:State<'_,Shared>)->Result<PreviewResult,String>{
    let guard=state.lock().map_err(|e|e.to_string())?;
    guard.as_ref().ok_or("Load a verified candidate first")?
        .preview_edit(request).map_err(|e|e.to_string())
}
fn main(){
    tauri::Builder::default()
        .manage(Arc::new(Mutex::new(None::<InstanceCatalog>)))
        .invoke_handler(tauri::generate_handler![load_candidate,inspect_instance,preview_instance])
        .run(tauri::generate_context!()).expect("failed to run offline instance editor");
}
