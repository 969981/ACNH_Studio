#![cfg_attr(not(debug_assertions),windows_subsystem="windows")]
mod catalog_session;
mod npc_photos;
mod model_media;
mod bridge_variants;
use acnh_catalog_core::Query;
use catalog_session::Session;
use serde_json::Value;
use std::{path::PathBuf,sync::{Arc,Mutex}};
use tauri::{AppHandle,Manager,State};
#[derive(Default)]
struct StudioState(Arc<Mutex<Option<Arc<Session>>>>);
type CommandResult<T>=std::result::Result<T,String>;
fn err(e:impl std::fmt::Display)->String{e.to_string()}
fn current(state:&StudioState)->CommandResult<Arc<Session>>{
    state.0.lock().map_err(err)?.clone().ok_or_else(||"Open a verified resource catalog first".to_string())
}
#[tauri::command]
async fn catalog_open(app:AppHandle,state:State<'_,StudioState>,root:String)->CommandResult<Value>{
    let cache=app.path().app_cache_dir().map_err(err)?.join("catalog");
    let state=state.0.clone();
    tauri::async_runtime::spawn_blocking(move||{
        let session=Arc::new(Session::open(&PathBuf::from(root),&cache).map_err(err)?);
        let mut summary=session.query("/v1/catalog",&Query::default()).map_err(err)?;
        summary["thumbnail_coverage"]=session.thumbnail_coverage().map_err(err)?;
        *state.lock().map_err(err)?=Some(session.clone());
        let search_cache=cache.join("search");
        // The worker owns only its session; switching catalogs cannot publish into the new session.
        tauri::async_runtime::spawn_blocking(move||session.initialize_search(&search_cache));
        Ok(summary)
    }).await.map_err(err)?
}
#[tauri::command]
fn catalog_search_status(state:State<'_,StudioState>)->CommandResult<Value>{
    Ok(current(&state)?.search_state())
}
#[tauri::command]
async fn catalog_query(state:State<'_,StudioState>,route:String,query:Query)->CommandResult<Value>{
    let session=current(&state)?;
    tauri::async_runtime::spawn_blocking(move||session.query(&route,&query).map_err(err)).await.map_err(err)?
}
#[tauri::command]
async fn catalog_browser_page(state:State<'_,StudioState>,route:String,query:Query)->CommandResult<Value>{
    let session=current(&state)?;
    tauri::async_runtime::spawn_blocking(move||session.browser_page(&route,&query).map_err(err)).await.map_err(err)?
}
#[tauri::command]
async fn catalog_static_preview(state:State<'_,StudioState>,item_id:i64)->CommandResult<Vec<Value>>{
    let session=current(&state)?;
    tauri::async_runtime::spawn_blocking(move||session.static_preview(item_id).map_err(err)).await.map_err(err)?
}
#[tauri::command]
async fn catalog_clothing_textures(state:State<'_,StudioState>,item_id:i64)->CommandResult<Vec<Value>>{
    let session=current(&state)?;
    tauri::async_runtime::spawn_blocking(move||session.clothing_textures(item_id).map_err(err)).await.map_err(err)?
}
#[tauri::command]
async fn catalog_image(state:State<'_,StudioState>,path:String)->CommandResult<String>{
    let session=current(&state)?;
    tauri::async_runtime::spawn_blocking(move||session.image(&path).map_err(err)).await.map_err(err)?
}
#[tauri::command]
async fn catalog_outfit_model_info(state:State<'_,StudioState>,item_id:i64)->CommandResult<Option<Value>>{
    let session=current(&state)?;
    tauri::async_runtime::spawn_blocking(move||session.outfit_model_info(item_id).map_err(err)).await.map_err(err)?
}
#[tauri::command]
async fn catalog_outfit_model_bytes(state:State<'_,StudioState>,item_id:i64)->CommandResult<tauri::ipc::Response>{
    let session=current(&state)?;
    tauri::async_runtime::spawn_blocking(move||session.outfit_model_bytes(item_id).map(tauri::ipc::Response::new).map_err(err)).await.map_err(err)?
}
#[tauri::command]
async fn catalog_bridge_variant_info(state:State<'_,StudioState>,item_id:i64)->CommandResult<Option<Value>>{
    let session=current(&state)?;
    tauri::async_runtime::spawn_blocking(move||session.bridge_variant_info(item_id).map_err(err)).await.map_err(err)?
}
#[tauri::command]
async fn catalog_bridge_variant_bytes(state:State<'_,StudioState>,item_id:i64,variant_id:String)->CommandResult<tauri::ipc::Response>{
    let session=current(&state)?;
    tauri::async_runtime::spawn_blocking(move||session.bridge_variant_bytes(item_id,&variant_id).map(tauri::ipc::Response::new).map_err(err)).await.map_err(err)?
}
#[tauri::command]
async fn catalog_model_info(state:State<'_,StudioState>,item_id:i64)->CommandResult<Option<Value>>{
    let session=current(&state)?;
    tauri::async_runtime::spawn_blocking(move||session.model_info(item_id).map_err(err)).await.map_err(err)?
}
#[tauri::command]
async fn catalog_model_bytes(state:State<'_,StudioState>,item_id:i64)->CommandResult<tauri::ipc::Response>{
    let session=current(&state)?;
    tauri::async_runtime::spawn_blocking(move||session.model_bytes(item_id).map(tauri::ipc::Response::new).map_err(err)).await.map_err(err)?
}
// Only debug builds may opt into the CI WebView self-test.
#[tauri::command]
fn smoke_root()->Option<String>{
    if cfg!(debug_assertions){std::env::var("ACNH_STUDIO_SMOKE_ROOT").ok().filter(|s|!s.is_empty())}else{None}
}
#[tauri::command]
fn smoke_preview_fixture()->Option<Value>{
    if smoke_root().is_none(){return None;}
    use std::io::Read;
    let path=std::env::var_os("ACNH_STUDIO_STATIC_PREVIEW_FIXTURE_FILE")?;
    let mut raw=Vec::new();
    std::fs::File::open(path).ok()?.take(4*1024*1024+1).read_to_end(&mut raw).ok()?;
    if raw.len()>4*1024*1024{return None;}
    serde_json::from_slice(&raw).ok()
}
#[tauri::command]
fn smoke_finish(app:AppHandle,passed:bool,message:String)->CommandResult<()>{
    if smoke_root().is_none(){return Err("smoke mode disabled".into());}
    use std::io::Write;
    println!("ACNH_STUDIO_WEBVIEW_SMOKE {} {}",if passed{"PASS"}else{"FAIL"},message.replace('\n'," "));
    std::io::stdout().flush().map_err(err)?;
    app.exit(if passed{0}else{1});
    Ok(())
}
fn main(){
    tauri::Builder::default().manage(StudioState::default())
        .invoke_handler(tauri::generate_handler![catalog_open,catalog_search_status,catalog_query,catalog_browser_page,catalog_static_preview,catalog_clothing_textures,catalog_image,catalog_outfit_model_info,catalog_outfit_model_bytes,catalog_model_info,catalog_model_bytes,catalog_bridge_variant_info,catalog_bridge_variant_bytes,smoke_root,smoke_preview_fixture,smoke_finish])
        .run(tauri::generate_context!()).expect("ACNH Studio failed to start");
}
