import {useEffect,useRef,useState} from "react";
import {invoke} from "@tauri-apps/api/core";
import type {OutfitViewer} from "./outfitViewer.mjs";
type ModelInfo={item_id:number;path:string;sha256:string;geometry_kind:string;runtime_verified:number};
export function OutfitModel({itemId}:{itemId:number}){
  const [info,setInfo]=useState<ModelInfo|null>(null);
  const [active,setActive]=useState(false);
  const [status,setStatus]=useState("idle");
  const [stats,setStats]=useState<OutfitViewer["stats"]|null>(null);
  const host=useRef<HTMLDivElement>(null);
  const viewer=useRef<OutfitViewer|null>(null);
  useEffect(()=>{let live=true;setInfo(null);setActive(false);setStats(null);setStatus("idle");
    invoke<ModelInfo|null>("catalog_model_info",{itemId}).then(v=>{if(live)setInfo(v);}).catch(()=>{});
    return()=>{live=false;};
  },[itemId]);
  useEffect(()=>{
    if(!active||!info||!host.current)return;
    const node=host.current,controller=new AbortController();
    setStatus("loading");setStats(null);
    (async()=>{
      const [buffer,mod]=await Promise.all([invoke<ArrayBuffer>("catalog_model_bytes",{itemId}),import("./outfitViewer.mjs")]);
      if(controller.signal.aborted)return;
      const v=await mod.createOutfitViewer(node,buffer,controller.signal);
      if(controller.signal.aborted){v.dispose();return;}
      viewer.current=v;setStats(v.stats);setStatus("ready");
      node.dataset.drawCalls=String(v.frameStats().calls);node.dataset.triangles=String(v.frameStats().triangles);
    })().catch(e=>{if(!controller.signal.aborted)setStatus("error: "+String(e));});
    return()=>{controller.abort();viewer.current?.dispose();viewer.current=null;};
  },[active,info,itemId]);
  if(!info)return null;
  return <section aria-label="3D 模型预览" className="outfit-model">
    <h3>3D 模型预览</h3>
    <p className="muted">{info.geometry_kind==="native_form_composite"?"原版基础版型与专用材质组合":info.geometry_kind==="verified_textured_archive"?"原版档案与已验证纹理封装":"原版独立档案模型"} · 派生模型，非游戏运行时渲染</p>
    <button type="button" onClick={()=>setActive(v=>!v)}>{active?"关闭 3D":"打开 3D 模型"}</button>
    {active&&<><button type="button" onClick={()=>viewer.current?.reset()} disabled={status!=="ready"}>重置视角</button>
      <div ref={host} className="outfit-model-canvas" data-status={status} style={{width:"100%",height:320,background:"#202630"}}/>
      {status!=="ready"&&<p className="muted">{status==="loading"?"正在读取本地模型…":status}</p>}
      {stats&&<p className="muted">网格 {stats.meshes} · 顶点 {stats.vertices} · 三角形 {stats.triangles} · 材质 {stats.materials} · 纹理 {stats.textures}</p>}
      <p className="muted">拖动旋转 · 滚轮缩放 · 右键平移</p>
    </>}
  </section>;
}
