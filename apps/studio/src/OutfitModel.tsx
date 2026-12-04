import {useEffect,useRef,useState} from "react";
import {invoke} from "@tauri-apps/api/core";
import type {OutfitViewer} from "./outfitViewer.mjs";
type ModelInfo={item_id:number;path:string;sha256:string;geometry_kind:string;runtime_verified:number};
type BridgeInfo={kind:"derived_snow_filtered";native_material_verified:false;group:{item_id:number;family:string;default_preview_variant:string;variants:{variant_id:string;name:string;glb_sha256:string}[]}};
const variantLabels:Record<string,string>={"03":"直桥 03","04":"直桥 04","05":"直桥 05",Diagonal025:"斜桥 025",Diagonal030:"斜桥 030",Diagonal035:"斜桥 035"};
export function OutfitModel({itemId}:{itemId:number}){
  const [info,setInfo]=useState<ModelInfo|null>(null);
  const [bridge,setBridge]=useState<BridgeInfo|null>(null);
  const [bridgeError,setBridgeError]=useState("");
  const [selectedVariant,setVariant]=useState("");
  const variant=selectedVariant||bridge?.group.default_preview_variant||"";
  const [active,setActive]=useState(false);
  const [status,setStatus]=useState("idle");
  const [stats,setStats]=useState<OutfitViewer["stats"]|null>(null);
  const host=useRef<HTMLDivElement>(null);
  const viewer=useRef<OutfitViewer|null>(null);
  useEffect(()=>{let live=true;setInfo(null);setBridge(null);setBridgeError("");setVariant("");setActive(false);setStats(null);setStatus("idle");
    invoke<ModelInfo|null>("catalog_model_info",{itemId}).then(v=>{if(live)setInfo(v);}).catch(()=>{});
    if(itemId>=5912&&itemId<=5919){
      invoke<BridgeInfo|null>("catalog_bridge_variant_info",{itemId}).then(v=>{
        if(!live)return;
        if(v&&v.group.item_id!==itemId)throw new Error("bridge item mismatch");
        setBridge(v);
      }).catch(e=>{if(live)setBridgeError(String(e));});
    }
    return()=>{live=false;};
  },[itemId]);
  useEffect(()=>{
    if(!active||(!info&&!bridge)||!host.current||(bridge&&!variant))return;
    const node=host.current,controller=new AbortController();
    delete node.dataset.drawCalls;delete node.dataset.triangles;delete node.dataset.variantId;
    setStatus("loading");setStats(null);
    (async()=>{
      const [buffer,mod]=await Promise.all([bridge?invoke<ArrayBuffer>("catalog_bridge_variant_bytes",{itemId,variantId:variant}):invoke<ArrayBuffer>("catalog_model_bytes",{itemId}),import("./outfitViewer.mjs")]);
      if(controller.signal.aborted)return;
      const v=await mod.createOutfitViewer(node,buffer,controller.signal);
      if(controller.signal.aborted){v.dispose();return;}
      viewer.current=v;setStats(v.stats);setStatus("ready");
      node.dataset.drawCalls=String(v.frameStats().calls);node.dataset.triangles=String(v.frameStats().triangles);
      if(bridge)node.dataset.variantId=variant;
    })().catch(e=>{if(!controller.signal.aborted)setStatus("error: "+String(e));});
    return()=>{controller.abort();viewer.current?.dispose();viewer.current=null;};
  },[active,info,bridge,variant,itemId]);
  if(!info&&!bridge&&!bridgeError)return null;
  return <section aria-label="3D 模型预览" className="outfit-model" data-item-id={itemId}>
    <h3>3D 模型预览</h3>
    {bridgeError&&<p role="alert">桥梁变体读取失败：{bridgeError}</p>}
    {bridge?<><p className="muted">桥梁变体 · 派生去雪预览，非原版材质或运行时选择规则证明</p>
      <label>桥梁模型变体 <select aria-label="桥梁模型变体" value={variant} onChange={e=>{setStats(null);setStatus("loading");setVariant(e.target.value);}}>
        {bridge.group.variants.map(v=><option key={v.variant_id} value={v.variant_id}>{variantLabels[v.variant_id]??v.name}</option>)}
      </select></label>
    </>:info&&<p className="muted">{info.geometry_kind==="native_form_composite"?"原版基础版型与专用材质组合":info.geometry_kind==="verified_textured_archive"?"原版档案与已验证纹理封装":"原版独立档案模型"} · 派生模型，非游戏运行时渲染</p>}
    {(info||bridge)&&<button type="button" onClick={()=>setActive(v=>!v)}>{active?"关闭 3D":"打开 3D 模型"}</button>}
    {active&&<><button type="button" onClick={()=>viewer.current?.reset()} disabled={status!=="ready"}>重置视角</button>
      <div ref={host} className="outfit-model-canvas" data-status={status} style={{width:"100%",height:320,background:"#202630"}}/>
      {status!=="ready"&&<p className="muted">{status==="loading"?"正在读取本地模型…":status}</p>}
      {stats&&<p className="muted">网格 {stats.meshes} · 顶点 {stats.vertices} · 三角形 {stats.triangles} · 材质 {stats.materials} · 纹理 {stats.textures}</p>}
      <p className="muted">拖动旋转 · 滚轮缩放 · 右键平移</p>
    </>}
  </section>;
}
