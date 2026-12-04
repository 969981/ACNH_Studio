import { useEffect, useState, useRef, type FormEvent } from "react";
import { createRoot } from "react-dom/client";
import { invoke } from "@tauri-apps/api/core";
import "./style.css";
import {VirtualBrowser,windowRange} from "./VirtualBrowser";
import {loadVerifiedImage,resetImageCache} from "./imageCache";
import {OutfitModel} from "./OutfitModel";

type Row = Record<string, unknown>;
type Page = { total: number; limit: number; offset: number; items: Row[] };
type Summary = { thumbnail_coverage?: {items:Record<string,number>;npcs:Record<string,number>}; version: string; game_version: string; locales: string[]; counts: Record<string, number>; scope: Record<string, boolean> };
type Tab = "items" | "npcs" | "recipes";
const tabs: { id: Tab; title: string; count: string }[] = [
  { id: "items", title: "道具", count: "item_metadata" },
  { id: "npcs", title: "村民 / NPC", count: "npc_npc_identity" },
  { id: "recipes", title: "DIY 配方", count: "recipe" }
];
const LIMIT = 50;
const str = (v: unknown, fallback = "—") => v == null || v === "" ? fallback : String(v);
const records = (v: unknown): Row[] => Array.isArray(v) ? v as Row[] : [];
const object = (v: unknown): Row => v && typeof v === "object" && !Array.isArray(v) ? v as Row : {};
const keyOf = (tab: Tab, r: Row) => str(tab === "items" ? r.item_id : tab === "npcs" ? r.res_name : r.recipe_id, "");
const query = (route: string, locale: string, extra: Row = {}) =>
  invoke<Row>("catalog_query", { route, query: { locale, ...extra } });

function ImageView({path,lazy=false}:{path:string;lazy?:boolean}){
  const container=useRef<HTMLDivElement>(null);
  const [visible,setVisible]=useState(!lazy);
  const [url,setUrl]=useState("");
  const [failed,setFailed]=useState(false);
  useEffect(()=>{
    if(!lazy){setVisible(true);return;}
    const node=container.current;
    if(!node)return;
    if(typeof IntersectionObserver==="undefined"){setVisible(true);return;}
    const observer=new IntersectionObserver(entries=>{
      if(entries.some(e=>e.isIntersecting)){setVisible(true);observer.disconnect();}
    },{rootMargin:"120px"});
    observer.observe(node);
    return()=>observer.disconnect();
  },[lazy,path]);
  useEffect(()=>{
    let active=true;
    setUrl("");setFailed(false);
    if(visible&&path)loadVerifiedImage(path).then(v=>{if(active)setUrl(v);}).catch(()=>{if(active)setFailed(true);});
    return()=>{active=false;};
  },[path,visible]);
  return <div className="preview" ref={container}>{url?<img src={url} alt="资源预览" decoding="async"/>:<span>{failed?"图片校验失败":!path?"无已验证图片":visible?"读取图片…":"等待加载"}</span>}</div>;
}
function evidenceLabel(v:unknown){
  return v==="derived_blender_model_preview"?"通用模型派生预览":v==="derived_blender_npc_outfit_preview"?"NPC 服装派生预览":v==="remake_zero_static_preview"?"零号改造静态预览":v==="photo_body0_static_preview"?"照片静态预览":v==="unique_name_static_candidate"?"唯一名称候选":v==="clothing_ftr_static_family"?"FtrIcon 静态资源":v==="derived_blender_preview"?"派生预览":v==="exact_stem_candidate_not_native_binding"?"名称候选":v==="native_layout"||v==="npc_exact"?"原版证据":"无关联";
}

function GridPicture({thumb}:{thumb:Row}){
  return <div className="grid-picture"><ImageView path={str(thumb.path,"")} lazy/><span className="grid-evidence">{evidenceLabel(thumb.evidence)}</span></div>;
}

function VariantStrip({images,index,onSelect}:{images:Row[];index:number;onSelect:(index:number)=>void}){
  const size=12, start=Math.floor(index/size)*size;
  return <section className="variant-strip" aria-label="变体图片缩略图">
    <div className="variant-grid">{images.slice(start,start+size).map((v,i)=>{
      const n=start+i;
      return <button key={n} className={n===index?"chosen":""} onClick={()=>onSelect(n)} aria-label={"选择 "+str(v.variant_key,str(v.category))} aria-pressed={n===index}>
        <ImageView path={str(v.path??v.png_path,"")}/>
        <small>{str(v.variant_key,str(v.category))}</small>
        {v.kind==="derived_blender_preview"&&<span className="preview-label">派生</span>}
      </button>;
    })}</div>
    {images.length>size&&<div className="variant-pager"><button disabled={start===0} onClick={()=>onSelect(Math.max(0,start-size))}>上一组</button><span>{start+1}–{Math.min(start+size,images.length)} / {images.length}</span><button disabled={start+size>=images.length} onClick={()=>onSelect(start+size)}>下一组</button></div>}
  </section>;
}

function StaticPreview({itemId}:{itemId:number}){
  const [images,setImages]=useState<Row[]>([]);
  const [index,setIndex]=useState(0);
  const [state,setState]=useState("loading");
  useEffect(()=>{
    let active=true;
    setImages([]);setIndex(0);setState("loading");
    invoke<Row[]>("catalog_static_preview",{itemId}).then(rows=>{
      if(active){setImages(rows);setState("ready");}
    }).catch(()=>{if(active)setState("error");});
    return()=>{active=false;};
  },[itemId]);
  if(state==="loading")return <p className="muted">读取静态图片证据…</p>;
  if(state==="error")return <p className="muted">静态证据查询不可用；原有详情不受影响。</p>;
  if(!images.length)return null;
  const selected=images[index];
  return <section aria-label="静态图片证据">
    <h3>静态图片证据（{images.length}）</h3>
    <p className="notice">仅供静态预览：未验证原版运行时绑定、墙面状态或 SKU。</p>
    <ImageView path={str(selected?.path,"")}/>
    <label htmlFor="static-preview-select">证据图片</label>
    <select id="static-preview-select" value={index} onChange={e=>setIndex(Number(e.target.value))}>
      {images.map((v,i)=><option key={i} value={i}>{v.kind==="photo_static_preview"?"照片静态变体 "+str(v.body_index):v.kind==="remake_zero_static_preview"?"零号改造静态预览":v.kind==="derived_blender_model_preview"?"通用模型派生预览":v.kind==="derived_blender_npc_outfit_preview"?"NPC 服装派生预览":"唯一名称候选"}</option>)}
    </select>
    <p className="muted">{selected?.kind==="photo_static_preview"?"历史图片与原版名称摘要一致":(selected?.kind==="derived_blender_npc_outfit_preview"||selected?.kind==="derived_blender_model_preview")?"原版模型及材质的 Blender 派生渲染；非原版图标":selected?.kind==="remake_zero_static_preview"?"原版 FtrIcon 0/0 及历史摘要一致；不代表运行时默认变体":"唯一名称匹配，不代表原版选择规则"}</p>
  </section>;
}

function ClothingTextures({itemId}:{itemId:number}){
  const [images,setImages]=useState<Row[]>([]);
  const [family,setFamily]=useState("FtrIcon");
  const [error,setError]=useState(false);
  useEffect(()=>{
    let active=true;
    setImages([]);setFamily("FtrIcon");setError(false);
    invoke<Row[]>("catalog_clothing_textures",{itemId}).then(rows=>{if(active)setImages(rows);})
      .catch(()=>{if(active)setError(true);});
    return()=>{active=false;};
  },[itemId]);
  if(error)return <p className="muted">双资源族证据查询不可用。</p>;
  if(!images.length)return null;
  const selected=images.find(v=>v.family===family);
  return <section aria-label="服装双资源族">
    <h3>原版服装图标资源</h3>
    <p className="notice">Studio 按资源族显式选择，不代表游戏运行时选图规则。</p>
    <label htmlFor="clothing-family-select">资源族</label>
    <select id="clothing-family-select" value={family} onChange={e=>setFamily(e.target.value)}>
      {images.map(v=><option key={str(v.family)} value={str(v.family)}>{str(v.family)} · {str(v.width)} × {str(v.height)}</option>)}
    </select>
    <ImageView path={str(selected?.path,"")}/>
    <p className="muted">{str(selected?.native_name)} · {str(selected?.family)}</p>
  </section>;
}

function NpcOriginalPhotos({data}:{data:Row}){
  const photos=records(data.original_photos);
  const [index,setIndex]=useState(0);
  useEffect(()=>setIndex(0),[data]);
  if(!photos.length)return null;
  const selected=Math.min(index,photos.length-1),photo=photos[selected];
  const identity=(v:Row)=>v.label==="tkkA"?"K.K.":v.label==="tkkB"?"DJ KK":str(v.label);
  return <section aria-label="NPC 原版照片" className="static-preview">
    <h3>原版照片资源（{photos.length}）</h3>
    <p className="muted">原版 BromideItemID 静态关联及独立像素验证；并非原版运行时头像。</p>
    {photos.length>1&&<><label htmlFor="npc-photo-source">原版源记录身份</label><select id="npc-photo-source" value={selected} onChange={e=>setIndex(Number(e.target.value))}>
      {photos.map((v,i)=><option key={str(v.source_index)} value={i}>{identity(v)} · {str(v.label)} · #{str(v.source_index)}</option>)}
    </select></>}
    <ImageView path={str(photo.path,"")}/>
    <dl><div><dt>Label</dt><dd>{str(photo.label)}</dd></div><div><dt>源记录</dt><dd>{str(photo.source_table)} / {str(photo.source_index)}</dd></div><div><dt>照片道具 ID</dt><dd>{str(photo.photo_item_id)}</dd></div><div><dt>SHA256</dt><dd>{str(photo.sha256)}</dd></div></dl>
  </section>;
}

function Detail({ tab, data, locale }: { tab: Tab; data: Row; locale: string }) {
  const images = tab === "items" ? records(data.variants).filter(v => typeof v.path === "string") : records(data.images).filter(v => v.status === "exact");
  const [index, setIndex] = useState(0);
  useEffect(() => { setIndex(0); }, [data]);
  const selected = images[Math.min(index, Math.max(0, images.length - 1))];
  const names = records(data.names);
  const localized = names.find(n => n.locale === locale);
  const base = object(tab === "items" ? data.item : tab === "recipes" ? data.recipe : records(data.sources)[0]);
  const title = str(localized?.name, str(base.internal_name, str(data.res_name, "配方详情")));
  const meta = object(data.metadata);
  return <div className="detail-inner">
    <span className="eyebrow">RESOURCE INSPECTOR</span>
    <h2>{title}</h2>
    {localized && <p className="muted">名称证据：{str(localized.status)}</p>}
    {tab !== "recipes" && <>
      <ImageView path={str(selected?.path ?? selected?.png_path, "")}/>
      {images.length > 0 && <><label htmlFor="variant-select">图片 / 变体（{images.length}）</label>
        <select id="variant-select" value={Math.min(index, images.length-1)} onChange={e => setIndex(Number(e.target.value))}>
          {images.map((v,i) => <option key={i} value={i}>{str(v.variant_key, str(v.category))} · {v.kind === "derived_blender_preview" ? "派生预览" : "原版证据"}</option>)}
        </select>
        <VariantStrip images={images} index={Math.min(index,images.length-1)} onSelect={setIndex}/>
        {selected?.kind === "derived_blender_preview" && <p className="notice">Blender 派生预览，不是已验证的原版复合图标。</p>}
      </>}
    </>}
    {tab==="npcs" && <NpcOriginalPhotos key={str(data.res_name)} data={data}/>}
    {tab==="items" && typeof base.item_id==="number" && <><StaticPreview key={'static-'+base.item_id} itemId={base.item_id}/><ClothingTextures key={'clothing-'+base.item_id} itemId={base.item_id}/><OutfitModel key={'model-'+base.item_id} itemId={base.item_id}/></>}
    <dl>{Object.entries(base).filter(([k,v]) => k !== "data" && v !== null && typeof v !== "object").map(([k,v]) => <div key={k}><dt>{k}</dt><dd>{str(v)}</dd></div>)}</dl>
    {tab === "items" && <dl>{["original_kind","base_kind","width_tiles","depth_or_height_tiles"].map(k => <div key={k}><dt>{k}</dt><dd>{str(meta[k])}</dd></div>)}</dl>}
    {tab === "recipes" && <section><h3>材料</h3>{records(data.materials).map((m,i) => <div className="material" key={i}><span>{str(m.name, str(m.item_id))}</span><b>× {str(m.quantity)}</b></div>)}</section>}
    {names.length > 0 && <details><summary>14 地区语言</summary><dl>{names.map(n => <div key={str(n.locale)}><dt>{str(n.locale)}</dt><dd>{str(n.name)} <small>{str(n.status)}</small></dd></div>)}</dl></details>}
    <details><summary>原始查询数据与证据</summary><pre>{JSON.stringify(data,null,2)}</pre></details>
  </div>;
}

function App(){
  const [root,setRoot]=useState("");
  const [summary,setSummary]=useState<Summary|null>(null);
  const [generation,setGeneration]=useState(0);
  const [opening,setOpening]=useState(false);
  const [searchState,setSearchState]=useState("pending");
  const [openError,setOpenError]=useState("");
  const [tab,setTab]=useState<Tab>("items");
  const [view,setView]=useState<"grid"|"list">("grid");
  const [continuous,setContinuous]=useState(true);
  const [locale,setLocale]=useState("CNzh");
  const [term,setTerm]=useState("");
  const [kind,setKind]=useState("");
  const [offset,setOffset]=useState(0);
  const [page,setPage]=useState<Page|null>(null);
  const [loading,setLoading]=useState(false);
  const [error,setError]=useState("");
  const [selection,setSelection]=useState("");
  const [detail,setDetail]=useState<Row|null>(null);
  const [detailError,setDetailError]=useState("");
  async function open(e:FormEvent){
    e.preventDefault();resetImageCache();setOpening(true);setOpenError("");setSearchState("pending");
    setSummary(null);setSelection("");setDetail(null);setPage(null);
    try { const s=await invoke<Summary>("catalog_open",{root:root.trim()});setSummary(s);setOffset(0);setGeneration(g=>g+1); }
    catch(e){setOpenError(String(e));} finally{setOpening(false);}
  }
  useEffect(()=>{
    if(!summary)return;
    let active=true;
    let timer:ReturnType<typeof setTimeout>|undefined;
    async function poll(){
      try{
        const s=await invoke<{state:string}>("catalog_search_status");
        if(!active)return;
        setSearchState(s.state);
        if(s.state==="pending"||s.state==="building")timer=setTimeout(poll,500);
      }catch{if(active)setSearchState("fallback");}
    }
    void poll();
    return()=>{active=false;if(timer!==undefined)clearTimeout(timer);};
  },[summary,generation]);
  useEffect(()=>{
    if(!summary||continuous)return;
    let active=true;
    setLoading(true);setError("");
    const timer=setTimeout(()=>{
      invoke<Page>("catalog_browser_page",{route:"/v1/"+tab,query:{locale,q:term,kind:tab==="items"?kind:"",limit:LIMIT,offset}})
        .then(v=>{if(active){setPage(v);setLoading(false);}})
        .catch(e=>{if(active){setError(String(e));setPage(null);setLoading(false);}});
    },180);
    return()=>{active=false;clearTimeout(timer);};
  },[summary,generation,tab,locale,term,kind,offset,continuous]);
  useEffect(()=>{
    let active=true;setDetail(null);setDetailError("");
    if(summary&&selection)query("/v1/"+tab+"/"+selection,locale)
      .then(v=>{if(active)setDetail(v);}).catch(e=>{if(active)setDetailError(String(e));});
    return()=>{active=false;};
  },[summary,generation,tab,selection,locale]);
  function chooseTab(t:Tab){setTab(t);setOffset(0);setSelection("");setPage(null);setKind("");}
  const renderResource=(r:Row)=>{
    const k=keyOf(tab,r),thumb=object(r.thumbnail);
    const grid=view==="grid"&&tab!=="recipes";
    return <button key={k} className={"resource "+(selection===k?"selected":"")} onClick={()=>setSelection(k)} aria-pressed={selection===k}>
      {grid&&<GridPicture thumb={thumb}/>}
      <span className="resource-name"><b>{str(r.name,str(r.internal_name,str(r.res_name,k)))}</b><small>{str(r.internal_name,str(r.res_name,k))}</small></span>
      <span className="muted">{k}</span>
    </button>;
  };
  return <div className="shell">
    <aside>
      <div className="brand"><span className="brand-mark">A</span><div>ACNH Studio<small>STATIC CATALOG · V1.3</small></div></div>
      <nav>{tabs.map(t=><button className={tab===t.id?"active":""} key={t.id} onClick={()=>chooseTab(t.id)} disabled={!summary}>{t.title}<span>{summary?.counts[t.count]?.toLocaleString() ?? "—"}</span></button>)}</nav>
      <footer>{summary?.thumbnail_coverage&&<details><summary>缩略图关联统计</summary><p>道具：{summary.thumbnail_coverage.items.mapped} / {summary.thumbnail_coverage.items.total}</p><p>原版：{summary.thumbnail_coverage.items.native_layout} · 派生：{summary.thumbnail_coverage.items.derived_blender_preview} · 名称候选：{summary.thumbnail_coverage.items.exact_stem_candidate_not_native_binding} · FtrIcon 静态资源：{summary.thumbnail_coverage.items.clothing_ftr_static_family} · 照片静态预览：{summary.thumbnail_coverage.items.photo_body0_static_preview} · 唯一名称候选：{summary.thumbnail_coverage.items.unique_name_static_candidate} · 零号改造静态预览：{summary.thumbnail_coverage.items.remake_zero_static_preview} · NPC 服装派生预览：{summary.thumbnail_coverage.items.derived_blender_npc_outfit_preview} · 通用模型派生预览：{summary.thumbnail_coverage.items.derived_blender_model_preview}</p><p>NPC：{summary.thumbnail_coverage.npcs.mapped} / {summary.thumbnail_coverage.npcs.total}</p><p>关联统计不等于磁盘文件验收。</p></details>}本地只读数据库<br/>原版图标与派生预览分开标记。<br/>模型、房间几何与运行时未完成验收。</footer>
    </aside>
    <main>
      <header><form onSubmit={open}><label htmlFor="root">资源仓库目录</label><div className="root-field"><input id="root" value={root} onChange={e=>setRoot(e.target.value)} placeholder="D:\ACNH_Studio" disabled={opening}/><button type="submit" className="primary" disabled={opening||!root.trim()}>{opening?"校验中…":"打开资源库"}</button></div></form>
      {openError&&<p role="alert" className="notice">{openError}</p>}
      {summary&&<p className="muted" role="status">{searchState==="ready"?"快速搜索已就绪":searchState==="fallback"?"快速索引不可用 · 普通搜索可用":"正在后台准备快速搜索 · 普通浏览可用"}</p>}
      {summary&&<div className="toolbar"><input aria-label="搜索资源" placeholder="搜索名称或 ID" value={term} onChange={e=>{setTerm(e.target.value);setOffset(0);setSelection("");}}/>
        {tab==="items"&&<input aria-label="基础分类" placeholder="基础分类（可选）" value={kind} onChange={e=>{setKind(e.target.value);setOffset(0);setSelection("");}}/>}
        <select aria-label="语言" value={locale} onChange={e=>{setLocale(e.target.value);setOffset(0);}}>{summary.locales.map(l=><option key={l}>{l}</option>)}</select></div>}
      </header>
      {!summary ? <div className="empty"><h2>{opening?"正在校验 V1.3 数据库":"打开已验收的资源库"}</h2><p>选择包含 derived/studio/3.0.3/final-release 的 ACNH Studio 仓库根目录。首次加载会校验并解压 SQLite。</p></div> :
        <><div className="list-caption"><strong>{tabs.find(t=>t.id===tab)?.title}</strong><div className="view-controls">{tab!=="recipes"&&<><button aria-pressed={view==="grid"} onClick={()=>setView("grid")}>网格</button><button aria-pressed={view==="list"} onClick={()=>setView("list")}>列表</button></>}<button aria-pressed={continuous} onClick={()=>{setContinuous(v=>!v);setOffset(0);setPage(null);setLoading(false);}}>连续滚动</button><span>{continuous?"虚拟窗口":loading?"查询中…":page?Number(page.total).toLocaleString()+" 条":"—"}</span></div></div>
        {error&&<p role="alert" className="notice">{error}</p>}
        {continuous?<VirtualBrowser key={JSON.stringify([generation,tab,locale,term,kind,view])} grid={view==="grid"&&tab!=="recipes"} selectedKey={selection} keyOf={r=>keyOf(tab,r)} render={renderResource}
          fetchPage={(offset,limit)=>invoke<Page>("catalog_browser_page",{route:"/v1/"+tab,query:{locale,q:term,kind:tab==="items"?kind:"",limit,offset}})}/>
          :<>        <div className={"resource-list "+(view==="grid"&&tab!=="recipes"?"resource-grid":"")} aria-busy={loading}>
          {page?.items.map(r=>{
            const k=keyOf(tab,r),thumb=object(r.thumbnail);
            const grid=view==="grid"&&tab!=="recipes";
            return <button key={k} className={"resource "+(selection===k?"selected":"")} onClick={()=>setSelection(k)} aria-pressed={selection===k}>
              {grid&&<GridPicture thumb={thumb}/>}
              <span className="resource-name"><b>{str(r.name,str(r.internal_name,str(r.res_name,k)))}</b><small>{str(r.internal_name,str(r.res_name,k))}</small></span>
              <span className="muted">{k}</span>
            </button>;
          })}
          {!loading&&page?.items.length===0&&<p className="empty">没有匹配资源。</p>}
        </div>
        <div className="pager"><button disabled={loading||offset===0} onClick={()=>setOffset(Math.max(0,offset-LIMIT))}>上一页</button><span>{page?.total?offset+1:0}–{Math.min(offset+LIMIT,page?.total??0)} / {page?.total??0}</span><button disabled={loading||!page||offset+LIMIT>=page.total} onClick={()=>setOffset(offset+LIMIT)}>下一页</button></div></>}</>}
    </main>
    <section className="inspector">{detail?<Detail key={tab+selection} tab={tab} data={detail} locale={locale}/>:<div className="empty">{detailError?<p role="alert">{detailError}</p>:selection?"读取详情…":"选择资源查看详细属性"}</div>}</section>
  </div>;
}
async function runSmoke(){
  const root=await invoke<string|null>("smoke_root").catch(()=>null);
  if(!root)return;
  try{
    const check=(condition:boolean,message:string)=>{if(!condition)throw new Error(message);};
    // The mounted React shell must actually render in the native WebView.
    for(let i=0;i<100&&!document.querySelector(".shell");i++)await new Promise(r=>setTimeout(r,20));
    check(!!document.querySelector(".shell"),"React shell not mounted");
    const summary=await invoke<Summary>("catalog_open",{root});
    check(summary.counts.item_metadata===11178&&summary.locales.length===14,"catalog summary");
    const probe={route:"/v1/items",query:{locale:"CNzh",q:"家具",limit:50}};
    const beforeSearch=await invoke<Page>("catalog_browser_page",probe);
    let searchReady=false;
    for(let i=0;i<240;i++){
      const status=await invoke<{state:string;report:Row}>("catalog_search_status");
      if(status.state==="ready"){searchReady=true;break;}
      if(status.state==="fallback")throw new Error("hybrid search fallback: "+JSON.stringify(status.report));
      await new Promise(r=>setTimeout(r,250));
    }
    check(searchReady,"hybrid index never ready");
    const afterSearch=await invoke<Page>("catalog_browser_page",probe);
    check(JSON.stringify(beforeSearch)===JSON.stringify(afterSearch),"hybrid desktop result drift");
    const coverage=summary.thumbnail_coverage!;
    check(coverage.items.total===11178&&coverage.npcs.total===489,"thumbnail coverage totals");
    check(coverage.items.clothing_ftr_static_family===606&&coverage.items.photo_body0_static_preview===479&&coverage.items.unique_name_static_candidate>0,"static thumbnail coverage");
    const general=coverage.items.derived_blender_model_preview??0;
    check((general===0||general===113)&&coverage.items.mapped===10956+general&&coverage.items.missing===222-general&&coverage.items.derived_blender_npc_outfit_preview===165&&coverage.items.remake_zero_static_preview===43,"remake-zero thumbnail partition");
    check(coverage.items.mapped+coverage.items.missing===11178&&coverage.npcs.mapped+coverage.npcs.missing===489,"thumbnail coverage partition");
    const range=windowRange(11178,4,194,100000,500);
    check(range.end-range.first<=40&&range.first>0,"virtual window bounds");
    const mount=document.createElement("div");
    mount.style.cssText="position:fixed;top:0;left:0;width:700px;height:480px;display:flex;flex-direction:column;background:white;z-index:100";
    document.body.appendChild(mount);
    const vr=createRoot(mount);
    const wait=async(predicate:()=>boolean,label:string)=>{for(let i=0;i<400;i++){if(predicate())return;await new Promise(r=>setTimeout(r,50));}throw new Error("smoke timed out: "+label);};
    try{
      vr.render(<VirtualBrowser grid={true} selectedKey="" keyOf={r=>String(r.item_id)} render={r=><span>{String(r.item_id)}</span>} fetchPage={(offset,limit)=>invoke<Page>("catalog_browser_page",{route:"/v1/items",query:{offset,limit}})}/>);
      await wait(()=>!!mount.querySelector('[data-index="0"][data-loaded="true"]'), "()=>!!mount.querySelector('[data-index=\"0\"][data-loaded=\"true\"]')");
      const v=mount.querySelector(".virtual-viewport") as HTMLDivElement;
      v.scrollTop=v.scrollHeight;
      v.dispatchEvent(new Event("scroll"));
      await wait(()=>!!mount.querySelector('[data-index="11177"][data-loaded="true"]'), "()=>!!mount.querySelector('[data-index=\"11177\"][data-loaded=\"true\"]')");
      check(mount.querySelectorAll(".virtual-cell").length<80,"virtual DOM bounded");
    }finally{vr.unmount();mount.remove();}
    console.log("STUDIO_THUMBNAIL_COVERAGE",JSON.stringify(coverage));
    const p=await invoke<Page>("catalog_query",{route:"/v1/items",query:{locale:"CNzh",q:"14735",limit:20}});
    check(p.items.some(r=>r.item_id===14735),"item query");
    const grid=await invoke<Page>("catalog_browser_page",{route:"/v1/items",query:{locale:"CNzh",q:"14735",limit:20}});
    const card=grid.items.find(r=>r.item_id===14735);
    check(object(card?.thumbnail).evidence==="derived_blender_preview","grid provenance");
    const thumbnailPath=str(object(card?.thumbnail).path,"");
    const first=loadVerifiedImage(thumbnailPath),second=loadVerifiedImage(thumbnailPath);
    check(first===second,"duplicate image request not coalesced");
    const thumb=await first;
    check((await second)===thumb&&(await loadVerifiedImage(thumbnailPath))===thumb,"image cache");
    const item=await query("/v1/items/14735","CNzh");
    const variants=records(item.variants);
    check(variants.length===2&&variants.every(v=>v.native_icon_verified===0&&v.kind==="derived_blender_preview"),"variant provenance");
    for(const v of variants){
      const src=await invoke<string>("catalog_image",{path:str(v.path,"")});
      check(src.startsWith("data:image/png;base64,"),"image IPC");
      const image=new Image();image.src=src;await image.decode();
      check(image.naturalWidth===1024&&image.naturalHeight===1024,"WebView PNG decode");
    }
    const fixture=await invoke<{photo_id:number;unique_id:number;ambiguous_id:number;remake_id:number;outfit_id:number;outfit_models?:import("./outfitViewerAudit.mjs").OutfitAuditRecord[];npc_photos?:Row[];bridge_groups?:{item_id:number;default_preview_variant:string;variants:{variant_id:string;glb_sha256:string}[]}[];general_models?:(import("./outfitViewerAudit.mjs").OutfitAuditRecord&{scope:string;path:string;sha256:string;model_path:string})[]}|null>("smoke_preview_fixture");
    check(!!fixture,"missing independent static preview smoke fixture");
    const photo=await invoke<Row[]>("catalog_static_preview",{itemId:fixture!.photo_id});
    const unique=await invoke<Row[]>("catalog_static_preview",{itemId:fixture!.unique_id});
    const ambiguous=await invoke<Row[]>("catalog_static_preview",{itemId:fixture!.ambiguous_id});
    check(photo.filter(v=>v.kind==="photo_static_preview").length===8,"photo variant evidence");
    check(unique.filter(v=>v.kind==="unique_name_candidate").length===1,"unique texture evidence");
    check(!ambiguous.some(v=>v.kind==="unique_name_candidate"),"ambiguous texture promoted");
    check([...photo,...unique].every(v=>v.runtime_verified===0&&v.wall_state_verified===0),"runtime or wall approval drift");
    const previewMount=document.createElement("div");
    previewMount.style.cssText="position:fixed;top:0;left:0;width:700px;height:700px;overflow:auto;background:white;z-index:101";
    document.body.appendChild(previewMount);
    const previewRoot=createRoot(previewMount);
    try{
      const photoDetail=await query("/v1/items/"+fixture!.photo_id,"CNzh");
      previewRoot.render(<Detail key={fixture!.photo_id} tab="items" data={photoDetail} locale="CNzh"/>);
      await wait(()=>previewMount.querySelectorAll("#static-preview-select option").length===8, "()=>previewMount.querySelectorAll(\"#static-preview-select option\").length===8");
      await wait(()=>!!previewMount.querySelector<HTMLImageElement>('[aria-label="静态图片证据"] img'), "()=>!!previewMount.querySelector<HTMLImageElement>('[aria-label=\"静态图片证据\"] img')");
      const firstImage=previewMount.querySelector<HTMLImageElement>('[aria-label="静态图片证据"] img')!;
      await firstImage.decode();
      check(firstImage.naturalWidth>0&&firstImage.naturalHeight>0,"static photo decode");
      const initial=firstImage.src;
      const select=previewMount.querySelector<HTMLSelectElement>("#static-preview-select")!;
      select.value="7";select.dispatchEvent(new Event("change",{bubbles:true}));
      // Different body selectors may share identical PNG bytes; compare to expected verified bytes.
      const expected=await loadVerifiedImage(str(photo.filter(v=>v.kind==="photo_static_preview")[7].path,""));
      await wait(()=>previewMount.querySelector<HTMLImageElement>('[aria-label="静态图片证据"] img')?.src===expected, "()=>previewMount.querySelector<HTMLImageElement>('[aria-label=\"静态图片证据\"] img')?.src===expected");
      await previewMount.querySelector<HTMLImageElement>('[aria-label="静态图片证据"] img')!.decode();
      check(!!initial,"initial photo missing");
      const uniqueDetail=await query("/v1/items/"+fixture!.unique_id,"CNzh");
      previewRoot.render(<Detail key={fixture!.unique_id} tab="items" data={uniqueDetail} locale="CNzh"/>);
      await wait(()=>previewMount.querySelectorAll("#static-preview-select option").length===1, "()=>previewMount.querySelectorAll(\"#static-preview-select option\").length===1");
      await wait(()=>!!previewMount.querySelector<HTMLImageElement>('[aria-label="静态图片证据"] img'), "()=>!!previewMount.querySelector<HTMLImageElement>('[aria-label=\"静态图片证据\"] img')");
      await previewMount.querySelector<HTMLImageElement>('[aria-label="静态图片证据"] img')!.decode();
      check(previewMount.textContent!.includes("唯一名称候选"),"unique preview label");
      const pairs=await invoke<Row[]>("catalog_clothing_textures",{itemId:fixture!.ambiguous_id});
      check(pairs.length===2&&pairs.every(v=>v.runtime_verified===0),"dual family static scope");
      check(pairs.some(v=>v.family==="FtrIcon"&&v.width===128&&v.height===128),"FtrIcon dimensions");
      check(pairs.some(v=>v.family==="ClosetIcon"&&v.width===256&&v.height===256),"ClosetIcon dimensions");
      const detail=await query("/v1/items/"+fixture!.ambiguous_id,"CNzh");
      previewRoot.render(<Detail key={fixture!.ambiguous_id} tab="items" data={detail} locale="CNzh"/>);
      await wait(()=>previewMount.querySelectorAll("#clothing-family-select option").length===2, "()=>previewMount.querySelectorAll(\"#clothing-family-select option\").length===2");
      const pairImage=()=>previewMount.querySelector<HTMLImageElement>('[aria-label="服装双资源族"] img');
      const ftr=await loadVerifiedImage(str(pairs.find(v=>v.family==="FtrIcon")?.path,""));
      await wait(()=>pairImage()?.src===ftr, "()=>pairImage()?.src===ftr");
      await pairImage()!.decode();
      check(pairImage()!.naturalWidth===128&&pairImage()!.naturalHeight===128,"FtrIcon WebView decode");
      const familySelect=previewMount.querySelector<HTMLSelectElement>("#clothing-family-select")!;
      familySelect.value="ClosetIcon";familySelect.dispatchEvent(new Event("change",{bubbles:true}));
      const closet=await loadVerifiedImage(str(pairs.find(v=>v.family==="ClosetIcon")?.path,""));
      await wait(()=>pairImage()?.src===closet, "()=>pairImage()?.src===closet");
      await pairImage()!.decode();
      check(pairImage()!.naturalWidth===256&&pairImage()!.naturalHeight===256,"ClosetIcon WebView decode");
      const gridPage=await invoke<Page>("catalog_browser_page",{route:"/v1/items",query:{q:String(fixture!.ambiguous_id),limit:50}});
      const thumb=object(gridPage.items.find(v=>v.item_id===fixture!.ambiguous_id)?.thumbnail);
      check(thumb.evidence==="clothing_ftr_static_family"&&thumb.runtime_verified===0,"clothing grid provenance");
      check(thumb.path===pairs.find(v=>v.family==="FtrIcon")?.path,"grid family selection");
      previewRoot.render(<GridPicture thumb={thumb}/>);
      await wait(()=>previewMount.querySelector<HTMLImageElement>(".grid-picture img")?.src===ftr, "()=>previewMount.querySelector<HTMLImageElement>(\".grid-picture img\")?.src===ftr");
      const gridImage=previewMount.querySelector<HTMLImageElement>(".grid-picture img")!;
      await gridImage.decode();
      check(gridImage.naturalWidth===128&&gridImage.naturalHeight===128,"clothing grid decode");
      check(previewMount.textContent!.includes("FtrIcon 静态资源"),"clothing grid evidence label");
      const remake=await invoke<Row[]>("catalog_static_preview",{itemId:fixture!.remake_id});
      check(remake.length===1&&remake[0].kind==="remake_zero_static_preview"&&remake[0].body_index===0&&remake[0].fabric_index===0&&remake[0].runtime_verified===0,"remake zero static evidence");
      const remakeDetail=await query("/v1/items/"+fixture!.remake_id,"CNzh");
      previewRoot.render(<Detail key={fixture!.remake_id} tab="items" data={remakeDetail} locale="CNzh"/>);
      const remakeImage=await loadVerifiedImage(str(remake[0].path,""));
      await wait(()=>previewMount.querySelector<HTMLImageElement>('[aria-label="静态图片证据"] img')?.src===remakeImage, "()=>previewMount.querySelector<HTMLImageElement>('[aria-label=\"静态图片证据\"] img')?.src===remakeImage");
      await previewMount.querySelector<HTMLImageElement>('[aria-label="静态图片证据"] img')!.decode();
      check(previewMount.textContent!.includes("零号改造静态预览"),"remake detail evidence label");
      const outfit=await invoke<Row[]>("catalog_static_preview",{itemId:fixture!.outfit_id});
      check(outfit.length===1&&outfit[0].kind==="derived_blender_npc_outfit_preview"&&outfit[0].native_icon_verified===0&&outfit[0].runtime_verified===0,"outfit derived preview evidence");
      const model=await invoke<Row|null>("catalog_outfit_model_info",{itemId:fixture!.outfit_id});
      check(model!==null&&model.geometry_kind==="native_form_composite"&&model.runtime_verified===0&&model.sha256===outfit[0].source_glb_sha256,"verified model metadata");
      const rawModel=await invoke<ArrayBuffer>("catalog_outfit_model_bytes",{itemId:fixture!.outfit_id});
      check(rawModel instanceof ArrayBuffer&&rawModel.byteLength>=20,"binary model IPC");
      const header=new DataView(rawModel);
      check(header.getUint32(0,true)===0x46546c67&&header.getUint32(4,true)===2&&header.getUint32(8,true)===rawModel.byteLength,"GLB header");
      const modelDigest=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",rawModel))).map(b=>b.toString(16).padStart(2,"0")).join("");
      check(modelDigest===model!.sha256,"WebView GLB digest");
      check(await invoke<Row|null>("catalog_outfit_model_info",{itemId:14735})===null,"unknown model absent");
      let badModel=false;try{await invoke<ArrayBuffer>("catalog_outfit_model_bytes",{itemId:-1});}catch{badModel=true;}
      check(badModel,"invalid model ID rejected");
      const outfitDetail=await query("/v1/items/"+fixture!.outfit_id,"CNzh");
      previewRoot.render(<Detail key={fixture!.outfit_id} tab="items" data={outfitDetail} locale="CNzh"/>);
      const outfitImage=await loadVerifiedImage(str(outfit[0].path,""));
      await wait(()=>previewMount.querySelector<HTMLImageElement>('[aria-label="静态图片证据"] img')?.src===outfitImage, "()=>previewMount.querySelector<HTMLImageElement>('[aria-label=\"静态图片证据\"] img')?.src===outfitImage");
      await previewMount.querySelector<HTMLImageElement>('[aria-label="静态图片证据"] img')!.decode();
      check(previewMount.textContent!.includes("NPC 服装派生预览"),"outfit detail evidence label");
      const modelSection=()=>previewMount.querySelector<HTMLElement>('[aria-label="3D 模型预览"]');
      await wait(()=>!!modelSection(), "()=>!!modelSection()");
      modelSection()!.scrollIntoView({block:"center"});
      modelSection()!.querySelector<HTMLButtonElement>("button")!.click();
      await wait(()=>{const state=modelSection()?.querySelector<HTMLElement>(".outfit-model-canvas")?.dataset.status;if(state?.startsWith("error:"))throw new Error("GLB viewer initialization: "+state);return state==="ready";}, "()=>modelSection()?.querySelector<HTMLElement>(\".outfit-model-canvas\")?.dataset.status===\"ready\"");
      const canvasHost=modelSection()!.querySelector<HTMLElement>(".outfit-model-canvas")!;
      check(Number(canvasHost.dataset.drawCalls)>0&&Number(canvasHost.dataset.triangles)>0,"actual WebGL draw calls");
      const canvas=canvasHost.querySelector<HTMLCanvasElement>("canvas")!;
      const gl=canvas.getContext("webgl2");
      check(!!gl&&canvas.width>0&&canvas.height>0,"actual WebGL2 canvas");
      const pixels=new Uint8Array(canvas.width*canvas.height*4);
      gl!.readPixels(0,0,canvas.width,canvas.height,gl!.RGBA,gl!.UNSIGNED_BYTE,pixels);
      let visible=0;const colors=new Set<number>();
      for(let i=0;i<pixels.length;i+=4){if(pixels[i+3]>0){visible++;colors.add((pixels[i]<<16)|(pixels[i+1]<<8)|pixels[i+2]);}}
      check(visible>64&&colors.size>=8,"actual WebGL rendered model pixels");
      const buttons=modelSection()!.querySelectorAll<HTMLButtonElement>("button");
      check(!buttons[1].disabled,"reset camera enabled");buttons[1].click();
      buttons[0].click();await wait(()=>!modelSection()?.querySelector("canvas"), "click();await wait(()=>!modelSection()?.querySelector(\"canvas\")");
      check(!canvas.isConnected,"GLB viewer canvas disposed");
      console.log("NPC_OUTFIT_WEBGL_SMOKE",JSON.stringify({visible,colors:colors.size}));
      for(const [id,rows,kind,label] of [[fixture!.photo_id,photo,"photo_body0_static_preview","照片静态预览"],[fixture!.unique_id,unique,"unique_name_static_candidate","唯一名称候选"],[fixture!.remake_id,remake,"remake_zero_static_preview","零号改造静态预览"],[fixture!.outfit_id,outfit,"derived_blender_npc_outfit_preview","NPC 服装派生预览"]] as const){
        const page=await invoke<Page>("catalog_browser_page",{route:"/v1/items",query:{q:String(id),limit:50}});
        const t=object(page.items.find(v=>v.item_id===id)?.thumbnail);
        const expectedRow=rows.find(v=>kind==="photo_body0_static_preview"?v.kind==="photo_static_preview"&&v.body_index===0:kind==="remake_zero_static_preview"?v.kind==="remake_zero_static_preview":kind==="derived_blender_npc_outfit_preview"?v.kind==="derived_blender_npc_outfit_preview":v.kind==="unique_name_candidate");
        check(t.evidence===kind&&t.path===expectedRow?.path&&t.runtime_verified===0,"static grid association");
        const image=await loadVerifiedImage(str(t.path,""));
        previewRoot.render(<GridPicture thumb={t}/>);
        await wait(()=>previewMount.querySelector<HTMLImageElement>(".grid-picture img")?.src===image, "()=>previewMount.querySelector<HTMLImageElement>(\".grid-picture img\")?.src===image");
        await previewMount.querySelector<HTMLImageElement>(".grid-picture img")!.decode();
        check(previewMount.textContent!.includes(label),"static grid evidence label");
      }
    }finally{previewRoot.unmount();previewMount.remove();}
    let fullAudit="";
    if(fixture!.outfit_models){
      const auditHost=document.createElement("div");
      auditHost.style.cssText="position:fixed;top:0;left:0;width:128px;height:128px;z-index:102";
      document.body.appendChild(auditHost);
      const controller=new AbortController();
      try{
        const mod=await import("./outfitViewerAudit.mjs");
        const result=await mod.auditOutfitModels(auditHost,fixture!.outfit_models,id=>invoke<ArrayBuffer>("catalog_outfit_model_bytes",{itemId:id}),controller.signal);
        check(result.passed===165&&result.independent===128&&result.form_composite===37,"full WebGL partition");
        fullAudit="; FULL_OUTFIT_WEBGL "+JSON.stringify(result);
      }finally{controller.abort();auditHost.remove();}
    }
    let generalAudit="";
    if(fixture!.general_models){
      const models=fixture!.general_models;
      check(models.length===119&&general===113&&coverage.items.mapped===11069&&coverage.items.missing===109,"required general model coverage");
      const host=document.createElement("div");
      host.style.cssText="position:fixed;top:0;left:0;width:128px;height:128px;z-index:104";
      document.body.appendChild(host);
      const controller=new AbortController();
      try{
        let gaps=0,samples=0;
        for(const r of models){
          const info=await invoke<Row|null>("catalog_model_info",{itemId:r.item_id});
          check(!!info&&info!.sha256===r.source_glb_sha256&&info!.path===r.model_path&&info!.geometry_kind==="verified_textured_archive","general model metadata");
          check(await invoke<Row|null>("catalog_outfit_model_info",{itemId:r.item_id})===null,"legacy outfit scope");
          const previews=await invoke<Row[]>("catalog_static_preview",{itemId:r.item_id});
          check(previews.some(v=>v.kind==="derived_blender_model_preview"&&v.path===r.path&&v.sha256===r.sha256&&v.runtime_verified===0),"general static preview");
          const src=await invoke<string>("catalog_image",{path:r.path});
          const raw=Uint8Array.from(atob(src.split(",")[1]),ch=>ch.charCodeAt(0));
          const digest=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",raw))).map(v=>v.toString(16).padStart(2,"0")).join("");
          check(digest===r.sha256,"general PNG IPC digest");
          const img=new Image();img.src=src;await img.decode();
          check(img.naturalWidth===256&&img.naturalHeight===256,"general PNG WebView decode");
          const page=await invoke<Page>("catalog_browser_page",{route:"/v1/items",query:{q:String(r.item_id),limit:50}});
          const thumb=object(page.items.find(v=>v.item_id===r.item_id)?.thumbnail);
          if(r.scope==="remaining_gap"){
            check(thumb.evidence==="derived_blender_model_preview"&&thumb.path===r.path&&thumb.sha256===r.sha256,"new gap grid association");gaps++;
          }else{
            check(r.scope==="furniture_pilot"&&typeof thumb.path==="string"&&thumb.evidence!=="derived_blender_model_preview","furniture original thumbnail preserved");samples++;
          }
        }
        const mod=await import("./outfitViewerAudit.mjs");
        const result=await mod.auditOutfitModels(host,models,id=>invoke<ArrayBuffer>("catalog_model_bytes",{itemId:id}),controller.signal,"general");
        check(result.passed===119&&result.general===119&&gaps===113&&samples===6,"full general model partition");
        generalAudit="; GENERAL_MODEL_WEBGL "+JSON.stringify({...result,new_thumbnails:gaps,existing_thumbnails_preserved:samples,png_decoded:119});
      }finally{controller.abort();host.remove();}
    }
    let bridgeAudit="";
    if(fixture!.bridge_groups){
      const groups=fixture!.bridge_groups;
      check(groups.length===8&&new Set(groups.map(g=>g.item_id)).size===8,"bridge family partition");
      const mount=document.createElement("div");
      mount.style.cssText="position:fixed;top:0;left:0;width:640px;height:480px;background:white;z-index:105";
      document.body.appendChild(mount);
      const view=createRoot(mount);
      let passed=0;
      try{
        for(const g of groups){
          check(g.variants.length===6&&new Set(g.variants.map(v=>v.variant_id)).size===6,"bridge variant partition");
          view.render(<OutfitModel key={g.item_id} itemId={g.item_id}/>);
          const selector=()=>mount.querySelector<HTMLSelectElement>('[data-item-id="'+g.item_id+'"] select[aria-label="桥梁模型变体"]');
          const canvasHost=()=>mount.querySelector<HTMLDivElement>(".outfit-model-canvas");
          await wait(()=>!!selector()&&selector()!.options.length===6,"bridge selector "+g.item_id);
          check(selector()!.value===g.default_preview_variant,"bridge default "+g.item_id+" actual="+selector()!.value+" expected="+g.default_preview_variant);
          const button=Array.from(mount.querySelectorAll("button")).find(b=>b.textContent==="打开 3D 模型");
          check(!!button,"open bridge viewer");button!.click();
          for(const v of g.variants){
            const raw=await invoke<ArrayBuffer>("catalog_bridge_variant_bytes",{itemId:g.item_id,variantId:v.variant_id});
            const digest=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",raw))).map(b=>b.toString(16).padStart(2,"0")).join("");
            check(digest===v.glb_sha256,"bridge IPC SHA256 "+v.variant_id);
            if(selector()!.value!==v.variant_id){
              selector()!.value=v.variant_id;selector()!.dispatchEvent(new Event("change",{bubbles:true}));
            }
            await wait(()=>canvasHost()?.dataset.status==="ready"&&canvasHost()?.dataset.variantId===v.variant_id,"bridge actual switch "+g.item_id+"/"+v.variant_id);
            check(Number(canvasHost()!.dataset.drawCalls)>0&&Number(canvasHost()!.dataset.triangles)>0&&canvasHost()!.querySelectorAll("canvas").length===1,"bridge WebGL draw");
            passed++;
          }
          const close=Array.from(mount.querySelectorAll("button")).find(b=>b.textContent==="关闭 3D");
          check(!!close,"close bridge viewer");close!.click();
          await wait(()=>!canvasHost(),"bridge viewer disposal");
        }
        check(passed===48,"all bridge variants");
        bridgeAudit="; BRIDGE_VARIANT_WEBVIEW "+JSON.stringify({families:groups.length,passed});
      }finally{view.unmount();mount.remove();}
    }
    let npcAudit="";
    if(fixture!.npc_photos){
      const expected=fixture!.npc_photos;
      check(expected.length===7,"NPC source fixture count");
      const mount=document.createElement("div");
      mount.style.cssText="position:fixed;top:0;left:0;width:700px;height:700px;overflow:auto;background:white;z-index:103";
      document.body.appendChild(mount);
      const view=createRoot(mount);
      const identities=[...new Set(expected.map(r=>str(r.res_name)))];
      const hashes=new Set<string>();let passed=0;
      try{
        for(const identity of identities){
          const detail=await query("/v1/npcs/"+identity,"CNzh");
          const actual=records(detail.original_photos);
          const wanted=expected.filter(r=>r.res_name===identity);
          check(actual.length===wanted.length,"NPC source count "+identity);
          for(const r of wanted){
            const found=actual.find(v=>v.source_index===r.source_index);
            check(!!found&&found.label===r.label&&found.sha256===r.sha256&&found.photo_item_id===r.photo_item_id&&found.native_icon_verified===false&&found.runtime_verified===false,"NPC photo source identity "+str(r.label));
            const path=str(found!.path,"");
            const src=await invoke<string>("catalog_image",{path});
            const raw=Uint8Array.from(atob(src.split(",")[1]),ch=>ch.charCodeAt(0));
            const hash=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",raw))).map(v=>v.toString(16).padStart(2,"0")).join("");
            check(hash===r.sha256,"NPC IPC SHA256 "+str(r.label));
            hashes.add(hash);
          }
          view.render(<Detail key={identity} tab="npcs" data={detail} locale="CNzh"/>);
          const section=()=>mount.querySelector('[aria-label="NPC 原版照片"]');
          await wait(()=>!!section(),"NPC photo detail "+identity);
          for(let i=0;i<actual.length;i++){
            if(actual.length>1){
              const select=section()?.querySelector<HTMLSelectElement>("#npc-photo-source");
              check(!!select&&select!.options.length===actual.length,"NPC source selector");
              select!.value=String(i);select!.dispatchEvent(new Event("change",{bubbles:true}));
            }
            const expectedSrc=await loadVerifiedImage(str(actual[i].path,""));
            await wait(()=>section()?.querySelector<HTMLImageElement>("img")?.src===expectedSrc,"NPC photo switch "+str(actual[i].label));
            const img=section()!.querySelector<HTMLImageElement>("img")!;
            await img.decode();
            check(img.naturalWidth===256&&img.naturalHeight===256,"NPC photo dimensions");
            check(section()!.textContent!.includes(str(actual[i].label))&&section()!.textContent!.includes("并非原版运行时头像"),"NPC photo evidence label");
            passed++;
          }
        }
        check(passed===7&&hashes.size===6&&identities.length===6,"NPC full photo partition");
        npcAudit="; NPC_PHOTO_WEBVIEW "+JSON.stringify({source_rows:passed,photos:hashes.size,res_names:identities.length});
      }finally{view.unmount();mount.remove();}
    }
    const n=await invoke<Page>("catalog_query",{route:"/v1/npcs",query:{locale:"JPja",limit:1}});
    check(n.total===489&&n.items.length===1,"NPC query");
    const recipe=await invoke<Page>("catalog_query",{route:"/v1/recipes",query:{locale:"USen",limit:1}});
    check(recipe.total===924&&recipe.items.length===1,"recipe query");
    let rejected=false;try{await invoke<string>("catalog_image",{path:"assets/images/../../README.md"});}catch{rejected=true;}
    check(rejected,"invalid path must be rejected");
    await invoke("smoke_finish",{passed:true,message:"React mounted; actual virtual first/last item and bounded DOM; coverage "+JSON.stringify(coverage)+"; item/NPC/recipe IPC, grid provenance, coalesced cache, two derived PNG decodes, static photo selector and unique PNG WebView decode, ambiguity excluded from unique API, dual family selector and both original PNG decodes, FtrIcon/photo/unique/remake-zero/outfit grid decode and provenance, binary GLB SHA256 readback, actual textured WebGL2 pixels and viewer disposal, traversal rejected"+fullAudit+generalAudit+bridgeAudit+npcAudit});
  }catch(e){await invoke("smoke_finish",{passed:false,message:String(e)});}
}
createRoot(document.getElementById("root")!).render(<App/>);
void runSmoke();
