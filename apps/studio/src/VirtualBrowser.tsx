import {useEffect,useRef,useState,type ReactNode} from "react";
type Row=Record<string,unknown>;
type Page={total:number;limit:number;offset:number;items:Row[]};
const CHUNK=100,MAX_PAGES=8,OVERSCAN=2;
export function windowRange(total:number,columns:number,rowHeight:number,scrollTop:number,height:number){
  const rows=Math.ceil(total/columns);
  const first=Math.max(0,Math.min(rows,Math.floor(scrollTop/rowHeight)-OVERSCAN));
  const end=Math.min(rows,Math.ceil((scrollTop+height)/rowHeight)+OVERSCAN);
  return {first:first*columns,end:Math.min(total,Math.max(first,end)*columns),height:rows*rowHeight};
}
export function VirtualBrowser({grid,fetchPage,render,selectedKey,keyOf}:{grid:boolean;fetchPage:(offset:number,limit:number)=>Promise<Page>;render:(r:Row)=>ReactNode;selectedKey:string;keyOf:(r:Row)=>string}){
  const viewport=useRef<HTMLDivElement>(null);
  const cache=useRef(new Map<number,Page>());
  const pending=useRef(new Set<number>());
  const alive=useRef(true);
  const latest=useRef(fetchPage);latest.current=fetchPage;
  const [size,setSize]=useState({width:480,height:480});
  const [scroll,setScroll]=useState(0);
  const [total,setTotal]=useState<number|null>(null);
  const [revision,refresh]=useState(0);
  const [error,setError]=useState("");
  const [retry,setRetry]=useState(0);
  const columns=grid?Math.max(1,Math.floor(size.width/142)):1;
  const rowHeight=grid?194:68;
  const range=windowRange(total??CHUNK,columns,rowHeight,scroll,size.height);
  const from=Math.floor(range.first/CHUNK)*CHUNK;
  const to=Math.floor(Math.max(range.first,range.end-1)/CHUNK)*CHUNK;
  const wanted=useRef(new Set<number>());
  wanted.current=new Set(Array.from({length:Math.max(0,(to-from)/CHUNK+1)},(_,i)=>from+i*CHUNK));
  useEffect(()=>{
    alive.current=true;
    const el=viewport.current;
    if(!el)return;
    const resize=()=>setSize({width:el.clientWidth,height:el.clientHeight});
    resize();
    const observer=new ResizeObserver(resize);observer.observe(el);
    return()=>{alive.current=false;observer.disconnect();};
  },[]);
  useEffect(()=>{
    if(total===0)return;
    const needs=total===null?[0]:Array.from(wanted.current);
    for(const offset of needs){
      if(cache.current.has(offset)||pending.current.has(offset))continue;
      pending.current.add(offset);
      latest.current(offset,CHUNK).then(p=>{
        if(!alive.current)return;
        if(p.offset!==offset||p.limit!==CHUNK||p.total<0||p.items.length!==Math.min(CHUNK,Math.max(0,p.total-offset)))throw new Error("分页响应不完整");
        cache.current.delete(offset);cache.current.set(offset,p);
        for(const k of cache.current.keys()){
          if(cache.current.size<=MAX_PAGES)break;
          if(!wanted.current.has(k))cache.current.delete(k);
        }
        setTotal(p.total);refresh(n=>n+1);
      }).catch(e=>{if(alive.current)setError(String(e));}).finally(()=>pending.current.delete(offset));
    }
  },[from,to,total,retry]);
  const cards:ReactNode[]=[];
  if(total!==null)for(let i=range.first;i<range.end;i++){
    const p=cache.current.get(Math.floor(i/CHUNK)*CHUNK);
    const record=p?.items[i%CHUNK];
    const top=Math.floor(i/columns)*rowHeight;
    cards.push(<div key={i} className="virtual-cell" data-index={i} data-loaded={record?"true":"false"} data-selected={record&&keyOf(record)===selectedKey?"true":"false"} style={{position:"absolute",top,left:(i%columns)*100/columns+"%",width:100/columns+"%",height:rowHeight}}>
      {record?render(record):<div className="virtual-placeholder">读取中…</div>}
    </div>);
  }
  return <div className="virtual-wrapper">
    {error&&<div role="alert" className="notice">{error}<button onClick={()=>{setError("");setRetry(n=>n+1);}}>重试</button></div>}
    <div ref={viewport} className={"virtual-viewport "+(grid?"resource-grid":"virtual-list")} onScroll={e=>setScroll(e.currentTarget.scrollTop)} aria-busy={total===null} data-revision={revision}>
      {total===null?<p className="empty">正在读取资源…</p>:total===0?<p className="empty">没有匹配资源。</p>:<div className="virtual-spacer" style={{height:range.height,position:"relative"}}>{cards}</div>}
    </div>
    <div className="pager">{total===null?"读取中":total===0?"0 条":(range.first+1)+"–"+range.end+" / "+total.toLocaleString()+" · 连续滚动"}</div>
  </div>;
}
