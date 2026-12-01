import { invoke } from "@tauri-apps/api/core";

// Cache only bytes already verified by the native IPC, for this exact catalog session.
// No persistent file cache; a new catalog session discards all old values.
const MAX_CHARS = 32 * 1024 * 1024;
const MAX_ENTRIES = 256;
const MAX_ACTIVE = 4;
let epoch = 0, active = 0, size = 0;
const values = new Map<string,string>();
const pending = new Map<string,Promise<string>>();
type Work = { path:string; key:string; epoch:number; resolve:(s:string)=>void; reject:(e:unknown)=>void };
const queue:Work[] = [];
export function resetImageCache(){
  epoch++;
  values.clear();pending.clear();size=0;
  while(queue.length)queue.shift()!.reject(new Error("catalog session changed"));
}
function remember(key:string,value:string){
  if(value.length>MAX_CHARS)return;
  while(values.size>=MAX_ENTRIES || size+value.length>MAX_CHARS){
    const k=values.keys().next().value;
    if(k===undefined)break;
    size-=values.get(k)!.length;values.delete(k);
  }
  values.set(key,value);size+=value.length;
}
function drain(){
  while(active<MAX_ACTIVE&&queue.length){
    const work=queue.shift()!;
    if(work.epoch!==epoch){work.reject(new Error("catalog session changed"));continue;}
    active++;
    invoke<string>("catalog_image",{path:work.path}).then(value=>{
      if(work.epoch!==epoch)throw new Error("catalog session changed");
      remember(work.key,value);work.resolve(value);
    }).catch(work.reject).finally(()=>{
      active--;pending.delete(work.key);drain();
    });
  }
}
export function loadVerifiedImage(path:string){
  const key=epoch+":"+path;
  const hit=values.get(key);
  if(hit!==undefined){values.delete(key);values.set(key,hit);return Promise.resolve(hit);}
  const existing=pending.get(key);
  if(existing)return existing;
  const result=new Promise<string>((resolve,reject)=>queue.push({path,key,epoch,resolve,reject}));
  pending.set(key,result);drain();return result;
}
