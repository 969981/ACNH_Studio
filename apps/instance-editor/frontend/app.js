"use strict";
const $=id=>document.getElementById(id);
const invoke=(name,args)=>window.__TAURI__.core.invoke(name,args);
const inventory=[["quantity","堆叠数量",["value"]],["set_counter","设置使用次数",["value"]],["add_counter","增加使用次数",["delta"]],["clear_counter","清除使用次数",[]],["remake","家具改造",["mode","value","special"]]];
const flower=[["flower_genes","花卉基因",["genes"]],["increment_flower_counter","增加花卉计数",[]],["set_flower_slot","设置花卉位图",["slot"]],["clear_flower_score","清除花卉分数",[]]];
let ready=false,busy=false,last=null,offset=0,total=0;let undo=[],redo=[];let selectedItem=null,variants=[],imageCache=new Map();
function refresh(){ for(const input of document.querySelectorAll("input,select"))input.disabled=busy;$("load").disabled=busy;$("inspect").disabled=!ready||busy;$("preview").disabled=!ready||busy;$("apply").disabled=!last||busy;$("diagnose").disabled=!ready||busy||$("context").value!=="inventory";$("preview-body").disabled=!ready||busy||$("context").value!=="inventory";$("variant").disabled=!ready||busy||!variants.length;$("load-image").disabled=!ready||busy||!variants.length;$("search").disabled=!ready||busy;$("previous").disabled=!ready||busy||offset===0;$("next").disabled=!ready||busy||offset+30>=total;$("undo").disabled=!ready||busy||!undo.length;$("redo").disabled=!ready||busy||!redo.length;for(const button of $("search-results").querySelectorAll("button"))button.disabled=!ready||busy; }
function clearPreview(){last=null;$("result").textContent="尚未生成预览";refresh();}
function invalidate(){$("diagnostic").textContent="请重新诊断"; $("fields").textContent="请重新解析实例";clearPreview(); }
function entries(){return $("context").value==="inventory"?inventory:flower}
function fields(){const selected=entries().find(x=>x[0]===$("operation").value);$("arguments").replaceChildren();for(const k of selected[2]){const l=document.createElement("label");l.textContent=k;const i=document.createElement("input");i.dataset.key=k;i.type=k==="special"?"checkbox":k==="genes"?"text":"number";i.value=k==="genes"?"0,1,2,1":"0";i.addEventListener("input",clearPreview);l.append(i);$("arguments").append(l);}clearPreview();}
function ops(){ $("operation").replaceChildren(...entries().map(([v,t])=>new Option(t,v)));fields(); }
async function run(action){if(busy)return;busy=true;$("error").textContent="";refresh();try{await action();}catch(e){$("error").textContent=String(e);}finally{busy=false;refresh();}}
$("load").onclick=()=>run(async()=>{ready=false;clearImages();resetSearch();resetHistory();invalidate();$("status").textContent="验证中";try{await invoke("load_candidate",{dbPath:$("db").value,manifestPath:$("manifest").value});ready=true;$("status").textContent="候选数据库已验证";}catch(e){$("status").textContent="加载失败";throw e;}});
$("inspect").onclick=()=>run(async()=>{const v=await invoke("inspect_instance",{recordHex:$("record").value,context:$("context").value});$("fields").textContent=JSON.stringify(v,null,2);});
$("preview").onclick=()=>run(async()=>{clearPreview();const operation={kind:$("operation").value};for(const i of $("arguments").querySelectorAll("input")){const k=i.dataset.key;if(k==="special"){operation[k]=i.checked;continue;}if(k==="genes"){const values=i.value.split(",").map(x=>x.trim());if(values.length!==4||values.some(x=>! /^[012]$/.test(x)))throw new Error("请输入四个 0–2 的基因值");operation[k]=values.map(Number);continue;}if(!i.value.trim()||!Number.isInteger(Number(i.value)))throw new Error("参数必须为整数："+k);operation[k]=Number(i.value);}const v=await invoke("preview_instance",{request:{record_hex:$("record").value,context:$("context").value,operation}});last=v.after_hex;$("result").textContent=JSON.stringify(v,null,2);});
$("special-state").onchange=()=>{$("diagnostic").textContent="请重新诊断";};
$("body-index").oninput=clearPreview;
$("diagnose").onclick=()=>run(async()=>{const d=await invoke("diagnose_remake",{recordHex:$("record").value,context:$("context").value,specialState:$("special-state").value});$("diagnostic").textContent=JSON.stringify(d,null,2);});
$("preview-body").onclick=()=>run(async()=>{clearPreview();const raw=$("body-index").value.trim();const index=Number(raw);if(!raw||!Number.isInteger(index)||index<0||index>7)throw new Error("主体索引必须为0–7的整数");const v=await invoke("preview_body",{recordHex:$("record").value,context:$("context").value,index});last=v.after_hex;$("result").textContent=JSON.stringify(v,null,2);});
function resetHistory(){undo=[];redo=[];}
function setRecord(value){$("record").value=value;invalidate();}
$("apply").onclick=()=>{if(last&&last!==$("record").value){const value=last;undo.push($("record").value);if(undo.length>100)undo.shift();redo=[];setRecord(value);}};
$("undo").onclick=()=>{if(undo.length){redo.push($("record").value);setRecord(undo.pop());}};
$("redo").onclick=()=>{if(redo.length){undo.push($("record").value);setRecord(redo.pop());}};
function hideImage(){$("variant-figure").hidden=true;$("variant-image").removeAttribute("src");$("image-evidence").textContent="";}
function clearImages(){hideImage();for(const value of imageCache.values())URL.revokeObjectURL(value.url);imageCache.clear();}
function clearVariants(){hideImage();selectedItem=null;variants=[];$("variant").replaceChildren();}
function setVariants(itemId,detail){clearVariants();selectedItem=itemId;variants=(detail.variants||[]).filter(v=>typeof v.path==="string"&&typeof v.sha256==="string");$("variant").replaceChildren(...variants.map((v,i)=>new Option(v.variant_key+" · "+(v.native_icon_verified?"原版图标":"非原版或派生预览")+" · "+v.path,String(i))));refresh();}
$("variant").onchange=hideImage;
$("resource-root").oninput=clearImages;
$("load-image").onclick=()=>run(async()=>{hideImage();const v=variants[Number($("variant").value)];if(!v||selectedItem===null)throw new Error("请选择具备 PNG 证据的变体");const root=$("resource-root").value.trim();if(!root)throw new Error("请输入本地资源根目录");const key=JSON.stringify([root,selectedItem,v.variant_key,v.path,v.sha256]);let entry=imageCache.get(key);if(!entry){const data=await invoke("load_variant_png",{resourceRoot:root,itemId:selectedItem,variantKey:v.variant_key,path:v.path});entry={url:URL.createObjectURL(new Blob([new Uint8Array(data.bytes)],{type:"image/png"})),kind:data.kind,native:data.native_icon_verified,sha:data.sha256};if(imageCache.size>=8){const first=imageCache.keys().next().value;URL.revokeObjectURL(imageCache.get(first).url);imageCache.delete(first);}imageCache.set(key,entry);}const mapping=await invoke("ordinary_variant",{itemId:selectedItem,body:v.body_index,fabric:v.fabric_index});if(mapping.variant_key!==v.variant_key)throw new Error("变体身份不一致");$("variant-image").src=entry.url;$("image-evidence").textContent=(entry.native?"原版图标证据":"非原版或派生预览")+" · "+entry.kind+" · SHA256 "+entry.sha+" · 静态候选参数 0x"+mapping.parameter_word_candidate.toString(16).padStart(4,"0").toUpperCase()+"（非实机写入许可）";$("variant-figure").hidden=false;});
window.addEventListener("beforeunload",clearImages);
function resetSearch(){clearVariants();offset=0;total=0;$("search-results").replaceChildren();$("search-count").textContent="";$("detail").textContent="请选择道具";}
async function search(page){const v=await invoke("search_items",{q:$("search-query").value,locale:$("locale").value,offset:page});offset=v.offset;total=v.total;$("search-count").textContent=total+" 条 · "+(total?offset+1:0)+"–"+Math.min(total,offset+v.items.length);$("search-results").replaceChildren();$("detail").textContent="请选择道具";clearVariants();for(const item of v.items){const button=document.createElement("button");button.textContent=item.item_id+" · "+(item.name||item.internal_name);button.onclick=()=>run(async()=>{const d=await invoke("item_detail",{itemId:item.item_id,locale:$("locale").value});$("detail").textContent=JSON.stringify(d,null,2);setVariants(item.item_id,d);});$("search-results").append(button);}}
$("search").onclick=()=>run(()=>search(0));
$("previous").onclick=()=>run(()=>search(Math.max(0,offset-30)));
$("next").onclick=()=>run(()=>search(offset+30));
for(const id of ["search-query","locale"])$(id).onchange=()=>{resetSearch();refresh();};
$("record").oninput=()=>{resetHistory();invalidate();};$("context").onchange=()=>{resetHistory();invalidate();ops();};$("operation").onchange=fields;
for(const id of ["db","manifest"])$(id).oninput=()=>{ready=false;resetSearch();resetHistory();$("status").textContent="路径已修改";invalidate();};
ops();refresh();
