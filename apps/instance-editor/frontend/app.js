"use strict";
const $=id=>document.getElementById(id);
const invoke=(name,args)=>window.__TAURI__.core.invoke(name,args);
const inventory=[["quantity","堆叠数量",["value"]],["set_counter","设置使用次数",["value"]],["add_counter","增加使用次数",["delta"]],["clear_counter","清除使用次数",[]],["remake","布料改造",["mode","value","special"]],["remake_combined","主体与布料联合改造",["body","mode","value","special"]]];
const flower=[["flower_genes","花卉基因",["genes"]],["increment_flower_counter","增加花卉计数",[]],["set_flower_slot","设置花卉位图",["slot"]],["clear_flower_score","清除花卉分数",[]]];
let commonCatalog=null, fabricEpoch=0;
const fabricUrls=new Set();
function clearFabricGrid(){fabricEpoch++;for(const url of fabricUrls)URL.revokeObjectURL(url);fabricUrls.clear();$("fabric-grid").replaceChildren();$("fabric-grid-status").textContent="";}
function markFabricSelection(){for(const b of $("fabric-grid").querySelectorAll("button"))b.setAttribute("aria-pressed",String(b.dataset.pattern===$("common-pattern").value));}
async function loadFabricGrid(){
    clearFabricGrid();
    const root=$("resource-root").value.trim();
    if(!root){$("fabric-grid-status").textContent="请输入已归档资源根目录";return;}
    const epoch=fabricEpoch,locale=$("locale").value;
    const options=Array.from($("common-pattern").options);
    const entries=options.map(o=>{
        const id=Number(o.value),button=document.createElement("button"),img=document.createElement("img"),label=document.createElement("span");
        button.type="button";button.dataset.pattern=o.value;button.setAttribute("aria-pressed",String(o.value===$("common-pattern").value));
        img.alt="";label.textContent=o.textContent;button.append(img,label);button.disabled=true;
        button.onclick=()=>{$("common-pattern").value=o.value;commonDescription();clearPreview();};
        $("fabric-grid").append(button);return {id,button,img,label};
    });
    let next=0,ok=0,failed=0;
    const valid=()=>epoch===fabricEpoch&&locale===$("locale").value;
    $("fabric-grid-status").textContent="正在校验图片 0/"+entries.length;
    async function worker(){while(valid()&&next<entries.length){
        const {id,button,img,label}=entries[next++];
        try{
            const p=await invoke("load_common_fabric_png",{resourceRoot:root,index:id});
            if(!valid())return;
            const original=commonCatalog.patterns.find(x=>x.pattern_id===id);
            if(p.pattern_id!==id||p.resource_name!==original?.resource_name)throw Error("图案身份不一致");
            const url=URL.createObjectURL(new Blob([new Uint8Array(p.bytes)],{type:"image/png"}));
            fabricUrls.add(url);img.src=url;button.title=p.native_name+" · SHA256 "+p.sha256;button.disabled=busy;ok++;
        }catch(e){if(!valid())return;label.textContent+=" · 图片不可用";button.title=String(e);failed++;}
        if(valid())$("fabric-grid-status").textContent="已验证 "+ok+"/"+entries.length+" · 失败 "+failed;
    }}
    await Promise.all(Array.from({length:Math.min(6,entries.length)},worker));
}
$("load-fabric-grid").onclick=()=>loadFabricGrid();

let namesReady=false,nameResult=null;
let ready=false,busy=false,last=null,offset=0,total=0;let undo=[],redo=[];let selectedItem=null,variants=[],imageCache=new Map();
function refresh(){ for(const input of document.querySelectorAll("input,select"))input.disabled=busy;$("load").disabled=busy;$("load-common").disabled=busy;$("load-fabric-grid").disabled=busy||!commonCatalog||!$("common-pattern").options.length;for(const b of $("fabric-grid").querySelectorAll("button"))b.disabled=busy||!b.querySelector("img").hasAttribute("src");$("common-category").disabled=busy||!commonCatalog;$("common-pattern").disabled=busy||!commonCatalog||!$("common-pattern").options.length;$("preview-common").disabled=!ready||busy||!commonCatalog||!$("common-pattern").options.length||$("context").value!=="inventory";$("inspect").disabled=!ready||busy;$("preview").disabled=!ready||busy;$("apply").disabled=!last||busy;$("diagnose").disabled=!ready||busy||$("context").value!=="inventory";$("preview-body").disabled=!ready||busy||$("context").value!=="inventory";$("variant").disabled=!ready||busy||!variants.length;$("load-image").disabled=!ready||busy||!variants.length;$("preview-variant").disabled=!ready||busy||!variants.length||$("context").value!=="inventory";$("search").disabled=!ready||busy;$("previous").disabled=!ready||busy||offset===0;$("next").disabled=!ready||busy||offset+30>=total;$("undo").disabled=!ready||busy||!undo.length;$("redo").disabled=!ready||busy||!redo.length;for(const button of $("search-results").querySelectorAll("button"))button.disabled=!ready||busy; $("load-names").disabled=!ready||busy; $("body-name-select").disabled=busy||!nameResult?.body?.length; $("fabric-name-select").disabled=busy||!nameResult?.fabric?.length; $("use-body-name").disabled=busy||!nameResult?.body?.length||$("context").value!=="inventory"; }
function clearPreview(){last=null;$("result").textContent="尚未生成预览";refresh();}
function invalidate(){$("diagnostic").textContent="请重新诊断"; $("fields").textContent="请重新解析实例";clearPreview(); }
function entries(){return $("context").value==="inventory"?inventory:flower}
function fields(){const selected=entries().find(x=>x[0]===$("operation").value);$("arguments").replaceChildren();for(const k of selected[2]){const l=document.createElement("label");l.textContent=k;const i=document.createElement("input");i.dataset.key=k;i.type=k==="special"?"checkbox":k==="genes"?"text":"number";i.value=k==="genes"?"0,1,2,1":"0";i.addEventListener("input",clearPreview);l.append(i);$("arguments").append(l);}clearPreview();}
function ops(){ $("operation").replaceChildren(...entries().map(([v,t])=>new Option(t,v)));fields(); }
async function run(action){if(busy)return;busy=true;$("error").textContent="";refresh();try{await action();}catch(e){$("error").textContent=String(e);}finally{busy=false;refresh();}}
$("load").onclick=()=>run(async()=>{ready=false;namesReady=false;$("names-status").textContent="未加载";clearImages();resetSearch();resetHistory();invalidate();$("status").textContent="验证中";try{await invoke("load_candidate",{dbPath:$("db").value,manifestPath:$("manifest").value});ready=true;$("status").textContent="候选数据库已验证";}catch(e){$("status").textContent="加载失败";throw e;}});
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
function clearNames(){nameResult=null;$("body-name-select").replaceChildren();$("fabric-name-select").replaceChildren();$("name-evidence").textContent="请先选择道具";}
function clearVariants(){clearNames();clearPreview();hideImage();selectedItem=null;variants=[];$("variant").replaceChildren();}
function showNameEvidence(){
    const row=nameResult?.body?.find(x=>String(x.selector_index)===$("body-name-select").value);
    const rep=nameResult?.photo_representative_candidates?.find(x=>String(x.selector_index)===$("body-name-select").value);
    const shared=nameResult?.shared_remake_candidates?.find(x=>String(x.selector_index)===$("body-name-select").value);
    const fabric=nameResult?.fabric?.find(x=>String(x.selector_index)===$("fabric-name-select").value);
    $("name-evidence").textContent=[
        row?.name?("主体原版键："+row.label+" · "+row.msbt_sha256):rep?.candidate_name?("照片代表名称候选（未确认调用归属）："+rep.candidate_name+" · "+rep.label):shared?.candidate_name?("共享改造名称候选（未确认调用归属）："+shared.candidate_name+" · "+shared.label+" · Remake "+shared.remake_id):"主体名称未恢复",
        fabric?.candidate_name?("布料候选："+fabric.candidate_name+" · "+fabric.label):"布料名称未恢复"
    ].join("；");
}
async function refreshNames(){
    clearNames();
    if(!namesReady||selectedItem===null)return;
    const id=selectedItem,locale=$("locale").value;
    const r=await invoke("remake_names",{itemId:id,locale});
    if(r.item_id!==id||r.locale!==locale||r.runtime_verified!==false||r.write_allowed!==false)throw Error("名称证据身份不一致");
    nameResult=r;
    $("body-name-select").replaceChildren(...r.body.map(x=>new Option(x.selector_index+" · "+(x.name||"名称未确认"),String(x.selector_index))));
    $("fabric-name-select").replaceChildren(...r.fabric.map(x=>new Option(x.selector_index+" · "+(x.candidate_name?x.candidate_name+"（候选）":"名称未确认"),String(x.selector_index))));
    showNameEvidence();refresh();
}
$("load-names").onclick=()=>run(async()=>{namesReady=false;clearNames();$("names-status").textContent="验证中";try{await invoke("load_remake_names",{dbPath:$("names-db").value,manifestPath:$("names-manifest").value});namesReady=true;$("names-status").textContent="名称证据已验证";await refreshNames();}catch(e){namesReady=false;$("names-status").textContent="加载失败";throw e;}});
for(const id of ["names-db","names-manifest"])$(id).oninput=()=>{namesReady=false;clearNames();$("names-status").textContent="路径已修改";refresh();};
$("body-name-select").onchange=showNameEvidence;$("fabric-name-select").onchange=showNameEvidence;
$("use-body-name").onclick=()=>{if(!nameResult||!$("body-name-select").value)return;const value=$("body-name-select").value;const hex=$("record").value.trim();if(!/^[0-9a-fA-F]{16}$/.test(hex)||parseInt(hex.slice(0,2),16)+256*parseInt(hex.slice(2,4),16)!==selectedItem||(parseInt(hex.slice(6,8),16)&3)!==0){$("error").textContent="当前记录不是所选普通道具身份";return;}$("body-index").value=value;clearPreview();};
function setVariants(itemId,detail){clearVariants();selectedItem=itemId;variants=(detail.variants||[]).filter(v=>typeof v.path==="string"&&typeof v.sha256==="string");$("variant").replaceChildren(...variants.map((v,i)=>new Option(v.variant_key+" · "+(v.native_icon_verified?"原版图标":"非原版或派生预览")+" · "+v.path,String(i))));refresh();}
$("variant").onchange=()=>{hideImage();clearPreview();};
$("preview-variant").onclick=()=>run(async()=>{clearPreview();const v=variants[Number($("variant").value)];if(!v||selectedItem===null)throw new Error("请选择变体");const result=await invoke("preview_selected_variant",{recordHex:$("record").value,itemId:selectedItem,body:v.body_index,fabric:v.fabric_index,context:$("context").value});last=result.after_hex;$("result").textContent=JSON.stringify(result,null,2);});
$("resource-root").oninput=()=>{clearImages();clearFabricGrid();};
$("load-image").onclick=()=>run(async()=>{hideImage();const v=variants[Number($("variant").value)];if(!v||selectedItem===null)throw new Error("请选择具备 PNG 证据的变体");const root=$("resource-root").value.trim();if(!root)throw new Error("请输入本地资源根目录");const key=JSON.stringify([root,selectedItem,v.variant_key,v.path,v.sha256]);let entry=imageCache.get(key);if(!entry){const data=await invoke("load_variant_png",{resourceRoot:root,itemId:selectedItem,variantKey:v.variant_key,path:v.path});entry={url:URL.createObjectURL(new Blob([new Uint8Array(data.bytes)],{type:"image/png"})),kind:data.kind,native:data.native_icon_verified,sha:data.sha256};if(imageCache.size>=8){const first=imageCache.keys().next().value;URL.revokeObjectURL(imageCache.get(first).url);imageCache.delete(first);}imageCache.set(key,entry);}const mapping=await invoke("ordinary_variant",{itemId:selectedItem,body:v.body_index,fabric:v.fabric_index});if(mapping.variant_key!==v.variant_key)throw new Error("变体身份不一致");$("variant-image").src=entry.url;$("image-evidence").textContent=(entry.native?"原版图标证据":"非原版或派生预览")+" · "+entry.kind+" · SHA256 "+entry.sha+" · 静态候选参数 0x"+mapping.parameter_word_candidate.toString(16).padStart(4,"0").toUpperCase()+"（非实机写入许可）";$("variant-figure").hidden=false;});
function commonDescription(){markFabricSelection();const id=Number($("common-pattern").value);const p=commonCatalog?.patterns.find(x=>x.pattern_id===id);$("common-description").textContent=p?p.resource_name+" · "+p.color1_label+" / "+p.color2_label+" · Mode 1 · Index "+p.pattern_id:"请选择图案";}
function commonFilter(){clearFabricGrid();const cat=$("common-category").value;const list=commonCatalog.patterns.filter(p=>cat==="all"||String(p.category_id)===cat);$("common-pattern").replaceChildren(...list.map(p=>new Option(p.pattern_id+" · "+p.resource_name,String(p.pattern_id))));commonDescription();clearPreview();}
$("load-common").onclick=()=>run(async()=>{commonCatalog=await invoke("common_remake",{locale:$("locale").value});$("common-category").replaceChildren(new Option("全部","all"),...commonCatalog.categories.filter(c=>commonCatalog.patterns.some(p=>p.category_id===c.category_id)).map(c=>new Option(c.name||c.label,String(c.category_id))));commonFilter();});
$("common-category").onchange=commonFilter;
$("common-pattern").onchange=()=>{commonDescription();clearPreview();};
$("preview-common").onclick=()=>run(async()=>{clearPreview();if(!$("common-pattern").value)throw new Error("请选择原版图案");const v=await invoke("preview_common_pattern",{recordHex:$("record").value,context:$("context").value,index:Number($("common-pattern").value)});last=v.after_hex;$("result").textContent=JSON.stringify(v,null,2);});
window.addEventListener("beforeunload",()=>{clearImages();clearFabricGrid();});
function resetSearch(){clearVariants();offset=0;total=0;$("search-results").replaceChildren();$("search-count").textContent="";$("detail").textContent="请选择道具";}
async function search(page){const v=await invoke("search_items",{q:$("search-query").value,locale:$("locale").value,offset:page});offset=v.offset;total=v.total;$("search-count").textContent=total+" 条 · "+(total?offset+1:0)+"–"+Math.min(total,offset+v.items.length);$("search-results").replaceChildren();$("detail").textContent="请选择道具";clearVariants();for(const item of v.items){const button=document.createElement("button");button.textContent=item.item_id+" · "+(item.name||item.internal_name);button.onclick=()=>run(async()=>{const d=await invoke("item_detail",{itemId:item.item_id,locale:$("locale").value});$("detail").textContent=JSON.stringify(d,null,2);setVariants(item.item_id,d);await refreshNames();});$("search-results").append(button);}}
$("search").onclick=()=>run(()=>search(0));
$("previous").onclick=()=>run(()=>search(Math.max(0,offset-30)));
$("next").onclick=()=>run(()=>search(offset+30));
for(const id of ["search-query","locale"])$(id).onchange=()=>{if(id==="locale"){clearFabricGrid();commonCatalog=null;$("common-category").replaceChildren();$("common-pattern").replaceChildren();$("common-description").textContent="请重新加载所选语言的图案目录";}resetSearch();refresh();};
$("record").oninput=()=>{resetHistory();invalidate();};$("context").onchange=()=>{resetHistory();invalidate();ops();};$("operation").onchange=fields;
for(const id of ["db","manifest"])$(id).oninput=()=>{ready=false;resetSearch();resetHistory();$("status").textContent="路径已修改";invalidate();};
ops();refresh();
