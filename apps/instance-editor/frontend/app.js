"use strict";
const $=id=>document.getElementById(id);
const invoke=(name,args)=>window.__TAURI__.core.invoke(name,args);
const inventory=[["quantity","堆叠数量",["value"]],["set_counter","设置使用次数",["value"]],["add_counter","增加使用次数",["delta"]],["clear_counter","清除使用次数",[]],["remake","家具改造",["mode","value","special"]]];
const flower=[["flower_genes","花卉基因",["genes"]],["increment_flower_counter","增加花卉计数",[]],["set_flower_slot","设置花卉位图",["slot"]],["clear_flower_score","清除花卉分数",[]]];
let ready=false,busy=false,last=null;
function refresh(){ for(const input of document.querySelectorAll("input,select"))input.disabled=busy;$("load").disabled=busy;$("inspect").disabled=!ready||busy;$("preview").disabled=!ready||busy;$("apply").disabled=!last||busy; }
function clearPreview(){last=null;$("result").textContent="尚未生成预览";refresh();}
function invalidate(){ $("fields").textContent="请重新解析实例";clearPreview(); }
function entries(){return $("context").value==="inventory"?inventory:flower}
function fields(){const selected=entries().find(x=>x[0]===$("operation").value);$("arguments").replaceChildren();for(const k of selected[2]){const l=document.createElement("label");l.textContent=k;const i=document.createElement("input");i.dataset.key=k;i.type=k==="special"?"checkbox":k==="genes"?"text":"number";i.value=k==="genes"?"0,1,2,1":"0";i.addEventListener("input",clearPreview);l.append(i);$("arguments").append(l);}clearPreview();}
function ops(){ $("operation").replaceChildren(...entries().map(([v,t])=>new Option(t,v)));fields(); }
async function run(action){if(busy)return;busy=true;$("error").textContent="";refresh();try{await action();}catch(e){$("error").textContent=String(e);}finally{busy=false;refresh();}}
$("load").onclick=()=>run(async()=>{ready=false;invalidate();$("status").textContent="验证中";try{await invoke("load_candidate",{dbPath:$("db").value,manifestPath:$("manifest").value});ready=true;$("status").textContent="候选数据库已验证";}catch(e){$("status").textContent="加载失败";throw e;}});
$("inspect").onclick=()=>run(async()=>{const v=await invoke("inspect_instance",{recordHex:$("record").value,context:$("context").value});$("fields").textContent=JSON.stringify(v,null,2);});
$("preview").onclick=()=>run(async()=>{clearPreview();const operation={kind:$("operation").value};for(const i of $("arguments").querySelectorAll("input")){const k=i.dataset.key;if(k==="special"){operation[k]=i.checked;continue;}if(k==="genes"){const values=i.value.split(",").map(x=>x.trim());if(values.length!==4||values.some(x=>! /^[012]$/.test(x)))throw new Error("请输入四个 0–2 的基因值");operation[k]=values.map(Number);continue;}if(!i.value.trim()||!Number.isInteger(Number(i.value)))throw new Error("参数必须为整数："+k);operation[k]=Number(i.value);}const v=await invoke("preview_instance",{request:{record_hex:$("record").value,context:$("context").value,operation}});last=v.after_hex;$("result").textContent=JSON.stringify(v,null,2);});
$("apply").onclick=()=>{if(last){$("record").value=last;invalidate();}};
$("record").oninput=invalidate;$("context").onchange=()=>{invalidate();ops();};$("operation").onchange=fields;
for(const id of ["db","manifest"])$(id).oninput=()=>{ready=false;$("status").textContent="路径已修改";invalidate();};
ops();refresh();
