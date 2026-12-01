// Browser UI contract smoke test with mocked Tauri IPC. Not a desktop WebView test.
import { chromium } from "playwright";
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {pathToFileURL} from "node:url";
import path from "node:path";
const data=JSON.parse(await readFile("crates/catalog-core/data/common_remake.json","utf8"));
const browser=await chromium.launch({headless:true});
try {
 const page=await browser.newPage();
 const errors=[];
 page.on("pageerror",e=>errors.push(String(e)));
 await page.addInitScript(({patterns,categories,texts})=>{
   window.__calls=[];
   window.__TAURI__={core:{invoke:async(name,args)=>{
     window.__calls.push({name,args});
     if(name==="load_candidate")return;
     if(name==="common_remake"){
       const local=texts.filter(t=>t.locale===args.locale);
       return {patterns,categories:categories.map(c=>({...c,name:local.find(t=>t.member.endsWith("CmnFabricCategory.msbt")&&t.label==="Cmn_"+String(c.category_id).padStart(4,"0"))?.text_plain??null}))};
     }
     if(name==="load_common_fabric_png"){
       if(args.index===218)throw Error("PNG SHA256 mismatch");
       const pattern=patterns.find(p=>p.pattern_id===args.index);
       if(!pattern)throw Error("unknown pattern");
       // A tiny valid PNG fixture, not original artwork.
       return {pattern_id:args.index,resource_name:pattern.resource_name,native_name:"fixture",sha256:"fixture",bytes:Array.from(atob("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jRZkAAAAASUVORK5CYII="),c=>c.charCodeAt(0))};
     }
     if(name==="preview_common_pattern"){
       if(args.context!=="inventory"||args.index>=220)throw Error("invalid context or pattern");
       const bytes=Uint8Array.from(args.recordHex.match(/../g).map(x=>parseInt(x,16)));
       const view=new DataView(bytes.buffer);
       const old=view.getUint32(4,true);
       view.setUint32(4,((old&~0x1ff8)|8|(args.index<<5))>>>0,true);
       return {after_hex:Array.from(bytes,b=>b.toString(16).padStart(2,"0")).join(""),write_allowed:false};
     }
     throw Error("unexpected IPC "+name);
   }}};
 },data);
 await page.goto(pathToFileURL(path.resolve("apps/instance-editor/frontend/index.html")).href);
 await page.locator("#load").click();
 await page.waitForFunction(()=>document.getElementById("status").textContent==="候选数据库已验证");
 await page.locator("#load-common").click();
 await page.waitForFunction(()=>document.querySelectorAll("#common-pattern option").length===220);
 assert.equal(await page.locator("#common-category option[value='1']").textContent(),"波点");
 await page.locator("#common-category").selectOption("1");
 assert.ok(await page.locator("#common-pattern option").count()<220);
 await page.locator("#common-category").selectOption("all");
 await page.locator("#load-fabric-grid").click();
 await page.waitForFunction(()=>document.getElementById("fabric-grid-status").textContent==="已验证 219/220 · 失败 1");
 assert.equal(await page.locator("#fabric-grid button").count(),220);
 assert.equal(await page.locator("#fabric-grid button[data-pattern='218']").isDisabled(),true);
 await page.locator("#fabric-grid button[data-pattern='219']").click();
 assert.equal(await page.locator("#common-pattern").inputValue(),"219");
 assert.equal(await page.locator("#fabric-grid button[data-pattern='219']").getAttribute("aria-pressed"),"true");
 assert.match(await page.locator("#common-description").textContent(),/Index 219/);
 const before=await page.locator("#record").inputValue();
 await page.locator("#preview-common").click();
 await page.waitForFunction(()=>!document.getElementById("apply").disabled);
 const calls=await page.evaluate(()=>window.__calls);
 assert.deepEqual(calls.at(-1),{name:"preview_common_pattern",args:{recordHex:before,context:"inventory",index:219}});
 await page.locator("#apply").click();
 const after=await page.locator("#record").inputValue();
 assert.notEqual(after,before);
 await page.locator("#undo").click();
 assert.equal(await page.locator("#record").inputValue(),before);
 await page.locator("#redo").click();
 assert.equal(await page.locator("#record").inputValue(),after);
 await page.locator("#context").selectOption("field_flower");
 assert.equal(await page.locator("#preview-common").isDisabled(),true);
 await page.locator("#resource-root").fill("different-root");
 assert.equal(await page.locator("#fabric-grid button").count(),0);
 await page.locator("#common-category").selectOption("1");
 await page.locator("#load-fabric-grid").click();
 await page.waitForFunction(()=>document.querySelectorAll("#fabric-grid button").length>0);
 await page.locator("#locale").selectOption("JPja");
 assert.equal(await page.locator("#fabric-grid button").count(),0);
 assert.equal(await page.locator("#common-category").isDisabled(),true);
 await page.locator("#load-common").click();
 await page.waitForFunction(()=>document.querySelectorAll("#common-pattern option").length===220);
 assert.notEqual(await page.locator("#common-category option[value='1']").textContent(),"波点");
 assert.deepEqual(errors,[]);
 console.log("Browser UI smoke passed: locale, category, 220 patterns, verified image grid, failed texture, selection, resource/locale invalidation, preview IPC, undo/redo, context gate");
} finally {await browser.close();}
