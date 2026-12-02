import * as THREE from "three";
import {parseOutfitGlb,releaseOutfit} from "./outfitViewer.mjs";

export async function auditOutfitModels(host,records,readBytes,signal,scope="outfit"){
  const expected=scope==="general"?119:165;
  if(!["general","outfit"].includes(scope)||records.length!==expected||new Set(records.map(r=>r.item_id)).size!==expected)throw new Error("full model scope");
  if(scope==="outfit"&&(records.filter(r=>r.geometry_kind==="native_form_composite").length!==37||records.filter(r=>r.geometry_kind==="independent_archive").length!==128))throw new Error("form partition");
  if(scope==="general"&&records.some(r=>r.geometry_kind!=="verified_textured_archive"))throw new Error("general model partition");
  const renderer=new THREE.WebGLRenderer({antialias:false,alpha:true,preserveDrawingBuffer:true});
  renderer.setPixelRatio(1);renderer.setSize(128,128);renderer.setClearColor(0x000000,0);
  renderer.outputColorSpace=THREE.SRGBColorSpace;host.appendChild(renderer.domElement);
  const gl=renderer.getContext(),pixels=new Uint8Array(128*128*4);
  const camera=new THREE.PerspectiveCamera(38,1,.01,100);camera.position.set(2.3,1.5,3);camera.lookAt(0,0,0);
  const scene=new THREE.Scene();scene.add(new THREE.HemisphereLight(0xffffff,0x536077,2.2));
  for(const [x,y,z,power] of [[3,4,5,3],[-3,2,-4,1.2]]){const l=new THREE.DirectionalLight(0xffffff,power);l.position.set(x,y,z);scene.add(l);}
  const rows=[],errors=[];
  try{
    for(const record of records){
      if(signal.aborted)throw new Error("full model audit cancelled");
      let model,group;
      try{
        const raw=await readBytes(record.item_id);
        const digest=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",raw))).map(b=>b.toString(16).padStart(2,"0")).join("");
        if(digest!==record.source_glb_sha256)throw new Error("binary digest mismatch");
        model=(await parseOutfitGlb(raw)).scene;
        let meshes=0,vertices=0;const textures=new Set();
        model.traverse(o=>{if(!o.isMesh)return;meshes++;vertices+=o.geometry.attributes.position?.count??0;
          for(const m of (Array.isArray(o.material)?o.material:[o.material]))if(m)for(const v of Object.values(m))if(v?.isTexture)textures.add(v);
        });
        if(!meshes||!vertices||!textures.size)throw new Error("missing textured geometry");
        if([...textures].some(t=>!t.source?.data))throw new Error("missing texture source");
        model.updateMatrixWorld(true);
        const box=new THREE.Box3().setFromObject(model),center=box.getCenter(new THREE.Vector3()),size=box.getSize(new THREE.Vector3());
        const extent=Math.max(size.x,size.y,size.z);
        if(!Number.isFinite(extent)||extent<=0)throw new Error("invalid bounds");
        group=new THREE.Group();group.add(model);model.position.sub(center);group.scale.setScalar(1/extent);scene.add(group);
        // Keep the same visibility/color floor, but permit a fixed alternate
        // view for general models whose primary view is nearly monochrome.
        // This tests derived rendering, not native shader equivalence.
        const angles=scope==="general"?[[2.3,1.5,3],[-2.3,1.5,3],[3,2.8,-2.3],[0.2,4,2.8]]:[[2.3,1.5,3]];
        const attempts=[];
        let accepted;
        for(let angle=0;angle<angles.length;angle++){
          camera.position.set(...angles[angle]);camera.lookAt(0,0,0);
          renderer.render(scene,camera);
          const calls=renderer.info.render.calls,triangles=renderer.info.render.triangles;
          gl.readPixels(0,0,128,128,gl.RGBA,gl.UNSIGNED_BYTE,pixels);
          const glError=gl.getError();
          if(glError!==gl.NO_ERROR)throw new Error("WebGL readPixels error "+glError);
          let visible=0;const colors=new Set();
          for(let i=0;i<pixels.length;i+=4)if(pixels[i+3]>0){visible++;colors.add((pixels[i]<<16)|(pixels[i+1]<<8)|pixels[i+2]);}
          const measurement={angle,visible,colors:colors.size,calls,triangles};
          attempts.push(measurement);
          if(calls>=1&&triangles>=1&&visible>=32&&colors.size>=8){accepted=measurement;break;}
        }
        if(!accepted)throw new Error("insufficient rendered pixels across fixed views: "+JSON.stringify(attempts));
        rows.push({item_id:record.item_id,geometry_kind:record.geometry_kind,meshes,vertices,textures:textures.size,...accepted,attempts});
      }catch(e){errors.push({item_id:record.item_id,error:String(e)});}
      finally{if(group)scene.remove(group);if(model)releaseOutfit(model);renderer.renderLists.dispose();}
      // Yield to the native WebView event loop between models.
      await new Promise(r=>setTimeout(r,0));
    }
    if(errors.length)throw new Error("full WebGL model audit "+JSON.stringify({passed:rows.length,failed:errors.length,errors:errors.slice(0,20)}));
    return {passed:rows.length,independent:rows.filter(r=>r.geometry_kind==="independent_archive").length,form_composite:rows.filter(r=>r.geometry_kind==="native_form_composite").length,general:rows.filter(r=>r.geometry_kind==="verified_textured_archive").length,min_visible:Math.min(...rows.map(r=>r.visible)),min_colors:Math.min(...rows.map(r=>r.colors)),triangles:rows.reduce((a,r)=>a+r.triangles,0),alternate_views:rows.filter(r=>r.angle>0).length,alternate_view_details:rows.filter(r=>r.angle>0).map(r=>({item_id:r.item_id,attempts:r.attempts}))};
  }finally{renderer.dispose();renderer.forceContextLoss();renderer.domElement.remove();}
}
