import * as THREE from "three";
import { GLTFLoader } from "three/addons/loaders/GLTFLoader.js";
import { OrbitControls } from "three/addons/controls/OrbitControls.js";

export function releaseOutfit(root) {
  const geometry=new Set(),materials=new Set(),textures=new Set(),images=new Set();
  root?.traverse(o=>{if(o.geometry)geometry.add(o.geometry);for(const m of (Array.isArray(o.material)?o.material:[o.material]))if(m)materials.add(m);});
  for(const m of materials)for(const v of Object.values(m))if(v?.isTexture)textures.add(v);
  for(const t of textures){if(t.source?.data?.close)images.add(t.source.data);t.dispose();}
  for(const image of images)image.close();
  for(const m of materials)m.dispose();for(const g of geometry)g.dispose();
}
export async function parseOutfitGlb(buffer) {
  // Reject external URI resources before GLTFLoader can issue requests.
  const view=new DataView(buffer);
  if(buffer.byteLength<20||view.getUint32(0,true)!==0x46546c67||view.getUint32(4,true)!==2||view.getUint32(8,true)!==buffer.byteLength||view.getUint32(16,true)!==0x4e4f534a)throw new Error("Invalid GLB");
  const n=view.getUint32(12,true);
  if(n>buffer.byteLength-20)throw new Error("Invalid JSON chunk");
  const doc=JSON.parse(new TextDecoder().decode(new Uint8Array(buffer,20,n)));
  if((doc.buffers??[]).some(x=>x.uri!==undefined)||(doc.images??[]).some(x=>x.uri!==undefined))throw new Error("External GLB dependency rejected");
  const manager=new THREE.LoadingManager();
  manager.setURLModifier(url=>{if(!url.startsWith("blob:"))throw new Error("External model dependency rejected");return url;});
  const loader=new GLTFLoader(manager);
  return await loader.parseAsync(buffer,"");
}
export async function createOutfitViewer(host,buffer,signal) {
  if(signal.aborted)throw new Error("cancelled");
  const gltf=await parseOutfitGlb(buffer);
  const scene=new THREE.Scene();let renderer,controls,observer,frame=0,disposed=false;
  const dispose=()=>{if(disposed)return;disposed=true;cancelAnimationFrame(frame);observer?.disconnect();controls?.dispose();releaseOutfit(gltf.scene);renderer?.dispose();renderer?.forceContextLoss();renderer?.domElement.remove();};
  try{
    if(signal.aborted)throw new Error("cancelled");
    const root=gltf.scene;
    let meshes=0,vertices=0,triangles=0;const mats=new Set(),textures=new Set();
    root.traverse(o=>{if(o.isMesh){meshes++;vertices+=o.geometry.attributes.position?.count??0;triangles+=(o.geometry.index?.count??o.geometry.attributes.position?.count??0)/3;for(const m of (Array.isArray(o.material)?o.material:[o.material])){mats.add(m);for(const v of Object.values(m))if(v?.isTexture)textures.add(v);}}});
    if(!meshes||!vertices||!textures.size)throw new Error("No textured geometry");
    root.updateMatrixWorld(true);const bounds=new THREE.Box3().setFromObject(root);
    const center=bounds.getCenter(new THREE.Vector3()),size=bounds.getSize(new THREE.Vector3());
    const extent=Math.max(size.x,size.y,size.z);
    if(!Number.isFinite(extent)||extent<=0)throw new Error("Invalid geometry bounds");
    const group=new THREE.Group();group.add(root);root.position.sub(center);group.scale.setScalar(1/extent);scene.add(group);
    scene.add(new THREE.HemisphereLight(0xffffff,0x536077,2.2));
    const key=new THREE.DirectionalLight(0xffffff,3);key.position.set(3,4,5);scene.add(key);
    const fill=new THREE.DirectionalLight(0xffffff,1.2);fill.position.set(-3,2,-4);scene.add(fill);
    const camera=new THREE.PerspectiveCamera(38,1,0.01,100);
    renderer=new THREE.WebGLRenderer({antialias:true,alpha:true,preserveDrawingBuffer:true});
    renderer.setPixelRatio(Math.min(window.devicePixelRatio||1,2));renderer.outputColorSpace=THREE.SRGBColorSpace;
    renderer.setClearColor(0x000000,0);host.appendChild(renderer.domElement);
    controls=new OrbitControls(camera,renderer.domElement);controls.enableDamping=true;controls.minDistance=.5;controls.maxDistance=8;
    const reset=()=>{camera.position.set(2.3,1.5,3.0);controls.target.set(0,0,0);controls.update();};
    reset();
    const resize=()=>{const w=Math.max(1,host.clientWidth),h=Math.max(1,host.clientHeight);renderer.setSize(w,h);camera.aspect=w/h;camera.updateProjectionMatrix();};
    observer=new ResizeObserver(resize);observer.observe(host);resize();
    const tick=()=>{if(disposed)return;controls.update();renderer.render(scene,camera);frame=requestAnimationFrame(tick);};tick();
    signal.addEventListener("abort",dispose,{once:true});
    return {dispose,reset,stats:{meshes,vertices,triangles:Math.floor(triangles),materials:mats.size,textures:textures.size},canvas:renderer.domElement,
      frameStats:()=>({calls:renderer.info.render.calls,triangles:renderer.info.render.triangles})};
  }catch(e){dispose();throw e;}
}
