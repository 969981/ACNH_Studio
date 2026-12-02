export interface OutfitViewer {
  dispose():void;
  reset():void;
  stats:{meshes:number;vertices:number;triangles:number;materials:number;textures:number};
  canvas:HTMLCanvasElement;
  frameStats():{calls:number;triangles:number};
}
export function createOutfitViewer(host:HTMLElement,buffer:ArrayBuffer,signal:AbortSignal):Promise<OutfitViewer>;
