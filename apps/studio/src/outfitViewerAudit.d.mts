export type OutfitAuditRecord={item_id:number;geometry_kind:string;source_glb_sha256:string};
export function auditOutfitModels(host:HTMLElement,records:OutfitAuditRecord[],readBytes:(itemId:number)=>Promise<ArrayBuffer>,signal:AbortSignal):Promise<{passed:number;independent:number;form_composite:number;min_visible:number;min_colors:number;triangles:number}>;
