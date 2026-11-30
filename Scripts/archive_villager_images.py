#!/usr/bin/env python3
"""Prioritize verified NPC original images and PNG files with existing R82 mapping."""
import csv,json,shutil,tempfile
from collections import Counter
from pathlib import Path
from import_studio_resources import SOURCE,PIN,git,verify,publish
from PIL import Image

ROOT=Path(__file__).resolve().parents[1]
CSV="assets/evidence/rom-database/r82-villager-native-image-sources.csv"
BRANCH="resource/villager-images-3.0.3"
def restore(source,paths):
    if paths:
        git(source,"--literal-pathspecs","restore","--source="+PIN,"--worktree",
            "--pathspec-from-file=-","--pathspec-file-nul",data=b"".join(p.encode()+b"\0" for p in paths))
def main():
    root=Path.cwd().resolve()
    if git(root,"status","--porcelain").strip() or git(root,"branch","--show-current").decode().strip()!=BRANCH:
        raise ValueError("clean priority branch required")
    with tempfile.TemporaryDirectory(prefix="npc-images-") as tmp:
        src=Path(tmp);git(src,"init");git(src,"remote","add","origin",SOURCE)
        git(src,"config","remote.origin.promisor","true")
        git(src,"config","remote.origin.partialclonefilter","blob:none")
        git(src,"fetch","--depth=1","--filter=blob:none","origin",PIN)
        entries={}
        for entry in git(src,"ls-tree","-r","-z",PIN,"--","e10617820db06889e1638499478da0de_NCA/1/Model","assets/images/villager",CSV).split(b"\0"):
            if not entry:continue
            hdr,path=entry.split(b"\t",1);mode,kind,sha=hdr.decode().split()
            if mode=="100644" and kind=="blob":entries[path.decode()]=sha
        restore(src,[CSV]);verify(src/CSV,entries[CSV])
        with (src/CSV).open(encoding="utf-8-sig",newline="") as f:rows=list(csv.DictReader(f))
        assert len(rows)==1934 and len({r["original_rom_path"] for r in rows})==1934
        assert dict(Counter(r["category"] for r in rows))=={"photo":481,"icon":488,"poster":486,"bromide_item":479}
        assert sum(bool(r["npc_res_name_exact"]) for r in rows)==1909
        files={}
        for r in rows:
            for col,hcol in (("original_rom_path","original_rom_sha256"),("png_path","png_sha256")):
                name=r[col];h=r[hcol]
                assert name in entries and len(h)==64 and ".." not in Path(name).parts
                if name in files and files[name]!=h:raise ValueError("conflicting evidence")
                files[name]=h
        paths=sorted(files)
        for i in range(0,len(paths),250):
            batch=paths[i:i+250];missing=[p for p in batch if not (root/p).exists()]
            restore(src,missing)
            for p in batch:
                dest=root/p
                if not dest.exists():
                    dest.parent.mkdir(parents=True,exist_ok=True)
                    assert dest.parent.resolve().is_relative_to(root)
                    temp=dest.with_name(dest.name+".import-tmp")
                    shutil.copyfile(src/p,temp)
                    try:
                        assert verify(temp,entries[p])["sha256"]==files[p]
                        temp.replace(dest)
                    finally:temp.unlink(missing_ok=True)
                    (src/p).unlink(missing_ok=True)
                assert verify(dest,entries[p])["sha256"]==files[p]
                if p.endswith(".png"):
                    with Image.open(dest) as im:im.verify()
            publish(root,BRANCH,batch,f"Archive NPC image bytes {i+1}-{i+len(batch)}")
        for r in rows:
            with Image.open(root/r["png_path"]) as im:
                im.load();assert im.size==(int(r["width"]),int(r["height"]))
        out=root/"derived/studio/3.0.3/villager-images"
        out.mkdir(parents=True,exist_ok=True)
        (out/"image-links.json").write_text(json.dumps(rows,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
        shutil.copyfile(src/CSV,out/"image-links.csv")
        (out/"manifest.json").write_text(json.dumps({"source_commit":PIN,"image_sources":len(rows),"exact_links":1909,"files":len(files),"complete":True,"current_decoder_equivalence_verified":False},indent=2)+"\n",encoding="utf-8")
        publish(root,BRANCH,[p.relative_to(root).as_posix() for p in out.iterdir()],"Verify all NPC original images and PNG mapping")
if __name__=="__main__":main()
