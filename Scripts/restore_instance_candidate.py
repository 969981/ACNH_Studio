#!/usr/bin/env python3
"""Restore the verified, immutable Studio candidate for read-only Rust CI."""
import hashlib, json, urllib.request
from pathlib import Path
import zstandard

COMMIT = "0471599a55d65545d6665b4e5fc3f6c0fe0add44"
ROOT = f"https://raw.githubusercontent.com/969981/ACNH_Studio/{COMMIT}/derived/studio/3.0.3/instance-release/"
DB_SHA = "9883e1a01f192fa305d09ab835cb3ea584984c0c4b819881e58a69c15c1b37bb"
ZST_SHA = "d8ddb0ef77e0f8a0dbeecdcfa98e688c0c9c854ccd0a5cb64ff2d56933d975be"

def main():
    out=Path("instance-candidate")
    out.mkdir(exist_ok=False)
    for name in ("instance-release-manifest.json","unified-v1.4-instance.sqlite3.zst"):
        with urllib.request.urlopen(ROOT+name,timeout=120) as src, (out/name).open("xb") as dst:
            import shutil
            shutil.copyfileobj(src,dst)
    m=json.loads((out/"instance-release-manifest.json").read_text(encoding="utf-8"))
    z=out/"unified-v1.4-instance.sqlite3.zst"
    assert m["item_instance_scope_gate"] is True and m["runtime_verified"] is False
    assert m["sqlite_sha256"]==DB_SHA and m["compressed_sqlite_sha256"]==ZST_SHA
    assert hashlib.sha256(z.read_bytes()).hexdigest()==ZST_SHA
    db=out/"unified-v1.4-instance.sqlite3"
    with z.open("rb") as src,db.open("xb") as dst:
        zstandard.ZstdDecompressor().copy_stream(src,dst)
    with db.open("rb") as f:
        assert hashlib.file_digest(f,"sha256").hexdigest()==DB_SHA
    print("Verified immutable Studio instance candidate",DB_SHA)
if __name__=="__main__":
    main()
