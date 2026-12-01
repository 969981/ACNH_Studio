#!/usr/bin/env python3
"""Build an isolated, static-only preview evidence database from the V1 audit."""
import argparse
from collections import Counter
import json
from pathlib import Path, PurePosixPath
import re
import sqlite3
import tempfile
from contextlib import closing

SCHEMA = "acnh-static-preview-evidence-v1"
BASELINE = "dc8920277a6a7b5435afe66800f7e3dedfd711bb597c23921b189f85ab7017cb"
STRONG = "historical_blob_and_fresh_png_and_expected_name"

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def digest(v):
    return isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v) is not None

def safe_path(v):
    return (isinstance(v, str) and bool(v) and not v.startswith("/")
            and not any(x in v for x in ("\\", ":", "\\x00"))
            and all(p not in ("", ".", "..") for p in v.split("/")))

def valid_image(im):
    return (safe_path(im.get("canonical_png_path")) and
            PurePosixPath(im["canonical_png_path"]).suffix.lower() == ".png" and
            safe_path(im.get("source_path")) and digest(im.get("png_sha256")))

def photo_candidate(slot):
    if slot["status"] != STRONG:
        return None, "weak_static_evidence"
    expected = set(slot["expected_names"])
    historical = slot["historical_fresh_matches"]
    names = slot["fresh_name_candidates"]
    all_images = historical + names
    if not all_images or not all(valid_image(im) for im in all_images):
        return None, "invalid_image_reference"
    if len({im["png_sha256"] for im in all_images}) != 1:
        return None, "conflicting_png_digest"
    matched = [im for im in historical if im["native_name"] in expected
               and im["png_sha256"] == im["historical_sha256"]]
    if not matched or not names or any(im["native_name"] not in expected for im in names):
        return None, "missing_exact_name_evidence"
    return min(matched, key=lambda im: (im["canonical_png_path"], im["source_path"])), "static_preview"

def unique_candidate(row):
    images = row["images"]
    if row["status"] != "single_source" or len(images) != 1:
        return None, "not_single_source"
    im = images[0]
    item = row["item"]
    if not valid_image(im) or im["native_name"] not in {item["internal_name"], item["ResName"]}:
        return None, "invalid_exact_name_evidence"
    return im, "unique_name_candidate"

DDL = """
CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE photo_preview (
 item_id INTEGER NOT NULL, body_index INTEGER NOT NULL CHECK(body_index BETWEEN 0 AND 7),
 png_path TEXT NOT NULL, png_sha256 TEXT NOT NULL, source_path TEXT NOT NULL,
 evidence_json TEXT NOT NULL, runtime_verified INTEGER NOT NULL DEFAULT 0 CHECK(runtime_verified=0),
 wall_state_verified INTEGER NOT NULL DEFAULT 0 CHECK(wall_state_verified=0),
 PRIMARY KEY(item_id,body_index));
CREATE TABLE unique_texture_candidate (
 item_id INTEGER PRIMARY KEY, native_name TEXT NOT NULL,
 png_path TEXT NOT NULL, png_sha256 TEXT NOT NULL, source_path TEXT NOT NULL,
 evidence_json TEXT NOT NULL, runtime_verified INTEGER NOT NULL DEFAULT 0 CHECK(runtime_verified=0));
CREATE TABLE excluded_candidate (
 domain TEXT NOT NULL, item_id INTEGER NOT NULL, body_index INTEGER NOT NULL,
 reason TEXT NOT NULL, evidence_json TEXT NOT NULL, PRIMARY KEY(domain,item_id,body_index));
"""

def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

def build(report, db):
    require(report["schema"] == "acnh-photo-icon-provenance-v1", "audit schema")
    require(report["source_sha256"] == BASELINE, "unexpected source database")
    slots = report["photo_slot_evidence"]
    exact = report["exact_name_candidates"]
    require(len(slots) == 3832 and len(exact) == 1103, "audit scope")
    require(len({(s["item_id"],s["body_index"]) for s in slots}) == len(slots), "duplicate photo slot")
    groups = {}
    for s in slots:
        groups.setdefault(s["item_id"], set()).add(s["body_index"])
        require(s["runtime_selector_binding_verified"] is False and s["wall_state_image_verified"] is False,
                "unexpected runtime certification")
    require(len(groups) == 479 and all(v == set(range(8)) for v in groups.values()), "photo slot coverage")
    require(len({r["item"]["item_id"] for r in exact}) == len(exact), "duplicate exact item")
    require(Counter(r["status"] for r in exact) == {"single_source":497,"multiple_distinct_png":606}, "name candidate scope")
    db.executescript(DDL)
    counts = Counter()
    for s in sorted(slots,key=lambda s:(s["item_id"],s["body_index"])):
        im, reason = photo_candidate(s)
        counts["photo:" + reason] += 1
        if im:
            db.execute("INSERT INTO photo_preview VALUES (?,?,?,?,?,?,0,0)",
                       (s["item_id"],s["body_index"],im["canonical_png_path"],im["png_sha256"],im["source_path"],encode(s)))
        else:
            db.execute("INSERT INTO excluded_candidate VALUES ('photo',?,?,?,?)",
                       (s["item_id"],s["body_index"],reason,encode(s)))
    for r in sorted(exact,key=lambda r:r["item"]["item_id"]):
        require(r["native_binding_verified"] is False, "unexpected native certification")
        item = r["item"]["item_id"]
        im, reason = unique_candidate(r)
        counts["name:" + reason] += 1
        if im:
            db.execute("INSERT INTO unique_texture_candidate VALUES (?,?,?,?,?,?,0)",
                       (item,im["native_name"],im["canonical_png_path"],im["png_sha256"],im["source_path"],encode(r)))
        else:
            db.execute("INSERT INTO excluded_candidate VALUES ('name',?,-1,?,?)",(item,reason,encode(r)))
    metadata = {"schema":SCHEMA,"source_sha256":BASELINE,"runtime_verified":"false",
                "scope":"static evidence only; no production image binding or SKU approval",
                "counts":encode(dict(counts))}
    db.executemany("INSERT INTO metadata VALUES (?,?)", sorted(metadata.items()))
    require(db.execute("SELECT count(*) FROM photo_preview").fetchone()[0] + db.execute(
        "SELECT count(*) FROM excluded_candidate WHERE domain='photo'").fetchone()[0] == 3832, "photo reconciliation")
    require(db.execute("SELECT count(*) FROM unique_texture_candidate").fetchone()[0] + db.execute(
        "SELECT count(*) FROM excluded_candidate WHERE domain='name'").fetchone()[0] == 1103, "name reconciliation")
    require(counts["name:unique_name_candidate"] == 497, "single-source evidence mismatch")
    require(db.execute("PRAGMA integrity_check").fetchone()[0] == "ok", "SQLite integrity")
    db.commit()
    return dict(counts)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--audit",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    require(not a.output.exists(), "refusing to overwrite existing database")
    report=json.loads(a.audit.read_text("utf-8"))
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=a.output.parent) as tmp:
        path=Path(tmp)/"preview.sqlite3"
        with closing(sqlite3.connect(path)) as db:
            counts=build(report,db)
        with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)) as db:
            require(db.execute("PRAGMA integrity_check").fetchone()[0]=="ok","reopened integrity")
            require(db.execute("SELECT value FROM metadata WHERE key='source_sha256'").fetchone()[0]==BASELINE,"reopened source identity")
        # Exclusive publication: do not replace an existing file even if created concurrently.
        import os
        os.link(path,a.output)
    print(encode({"schema":SCHEMA,"source_sha256":BASELINE,"counts":counts}))

if __name__=="__main__":
    main()
