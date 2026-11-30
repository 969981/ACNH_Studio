#!/usr/bin/env python3
"""Validate the Studio knowledge-base wiki links and reciprocal navigation."""
import re
from pathlib import Path
root=Path(__file__).resolve().parents[1]/"docs"
notes={p.stem:p for p in root.glob("*.md")}
studio={name:p for name,p in notes.items() if re.match(r"^(0[0-9]|1[01])-",name)}
errors=[]
for name,path in studio.items():
    body=path.read_text(encoding="utf-8")
    links={x.split("|",1)[0].split("#",1)[0] for x in re.findall(r"\[\[([^\]]+)\]\]",body)}
    for target in links:
        if target not in notes:
            errors.append(f"{name}: missing {target}")
    if name!="00-Home" and "00-Home" not in links:
        errors.append(f"{name}: missing home backlink")
home=studio["00-Home"].read_text(encoding="utf-8")
for name in studio.keys()-{"00-Home"}:
    if not re.search(r"\[\["+re.escape(name)+r"[\]|#]",home):
        errors.append(f"Home missing {name}")
if errors:
    raise SystemExit("\n".join(errors))
print(f"Validated {len(studio)} Studio notes; {len(notes)} total notes")
