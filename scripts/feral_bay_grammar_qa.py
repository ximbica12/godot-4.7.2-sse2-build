#!/usr/bin/env python3
"""Offline grammar QA for an exported Feral Bay localization ZIP.
Requires Babel and a local LanguageTool server. Never sends game text to a public service.
"""
import argparse, collections, io, json, re, zipfile
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.parse import urlencode, urlsplit
from babel.messages.pofile import read_po

def check(text, endpoint):
    url=urlsplit(endpoint)
    if url.scheme!="http" or url.hostname not in ("localhost","127.0.0.1","::1"):
        raise ValueError("Only a local LanguageTool server is allowed")
    req=Request(endpoint,data=urlencode({"language":"pt-BR","text":text}).encode(),method="POST")
    with urlopen(req,timeout=90) as r:
        return json.load(r)["matches"]

def audit(path,endpoint):
    with zipfile.ZipFile(path) as z:
        cat=read_po(io.BytesIO(z.read("pt_BR.po")),abort_invalid=True)
    groups=collections.defaultdict(list)
    for m in cat:
        if isinstance(m.id,str) and m.id and isinstance(m.string,str) and m.string.strip():
            groups[m.string].append({"id":m.id,"context":m.context})
    findings=[]; rules=collections.Counter(); checked=0
    for t,keys in groups.items():
        if re.fullmatch(r"(?:res|uid|user)://\S+",t):continue
        # Send individual strings to avoid grammar crossing dialogue boundaries.
        for hit in check(t,endpoint):
            rule=hit.get("rule",{}); rid=rule.get("id","unknown")
            rules[rid]+=1
            findings.append({"keys":keys,"text":t,"offset":hit.get("offset"),"length":hit.get("length"),"rule":rid,"message":hit.get("message"),"replacements":[x["value"] for x in hit.get("replacements",[])[:5]]})
        checked+=1
    return {"unique_texts_checked":checked,"findings":findings,"rule_counts":dict(rules),"notes":"Review suggestions manually; names, slang, placeholders and intentional stylization may be false positives. Grammar checks do not verify translation accuracy or UI fit."}

def main():
    p=argparse.ArgumentParser();p.add_argument("game_zip",type=Path);p.add_argument("--endpoint",default="http://127.0.0.1:8081/v2/check");p.add_argument("--output",type=Path,default=Path("QA_GRAMATICA_PTBR.json"));a=p.parse_args()
    r=audit(a.game_zip,a.endpoint)
    a.output.write_text(json.dumps(r,ensure_ascii=False,indent=2),encoding="utf-8")
    print(f"Checked {r['unique_texts_checked']} unique strings; {len(r['findings'])} suggestions.")
if __name__=="__main__":main()
