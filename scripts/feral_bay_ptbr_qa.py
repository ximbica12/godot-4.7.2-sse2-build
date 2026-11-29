#!/usr/bin/env python3
"""Audit/fix a local Feral Bay PT-BR ZIP. Python 3.10+, pip install Babel.
Never uploads the game. Output is a new ZIP; source files are unchanged."""
import argparse, collections, csv, hashlib, io, json, re, struct, unicodedata, zipfile
from pathlib import Path
from babel.messages.pofile import read_po, write_po

PACK = "Feral Bay-0.4.0.pck"
PO = "assets/localization_export/pt_BR.po"
TOKEN = re.compile(r"\{\{.*?\}\}|\{[^{}\n]+\}|%(?:\d+\$)?[sdif]|(?:res|uid|user)://\S+|https?://\S+|\[/?(?:b|i|u|color|url|img|font|wave|shake|center|right|left|code|s|lb|rb|wait|speed)(?:[ =][^\]]*)?\]", re.S|re.I)
REGIONAL = {"idéia":"ideia","idéias":"ideias","cósmicamente":"cosmicamente","cocktail":"coquetel","cocktails":"coquetéis","conseqüência":"consequência","freqüência":"frequência","tranqüilo":"tranquilo","tranqüila":"tranquila"}
IDIOMS = {"Diga queijo!":"Diga xis!","Levou um brilho para mim quase imediatamente.":"Foi com a minha cara quase de imediato.","* Suspender*":"*suspiro*","*Suspender*":"*suspiro*","Faça algumas pilhas de gordura.":"Ganhar uma grana preta.","E nunca, nunca desaponte seu capuz em público.":"E nunca, JAMAIS abaixa o capuz em público.","E este lugar faz um hambúrguer mau!":"E este lugar faz um hambúrguer de primeira!","Irmã Temperância":"Irmã Temperance"}
UI = {"Skip Mode Settings":"Opções de avanço rápido","Skip unseen":"Pular mensagens não vistas","Stop for media":"Pausar para mídia","Save game exported.":"Progresso exportado.","Save file":"Arquivo de save","Create backup file":"Criar backup","Load backup from file":"Carregar backup","Reset Chats":"Reiniciar conversas","Reset chats":"Reiniciar conversas","Retry Chapter":"Repetir capítulo","Changelog":"Novidades","Exit re-read":"Sair da releitura","(dev) Unlock all gallery":"(dev) Liberar galeria","(dev) Unlock all chapters: OFF":"(dev) Liberar capítulos: NÃO","(dev) Super-fast chat/FF: OFF":"(dev) Avanço rápido: NÃO"}

def parse_pack(b):
    assert b[:4]==b"GDPC"
    ver,major,minor,patch,flags=struct.unpack_from("<5I",b,4)
    if ver!=3 or flags!=2: raise ValueError("Expected unencrypted Godot PCK v3")
    base,off=struct.unpack_from("<QQ",b,24)
    n,=struct.unpack_from("<I",b,off); p=off+4; entries={}
    for _ in range(n):
        l,=struct.unpack_from("<I",b,p);p+=4
        name=b[p:p+l].rstrip(b"\0").decode();p+=l
        o,s,md,fl=struct.unpack_from("<QQ16sI",b,p);p+=36
        v=b[base+o:base+o+s]
        if len(v)!=s or hashlib.md5(v).digest()!=md or name in entries: raise ValueError("Invalid entry: "+name)
        entries[name]=(v,fl)
    return entries

def build_pack(template, entries):
    base,=struct.unpack_from("<Q",template,24)
    out=bytearray(template[:base]); directory=bytearray(struct.pack("<I",len(entries)))
    for name,(value,flags) in entries.items():
        pad=(-(len(out)-base))%16;out.extend(b"\0"*pad)
        offset=len(out)-base;out.extend(value)
        key=name.encode();key+=b"\0"*((-len(key))%4)
        directory.extend(struct.pack("<I",len(key))+key+struct.pack("<QQ16sI",offset,len(value),hashlib.md5(value).digest(),flags))
    out.extend(b"\0"*((-len(out))%16));struct.pack_into("<Q",out,32,len(out));out.extend(directory)
    result=bytes(out)
    if parse_pack(result)!=entries: raise ValueError("Roundtrip failed")
    return result

def fix(s,source=""):
    t=unicodedata.normalize("NFC",s)
    for a,b in IDIOMS.items(): t=t.replace(a,b)
    for a,b in REGIONAL.items():
        t=re.sub(r"(?<!\w)"+re.escape(a)+r"(?!\w)",lambda m:b.capitalize() if m[0][0].isupper() else b,t,flags=re.I)
    if source.startswith("[Lie]") and not t.startswith("[Mentira]"):
        t="[Mentira] "+t.removeprefix("[Lie]").lstrip()
    return t

def main():
    p=argparse.ArgumentParser();p.add_argument("translated_zip",type=Path);p.add_argument("catalog_zip",type=Path);p.add_argument("--original-pck",type=Path);p.add_argument("--output",type=Path,default=Path("Feral_Bay_PTBR_REVISAO.zip"));args=p.parse_args()
    if args.output.resolve()==args.translated_zip.resolve():raise ValueError("Use a new output filename")
    with zipfile.ZipFile(args.catalog_zip) as z:
        rows=list(csv.DictReader(io.StringIO(z.read("dialogue_source.csv").decode("utf-8-sig"))))
    source={r["key"]:r["source"] for r in rows}
    with zipfile.ZipFile(args.translated_zip) as z:
        data={i.filename:z.read(i) for i in z.infolist() if not i.is_dir()}
    raw=data[PACK];entries=parse_pack(raw)
    if entries[PO][0]!=data["pt_BR.po"]:raise ValueError("External and embedded catalogs differ")
    original=parse_pack(args.original_pck.read_bytes()) if args.original_pck else None
    if original:
        unexpected=[k for k,v in original.items() if entries.get(k)!=v and not (k.startswith("assets/remember/") and k.endswith(".json")) and k!="assets/characters/character_profiles.json"]
        if unexpected:raise ValueError("Unexpected changes from original: "+str(unexpected))
    catalog=read_po(io.BytesIO(data["pt_BR.po"]),abort_invalid=True)
    stats=collections.Counter(); warnings=[]; by_key={}
    for m in catalog:
        if not m.id or not isinstance(m.id,str) or not isinstance(m.string,str):continue
        s=source.get(m.id,m.id);t=m.string
        u=UI.get(m.id,fix(t,s)) if m.id not in source else fix(t,s)
        if TOKEN.findall(s)!=TOKEN.findall(u):
            warnings.append({"key":m.id,"issue":"protected_token_difference"});u=t
        if not u.strip():warnings.append({"key":m.id,"issue":"empty"})
        if "\ufffd" in u:warnings.append({"key":m.id,"issue":"replacement_character"})
        if m.id not in source and len(u)>max(12,1.4*len(s)):warnings.append({"key":m.id,"issue":"UI_length_risk","source_chars":len(s),"target_chars":len(u)})
        if m.id in source and s==u and re.search(r"[A-Za-z]{3}",s) and not s.startswith(("res://","uid://")):warnings.append({"key":m.id,"issue":"unchanged_candidate"})
        if m.context=="dialogue":by_key[m.id]=u
        if u!=t:stats["po_entries_changed"]+=1
        m.string=u
    for key in source:
        if key not in by_key or not by_key[key].strip():warnings.append({"key":key,"issue":"missing_dialogue"})
        plain=catalog.get(key)
        if key in by_key and plain and plain.string!=by_key[key]:
            plain.string=by_key[key];stats["context_synchronized"]+=1
    for k,(v,flags) in list(entries.items()):
        if not ((k.startswith("assets/remember/") and k.endswith(".json")) or k=="assets/characters/character_profiles.json"):continue
        obj=json.loads(v);orig=json.loads(original[k][0]) if original else None
        def walk(x,y=None):
            if isinstance(x,dict):
                if y is not None and (not isinstance(y,dict) or x.keys()!=y.keys()):raise ValueError("JSON keys changed: "+k)
                for field,val in x.items():
                    old=y.get(field) if isinstance(y,dict) else None
                    if field in {"text","bio","notes","description"} and isinstance(val,str):
                        u=fix(val,old if isinstance(old,str) else "")
                        if isinstance(old,str) and TOKEN.findall(old)!=TOKEN.findall(u):
                            warnings.append({"key":k,"issue":"json_token_difference"});u=val
                        stats["json_fields_checked"]+=1
                        if u!=val:stats["json_fields_changed"]+=1;x[field]=u
                    elif isinstance(val,(dict,list)):walk(val,old)
                    elif y is not None and val!=old:warnings.append({"key":k,"field":field,"issue":"other_JSON_field_changed"})
            elif isinstance(x,list):
                if y is not None and (not isinstance(y,list) or len(x)!=len(y)):raise ValueError("JSON list changed: "+k)
                for i,val in enumerate(x):
                    if isinstance(val,(list,dict)):walk(val,y[i] if isinstance(y,list) else None)
        walk(obj,orig);entries[k]=(json.dumps(obj,ensure_ascii=False,indent=2).encode(),flags)
    buf=io.BytesIO();write_po(buf,catalog,width=100);po=buf.getvalue();read_po(io.BytesIO(po),abort_invalid=True)
    data["pt_BR.po"]=po;entries[PO]=(po,entries[PO][1]);data[PACK]=build_pack(raw,entries)
    report={"stats":dict(stats),"dialogue_keys":len(source),"pck_files":len(entries),"warnings":warnings,"limitations":"Static audit only. Unchanged strings may be names or intentional. UI length is heuristic; no visual gameplay test."}
    data["QA_PTBR.json"]=json.dumps(report,ensure_ascii=False,indent=2).encode()
    data.pop("SHA256SUMS.txt",None)
    data["SHA256SUMS.txt"]="".join(hashlib.sha256(v).hexdigest()+"  "+k+"\n" for k,v in data.items()).encode()
    with zipfile.ZipFile(args.output,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=5) as z:
        for k,v in data.items():z.writestr(k,v)
    with zipfile.ZipFile(args.output) as z:
        assert z.testzip() is None
    print(json.dumps({**report,"warnings":len(warnings)},ensure_ascii=False))

if __name__=="__main__":main()
