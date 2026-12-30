#!/usr/bin/env python3
"""Helpers for translating a track overlay template.

  kit.py split <track.json> <template.json> <dir>   one chunk per lab (+ 00-track-domains.json)
  kit.py join  <dir> <out.json>                      merge translated chunks back into one overlay
  kit.py check <template.json> <translated.json>     shape and token check; exit 1 on errors
"""
import json, os, re, sys

def load(p): return json.load(open(p, encoding="utf-8"))
def dump(o, p):
    with open(p, "w", encoding="utf-8") as f:
        json.dump(o, f, ensure_ascii=False, indent=2); f.write("\n")

def split(track_path, template_path, out_dir):
    track, tpl = load(track_path), load(template_path)
    os.makedirs(out_dir, exist_ok=True)
    dump({"track": tpl["track"], "domains": tpl["domains"]}, os.path.join(out_dir, "00-track-domains.json"))
    tq_by_lab = {}
    for q in track.get("diagnosticTrapQuestions") or []:
        tq_by_lab.setdefault(q.get("labId"), []).append(q["id"])
    placed = set()
    for i, lab in enumerate(track["labs"], 1):
        lid = lab["id"]
        chunk = {"labs": {lid: tpl["labs"][lid]}}
        if lid in tpl.get("decisionPractice", {}):
            chunk["decisionPractice"] = {lid: tpl["decisionPractice"][lid]}
        qids = [q for q in tq_by_lab.get(lid, []) if q in tpl.get("diagnosticTrapQuestions", {})]
        if qids:
            chunk["diagnosticTrapQuestions"] = {q: tpl["diagnosticTrapQuestions"][q] for q in qids}
            placed.update(qids)
        dump(chunk, os.path.join(out_dir, f"{i:02d}-{lid}.json"))
    rest = {q: v for q, v in tpl.get("diagnosticTrapQuestions", {}).items() if q not in placed}
    if rest:
        dump({"diagnosticTrapQuestions": rest}, os.path.join(out_dir, "99-other-questions.json"))

def join(in_dir, out_path):
    out = {}
    for name in sorted(os.listdir(in_dir)):
        if not name.endswith(".json"): continue
        for section, value in load(os.path.join(in_dir, name)).items():
            if section in ("track",): out[section] = value
            else: out.setdefault(section, {}).update(value)
    order = ["track", "domains", "labs", "decisionPractice", "diagnosticTrapQuestions"]
    dump({k: out[k] for k in order if k in out}, out_path)

# Tokens that must survive translation unchanged.
TOKEN = re.compile(r"`[^`]+`|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|--[a-z][a-z0-9-]+")

def check(template_path, translated_path):
    tpl, tr = load(template_path), load(translated_path)
    errors, warnings, same, total = [], [], 0, 0
    def walk(a, b, path):
        nonlocal same, total
        if isinstance(a, dict):
            if not isinstance(b, dict): errors.append(f"{path}: expected object"); return
            for k in a:
                if k not in b: errors.append(f"{path}/{k}: missing")
                else: walk(a[k], b[k], f"{path}/{k}")
            for k in b:
                if k not in a: errors.append(f"{path}/{k}: unexpected key")
        elif isinstance(a, list):
            if not isinstance(b, list) or len(a) != len(b):
                errors.append(f"{path}: expected a list of {len(a)} items"); return
            for i, (x, y) in enumerate(zip(a, b)): walk(x, y, f"{path}/{i}")
        elif isinstance(a, str):
            if not isinstance(b, str) or not b.strip(): errors.append(f"{path}: empty or not a string"); return
            total += 1
            if a == b and len(a) > 40: same += 1; warnings.append(f"{path}: identical to English")
            missing = [t for t in set(TOKEN.findall(a)) if t not in b]
            if missing: errors.append(f"{path}: lost token(s) {missing}")
    walk(tpl, tr, "")
    for w in warnings[:40]: print("WARN", w)
    for e in errors: print("ERROR", e)
    print(f"{total} strings, {same} long strings identical to English, {len(errors)} errors")
    return 1 if errors else 0

if __name__ == "__main__":
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "split": split(*args)
    elif cmd == "join": join(*args)
    elif cmd == "check": sys.exit(check(*args))
    else: sys.exit(__doc__)
