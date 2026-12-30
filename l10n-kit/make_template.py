#!/usr/bin/env python3
"""Build the English overlay template for a track: every translatable string,
in the exact shape of a `localizations.<locale>` entry."""
import json, sys

def pick(src, keys):
    return {k: src[k] for k in keys if src.get(k) not in (None, "", [])}

def question(q):
    out = pick(q, ["topic", "prompt", "takeaway"])
    out["options"] = [pick(o, ["label", "explanation"]) for o in q["options"]]
    return out

def template(track):
    ov = {"track": pick(track, ["title", "examName", "shortBadge"]), "domains": {}, "labs": {}}
    for d in track["domains"]:
        ov["domains"][d["id"]] = {**pick(d, ["title", "shortTitle", "description"]),
                                  "tasks": {t["id"]: {"title": t["title"]} for t in d["tasks"]}}
    for lab in track["labs"]:
        entry = pick(lab, ["title", "summary", "objectives", "prerequisites", "teardownNote", "examSignals", "estimatedCost"])
        if lab.get("teardownCommands"):
            entry["teardownCommands"] = [{"label": c["label"]} for c in lab["teardownCommands"]]
        entry["steps"] = {}
        for s in lab["steps"]:
            step = pick(s, ["title", "explanation", "hint", "consoleLabel"])
            step["commands"] = [pick(c, ["label", "note"]) for c in s.get("commands", [])]
            if s.get("verification", {}).get("description"):
                step["verification"] = {"description": s["verification"]["description"]}
            entry["steps"][s["id"]] = step
        ov["labs"][lab["id"]] = entry
    dp = track.get("decisionPractice") or {}
    if dp:
        ov["decisionPractice"] = {}
        for lab_id, e in dp.items():
            out = {}
            if e.get("matrix"):
                out["matrix"] = pick(e["matrix"], ["title", "columns", "rows"])
            if e.get("scenarios"):
                out["scenarios"] = {s["id"]: {k: v for k, v in question(s).items() if k != "topic"} for s in e["scenarios"]}
            ov["decisionPractice"][lab_id] = out
    tq = track.get("diagnosticTrapQuestions") or []
    if tq:
        ov["diagnosticTrapQuestions"] = {q["id"]: question(q) for q in tq}
    return ov

if __name__ == "__main__":
    track = json.load(open(sys.argv[1]))
    json.dump(template(track), sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
