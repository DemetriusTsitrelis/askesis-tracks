#!/usr/bin/env python3
"""Translate architecture diagrams without breaking their alignment.

  diagram.py extract <track.json>                  -> {labId: {"diagram": str, "labels": [str, ...]}}
  diagram.py build <track.json> <translated.json>  -> {labId: translated diagram}

`translated.json` has the shape of the extract output with each label translated in place.
Columns are counted in terminal cells (CJK and full-width characters take two), and every
column of the original maps to one column of the result, so boxes and connectors that lined
up before still line up; boxes grow when a label needs more room.
"""
import json, re, sys, unicodedata

BOX = set("─│┌┐└┘├┤┬┴┼")
RULES = set("─-=")
RULE_LEFT = set("─┌└├┬┴┼-=+")
RULE_RIGHT = set("─┐┘┤┬┴┼-=+")
SYMBOL_WORD = re.compile(r"^(?:[-=<>|+^*▶▼]+|v|V)$")


def width(text):
    """Terminal cells: two for CJK and full-width, none for marks drawn above or below a letter."""
    return sum(
        0 if unicodedata.category(c) == "Mn" else 2 if unicodedata.east_asian_width(c) in "WF" else 1
        for c in text
    )


def parse_line(line):
    """Split a line into ('char', col, c) connector cells and ('label', col, text) runs."""
    items, i, n = [], 0, len(line)
    while i < n:
        c = line[i]
        if c == " ":
            i += 1
        elif c in BOX:
            items.append(("char", i, c))
            i += 1
        else:
            j = i
            while j < n and line[j] not in BOX and not (line[j] == " " and (j + 1 >= n or line[j + 1] == " ")):
                j += 1
            words = [(m.start() + i, m.group()) for m in re.finditer(r"\S+", line[i:j])]
            lo, hi = 0, len(words)
            while lo < hi and SYMBOL_WORD.match(words[lo][1]):
                lo += 1
            while hi > lo and SYMBOL_WORD.match(words[hi - 1][1]):
                hi -= 1
            for col, word in words[:lo] + words[hi:]:
                items.extend(("char", col + k, ch) for k, ch in enumerate(word))
            if lo < hi:
                start, end = words[lo][0], words[hi - 1][0] + len(words[hi - 1][1])
                items.append(("label", start, line[start:end]))
            i = j
    return sorted(items, key=lambda it: it[1])


def labels(diagram):
    return [it[2] for line in diagram.split("\n") for it in parse_line(line) if it[0] == "label"]


def build(diagram, translated):
    lines = diagram.split("\n")
    parsed = [parse_line(line) for line in lines]
    count = sum(1 for items in parsed for it in items if it[0] == "label")
    if count != len(translated):
        raise ValueError(f"expected {count} labels, got {len(translated)}")
    todo = iter(translated)
    rows, needs = [], {}
    for line, items in zip(lines, parsed):
        row = []
        for idx, (kind, col, text) in enumerate(items):
            orig_end = col + len(text)
            new_text = next(todo) if kind == "label" else text
            if kind == "label" and (not new_text.strip() or "\n" in new_text):
                raise ValueError(f"bad label for {text!r}: {new_text!r}")
            row.append((kind, col, orig_end, new_text))
            if idx + 1 < len(items):
                nxt = items[idx + 1][1]
                need = width(new_text) + min(1, nxt - orig_end)
                needs.setdefault(nxt, []).append((col, need))
        rows.append(row)
    total = max((len(line) for line in lines), default=0) + 1
    new = [0] * (total + 1)
    for x in range(1, total + 1):
        new[x] = max([new[x - 1] + 1] + [new[a] + need for a, need in needs.get(x, [])])
    out = []
    for line, row in zip(lines, rows):
        buf, cursor, prev = "", 0, None
        for kind, col, orig_end, text in row:
            gap = new[col] - cursor
            fill = " "
            if prev and prev[2] == col and kind == "char" and prev[0] == "char":
                left, right = prev[3], text
                if left in RULE_LEFT and right in RULE_RIGHT and (left in RULES or right in RULES):
                    fill = left if left in RULES else right
            buf += fill * gap + text
            cursor = new[col] + width(text)
            prev = (kind, col, orig_end, text)
        out.append(buf)
    return "\n".join(out)


def check(diagram):
    """Box borders must line up when measured in terminal cells."""
    grid = []
    for line in diagram.split("\n"):
        cells = []
        for c in line:
            if width(c) == 0:
                continue
            cells.append(c)
            if width(c) == 2:
                cells.append("")
        grid.append(cells)
    at = lambda r, c: grid[r][c] if c < len(grid[r]) else " "
    problems = []
    for r, cells in enumerate(grid):
        text = "".join(c or "\0" for c in cells)
        for m in re.finditer(r"┌[─┬]+┐", text):
            start, end = m.start(), m.end() - 1
            for below in range(r + 1, len(grid)):
                if at(below, start) == "└":
                    if at(below, end) != "┘":
                        problems.append(f"line {below + 1}: bottom border misaligned")
                    break
                if at(below, start) in "│├┤" and at(below, start):
                    if at(below, end) not in ("│", "├", "┤"):
                        problems.append(f"line {below + 1}: right border misaligned")
                else:
                    break
    return problems


if __name__ == "__main__":
    track = json.load(open(sys.argv[2]))
    if sys.argv[1] == "extract":
        out = {lab["id"]: {"diagram": lab["architectureDiagram"], "labels": labels(lab["architectureDiagram"])}
               for lab in track["labs"] if lab.get("architectureDiagram")}
    else:
        done = json.load(open(sys.argv[3]))
        out = {}
        for lab in track["labs"]:
            if lab["id"] in done:
                out[lab["id"]] = build(lab["architectureDiagram"], done[lab["id"]]["labels"])
                problems = check(out[lab["id"]])
                if problems:
                    sys.exit(f"{lab['id']}: {problems}")
    json.dump(out, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
