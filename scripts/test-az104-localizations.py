#!/usr/bin/env python3
"""Verify that AZ-104's seven full overlays cover all source text."""
import json
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root / 'l10n-kit'))
from kit import TOKEN
from make_template import template

track = json.loads((root / 'tracks/az-104/track.json').read_text(encoding='utf-8'))
source = template(track)
errors = []


def check(base, translated, path):
    if isinstance(base, dict):
        if not isinstance(translated, dict):
            errors.append(f'{path}: expected an object')
            return
        for key, value in base.items():
            if key not in translated:
                errors.append(f'{path}/{key}: missing')
            else:
                check(value, translated[key], f'{path}/{key}')
    elif isinstance(base, list):
        if not isinstance(translated, list) or len(base) != len(translated):
            errors.append(f'{path}: expected {len(base)} entries')
            return
        for i, (value, other) in enumerate(zip(base, translated)):
            check(value, other, f'{path}/{i}')
    elif isinstance(base, str):
        if not isinstance(translated, str) or not translated.strip():
            errors.append(f'{path}: expected a non-empty string')
        elif missing := set(TOKEN.findall(base)) - set(TOKEN.findall(translated)):
            errors.append(f'{path}: missing tokens {sorted(missing)}')


for locale in ('es', 'zh', 'el', 'ja', 'pt', 'ko', 'hi'):
    if locale not in track.get('localizations', {}):
        errors.append(f'{locale}: missing overlay')
    else:
        check(source, track['localizations'][locale], locale)

if errors:
    sys.exit('\n'.join(errors))
print('AZ-104 localization completeness and token checks passed.')
