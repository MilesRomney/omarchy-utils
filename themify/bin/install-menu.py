#!/usr/bin/env python3
"""Add Themify to Omarchy's JSONC menu without rewriting other entries/comments."""
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time

ENTRY = {"icon": "󰏘", "label": "Themify", "description": "Theme icon library", "action": "uwsm-app -- themify open"}


def jsonc(text):
    # Keep offsets intact, including inside strings that contain URLs or //.
    chars = list(text)
    i = 0
    quoted = False
    while i < len(chars):
        if quoted:
            if text[i] == '\\':
                i += 2
                continue
            if text[i] == '"':
                quoted = False
        elif text[i] == '"':
            quoted = True
        elif text.startswith('//', i):
            end = text.find('\n', i)
            if end == -1:
                end = len(text)
            chars[i:end] = ' ' * (end-i)
            i = end
            continue
        elif text.startswith('/*', i):
            end = text.find('*/', i+2)
            if end == -1:
                raise ValueError('Unclosed JSONC comment')
            end += 2
            chars[i:end] = ['\n' if c == '\n' else ' ' for c in text[i:end]]
            i = end
            continue
        i += 1
    clean = ''.join(chars)
    quoted = False
    i = 0
    while i < len(chars):
        if quoted:
            if clean[i] == '\\':
                i += 2
                continue
            if clean[i] == '"':
                quoted = False
        elif clean[i] == '"':
            quoted = True
        elif clean[i] == ',':
            j = i + 1
            while j < len(chars) and clean[j].isspace():
                j += 1
            if j < len(chars) and clean[j] in '}]':
                chars[i] = ' '
        i += 1
    return ''.join(chars)


def updated(text):
    clean = jsonc(text)
    data = json.loads(clean)
    if not isinstance(data, dict):
        raise ValueError('Omarchy menu extensions must be an object')
    if data.get('themify') == ENTRY:
        return text
    encoded = json.dumps(ENTRY, ensure_ascii=False, separators=(',', ':'))
    decoder = json.JSONDecoder()
    start = clean.index('{') + 1
    pos = start
    while pos < len(clean):
        while pos < len(clean) and (clean[pos].isspace() or clean[pos] == ','):
            pos += 1
        if clean[pos] == '}':
            break
        key, pos = decoder.raw_decode(clean, pos)
        while clean[pos].isspace():
            pos += 1
        if clean[pos] != ':':
            raise ValueError('Missing menu colon')
        pos += 1
        while clean[pos].isspace():
            pos += 1
        value_start = pos
        _, pos = decoder.raw_decode(clean, pos)
        if key == 'themify':
            return text[:value_start] + encoded + text[pos:]
    return text[:start] + '\n  "themify":' + encoded + (',' if data else '') + '\n' + text[start:]


def install(path):
    text = path.read_text() if path.exists() else '{}\n'
    new = updated(text)
    if new == text:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o644
    if path.exists():
        shutil.copy2(path, path.with_name(path.name + '.bak-themify-' + str(time.time_ns())))
    fd, temporary = tempfile.mkstemp(prefix='.themify-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as out:
            out.write(new)
            out.flush()
            os.fsync(out.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


if __name__ == '__main__':
    root = Path(os.environ.get('XDG_CONFIG_HOME', str(Path.home() / '.config')))
    try:
        install(root / 'omarchy/extensions/omarchy-menu.jsonc')
    except (OSError, ValueError) as error:
        sys.exit('Themify menu installation failed: ' + str(error))
    print('Themify is available in the Omarchy menu.')
