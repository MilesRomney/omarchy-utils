#!/usr/bin/python3
"""Install unattended-setup's keyd modifier swap, preserving other keyd settings."""
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

LEGACY_SWAPS = {'leftmeta':'leftalt','leftalt':'leftmeta','rightmeta':'rightalt','rightalt':'rightmeta'}
# Modern keyd spells modifier assignments as layers. This is the same four-key
# swap as unattended-setup, without its deprecated direct modifier assignments.
SWAPS = {'leftmeta':'layer(alt)','leftalt':'layer(meta)','rightmeta':'layer(altgr)','rightalt':'layer(meta)'}


def swapped_config(text, preserve_legacy=False):
    if not text.strip():
        text = '[ids]\n*\n\n[main]\n# Swap Super (Meta) and Alt keys\n'
    sections = list(re.finditer(r'(?m)^\s*\[([^\]\n]+)\][ \t]*(?:#.*)?$', text))
    if not any(section[1] == 'ids' for section in sections):
        raise ValueError('Existing keyd config has no [ids] section; refusing to replace it')
    main = [section for section in sections if section[1] == 'main']
    if len(main) > 1:
        raise ValueError('Multiple keyd [main] sections; refusing an ambiguous edit')
    if not main:
        text = text.rstrip('\n') + '\n\n[main]\n'
        return swapped_config(text,preserve_legacy)
    start = main[0].end()
    end = next((section.start() for section in sections if section.start() > start), len(text))
    body = text[start:end]
    for key, value in SWAPS.items():
        pattern = re.compile(r'(?m)^[ \t]*' + key + r'[ \t]*=.*$')
        matches = list(pattern.finditer(body))
        if len(matches) > 1:
            raise ValueError('Duplicate keyd mapping: ' + key)
        if matches:
            # Preserve byte-for-byte when already configured by unattended-setup.
            existing = matches[0][0].split('=',1)[1].split('#',1)[0].strip()
            if existing != value and not (preserve_legacy and existing == LEGACY_SWAPS[key]):
                body = pattern.sub(lambda _: key+' = '+value, body)
        else:
            body = body.rstrip('\n') + '\n'+key+' = '+value+'\n'
    return text[:start] + body + text[end:]


def install(config=Path('/etc/keyd/default.conf'), run=subprocess.run):
    previous = config.read_bytes() if config.exists() else None
    content = swapped_config(previous.decode() if previous else '').encode()
    active = run(['systemctl','is-active','--quiet','keyd'],check=False).returncode == 0
    enabled = run(['systemctl','is-enabled','--quiet','keyd'],check=False).returncode == 0
    if previous is not None and swapped_config(previous.decode(),preserve_legacy=True).encode() == previous and active and enabled:
        print('ALT and SUPER are already swapped; keyd is enabled and running.')
        return
    config.parent.mkdir(parents=True,exist_ok=True)
    backup = config.with_name(config.name+'.omarchyutils-backup-'+str(time.time_ns()))
    if previous is not None:
        shutil.copy2(config,backup)
        print('Keyd backup: '+str(backup))
    fd, temporary = tempfile.mkstemp(prefix='.omarchyutils-keys-',dir=config.parent)
    changed = False
    try:
        with os.fdopen(fd,'wb') as output:output.write(content)
        mode = stat.S_IMODE(config.stat().st_mode) if config.exists() else 0o644
        os.chmod(temporary,mode)
        if config.exists():
            info=config.stat();os.chown(temporary,info.st_uid,info.st_gid)
        run(['keyd','check',temporary],check=True)
        os.replace(temporary,config);changed=True
        run(['systemctl','enable','keyd'],check=True)
        run(['systemctl','restart','keyd'],check=True)
        run(['systemctl','is-active','--quiet','keyd'],check=True)
    except BaseException:
        if changed:
            if previous is None:config.unlink(missing_ok=True)
            else:shutil.copy2(backup,config)
            run(['systemctl','restart' if active else 'stop','keyd'],check=False)
            if not enabled:run(['systemctl','disable','keyd'],check=False)
        raise
    finally:
        Path(temporary).unlink(missing_ok=True)
    print('ALT and SUPER are swapped system-wide through keyd.')
    if previous is not None:
        print('To restore the prior key map: sudo cp -- '+str(backup)+' '+str(config)+' && sudo systemctl restart keyd')
    else:
        print('To undo: sudo rm /etc/keyd/default.conf && sudo systemctl disable --now keyd')


if __name__=='__main__':
    if os.geteuid()!=0:sys.exit('Run this helper through sudo or pkexec.')
    try:install()
    except (OSError,ValueError,subprocess.SubprocessError) as error:sys.exit('Modifier swap: '+str(error))
