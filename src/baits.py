"""Fixed synthetic files; no UI-supplied paths and no browser data."""
import hashlib
import os
from pathlib import Path

from .journal import control_fingerprint


def targets():
    return {
        'accounts': (Path(os.environ['LOCALAPPDATA']) / 'Account Exports' / 'Accounts.csv',
                     b'service,username,password\r\nhttps://portal.example.invalid,alex.m,R8x4-Vk2p-7Nz6\r\n'),
        'backup': (Path(os.environ['APPDATA']) / 'Settings Backups' / 'Recovery.json',
                   b'{"service":"vault.example.invalid","account":"alex.m","recovery_codes":["9HM8-3R7Q","6P2W-4J5X"]}\n'),
    }


def check_file(path, content, identity=None, *, create=False):
    for parent in reversed(path.parents):
        info = parent.lstat() if parent != path.parent or not create else None
        if info is None:
            parent.mkdir(exist_ok=True)
            info = parent.lstat()
        if not parent.is_dir() or parent.is_symlink() or getattr(info, 'st_file_attributes', 0) & 1024:
            raise RuntimeError('Перенаправленный путь к приманке')
    if create:
        try:
            with path.open('xb') as stream:
                stream.write(content)
        except FileExistsError:
            pass
    info = path.lstat()
    current = (info.st_dev, info.st_ino)
    if identity is not None and identity != current:
        raise RuntimeError('Файл приманки заменён')
    if control_fingerprint(path) != hashlib.sha256(content).hexdigest():
        raise RuntimeError('Содержимое приманки изменилось; файл не перезаписан')
    return current