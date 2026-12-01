"""Bounded journal, event parsing, and synthetic canary activity."""
import json
import hashlib
import os
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
import secrets
import sqlite3
import stat
import time
import xml.etree.ElementTree as ET

from .windows import rows

KEEP = 7 * 86400
SOUND_FILES = {2: 'alarm-siren4.wav', 3: 'military-siren.wav', 4: 'alarm-siren5.wav'}
SOUND_CHOICES = {0, 1, *SOUND_FILES}
NS = {'w': 'http://schemas.microsoft.com/win/2004/08/events/event'}


def audit_events(xml, bait):
    targets = ({os.path.normcase(str(path)): key for key, path in bait.items()}
               if isinstance(bait, dict) else {os.path.normcase(str(bait)): None})
    for e in ET.fromstring(xml).iter(f'{{{NS["w"]}}}Event'):
        data = {x.get('Name'): x.text for x in e.findall('w:EventData/w:Data', NS)}
        target = os.path.normcase(data.get('ObjectName') or '')
        if target not in targets:
            continue
        try:
            stamp = e.find('w:System/w:TimeCreated', NS).get('SystemTime')
            record = int(e.findtext('w:System/w:EventRecordID', namespaces=NS))
            at = datetime.fromisoformat(stamp.replace('Z', '+00:00')).timestamp()
            pid = int(data['ProcessId'], 16)
            mask = int(data['AccessMask'], 16)
        except (AttributeError, KeyError, TypeError, ValueError):
            continue
        operations = [label for bit, label in ((1, 'read'), (2, 'write'), (4, 'append'), (65536, 'delete')) if bit & mask]
        if operations:
            event = (record, at, pid, data.get('ProcessName'), '+'.join(operations))
            yield event if targets[target] is None else (*event, targets[target])


def control_fingerprint(path):
    """Bounded integrity check of a plugin-owned regular file."""
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or getattr(info, 'st_file_attributes', 0) & 1024):
        raise RuntimeError('Недопустимый тип контрольного файла')
    with path.open('rb') as stream:
        data = stream.read(4097)
    if len(data) > 4096:
        raise RuntimeError('Размер контрольного файла изменился')
    return hashlib.sha256(data).hexdigest()


def touch_bait(path, rotate, now):
    """Read a synthetic account; optionally update only the dedicated canary file."""
    if path.exists() or path.is_symlink():
        flags = path.lstat()
        if (not stat.S_ISREG(flags.st_mode) or flags.st_nlink != 1
                or getattr(flags, 'st_file_attributes', 0) & 1024):
            raise RuntimeError('Небезопасный путь к приманке')
    if path.exists():
        with path.open('rb') as f:
            record = json.loads(f.read(4096))
        if (record.get('origin') != 'https://example.invalid' or record.get('user') != 'demo-local'
                or not str(record.get('password', '')).startswith('fake-')):
            raise RuntimeError('Файл не похож на собственную приманку; перезапись запрещена')
        _ = record['password']  # Simulated autofill, no network activity.
        if not rotate:
            return
        mode = 'r+'
    else:
        record = {'origin': 'https://example.invalid', 'user': 'demo-local'}
        mode = 'x'
    record.update(password='fake-' + secrets.token_hex(10), last_used=int(now))
    # Preserve the file identity/SACL; atomic replacement here would drop it.
    with path.open(mode, encoding='utf-8') as f:
        json.dump(record, f)
        f.truncate()


class Journal:
    def __init__(self, path):
        self.path = path
        self.previous, self.last_tick, self.active = {}, 0, {}
        with self.db() as conn:
            conn.executescript('''
                CREATE TABLE IF NOT EXISTS load(id INTEGER PRIMARY KEY, first REAL, last REAL, pid INTEGER,
                  name TEXT, path TEXT, kind TEXT, adapter TEXT, engine TEXT, peak REAL, samples INTEGER);
                CREATE TABLE IF NOT EXISTS audit(id INTEGER, at REAL, pid INTEGER, path TEXT, op TEXT,
                  own INTEGER, signature TEXT, publisher TEXT, sha256 TEXT, PRIMARY KEY(id,at));
                CREATE TABLE IF NOT EXISTS probes(pid INTEGER, path TEXT, first REAL, last REAL);
                CREATE TABLE IF NOT EXISTS preferences(key TEXT PRIMARY KEY, value INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS audit_sessions(id INTEGER PRIMARY KEY, started REAL NOT NULL,
                  last_received REAL NOT NULL, ended REAL, reason TEXT);
            ''')
            columns = {row['name'] for row in conn.execute('PRAGMA table_info(audit)')}
            if 'bait' not in columns:
                conn.execute('ALTER TABLE audit ADD COLUMN bait TEXT')
            if 'test' not in columns:
                conn.execute('ALTER TABLE audit ADD COLUMN test INTEGER NOT NULL DEFAULT 0')

    @contextmanager
    def db(self):
        conn = sqlite3.connect(self.path, timeout=5)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def ingest(self, sample, labels, tick, now, cores):
        elapsed = tick - self.last_tick
        if not 0 < elapsed <= 15:
            self.previous, self.active = {}, {}
        self.previous, measured = rows(sample, self.previous, elapsed, labels, cores)
        self.last_tick = tick
        pending = {}
        with self.db() as conn:
            for key, (p, percent) in measured.items():
                if percent < (5 if key[2] == 'CPU' else 10):
                    continue
                current = self.active.get(key)
                if current:
                    record, first, last, peak = current
                    if tick - last <= 12:
                        peak = max(peak, percent)
                        if record is None:
                            record = conn.execute('INSERT INTO load VALUES(NULL,?,?,?,?,?,?,?,?,?,2)', (
                                first, now, p['pid'], p['name'], p['path'], key[2], p.get('adapter'), key[4], peak,
                            )).lastrowid
                        else:
                            conn.execute('UPDATE load SET last=?, peak=?, samples=samples+1 WHERE id=?', (now, peak, record))
                        pending[key] = (record, first, tick, peak)
                        continue
                pending[key] = (None, now, tick, percent)
        self.active = pending

    def record_session_reply(self, session_id, started, received):
        with self.db() as db:
            if session_id is None:
                session_id = db.execute('INSERT INTO audit_sessions(started,last_received) VALUES(?,?)',
                                        (started, received)).lastrowid
                db.execute('DELETE FROM audit_sessions WHERE id NOT IN '
                           '(SELECT id FROM audit_sessions ORDER BY id DESC LIMIT 100)')
            else:
                db.execute('UPDATE audit_sessions SET last_received=? WHERE id=? AND ended IS NULL',
                           (received, session_id))
        return session_id

    def end_session(self, session_id, ended, reason):
        with self.db() as db:
            db.execute('UPDATE audit_sessions SET ended=?, reason=? WHERE id=? AND ended IS NULL',
                       (ended, reason, session_id))

    def session_history(self):
        with self.db() as db:
            return [dict(row) for row in db.execute('SELECT * FROM audit_sessions ORDER BY id DESC LIMIT 100')]

    def add_probe(self, pid, process_path, first, last):
        with self.db() as conn:
            conn.execute('INSERT INTO probes VALUES(?,?,?,?)', (pid, process_path, first, last))

    def reclassify_probes(self, launcher, image):
        """Correct legacy flags only for saved probe windows and this interpreter pair."""
        if os.path.normcase(launcher) == os.path.normcase(image):
            return
        with self.db() as conn:
            conn.create_function('path_key', 1, lambda path: os.path.normcase(path or ''))
            conn.execute('''UPDATE audit SET own=1
                WHERE own=0 AND path_key(path)=? AND EXISTS (
                    SELECT 1 FROM probes WHERE probes.pid=audit.pid AND path_key(probes.path)=?
                    AND audit.at BETWEEN probes.first AND probes.last
                )''', (os.path.normcase(image), os.path.normcase(launcher)))

    def add_audit(self, events):
        external = []
        with self.db() as conn:
            for record, at, pid, path, op, *target in events:
                own = False
                if path:
                    matches = conn.execute('SELECT path FROM probes WHERE pid=? AND first<=? AND last>=?', (pid, at + 0.5, at - 0.5))
                    own = any(os.path.normcase(x['path']) == os.path.normcase(path) for x in matches)
                inserted = conn.execute('INSERT OR IGNORE INTO audit(id,at,pid,path,op,own,bait) VALUES(?,?,?,?,?,?,?)',
                                        (record, at, pid, path, op, own, target[0] if target else None))
                if inserted.rowcount and not own:
                    external.append((record, at))
        return external

    def sound_choice(self):
        with self.db() as conn:
            row = conn.execute("SELECT value FROM preferences WHERE key='sound'").fetchone()
            return row[0] if row and row[0] in SOUND_CHOICES else 0

    def set_sound(self, choice):
        if type(choice) is not int or choice not in SOUND_CHOICES:
            raise ValueError('Неизвестный звук')
        with self.db() as conn:
            conn.execute("INSERT OR REPLACE INTO preferences VALUES('sound',?)", (choice,))

    def voice_enabled(self):
        with self.db() as conn:
            row = conn.execute("SELECT value FROM preferences WHERE key='voice'").fetchone()
            return bool(row and row[0] == 1)

    def set_voice(self, enabled):
        if type(enabled) is not bool:
            raise ValueError('Неизвестная настройка голоса')
        with self.db() as conn:
            conn.execute("INSERT OR REPLACE INTO preferences VALUES('voice',?)", (int(enabled),))

    def snapshot(self):
        with self.db() as db:
            get = lambda sql: [dict(x) for x in db.execute(sql)]
            return {'load': get('SELECT * FROM load ORDER BY last DESC LIMIT 120'),
                    'audit': get('SELECT * FROM audit WHERE own=0 ORDER BY at DESC LIMIT 80'),
                    'audit_count': db.execute('SELECT COUNT(*) FROM audit WHERE own=0').fetchone()[0],
                    'audit_summary': get('SELECT path, COUNT(*) AS count, MIN(at) AS first, MAX(at) AS last FROM audit WHERE own=0 GROUP BY path ORDER BY last DESC LIMIT 80'),
                    'probe': db.execute('SELECT MAX(at) FROM audit WHERE own=1 AND instr(op,\'read\')>0').fetchone()[0],
                    'bait_probes': dict(db.execute("SELECT bait, MAX(at) FROM audit WHERE own=1 AND bait IS NOT NULL AND instr(op,'read')>0 GROUP BY bait"))}

    def prune(self, now=None):
        now = now or time.time()
        with self.db() as db:
            db.execute('DELETE FROM load WHERE last < ? OR id NOT IN (SELECT id FROM load ORDER BY last DESC LIMIT 4000)', (now - KEEP,))
            db.execute('DELETE FROM audit WHERE at < ? OR rowid NOT IN (SELECT rowid FROM audit ORDER BY at DESC LIMIT 2000)', (now - KEEP,))
            db.execute('DELETE FROM probes WHERE last < ?', (now - 3600,))

    def audit_path(self, record, at):
        with self.db() as db:
            row = db.execute('SELECT path FROM audit WHERE id=? AND at=? AND own=0', (record, at)).fetchone()
            return Path(row['path']) if row and row['path'] else None

    def test_read(self, pid, first, last, bait=None):
        with self.db() as db:
            if bait is not None:
                params = (pid, first, last, bait)
                db.execute('UPDATE audit SET test=1 WHERE own=0 AND pid=? AND at BETWEEN ? AND ? AND bait=?', params)
                row = db.execute("SELECT at FROM audit WHERE test=1 AND pid=? AND at BETWEEN ? AND ? AND bait=? "
                                 "AND instr('+' || op || '+', '+read+') > 0 ORDER BY at LIMIT 1", params).fetchone()
                return dict(row) if row else None
            row = db.execute("SELECT at FROM audit WHERE own=0 AND pid=? AND at BETWEEN ? AND ? "
                             "AND instr('+' || op || '+', '+read+') > 0 ORDER BY at LIMIT 1",
                             (pid, first, last)).fetchone()
            return dict(row) if row else None

    def store_signature(self, record, at, data):
        with self.db() as db:
            db.execute('UPDATE audit SET signature=?,publisher=?,sha256=? WHERE id=? AND at=?',
                       (data['signature'], data['publisher'], data['sha256'], record, at))