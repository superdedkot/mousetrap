"""Mousetrap's Astra page and background collection loop."""
import asyncio
from dataclasses import replace
import os
from pathlib import Path
import sys
from threading import Event, Thread
import time

from astra_plugin_sdk import Plugin, ui_call, ui_page

from .audit_helper import AuditHelper
from .journal import Journal, audit_events, touch_bait
from .windows import SAMPLE, SIGNATURE, adapters, hide_folder, powershell, process_image


class Collector:
    def __init__(self, root):
        self.root = root
        root.mkdir(exist_ok=True, parents=True)
        self.journal = Journal(root / 'journal.sqlite3')
        self.bait = root / 'Demo Browser Profile' / 'Saved Logins.json'
        self.stop, self.wake, self.probe = Event(), Event(), Event()
        self.last_probe = self.last_sample = 0
        self.gpu_error = self.sample_error = self.audit_error = self.bait_error = ''
        self.labels = {}
        self.helper = AuditHelper()
        self.activation = Event()
        try:
            self.image = process_image()
        except OSError:
            self.image = sys.executable
        self.journal.reclassify_probes(sys.executable, self.image)

    def self_check(self, rotate):
        self.bait.parent.mkdir(exist_ok=True)
        if getattr(self.bait.parent.lstat(), 'st_file_attributes', 0) & 1024:
            raise RuntimeError('Папка-приманка является перенаправлением')
        hide_folder(self.bait.parent)
        before = time.time()
        touch_bait(self.bait, rotate, before)
        touch_bait(self.bait, False, before)
        self.last_probe = time.time()
        self.journal.add_probe(os.getpid(), self.image, before, self.last_probe)

    def gpu_loop(self):
        refresh = 0
        while not self.stop.is_set():
            tick = time.monotonic()
            try:
                if tick >= refresh:
                    refresh = tick + 60
                    try:
                        self.labels = adapters()
                    except Exception:
                        self.labels = {}
                sample = powershell(SAMPLE)
                observed = time.time()
                self.journal.ingest(sample, self.labels, time.monotonic(), observed, os.cpu_count() or 1)
                self.last_sample = observed
                self.gpu_error = sample['gpuError'] or ''
                self.sample_error = ''
            except Exception as exc:
                self.sample_error = str(exc)
            self.stop.wait(max(0.5, 3 - (time.monotonic() - tick)))

    def audit_loop(self):
        next_probe = next_rotate = next_cleanup = 0
        previous = None
        activated_at = 0
        while not self.stop.is_set():
            tick = time.monotonic()
            if self.activation.is_set():
                self.activation.clear()
                try:
                    self.self_check(False)
                    self.bait_error = ''
                    self.helper.start(self.bait)
                except Exception as exc:
                    self.bait_error = str(exc)
            state, _, xml, since = self.helper.snapshot()
            if state == 'on' and activated_at != since:
                activated_at = since
                next_probe, next_rotate, previous = 0, 0, None
            if state == 'on' and (self.probe.is_set() or tick >= next_probe):
                self.probe.clear()
                next_probe = tick + 90
                try:
                    self.self_check(tick >= next_rotate)
                    if tick >= next_rotate:
                        next_rotate = tick + 900
                    self.bait_error = ''
                except Exception as exc:
                    self.bait_error = str(exc)
            if state == 'on' and xml is not None and xml != previous:
                try:
                    self.journal.add_audit(e for e in audit_events(xml, self.bait) if e[1] >= since)
                    previous = xml
                    self.audit_error = ''
                except Exception as exc:
                    self.audit_error = str(exc)
            if tick >= next_cleanup:
                next_cleanup = tick + 300
                try:
                    self.journal.prune()
                except Exception as exc:
                    self.audit_error = str(exc)
            self.wake.wait(2)
            self.wake.clear()

    def start(self):
        for loop in (self.gpu_loop, self.audit_loop):
            Thread(target=loop, daemon=True, name=loop.__name__).start()


@ui_page('main', 'Мышеловка', 'index.html', icon_svg=(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
    'stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M5 15a6 6 0 0 1-1-5V4l5 3a10 10 0 0 1 6 0l5-3v6a6 6 0 0 1-2 6M8 11h.5m7 0h.5m-5 2h2"/>'
    '<path d="M4 18l3-2 2 1c3-2 8-1 8 2 0 2-4 2-6 2-3 0-5-2-7-3Zm13 1c2-1 5 0 5 2"/>'
    '<circle cx="8" cy="16" r="1.2" fill="currentColor" stroke="none"/></svg>'
))
class Mousetrap(Plugin):
    def __init__(self, collector=None):
        super().__init__()
        self.collector = collector

    async def get_ui_contributions(self):
        return [replace(page, transparent=True) if page.id == 'main' else page
                for page in await super().get_ui_contributions()]

    @ui_call
    async def snapshot(self, **params):
        c = self.collector
        if not c:
            return {'unsupported': 'Мышеловка работает только на Windows.'}
        data = await asyncio.to_thread(c.journal.snapshot)
        probe = data['probe']
        state, error, _, since = c.helper.snapshot()
        data.update(bait=str(c.bait), bait_error=c.bait_error, audit_error=c.audit_error,
                    audit_state=state, helper_error=error,
                    verified=bool(state == 'on' and probe and time.time() - probe < 210 and probe >= since),
                    labels=sorted(set(c.labels.values())), gpu_error=c.gpu_error,
                    sample_error=c.sample_error, last_sample=c.last_sample)
        return data

    @ui_call
    async def enable_bait(self, **params):
        c = self.collector
        if not c:
            return {'error': 'Доступно только на Windows'}
        c.activation.set()
        c.wake.set()
        return {'queued': True}

    @ui_call
    async def disable_bait(self, **params):
        c = self.collector
        if c:
            c.activation.clear()
            c.probe.clear()
            c.helper.stop()
        return {'stopped': bool(c)}

    @ui_call
    async def self_check(self, **params):
        if self.collector:
            self.collector.probe.set()
            self.collector.wake.set()
        return {'queued': bool(self.collector)}

    @ui_call
    async def inspect_file(self, **params):
        record, at = params.get('id'), params.get('at')
        if not self.collector or type(record) is not int or type(at) not in (float, int):
            return {'error': 'Запись не найдена'}
        j = self.collector.journal
        path = await asyncio.to_thread(j.audit_path, record, at)
        # Only an existing file on a local drive, never a caller-supplied path.
        if not path or len(path.drive) != 2 or not path.is_absolute() or not path.is_file():
            return {'error': 'Локальный файл процесса больше недоступен'}
        if path.resolve().drive.upper() != path.drive.upper():
            return {'error': 'Путь перенаправлен на другой диск или ресурс'}
        try:
            data = await asyncio.to_thread(powershell, SIGNATURE, {'MT_PATH': str(path)})
            await asyncio.to_thread(j.store_signature, record, at, data)
            return data
        except Exception as exc:
            return {'error': str(exc)}

    @ui_call
    async def open_defender(self, **params):
        if self.collector:
            try:
                os.startfile('windowsdefender://threat/')
                return {'opened': True}
            except OSError as exc:
                return {'error': str(exc)}
        return {'error': 'Доступно только на Windows'}

    async def on_shutdown(self):
        if self.collector:
            self.collector.stop.set()
            self.collector.helper.stop()
            self.collector.wake.set()


if __name__ == '__main__':
    collector = Collector(Path(os.environ['LOCALAPPDATA']) / 'AstraMousetrap') if os.name == 'nt' else None
    if collector:
        collector.start()
    Mousetrap(collector).run()