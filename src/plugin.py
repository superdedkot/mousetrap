"""Mousetrap's Astra page and background collection loop."""
import asyncio
from dataclasses import replace
import os
from pathlib import Path
from queue import Empty, Full, Queue
import subprocess
import sys
from threading import Event, Lock, Thread
import time

from astra_plugin_sdk import Plugin, ui_call, ui_page

from .audit_helper import AuditHelper
from .baits import targets, check_file
from .journal import Journal, SOUND_CHOICES, SOUND_FILES, audit_events
from .telemetry import Telemetry
from .windows import adapters, inspect_local_file, process_image


def probe_verified(probe, since, now):
    return bool(since and probe and since <= probe <= now and now - probe < 210)


class Collector:
    def __init__(self, root):
        self.root = root
        root.mkdir(exist_ok=True, parents=True)
        self.journal = Journal(root / 'journal.sqlite3')
        self.targets = targets()
        self.baits = {key: path for key, (path, _) in self.targets.items()}
        self.stop, self.wake, self.probe = Event(), Event(), Event()
        self.last_sample = 0
        self.gpu_error = self.sample_error = self.audit_error = self.bait_error = ''
        self.labels = {}
        self.helper = AuditHelper(self.journal)
        self.activation = Event()
        self.evidence_queue = Queue(maxsize=32)
        self.last_sound = None
        self.sound_status = None
        self.preview_status = None
        self.sound_lock = Lock()
        self.test_lock = Lock()
        self.test_status = None
        self.bait_identities = {}
        self.bait_errors = {}
        try:
            self.image = process_image()
        except OSError:
            self.image = sys.executable
        self.journal.reclassify_probes(sys.executable, self.image)

    def self_check(self, create=False):
        errors = {}
        for key, (path, content) in self.targets.items():
            before = time.time()
            try:
                identity = self.bait_identities.get(key)
                self.bait_identities[key] = check_file(path, content, identity, create=create and identity is None)
            except (OSError, RuntimeError) as exc:
                errors[key] = str(exc)
            finally:
                self.journal.add_probe(os.getpid(), self.image, before, time.time())
        self.bait_errors = errors

    def gpu_loop(self):
        telemetry = None
        refresh = 0
        try:
            while not self.stop.is_set():
                tick = time.monotonic()
                try:
                    if tick >= refresh:
                        refresh = tick + 60
                        try:
                            self.labels = adapters()
                        except Exception:
                            self.labels = {}
                    if telemetry is None:
                        telemetry = Telemetry()
                    sample = telemetry.read()
                    observed = time.time()
                    self.journal.ingest(sample, self.labels, time.monotonic(), observed, os.cpu_count() or 1)
                    self.last_sample = observed
                    self.gpu_error = sample['gpuError'] or ''
                    self.sample_error = ''
                except Exception as exc:
                    self.sample_error = str(exc)
                self.stop.wait(max(0.5, 3 - (time.monotonic() - tick)))
        finally:
            if telemetry is not None:
                telemetry.close()

    def audit_loop(self):
        next_probe = next_cleanup = 0
        previous = None
        activated_at = 0
        while not self.stop.is_set():
            tick = time.monotonic()
            if self.activation.is_set():
                self.activation.clear()
                try:
                    self.self_check(create=True)
                    self.bait_error = ''
                    if not self.bait_errors:
                        self.helper.start(tuple(self.baits.values()))
                except Exception as exc:
                    self.bait_error = str(exc)
            state, _, xml, since = self.helper.snapshot()
            if state == 'on' and activated_at != since:
                activated_at = since
                next_probe, previous = 0, None
            if state == 'on' and (self.probe.is_set() or tick >= next_probe):
                self.probe.clear()
                next_probe = tick + 90
                try:
                    self.self_check()
                    self.bait_error = ''
                except Exception as exc:
                    self.bait_error = str(exc)
            if state == 'on' and xml is not None and xml != previous:
                try:
                    fresh = self.journal.add_audit(e for e in audit_events(xml, self.baits) if e[1] >= since)
                    previous = xml
                    self.audit_error = ''
                    for item in fresh:
                        try:
                            self.evidence_queue.put_nowait(item)
                        except Full:
                            break  # Journal keeps the event; manual inspection is still available.
                    if fresh:
                        self.notify()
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

    def notify(self):
        tick = time.monotonic()
        status = {'at': time.time(), 'state': 'off', 'error': ''}
        self.sound_status = status
        try:
            choice = self.journal.sound_choice()
            if choice:
                if self.last_sound is not None and tick - self.last_sound < 30:
                    status['state'] = 'cooldown'
                else:
                    status['state'] = 'playing'
                    if self.start_sound(choice, status, voice=self.journal.voice_enabled()):
                        self.last_sound = tick
                    else:
                        status['state'] = 'busy'
        except (RuntimeError, OSError) as exc:
            status.update(state='error', error=str(exc))

    def start_sound(self, choice, status=None, *, voice=False):
        """Accept one playback at a time; never block audit or replace a playing sound."""
        if self.stop.is_set() or not self.sound_lock.acquire(blocking=False):
            return False

        def play():
            started = time.monotonic()
            try:
                self.play_sound(choice)
                if voice and not self.stop.is_set():
                    self.play_voice()
                if status is not None:
                    status.update(state='completed', duration=time.monotonic() - started)
            except (RuntimeError, OSError) as exc:
                if status is not None:
                    status.update(state='error', error=str(exc))
            finally:
                self.sound_lock.release()

        try:
            Thread(target=play, name='mousetrap-sound', daemon=True).start()
        except RuntimeError:
            self.sound_lock.release()
            raise
        return True

    @staticmethod
    def play_sound(choice):
        import winsound

        flags = winsound.SND_NODEFAULT
        if choice == 1:
            winsound.PlaySound('SystemExclamation', flags | winsound.SND_ALIAS)
        elif choice in SOUND_FILES:
            path = Path(__file__).resolve().parents[1] / 'ui' / 'sounds' / SOUND_FILES[choice]
            winsound.PlaySound(str(path), flags | winsound.SND_FILENAME)

    @staticmethod
    def play_voice():
        import winsound

        path = Path(__file__).resolve().parents[1] / 'ui' / 'sounds' / 'voice-alert.wav'
        winsound.PlaySound(str(path), winsound.SND_NODEFAULT | winsound.SND_FILENAME)

    def capture_evidence(self, record, at):
        data = inspect_local_file(self.journal.audit_path(record, at))
        self.journal.store_signature(record, at, data)
        return data

    def start_bait_test(self, key):
        state, _, _, since = self.helper.snapshot()
        if key not in self.baits:
            return {'error': 'Выбери приманку для теста.'}
        if state != 'on' or self.bait_error or key in self.bait_errors or self.audit_error:
            return {'error': 'Сначала включи приманку и дождись успешной самопроверки.'}
        if not self.test_lock.acquire(blocking=False):
            return {'error': 'Тест уже выполняется.'}
        self.test_status = {'state': 'pending', 'bait': key}
        try:
            Thread(target=self.run_bait_test, args=(key, since), name='mousetrap-bait-test', daemon=True).start()
        except RuntimeError:
            self.test_lock.release()
            self.test_status = None
            raise
        return {'started': True}

    def run_bait_test(self, key, since):
        # No path from the UI, no shell, and no file contents in the output.
        reader = '''import os, stat, sys
from pathlib import Path
p = Path(sys.argv[1])
for item in (*reversed(p.parents), p):
    info = item.lstat()
    if getattr(info, 'st_file_attributes', 0) & 1024:
        raise RuntimeError('Redirected test path')
if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
    raise RuntimeError('Invalid test file')
with p.open('rb') as stream:
    if not stream.read(1):
        raise RuntimeError('Empty test file')
print(os.getpid())
'''
        try:
            first = time.time()
            result = subprocess.run([sys.executable, '-I', '-S', '-c', reader, str(self.baits[key])],
                                    capture_output=True, text=True, check=True, timeout=5,
                                    creationflags=subprocess.CREATE_NO_WINDOW)
            pid = int(result.stdout.strip())
            last = time.time()
            deadline = time.monotonic() + 22
            while time.monotonic() < deadline:
                event = self.journal.test_read(pid, first, last, key)
                if event:
                    self.test_status = {'state': 'passed', 'bait': key, 'pid': pid, 'at': event['at']}
                    return
                state, _, _, current = self.helper.snapshot()
                if state != 'on' or current != since or self.stop.wait(0.5):
                    self.test_status = {'state': 'error', 'error': 'Наблюдение остановилось во время теста.'}
                    return
            self.test_status = {'state': 'error', 'error': 'Файл прочитан, но тестовое событие не появилось в журнале.'}
        except Exception as exc:
            self.test_status = {'state': 'error', 'error': f'Не удалось завершить тест: {exc}'}
        finally:
            self.test_lock.release()

    def evidence_loop(self):
        while not self.stop.is_set():
            try:
                item = self.evidence_queue.get(timeout=1)
            except Empty:
                continue
            if self.stop.is_set():
                break
            try:
                self.capture_evidence(*item)
            except Exception:
                pass  # File may have disappeared; keep the event and allow manual retry.

    def start(self):
        for loop in (self.gpu_loop, self.audit_loop, self.evidence_loop):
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
        state, error, _, since, audit_session = c.helper.snapshot(with_status=True)
        now = time.time()
        baits = {}
        for key, path in c.baits.items():
            probe = data['bait_probes'].get(key)
            baits[key] = dict(path=str(path), probe=probe, error=c.bait_errors.get(key),
                              verified=bool(state == 'on' and not c.audit_error and not c.bait_error
                                            and key not in c.bait_errors and probe_verified(probe, since, now)))
        data.update(baits=baits, bait_error=c.bait_error, audit_error=c.audit_error,
                    audit_history=await asyncio.to_thread(c.journal.session_history),
                    sound_choice=await asyncio.to_thread(c.journal.sound_choice),
                    voice_enabled=await asyncio.to_thread(c.journal.voice_enabled),
                    sound_status=c.sound_status.copy() if c.sound_status else None,
                    preview_status=c.preview_status.copy() if c.preview_status else None,
                    test_status=c.test_status,
                    audit_state=state, helper_error=error, audit_session=audit_session,
                    verified=all(bait['verified'] for bait in baits.values()),
                    labels=sorted(set(c.labels.values())), gpu_error=c.gpu_error,
                    sample_error=c.sample_error, last_sample=c.last_sample)
        return data

    @ui_call
    async def test_bait(self, **params):
        if not self.collector:
            return {'error': 'Доступно только на Windows'}
        key = params.get('bait')
        return self.collector.start_bait_test(key if isinstance(key, str) else '')

    @ui_call
    async def set_sound(self, **params):
        choice = params.get('choice')
        if not self.collector or type(choice) is not int or choice not in SOUND_CHOICES:
            return {'error': 'Не удалось изменить настройку звука'}
        await asyncio.to_thread(self.collector.journal.set_sound, choice)
        return {'choice': choice}

    @ui_call
    async def set_voice(self, **params):
        enabled = params.get('enabled')
        if not self.collector or type(enabled) is not bool:
            return {'error': 'Не удалось изменить настройку голоса'}
        await asyncio.to_thread(self.collector.journal.set_voice, enabled)
        return {'enabled': enabled}

    @ui_call
    async def preview_sound(self, **params):
        if not self.collector:
            return {'error': 'Доступно только на Windows'}
        choice = await asyncio.to_thread(self.collector.journal.sound_choice)
        if not choice:
            return {'error': 'Звуковые уведомления выключены'}
        voice = await asyncio.to_thread(self.collector.journal.voice_enabled)
        status = {'at': time.time(), 'state': 'playing', 'error': ''}
        try:
            if not self.collector.start_sound(choice, status, voice=voice):
                return {'error': 'Сигнал уже играет или плагин останавливается'}
            self.collector.preview_status = status
        except RuntimeError:
            return {'error': 'Windows не смогла воспроизвести выбранный звук'}
        return {'started': True}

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
            await asyncio.to_thread(c.helper.stop)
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
        try:
            return await asyncio.to_thread(self.collector.capture_evidence, record, at)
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
            await asyncio.to_thread(self.collector.helper.stop, 'shutdown')
            self.collector.wake.set()


if __name__ == '__main__':
    collector = Collector(Path(os.environ['LOCALAPPDATA']) / 'AstraMousetrap') if os.name == 'nt' else None
    if collector:
        collector.start()
    Mousetrap(collector).run()