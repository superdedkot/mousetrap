import base64
import json
import os
from pathlib import Path
import tempfile
import time
from threading import Event, Lock
import unittest
from unittest.mock import Mock, patch

from src.journal import Journal, audit_events, touch_bait, control_fingerprint
from src.audit_helper import AuditHelper, command, NATIVE
from src.baits import targets, check_file
from src.telemetry import Telemetry
from src.plugin import Collector, probe_verified
from src.windows import ENGINE, SAMPLE, adapters, powershell, process_image, rows


class Beta(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.journal = Journal(self.root / 'journal.sqlite3')

    def test_monitoring_stop_restart_and_disconnect(self):
        helper = AuditHelper()
        with patch('src.audit_helper.Thread'), patch('src.audit_helper.time.time', side_effect=[100, 108, 110, 120, 155]):
            helper.start(())
            first = helper.generation
            self.assertTrue(helper._receive(first, {'events': '<Events/>'}))
            self.assertTrue(helper._receive(first, {'events': '<Events/>'}))
            self.assertEqual(helper.snapshot(with_status=True)[-1], {
                'since': 100, 'last_received': 108, 'interruption': None, 'id': None, 'history_error': ''})
            helper.stop()
            helper.start(())
            self.assertFalse(helper._receive(first, {'events': '<Events/>'}))
            helper._finish(first, 'old connection')
            self.assertEqual(helper.snapshot()[0], 'starting')
            second = helper.generation
            self.assertTrue(helper._receive(second, {'events': '<Events/>'}))
            status = helper.snapshot(with_status=True)[-1]
            self.assertEqual(status['interruption'], {'at': 110, 'reason': 'stopped', 'last_received': 108})
            self.assertFalse(probe_verified(105, status['since'], 125))
            self.assertTrue(probe_verified(121, status['since'], 125))
            helper._finish(second, 'timeout')
            state, error, _, since, status = helper.snapshot(with_status=True)
            self.assertEqual((state, error, since), ('off', 'timeout', 0))
            self.assertEqual(status['interruption'], {'at': 155, 'reason': 'disconnected', 'last_received': 120})

    def test_session_history_survives_shutdown_and_unclean_exit(self):
        first = AuditHelper(self.journal)
        with patch('src.audit_helper.Thread'), patch('src.audit_helper.time.time', side_effect=[100, 108, 110, 120, 128, 150, 155]):
            first.start(())
            first._receive(first.generation, {'events': '<Events/>'})
            first._receive(first.generation, {'events': '<Events/>'})
            first.stop('shutdown')
            first.start(())
            first._receive(first.generation, {'events': '<Events/>'})
            first._receive(first.generation, {'events': '<Events/>'})
            # Reopen without a stop/finish call to simulate a terminated process.
            reopened = Journal(self.root / 'journal.sqlite3')
            second = AuditHelper(reopened)
            second.start(())
            second._receive(second.generation, {'events': '<Events/>'})
            active_id = second.snapshot(with_status=True)[-1]['id']
            second._finish(second.generation, 'timeout')
        active, unclean, shutdown = reopened.session_history()
        self.assertEqual(active['id'], active_id)
        self.assertEqual((active['started'], active['ended'], active['reason']), (150, 155, 'disconnected'))
        self.assertEqual((unclean['started'], unclean['last_received'], unclean['ended'], unclean['reason']),
                         (120, 128, None, None))
        self.assertEqual((shutdown['started'], shutdown['last_received'], shutdown['ended'], shutdown['reason']),
                         (100, 108, 110, 'shutdown'))

    def test_control_fingerprint_detects_content_changes(self):
        p = self.root / 'control.txt'
        p.write_bytes(b'synthetic control document')
        original = control_fingerprint(p)
        self.assertEqual(original, control_fingerprint(p))
        p.write_bytes(b'changed control document')
        self.assertNotEqual(original, control_fingerprint(p))
        p.write_bytes(b'x' * 4097)
        with self.assertRaises(RuntimeError):
            control_fingerprint(p)
        p.unlink()
        with self.assertRaises(FileNotFoundError):
            control_fingerprint(p)

    def test_helper_argument_validation(self):
        with patch.dict(os.environ, {'LOCALAPPDATA': r'C:\Users\demo\AppData\Local',
                                     'APPDATA': r'C:\Users\demo\AppData\Roaming'}):
            paths = [str(path) for path, _ in targets().values()]
            args = command(paths, 43123, 'a' * 64)
            for bad in ([paths[0]], [paths[0], paths[0]], [paths[0], r'C:\Windows\file.txt']):
                with self.assertRaises(ValueError):
                    command(bad, 43123, 'a' * 64)
        source = base64.b64decode(args.split()[-1]).decode('utf-16le')
        self.assertIn('IPAddress]::Loopback, 43123', source)
        self.assertIn('EventID=4663', source)
        self.assertIn('Exception.GetBaseException()', source)
        self.assertIn('ACCESS_SYSTEM_SECURITY | READ_CONTROL | FILE_READ_ATTRIBUTES', NATIVE)
        self.assertIn(base64.b64encode(json.dumps(paths).encode()).decode(), source)
        self.assertLess(len(args), 32767)

    @unittest.skipUnless(os.name == 'nt', 'Windows only')
    def test_helper_decodes_two_separate_paths_in_windows_powershell(self):
        with patch.dict(os.environ, {'LOCALAPPDATA': 'C:\\Users\\имя с пробелом\\AppData\\Local',
                                     'APPDATA': 'C:\\Users\\имя с пробелом\\AppData\\Roaming'}):
            paths = [str(path) for path, _ in targets().values()]
            args = command(paths, 43123, 'a' * 64)
        source = base64.b64decode(args.split()[-1]).decode('utf-16le')
        # Execute only the generated decoder, without opening the socket or touching audit policy.
        decoder, separator, _ = source.partition('$client = ')
        self.assertTrue(separator)
        result = powershell(decoder + r'''
$actual = @(foreach ($path in $paths) {
    if ($path -isnot [string]) { throw 'Expected a single file path' }
    $path
})
ConvertTo-Json -InputObject $actual -Compress
''')
        self.assertEqual(result, paths)

    def test_bait_creation_never_overwrites_existing_file(self):
        path = self.root / 'Exports' / 'Accounts.csv'
        identity = check_file(path, b'accounts', create=True)
        self.assertEqual(check_file(path, b'accounts', identity), identity)
        path.write_bytes(b'unrelated data')
        with self.assertRaises(RuntimeError):
            check_file(path, b'accounts', create=True)
        self.assertEqual(path.read_bytes(), b'unrelated data')

    def test_probe_and_test_are_attributed_to_the_correct_bait(self):
        self.journal.add_probe(10, 'python.exe', 1000, 1001)
        self.journal.add_audit([(1, 1000.1, 10, 'python.exe', 'read', 'accounts'),
                                (2, 1002, 20, 'python.exe', 'read', 'backup'),
                                (3, 1003, 20, 'python.exe', 'read', 'accounts')])
        self.assertIsNone(self.journal.test_read(20, 1002, 1002.5, 'accounts'))
        self.assertEqual(self.journal.test_read(20, 1002, 1004, 'accounts'), {'at': 1003})
        snap = self.journal.snapshot()
        self.assertEqual(snap['bait_probes'], {'accounts': 1000.1})
        self.assertEqual([(r['bait'], r['test']) for r in snap['audit']], [('accounts', 1), ('backup', 0)])

    def test_audit_summary_counts_distinct_events_excluding_self_checks(self):
        self.journal.add_probe(10, 'python.exe', 1000, 1001)
        events = [(1, 1000.1, 10, 'python.exe', 'read'),
                  (2, 1002, 20, 'notepad.exe', 'read'),
                  (3, 1003, 21, 'notepad.exe', 'read')]
        self.assertEqual(self.journal.add_audit(events), [(2, 1002), (3, 1003)])
        self.assertEqual(self.journal.add_audit(events), [])
        self.assertEqual(self.journal.snapshot()['audit_summary'], [
            {'path': 'notepad.exe', 'count': 2, 'first': 1002, 'last': 1003}])
        self.assertEqual(self.journal.snapshot()['audit_count'], 2)

    def test_bait_test_only_matches_external_read_by_pid_and_time(self):
        self.journal.add_probe(10, 'python.exe', 1000, 1001)
        self.journal.add_audit([(1, 1000.1, 10, 'python.exe', 'read'),
                                (2, 1002, 20, 'python.exe', 'write'),
                                (3, 1003, 20, 'python.exe', 'read+write')])
        self.assertIsNone(self.journal.test_read(10, 1000, 1001))
        self.assertIsNone(self.journal.test_read(20, 1001, 1002.5))
        self.assertIsNone(self.journal.test_read(21, 1002, 1004))
        self.assertEqual(self.journal.test_read(20, 1002, 1004), {'at': 1003})

    def test_sound_is_opt_in_and_persists(self):
        self.assertEqual(self.journal.sound_choice(), 0)
        self.journal.set_sound(3)
        reopened = Journal(self.root / 'journal.sqlite3')
        self.assertEqual(reopened.sound_choice(), 3)
        with self.assertRaises(ValueError):
            reopened.set_sound(99)
        reopened.set_sound(0)
        self.assertEqual(self.journal.sound_choice(), 0)

    def test_auto_sound_reports_off_cooldown_and_busy(self):
        collector = Mock(journal=self.journal, last_sound=None)
        with patch('src.plugin.time.monotonic', side_effect=[100, 101, 105, 140]):
            Collector.notify(collector)
            self.assertEqual(collector.sound_status['state'], 'off')
            collector.start_sound.assert_not_called()
            self.journal.set_sound(3)
            Collector.notify(collector)
            self.assertEqual(collector.sound_status['state'], 'playing')
            collector.start_sound.assert_called_once_with(3, collector.sound_status, voice=False)
            Collector.notify(collector)
            self.assertEqual(collector.sound_status['state'], 'cooldown')
            self.assertEqual(collector.start_sound.call_count, 1)
            collector.start_sound.return_value = False
            Collector.notify(collector)
            self.assertEqual(collector.sound_status['state'], 'busy')

    def test_voice_is_off_by_default_and_persists(self):
        self.assertFalse(self.journal.voice_enabled())
        self.journal.set_voice(True)
        self.assertTrue(Journal(self.root / 'journal.sqlite3').voice_enabled())
        with self.assertRaises(ValueError):
            self.journal.set_voice(1)
        self.journal.set_voice(False)
        self.assertFalse(self.journal.voice_enabled())

    def test_voice_follows_signal_and_keeps_playback_lock(self):
        player = Mock(stop=Event(), sound_lock=Lock())
        player.play_voice.side_effect = lambda: self.assertTrue(player.sound_lock.locked())
        status = {'state': 'playing'}
        self.assertTrue(Collector.start_sound(player, 3, status, voice=True))
        self.assertTrue(player.sound_lock.acquire(timeout=3))
        player.sound_lock.release()
        self.assertEqual([entry[0] for entry in player.method_calls], ['play_sound', 'play_voice'])
        self.assertEqual(status['state'], 'completed')

    def test_sound_worker_does_not_interrupt_playback_and_reports_result(self):
        entered, finish = Event(), Event()

        def playback(_choice):
            entered.set()
            if not finish.wait(3):
                raise RuntimeError('test playback timeout')

        collector = Mock(stop=Event(), sound_lock=Lock(), play_sound=Mock(side_effect=playback))
        status = {'state': 'playing'}
        try:
            self.assertTrue(Collector.start_sound(collector, 3, status))
            self.assertTrue(entered.wait(3))
            self.assertFalse(Collector.start_sound(collector, 2))
            collector.play_sound.assert_called_once_with(3)
            collector.play_voice.assert_not_called()
        finally:
            finish.set()
        self.assertTrue(collector.sound_lock.acquire(timeout=3))
        collector.sound_lock.release()
        self.assertEqual(status['state'], 'completed')
        self.assertGreaterEqual(status['duration'], 0)
        collector.play_sound.side_effect = RuntimeError('test playback error')
        self.assertTrue(Collector.start_sound(collector, 3, status))
        self.assertTrue(collector.sound_lock.acquire(timeout=3))
        collector.sound_lock.release()
        self.assertEqual(status['state'], 'error')
        self.assertEqual(status['error'], 'test playback error')

    def test_legacy_probe_reclassified_without_hiding_other_python(self):
        launcher = r'C:\plugin\.venv\Scripts\python.exe'
        image = r'C:\Python313\python.exe'
        self.journal.add_probe(4092, launcher, 1000, 1001)
        self.journal.add_audit([(1, 1000.1, 4092, image, 'read'),
                                (2, 1000.1, 4093, image, 'read'),
                                (3, 1001.1, 4092, image, 'read'),
                                (4, 1000.1, 4092, r'C:\other\python.exe', 'read')])
        self.journal.reclassify_probes(launcher, image)
        self.journal.add_probe(4092, image, 1010, 1011)
        self.journal.add_audit([(5, 1010.1, 4092, image, 'read')])
        snap = self.journal.snapshot()
        self.assertEqual(snap['probe'], 1010.1)
        self.assertEqual({row['id'] for row in snap['audit']}, {2, 3, 4})

    @unittest.skipUnless(os.name == 'nt', 'Windows only')
    def test_process_image_matches_windows_process_path(self):
        value = powershell(r'(Get-Process -Id ([int]$env:MT_PID)).Path | ConvertTo-Json -Compress',
                           {'MT_PID': str(os.getpid())})
        self.assertEqual(os.path.normcase(process_image()), os.path.normcase(value))

    @unittest.skipUnless(os.name == 'nt' and os.environ.get('MT_LIVE_TEST'), 'optional Windows test')
    def test_helper_native_compiles_without_elevation(self):
        native = base64.b64encode(NATIVE.encode()).decode()
        script = r"Add-Type -TypeDefinition ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:MT_NATIVE))); [CanaryAudit].Name | ConvertTo-Json -Compress"
        self.assertEqual(powershell(script, {'MT_NATIVE': native}, timeout=30), 'CanaryAudit')

    def test_grouped_cpu_and_two_adapters_survive_restart(self):
        def sample(cpu):
            return {'processes': [{'pid': 7, 'name': 'obs', 'started': '1', 'cpu': cpu, 'path': None}],
                    'gpu': [{'Name': 'pid_7_luid_0x0_0x1_phys_0_eng_0_engtype_3D', 'UtilizationPercentage': 30},
                            {'Name': 'pid_7_luid_0x0_0x2_phys_0_eng_1_engtype_VideoEncode', 'UtilizationPercentage': 55}]}
        labels = {(0, 1): 'RTX 3060', (0, 2): 'GTX 750'}
        for n in range(4):
            self.journal.ingest(sample(n * 3), labels, 100 + n * 3, 1000 + n * 3, 8)
        rows = Journal(self.root / 'journal.sqlite3').snapshot()['load']
        self.assertEqual({(r['adapter'], r['engine'], r['peak']) for r in rows},
                         {('RTX 3060', '3D', 30), ('GTX 750', 'VideoEncode', 55), (None, '', 12.5)})

    def test_bait_rotation_and_self_audit(self):
        p = self.root / 'Saved Logins.json'
        touch_bait(p, True, 10)
        before = json.loads(p.read_text())
        touch_bait(p, False, 11)
        self.assertEqual(before, json.loads(p.read_text()))
        touch_bait(p, True, 12)
        self.assertNotEqual(before['password'], json.loads(p.read_text())['password'])
        x = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><TimeCreated SystemTime="2025-01-01T00:00:00Z"/><EventRecordID>{id}</EventRecordID></System><EventData><Data Name="ObjectName">{path}</Data><Data Name="ProcessName">{exe}</Data><Data Name="ProcessId">0xa</Data><Data Name="AccessMask">{mask}</Data></EventData></Event>'
        xml = '<Events>' + ''.join(x.format(id=i, path=p, exe=exe, mask=mask) for i, exe, mask in
                                   [(1, 'python.exe', '0x1'), (2, 'notepad.exe', '0x1'), (3, 'test.exe', '0x80')]) + '</Events>'
        events = list(audit_events(xml, p))
        self.assertEqual(len(events), 2)
        at = events[0][1]
        self.journal.add_probe(10, 'python.exe', at - 0.1, at + 0.1)
        self.journal.add_audit(events)
        self.journal.add_audit(events)
        snap = self.journal.snapshot()
        self.assertEqual(snap['probe'], at)
        self.assertEqual([r['path'] for r in snap['audit']], ['notepad.exe'])

    @unittest.skipUnless(os.name == 'nt' and os.environ.get('MT_LIVE_TEST'), 'optional Windows test')
    def test_real_windows_counters(self):
        labels = adapters()
        print('DXGI:', labels, flush=True)
        s = powershell(SAMPLE)
        self.assertTrue(s['processes'])
        self.assertFalse(s['gpuError'])
        self.assertTrue(labels)
        print('GPU rows:', len(s['gpu']), 'matched:', sum(bool(ENGINE.fullmatch(r['Name'])) for r in s['gpu']), flush=True)

    @unittest.skipUnless(os.name == 'nt' and os.environ.get('MT_LIVE_TEST'), 'optional Windows test')
    def test_native_telemetry(self):
        sampler = Telemetry()
        self.addCleanup(sampler.close)
        previous = sampler.read()
        own = next(p for p in previous['processes'] if p['pid'] == os.getpid())
        self.assertEqual(os.path.normcase(own['path']), os.path.normcase(process_image()))
        self.assertIsNotNone(own['started'])
        self.assertIsNotNone(own['cpu'])
        time.sleep(1)
        current = sampler.read()
        self.assertIsNone(current['gpuError'])
        after = next(p for p in current['processes'] if p['pid'] == os.getpid())
        self.assertEqual(after['started'], own['started'])
        self.assertGreaterEqual(after['cpu'], own['cpu'])
        self.assertTrue(all(ENGINE.fullmatch(e['Name']) for e in current['gpu']))
        _, measured = rows(current, {p['pid']: p for p in previous['processes']}, 1, adapters(), os.cpu_count() or 1)
        print('Native active adapters:', sorted({p['adapter'] for p, _ in measured.values() if 'adapter' in p}), flush=True)


if __name__ == '__main__':
    unittest.main()