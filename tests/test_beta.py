import base64
import json
import os
from pathlib import Path
import tempfile
import unittest

from src.journal import Journal, audit_events, touch_bait
from src.audit_helper import command, NATIVE
from src.windows import ENGINE, SAMPLE, adapters, powershell, process_image


class Beta(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.journal = Journal(self.root / 'journal.sqlite3')

    def test_helper_argument_validation(self):
        path = r'C:\Users\demo\AppData\Local\AstraMousetrap\Demo Browser Profile\Saved Logins.json'
        args = command(path, 43123, 'a' * 64)
        source = base64.b64decode(args.split()[-1]).decode('utf-16le')
        self.assertIn('IPAddress]::Loopback, 43123', source)
        self.assertIn('EventID=4663', source)
        self.assertIn('Exception.GetBaseException()', source)
        self.assertIn('ACCESS_SYSTEM_SECURITY | READ_CONTROL | FILE_READ_ATTRIBUTES', NATIVE)
        self.assertIn(base64.b64encode(path.encode()).decode(), source)
        self.assertLess(len(args), 32767)
        with self.assertRaises(ValueError):
            command(r'C:\Windows\file.txt', 43123, 'a' * 64)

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


if __name__ == '__main__':
    unittest.main()