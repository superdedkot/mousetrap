"""Local Windows telemetry. No changes to system policy or protection."""

import ctypes as C
import json
import os
from pathlib import Path
import re
import subprocess
import uuid

POWERSHELL = Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32/WindowsPowerShell/v1.0/powershell.exe'
ENGINE = re.compile(r'^pid_(\d+)_luid_0x([0-9a-f]+)_0x([0-9a-f]+)_phys_(\d+)_eng_(\d+)_engtype_(.+)$', re.I)


def process_image():
    """Return the running executable's Win32 path, not the virtualenv launcher."""
    kernel = C.WinDLL('kernel32', use_last_error=True)
    current = kernel.GetCurrentProcess
    current.argtypes = []
    current.restype = C.c_void_p
    query = kernel.QueryFullProcessImageNameW
    query.argtypes = [C.c_void_p, C.c_uint32, C.c_wchar_p, C.POINTER(C.c_uint32)]
    query.restype = C.c_int
    path = C.create_unicode_buffer(32768)
    length = C.c_uint32(len(path))
    if not query(current(), 0, path, C.byref(length)):
        raise C.WinError(C.get_last_error())
    return path.value


def hide_folder(path):
    from stat import FILE_ATTRIBUTE_HIDDEN
    attributes = path.stat().st_file_attributes
    if not attributes & FILE_ATTRIBUTE_HIDDEN:
        set_attributes = C.WinDLL('kernel32', use_last_error=True).SetFileAttributesW
        set_attributes.argtypes = [C.c_wchar_p, C.c_uint32]
        if not set_attributes(str(path), attributes | FILE_ATTRIBUTE_HIDDEN):
            raise C.WinError(C.get_last_error())


def powershell(script, env=None, timeout=12):
    prefix = "[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); $ErrorActionPreference='Stop'; "
    out = subprocess.run(
        [str(POWERSHELL), '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', prefix + script],
        capture_output=True, encoding='utf-8', errors='replace', timeout=timeout,
        creationflags=subprocess.CREATE_NO_WINDOW, env={**os.environ, **(env or {})},
    )
    if out.returncode:
        raise RuntimeError((out.stderr or f'PowerShell: {out.returncode}').strip()[:450])
    return json.loads(out.stdout) if out.stdout.strip() else None


SAMPLE = r'''
$gpuError = $null
try {
  $gpu = @(Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine -OperationTimeoutSec 4 |
    Where-Object UtilizationPercentage -GT 0 | Select-Object Name,UtilizationPercentage)
} catch { $gpu = @(); $gpuError = $_.Exception.Message }
$processes = @(Get-Process | Where-Object Id -GT 0 | ForEach-Object {
  $started = try { $_.StartTime.ToFileTimeUtc().ToString() } catch { $null }
  [pscustomobject]@{pid=$_.Id; name=$_.ProcessName; path=$_.Path; cpu=$_.CPU; started=$started}
})
@{gpu=$gpu; gpuError=$gpuError; processes=$processes} | ConvertTo-Json -Compress -Depth 4
'''


def adapters():
    """DXGI adapter LUIDs, matching the IDs in Windows GPU Engine counters."""
    class Desc(C.Structure):
        _fields_ = [('description', C.c_wchar * 128),
                    *[(n, C.c_uint32) for n in ('vendor', 'device', 'subsystem', 'revision')],
                    *[(n, C.c_size_t) for n in ('video', 'system', 'shared')],
                    ('low', C.c_uint32), ('high', C.c_uint32), ('flags', C.c_uint32)]

    def method(obj, index, result, *args):
        table = C.cast(obj, C.POINTER(C.POINTER(C.c_void_p))).contents
        return C.WINFUNCTYPE(result, C.c_void_p, *args)(table[index])

    factory = C.c_void_p()
    iid = (C.c_ubyte * 16).from_buffer_copy(uuid.UUID('770aae78-f26f-4dba-a829-253c83d1b387').bytes_le)
    create = C.WinDLL('dxgi').CreateDXGIFactory1
    create.argtypes = [C.c_void_p, C.POINTER(C.c_void_p)]
    create.restype = C.c_long
    if create(iid, C.byref(factory)) != 0:
        raise RuntimeError('DXGI CreateDXGIFactory1 failed')
    found = {}
    try:
        enum = method(factory, 12, C.c_long, C.c_uint, C.POINTER(C.c_void_p))
        for index in range(64):
            adapter = C.c_void_p()
            if enum(factory, index, C.byref(adapter)) != 0:
                break
            try:
                d = Desc()
                if method(adapter, 10, C.c_long, C.POINTER(Desc))(adapter, C.byref(d)) == 0:
                    found[(d.high, d.low)] = d.description
            finally:
                method(adapter, 2, C.c_ulong)(adapter)
    finally:
        method(factory, 2, C.c_ulong)(factory)
    return found


def rows(sample, previous, elapsed, labels, cores):
    processes = {p['pid']: p for p in sample['processes']}
    result = {}
    for pid, p in processes.items():
        old = previous.get(pid)
        if (old and p['started'] and old['started'] == p['started'] and elapsed > 0
                and old['cpu'] is not None and p['cpu'] is not None):
            value = min(100, (p['cpu'] - old['cpu']) * 100 / elapsed / cores)
            if value > 0:
                result[(pid, p['started'], 'CPU', '', '')] = (p, value)
    for engine in sample['gpu']:
        match = ENGINE.fullmatch(engine['Name'])
        if not match:
            continue
        pid, high, low, physical, _, kind = match.groups()
        pid = int(pid)
        identity = int(high, 16), int(low, 16)
        luid = f'{identity[0]:08x}:{identity[1]:08x}/{physical}'
        p = processes.get(pid) or {'pid': pid, 'name': None, 'path': None, 'started': None}
        label = labels.get(identity, f'Адаптер {luid}')
        key = (pid, p['started'], 'GPU', luid, kind)
        value = max(0, min(100, engine['UtilizationPercentage']))
        if key not in result or value > result[key][1]:
            result[key] = ({**p, 'adapter': label}, value)
    return processes, result


AUDIT = r'''
$query = "*[System[(EventID=4663) and TimeCreated[timediff(@SystemTime) <= 600000]] and EventData[Data[@Name='ObjectName']=$env:MT_LITERAL]]"
try {
  $events = @(Get-WinEvent -LogName Security -FilterXPath $query -MaxEvents 500 | ForEach-Object { $_.ToXml() })
} catch {
  if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
  $events = @()
}
('<Events>' + ($events -join '') + '</Events>') | ConvertTo-Json -Compress
'''


def audit_xml(path):
    text = str(path)
    if "'" not in text:
        literal = "'" + text + "'"
    elif '"' not in text:
        literal = '"' + text + '"'
    else:
        raise ValueError('Путь к приманке содержит оба вида кавычек')
    return powershell(AUDIT, {'MT_LITERAL': literal}) or '<Events/>'


SIGNATURE = r'''
$p = $env:MT_PATH
$s = Get-AuthenticodeSignature -LiteralPath $p
$h = Get-FileHash -LiteralPath $p -Algorithm SHA256
@{signature=[string]$s.Status; publisher=$s.SignerCertificate.Subject; sha256=$h.Hash} | ConvertTo-Json -Compress
'''


def inspect_local_file(path):
    """Inspect the current file without executing it or accepting a network path."""
    fixed = C.WinDLL('kernel32').GetDriveTypeW
    fixed.argtypes = [C.c_wchar_p]
    fixed.restype = C.c_uint32
    if (not path or not path.is_absolute() or not re.fullmatch(r'[A-Za-z]:', path.drive)
            or ':' in str(path)[2:] or fixed(path.anchor) != 3):
        raise ValueError('Для проверки нужен файл на локальном диске')
    resolved = path.resolve(strict=True)
    if os.path.normcase(str(path)) != os.path.normcase(str(resolved)):
        raise ValueError('Путь перенаправлен; проверка пропущена')
    if not resolved.is_file() or resolved.stat().st_size > 128 * 1024 * 1024:
        raise ValueError('Файл недоступен или больше 128 МиБ')
    return powershell(SIGNATURE, {'MT_PATH': str(resolved)})