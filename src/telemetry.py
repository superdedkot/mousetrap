"""Read process times and GPU counters directly, without spawning a shell."""
import ctypes as C
import time


def bind(dll, name, result, *args):
    f = getattr(dll, name)
    f.restype, f.argtypes = result, args
    return f


class ProcessEntry(C.Structure):
    _fields_ = [(n, C.c_uint32) for n in ('size', 'usage', 'pid')] + [
        ('heap', C.c_size_t), ('module', C.c_uint32), ('threads', C.c_uint32),
        ('parent', C.c_uint32), ('priority', C.c_int32), ('flags', C.c_uint32),
        ('name', C.c_wchar * 260)]


class FileTime(C.Structure):
    _fields_ = [('low', C.c_uint32), ('high', C.c_uint32)]

    def ticks(self):
        return (self.high << 32) | self.low


class Processes:
    def __init__(self):
        k = C.WinDLL('kernel32', use_last_error=True)
        handle, dword, ptr = C.c_void_p, C.c_uint32, C.POINTER
        self.snapshot = bind(k, 'CreateToolhelp32Snapshot', handle, dword, dword)
        self.first = bind(k, 'Process32FirstW', C.c_int, handle, ptr(ProcessEntry))
        self.next = bind(k, 'Process32NextW', C.c_int, handle, ptr(ProcessEntry))
        self.open = bind(k, 'OpenProcess', handle, dword, C.c_int, dword)
        self.close = bind(k, 'CloseHandle', C.c_int, handle)
        self.times = bind(k, 'GetProcessTimes', C.c_int, handle, *([ptr(FileTime)] * 4))
        self.image = bind(k, 'QueryFullProcessImageNameW', C.c_int, handle, dword, C.c_wchar_p, ptr(dword))
        self.buffer = C.create_unicode_buffer(32768)
        self.paths = {}

    def read(self):
        snapshot = self.snapshot(2, 0)
        if snapshot in (None, C.c_void_p(-1).value):
            raise C.WinError(C.get_last_error())
        entry = ProcessEntry()
        entry.size = C.sizeof(entry)
        processes, paths = [], {}
        try:
            ready = self.first(snapshot, C.byref(entry))
            if not ready:
                raise C.WinError(C.get_last_error())
            while ready:
                if entry.pid:
                    row = dict(pid=entry.pid, name=entry.name, started=None, path=None, cpu=None)
                    process = self.open(0x1000, False, entry.pid)  # Query limited information only.
                    if process:
                        try:
                            start, end, kernel, user = (FileTime() for _ in range(4))
                            if self.times(process, *(C.byref(t) for t in (start, end, kernel, user))):
                                row['started'] = str(start.ticks())
                                row['cpu'] = (kernel.ticks() + user.ticks()) / 10_000_000
                                key = (entry.pid, row['started'])
                                path = self.paths.get(key)
                                if path is None:
                                    size = C.c_uint32(len(self.buffer))
                                    if self.image(process, 0, self.buffer, C.byref(size)):
                                        path = self.buffer.value
                                if path:
                                    paths[key] = row['path'] = path
                        finally:
                            self.close(process)
                    processes.append(row)
                ready = self.next(snapshot, C.byref(entry))
            if C.get_last_error() != 18:  # ERROR_NO_MORE_FILES
                raise C.WinError(C.get_last_error())
        finally:
            self.close(snapshot)
        self.paths = paths
        return processes


class CounterValue(C.Structure):
    _fields_ = [('status', C.c_uint32), ('value', C.c_double)]


class CounterItem(C.Structure):
    _fields_ = [('name', C.c_wchar_p), ('counter', CounterValue)]


class GpuCounters:
    def __init__(self):
        pdh = C.WinDLL('pdh')
        handle, dword, ptr = C.c_void_p, C.c_uint32, C.POINTER
        self.query, self.counter = handle(), handle()
        self.close_query = bind(pdh, 'PdhCloseQuery', dword, handle)
        self.collect = bind(pdh, 'PdhCollectQueryData', dword, handle)
        self.array = bind(pdh, 'PdhGetFormattedCounterArrayW', dword, handle, dword, ptr(dword), ptr(dword), handle)
        open_query = bind(pdh, 'PdhOpenQueryW', dword, C.c_wchar_p, C.c_size_t, ptr(handle))
        add = bind(pdh, 'PdhAddEnglishCounterW', dword, handle, C.c_wchar_p, C.c_size_t, ptr(handle))
        self.check(open_query(None, 0, C.byref(self.query)), 'PdhOpenQuery')
        try:
            self.check(add(self.query, r'\GPU Engine(*)\Utilization Percentage', 0, C.byref(self.counter)), 'PdhAddEnglishCounter')
        except Exception:
            self.close()
            raise
        self.primed = False
        self.buffer = None

    @staticmethod
    def check(code, step):
        if code:
            raise RuntimeError(f'{step}: PDH 0x{code:08X}')

    def close(self):
        if self.query:
            self.close_query(self.query)
            self.query = C.c_void_p()

    def read(self):
        self.check(self.collect(self.query), 'PdhCollectQueryData')
        if not self.primed:
            self.primed = True
            return [], 'Инициализация счётчиков GPU'
        size = C.c_uint32(C.sizeof(self.buffer) if self.buffer is not None else 0)
        count = C.c_uint32()
        for _ in range(3):
            code = self.array(self.counter, 0x200, C.byref(size), C.byref(count), self.buffer)
            if code != 0x800007D2:  # PDH_MORE_DATA
                self.check(code, 'PdhGetFormattedCounterArray')
                if not count.value:
                    return [], None
                items = (CounterItem * count.value).from_buffer(self.buffer)
                return [dict(Name=item.name, UtilizationPercentage=item.counter.value)
                        for item in items if item.name and item.counter.status in (0, 1)
                        and 0 < item.counter.value < float('inf')], None
            if not 0 < size.value <= 16 * 1024 * 1024:
                break
            self.buffer = C.create_string_buffer(size.value + 4096)
            size.value = C.sizeof(self.buffer)
        raise RuntimeError('Не удалось выделить буфер счётчиков GPU')


class Telemetry:
    """Keep CPU sampling independent if the GPU provider is unavailable."""
    def __init__(self):
        self.processes = Processes()
        self.gpu = None
        self.next_retry = 0
        self.error = None

    def close(self):
        if self.gpu is not None:
            self.gpu.close()
            self.gpu = None

    def read(self):
        now = time.monotonic()
        gpu = []
        try:
            if self.gpu is None and now >= self.next_retry:
                self.gpu = GpuCounters()
            if self.gpu is not None:
                gpu, self.error = self.gpu.read()
        except (OSError, RuntimeError) as exc:
            self.error = str(exc)
            self.next_retry = now + 30
            self.close()
        return {'processes': self.processes.read(), 'gpu': gpu, 'gpuError': self.error}