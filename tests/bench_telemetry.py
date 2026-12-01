"""Windows-only comparison; does not start Astra or touch its journal."""
import ctypes as C
import json
import os
from statistics import median
import subprocess
import time

from src.telemetry import FileTime, Telemetry, bind
from src.windows import POWERSHELL, SAMPLE


def legacy():
    kernel = C.WinDLL('kernel32', use_last_error=True)
    get_times = bind(kernel, 'GetProcessTimes', C.c_int, C.c_void_p, *([C.POINTER(FileTime)] * 4))
    script = "[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); $ErrorActionPreference='Stop'; " + SAMPLE
    with subprocess.Popen([str(POWERSHELL), '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW) as proc:
        try:
            stdout, stderr = proc.communicate(timeout=12)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            raise
        if proc.returncode:
            raise RuntimeError(stderr.decode('utf-8', errors='replace'))
        _start, _end, system, user = times = [FileTime() for _ in range(4)]
        if not get_times(int(proc._handle), *(C.byref(part) for part in times)):
            raise C.WinError(C.get_last_error())
    json.loads(stdout)
    return (system.ticks() + user.ticks()) / 10_000_000


def measure(sample):
    wall, cpu = time.perf_counter(), time.process_time()
    child_cpu = sample()
    return 1000 * (time.perf_counter() - wall), 1000 * (time.process_time() - cpu + child_cpu)


def main():
    if os.name != 'nt':
        raise SystemExit('Windows only')
    sampler = Telemetry()

    def native():
        sample = sampler.read()
        if sample['gpuError']:
            raise RuntimeError(sample['gpuError'])
        return 0

    results = {'PowerShell': [], 'Win32/PDH': []}
    try:
        sampler.read()
        time.sleep(1)
        for i in range(5):
            configs = [('PowerShell', legacy), ('Win32/PDH', native)]
            for name, sample in configs[::1 if i % 2 == 0 else -1]:
                results[name].append(measure(sample))
    finally:
        sampler.close()
    for name, measurements in results.items():
        wall, cpu = (median(column) for column in zip(*measurements))
        print(f'{name}: median wall={wall:.1f} ms; median CPU={cpu:.1f} ms; n={len(measurements)}', flush=True)


if __name__ == '__main__':
    main()