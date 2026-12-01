"""Explicit UAC action; the elevated process only configures and exports canary audit."""
import base64
import ctypes
import json
import os
import re
import secrets
import socket
import sqlite3
from threading import Lock, Thread
import time

from .windows import POWERSHELL, AUDIT
from .baits import targets


NATIVE = r'''
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class CanaryAudit {
    // TOKEN_PRIVILEGES has 4-byte alignment on Windows, including its LUID.
    [StructLayout(LayoutKind.Sequential, Pack=4)] struct Privilege {
        public uint Count; public uint Low; public int High; public uint Attributes;
    }
    [StructLayout(LayoutKind.Sequential)] struct FileInfo {
        public uint Attributes, C1, C2, A1, A2, W1, W2, Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr process, uint access, out SafeFileHandle token);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool LookupPrivilegeValue(string system, string name, out long luid);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool AdjustTokenPrivileges(SafeFileHandle token, bool disable, ref Privilege state, uint size, IntPtr old, IntPtr length);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInfo info);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern uint GetFinalPathNameByHandle(SafeFileHandle file, StringBuilder path, uint capacity, uint flags);
    [DllImport("advapi32.dll")] static extern uint GetSecurityInfo(SafeFileHandle file, uint type, uint info, IntPtr owner, IntPtr group, IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
    [DllImport("advapi32.dll")] static extern uint SetSecurityInfo(SafeFileHandle file, uint type, uint info, IntPtr owner, IntPtr group, IntPtr dacl, byte[] sacl);
    [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr ptr);

    static Win32Exception Failure(string step, int code) {
        return new Win32Exception(code, step + " (Win32 " + code + "): " + new Win32Exception(code).Message);
    }

    public static void Enable(string path) {
        const uint READ_CONTROL = 0x00020000;
        const uint ACCESS_SYSTEM_SECURITY = 0x01000000;
        const uint FILE_READ_ATTRIBUTES = 0x80;
        SafeFileHandle token;
        if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) throw Failure("OpenProcessToken", Marshal.GetLastWin32Error());
        using (token) {
            long luid;
            if (!LookupPrivilegeValue(null, "SeSecurityPrivilege", out luid)) throw Failure("LookupPrivilegeValue", Marshal.GetLastWin32Error());
            var p = new Privilege { Count=1, Low=(uint)luid, High=(int)(luid >> 32), Attributes=2 };
            bool adjusted = AdjustTokenPrivileges(token, false, ref p, 0, IntPtr.Zero, IntPtr.Zero);
            int tokenError = Marshal.GetLastWin32Error();
            if (!adjusted || tokenError!=0) throw Failure("AdjustTokenPrivileges / SeSecurityPrivilege", tokenError);
            using (var file = CreateFile(path, ACCESS_SYSTEM_SECURITY | READ_CONTROL | FILE_READ_ATTRIBUTES, 3, IntPtr.Zero, 3, 0x00200000, IntPtr.Zero)) {
                if (file.IsInvalid) throw Failure("CreateFile", Marshal.GetLastWin32Error());
                FileInfo info;
                if (!GetFileInformationByHandle(file, out info)) throw Failure("GetFileInformationByHandle", Marshal.GetLastWin32Error());
                var final = new StringBuilder(32768);
                uint length = GetFinalPathNameByHandle(file, final, (uint)final.Capacity, 0);
                if (length==0) throw Failure("GetFinalPathNameByHandle", Marshal.GetLastWin32Error());
                if (length>=final.Capacity || (info.Attributes & 0x410)!=0 || info.Links!=1 ||
                    !String.Equals(final.ToString(), @"\\?\"+path, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("Canary must be a regular, non-redirected file.");
                IntPtr sacl, sd;
                uint result = GetSecurityInfo(file, 1, 8, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out sacl, out sd);
                if (result!=0) throw Failure("GetSecurityInfo / SACL", (int)result);
                try {
                    RawAcl acl;
                    if (sacl==IntPtr.Zero) acl = new RawAcl(2, 1);
                    else {
                        byte[] bytes = new byte[(ushort)Marshal.ReadInt16(sacl, 2)];
                        Marshal.Copy(sacl, bytes, 0, bytes.Length);
                        acl = new RawAcl(bytes, 0);
                    }
                    var world = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
                    foreach (GenericAce ace in acl) {
                        var rule = ace as CommonAce;
                        if (rule!=null && !rule.IsCallback && rule.AceQualifier==AceQualifier.SystemAudit &&
                            (rule.AceFlags & AceFlags.SuccessfulAccess)!=0 && (rule.AceFlags & AceFlags.InheritOnly)==0 &&
                            rule.SecurityIdentifier.Equals(world) && (rule.AccessMask & 1)!=0) return;
                    }
                    int index=0;
                    while (index<acl.Count && (acl[index].AceFlags & AceFlags.Inherited)==0) index++;
                    acl.InsertAce(index, new CommonAce(AceFlags.SuccessfulAccess, AceQualifier.SystemAudit, 1, world, false, null));
                    byte[] replacement = new byte[acl.BinaryLength];
                    acl.GetBinaryForm(replacement, 0);
                    result = SetSecurityInfo(file, 1, 8, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, replacement);
                    if (result!=0) throw Failure("SetSecurityInfo / SACL", (int)result);
                } finally { LocalFree(sd); }
            }
        }
    }
}
'''


WORKER = r'''
$ErrorActionPreference='Stop'
$decode = { param($s) [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)) }
# Windows PowerShell 5.1 emits the parsed JSON array as a single pipeline item.
# Assign it directly so foreach sees the individual paths, not a nested array.
$paths = ConvertFrom-Json -InputObject (& $decode '__PATH__')
$client = [Net.Sockets.TcpClient]::new()
$client.Connect([Net.IPAddress]::Loopback, __PORT__)
$client.SendTimeout = 4000
$writer = [IO.StreamWriter]::new($client.GetStream(), [Text.UTF8Encoding]::new($false))
$writer.AutoFlush = $true
try {
    $writer.WriteLine('__TOKEN__')
    $writer.WriteLine('{"state":"configuring"}')
    Add-Type -TypeDefinition (& $decode '__NATIVE__')
    foreach ($path in $paths) { [CanaryAudit]::Enable($path) }
    $tool = Join-Path ([Environment]::SystemDirectory) 'auditpol.exe'
    $report = & $tool /set '/subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}' /success:enable
    if ($LASTEXITCODE -ne 0) { throw "auditpol: $($report -join ' ')" }
    $read = {
__AUDIT__
    }
    while ($true) {
        $parts = foreach ($path in $paths) {
            $env:MT_LITERAL = "'" + $path + "'"
            $xml = (& $read) | ConvertFrom-Json
            $xml.Substring(8, $xml.Length - 17)
        }
        $json = ('<Events>' + ($parts -join '') + '</Events>') | ConvertTo-Json -Compress
        $writer.WriteLine('{"events":' + $json + '}')
        Start-Sleep -Seconds 8
    }
} catch {
    $cause = $_.Exception.GetBaseException()
    $message = if ($cause -is [ComponentModel.Win32Exception] -and $cause.NativeErrorCode -in 1300,1314) {
        'Windows не выдала помощнику право на аудит. ' + $cause.Message
    } else { $cause.Message }
    try { $writer.WriteLine((@{error=$message} | ConvertTo-Json -Compress)) } catch {}
} finally { $writer.Dispose(); $client.Dispose() }
'''


def command(paths, port, token):
    paths = [str(path) for path in paths]
    if not 1 <= int(port) <= 65535 or not re.fullmatch(r'[a-f0-9]{64}', token):
        raise ValueError('Некорректные параметры локального соединения')
    allowed = {os.path.normcase(str(path)) for path, _ in targets().values()}
    if (len(paths) != len(allowed) or {os.path.normcase(path) for path in paths} != allowed
            or any(not re.fullmatch(r"[A-Za-z]:\\[^:'\r\n]+", path)
                   or any(p in ('.', '..') for p in path.split('\\')) for path in paths)):
        raise ValueError('Ожидались только предусмотренные файлы-приманки Windows')
    b64 = lambda text: base64.b64encode(text.encode('utf-8')).decode('ascii')
    source = (WORKER.replace('__PATH__', b64(json.dumps(paths))).replace('__PORT__', str(int(port)))
              .replace('__TOKEN__', token).replace('__NATIVE__', b64(NATIVE)).replace('__AUDIT__', AUDIT))
    return '-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand ' + base64.b64encode(source.encode('utf-16le')).decode('ascii')


def elevate(args):
    shell = ctypes.WinDLL('shell32', use_last_error=True)
    launch = shell.ShellExecuteW
    launch.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_int]
    launch.restype = ctypes.c_ssize_t
    result = launch(None, 'runas', str(POWERSHELL), args, str(POWERSHELL.parent), 0)
    if result <= 32:
        if ctypes.get_last_error() == 1223 or result == 5:
            raise RuntimeError('Windows не получила подтверждение. Можно попробовать ещё раз.')
        raise RuntimeError(f'Не удалось запустить помощник Windows (код {result}).')


class AuditHelper:
    def __init__(self, journal=None):
        self.lock = Lock()
        self.journal = journal
        self.session_id = None
        self.history_error = ''
        self.state, self.error, self.latest, self.last = 'off', '', None, 0
        self.last_received = None
        self.interruption = None
        self.generation = 0
        self.connection = None

    def start(self, path):
        with self.lock:
            if self.state != 'off':
                return
            self.generation += 1
            generation = self.generation
            self.state, self.error, self.latest, self.last = 'starting', '', None, 0
            self.last_received = None
            self.session_id = None
        Thread(target=self._run, args=(path, generation), daemon=True).start()

    def stop(self, reason='stopped'):
        with self.lock:
            self.generation += 1
            if self.state == 'on':
                self._record_interruption(reason)
            self.state, self.error, self.latest, self.last = 'off', '', None, 0
            if self.connection:
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self.connection = None

    def _record_interruption(self, reason):
        # Called under lock; keep the last interruption across re-enabling.
        self.interruption = {'at': time.time(), 'reason': reason,
                             'last_received': self.last_received}
        if self.journal is not None and self.session_id is not None:
            try:
                self.journal.end_session(self.session_id, self.interruption['at'], reason)
            except sqlite3.Error as exc:
                self.history_error = str(exc)

    def _receive(self, generation, message):
        with self.lock:
            if generation != self.generation:
                return False
            if message.get('error'):
                raise RuntimeError(str(message['error'])[:300])
            if isinstance(message.get('events'), str):
                now = time.time()
                if self.state != 'on':
                    self.last = now
                self.last_received = now
                self.state, self.latest = 'on', message['events']
                if self.journal is not None:
                    try:
                        self.session_id = self.journal.record_session_reply(self.session_id, self.last, now)
                    except sqlite3.Error as exc:
                        self.history_error = str(exc)
            return True

    def _finish(self, generation, error):
        with self.lock:
            if generation == self.generation:
                if self.state == 'on':
                    self._record_interruption('disconnected')
                self.connection = None
                self.state, self.error, self.latest, self.last = 'off', error, None, 0

    def _run(self, path, generation):
        token = secrets.token_hex(32)
        error = ''
        try:
            with socket.socket() as server:
                if os.name == 'nt':
                    server.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                server.bind(('127.0.0.1', 0))
                server.listen(1)
                server.settimeout(30)
                elevate(command(path, server.getsockname()[1], token))
                with server.accept()[0] as conn:
                    conn.settimeout(35)
                    with self.lock:
                        if generation != self.generation:
                            return
                        self.connection = conn
                    with conn.makefile('rb') as stream:
                        if not secrets.compare_digest(stream.readline(100).strip(), token.encode('ascii')):
                            raise RuntimeError('Не удалось подтвердить помощник.')
                        while True:
                            line = stream.readline(4_000_000)
                            if not line:
                                raise RuntimeError('Помощник завершился. Включи приманку снова.')
                            if not self._receive(generation, json.loads(line)):
                                return
        except Exception as exc:
            error = str(exc)
        finally:
            self._finish(generation, error)

    def snapshot(self, *, with_status=False):
        with self.lock:
            state = self.state, self.error, self.latest, self.last
            if with_status:
                return (*state, {'since': self.last or None, 'last_received': self.last_received,
                                 'id': self.session_id if self.state == 'on' else None,
                                 'history_error': self.history_error,
                                 'interruption': self.interruption.copy() if self.interruption else None})
            return state