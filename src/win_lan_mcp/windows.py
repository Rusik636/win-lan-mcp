import ctypes
import os
import secrets
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path
from threading import Event

CONFIRMATION_SECONDS = 20


class LocalConsole:
    """Access to the input desktop in the server process's own Windows session."""

    def __init__(self, *, allow_rdp: bool = False):
        if sys.platform != "win32":
            raise RuntimeError("Эта команда предназначена для Windows.")
        import msvcrt

        self.allow_rdp = allow_rdp
        self.keyboard = msvcrt
        self.kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self.user = ctypes.WinDLL("user32", use_last_error=True)
        self.shell = ctypes.WinDLL("shell32", use_last_error=True)
        self.shell.IsUserAnAdmin.restype = wintypes.BOOL
        self.kernel.WTSGetActiveConsoleSessionId.restype = wintypes.DWORD
        self.kernel.GetSystemDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]
        self.kernel.GetSystemDirectoryW.restype = wintypes.UINT
        self.kernel.ProcessIdToSessionId.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        self.kernel.ProcessIdToSessionId.restype = wintypes.BOOL
        self.user.OpenInputDesktop.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        self.user.OpenInputDesktop.restype = wintypes.HANDLE
        self.user.GetUserObjectInformationW.argtypes = [
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)
        ]
        self.user.GetUserObjectInformationW.restype = wintypes.BOOL
        self.user.CloseDesktop.argtypes = [wintypes.HANDLE]
        self.user.CloseDesktop.restype = wintypes.BOOL

    def available(self) -> bool:
        return sys.stdin.isatty() and sys.stdout.isatty() and self.desktop_available()

    def desktop_available(self) -> bool:
        session_id = wintypes.DWORD()
        if not self.kernel.ProcessIdToSessionId(os.getpid(), ctypes.byref(session_id)):
            return False
        if not self.session_available(session_id.value):
            return False

        desktop_read_objects = 0x0001
        desktop = self.user.OpenInputDesktop(0, False, desktop_read_objects)
        if not desktop:
            return False
        try:
            name = ctypes.create_unicode_buffer(256)
            length = wintypes.DWORD()
            uoi_name = 2
            return bool(
                self.user.GetUserObjectInformationW(
                    desktop, uoi_name, name, ctypes.sizeof(name), ctypes.byref(length)
                )
                and name.value.casefold() == "default"
            )
        finally:
            self.user.CloseDesktop(desktop)

    def session_available(self, session_id: int) -> bool:
        if session_id in (0, 0xFFFFFFFF):
            return False
        if session_id == self.kernel.WTSGetActiveConsoleSessionId():
            return True
        if not self.allow_rdp:
            return False

        import pywintypes
        import win32ts

        server = win32ts.WTS_CURRENT_SERVER_HANDLE
        try:
            protocol = win32ts.WTSQuerySessionInformation(server, session_id, win32ts.WTSClientProtocolType)
            state = win32ts.WTSQuerySessionInformation(server, session_id, win32ts.WTSConnectState)
        except pywintypes.error:
            return False
        return protocol == win32ts.WTS_PROTOCOL_TYPE_RDP and state == win32ts.WTSActive

    def is_elevated(self) -> bool:
        return bool(self.shell.IsUserAnAdmin())

    def application_path(self, executable: str) -> Path:
        name = ctypes.create_unicode_buffer(32768)
        length = self.kernel.GetSystemDirectoryW(name, len(name))
        if not 0 < length < len(name):
            raise OSError("Не удалось определить системную папку Windows.")
        return Path(name.value) / executable

    def confirm(self, request: str, stopping: Event) -> bool:
        if stopping.is_set() or not self.available():
            return False

        # A fresh code also prevents buffered keystrokes authorizing another request.
        code = f"{secrets.randbelow(1_000_000):06}"
        print(
            f"\nMCP: {request}\n"
            f"Для подтверждения введите {code} и Enter. Esc отменяет запрос. "
            f"Запрос истекает через {CONFIRMATION_SECONDS} с.",
            flush=True,
        )
        digits = ""
        deadline = time.monotonic() + CONFIRMATION_SECONDS
        try:
            while time.monotonic() < deadline and not stopping.is_set() and self.available():
                if not self.keyboard.kbhit():
                    time.sleep(0.1)
                    continue
                key = self.keyboard.getwch()
                if key in ("\x00", "\xe0"):  # A function key has a second code.
                    self.keyboard.getwch()
                elif key == "\x1b":
                    return False
                elif key == "\r":
                    return digits == code and time.monotonic() < deadline
                elif key == "\b":
                    digits = digits[:-1]
                elif key in "0123456789":
                    if len(digits) == len(code):
                        return False
                    digits += key
                else:
                    return False
            return False
        finally:
            print("MCP: ввод подтверждения завершён.", flush=True)


def start_application(executable: Path) -> None:
    subprocess.Popen(
        [str(executable)],
        executable=str(executable),
        cwd=executable.parent,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        shell=False,
    )
