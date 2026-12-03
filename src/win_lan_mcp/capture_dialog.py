"""Interactive Windows-side screenshot chooser. Its stdout carries a single approved JPEG."""

import ctypes
import os
import sys
import tkinter as tk
from ctypes import wintypes
from dataclasses import dataclass
from time import monotonic
from tkinter import ttk

from PIL import ImageGrab

from .capture import APPROVAL_SECONDS, CAPTURE_MODES, CaptureExit, jpeg, region_bounds
from .windows import LocalConsole

MODE_LABELS = {
    "screen": "основной экран",
    "window": "выбранное окно",
    "region": "выбранная область основного экрана",
}


@dataclass(frozen=True)
class Window:
    handle: int
    process_id: int
    title: str


class Desktop:
    def __init__(self, console: LocalConsole):
        self.user = console.user
        self.dwm = ctypes.WinDLL("dwmapi")
        self.dwm.DwmGetWindowAttribute.argtypes = [
            wintypes.HWND, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
        ]
        self.dwm.DwmGetWindowAttribute.restype = ctypes.c_long
        set_context = getattr(self.user, "SetProcessDpiAwarenessContext", None)
        if set_context is not None:
            set_context.argtypes = [ctypes.c_void_p]
            set_context.restype = wintypes.BOOL
        per_monitor_v2 = ctypes.c_void_p(-4)
        if set_context is None or not set_context(per_monitor_v2):
            self.user.SetProcessDPIAware()
        self.user.GetSystemMetrics.argtypes = [ctypes.c_int]
        self.user.GetSystemMetrics.restype = ctypes.c_int
        self.user.IsWindowVisible.argtypes = [wintypes.HWND]
        self.user.IsWindowVisible.restype = wintypes.BOOL
        self.user.IsIconic.argtypes = [wintypes.HWND]
        self.user.IsIconic.restype = wintypes.BOOL
        self.user.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
        self.user.GetWindowTextW.restype = ctypes.c_int
        self.user.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        self.user.GetWindowThreadProcessId.restype = wintypes.DWORD
        self.user.WindowFromPoint.argtypes = [wintypes.POINT]
        self.user.WindowFromPoint.restype = wintypes.HWND
        self.enum_callback = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        self.user.EnumWindows.argtypes = [self.enum_callback, wintypes.LPARAM]
        self.user.EnumWindows.restype = wintypes.BOOL

    def screen_size(self) -> tuple[int, int]:
        return self.user.GetSystemMetrics(0), self.user.GetSystemMetrics(1)

    def indicator_visible(self, x: int, y: int) -> bool:
        handle = self.user.WindowFromPoint(wintypes.POINT(x, y))
        process_id = wintypes.DWORD()
        return bool(
            handle and self.user.GetWindowThreadProcessId(handle, ctypes.byref(process_id))
            and process_id.value == os.getpid()
        )

    def window(self, handle: int) -> Window | None:
        if not self.user.IsWindowVisible(handle) or self.user.IsIconic(handle):
            return None
        cloaked = wintypes.DWORD()
        dwmwa_cloaked = 14
        if self.dwm.DwmGetWindowAttribute(
            handle, dwmwa_cloaked, ctypes.byref(cloaked), ctypes.sizeof(cloaked)
        ) or cloaked.value:
            return None
        process_id = wintypes.DWORD()
        if not self.user.GetWindowThreadProcessId(handle, ctypes.byref(process_id)):
            return None
        if process_id.value == os.getpid():
            return None
        title = ctypes.create_unicode_buffer(512)
        if not self.user.GetWindowTextW(handle, title, len(title)) or not title.value.strip():
            return None
        return Window(handle, process_id.value, title.value)

    def windows(self) -> list[Window]:
        result = []

        @self.enum_callback
        def add(handle, _):
            entry = self.window(handle)
            if entry is not None:
                result.append(entry)
            return True

        self.user.EnumWindows(add, 0)
        return sorted(result, key=lambda entry: (entry.title.casefold(), entry.handle))


class CaptureDialog:
    def __init__(self, console: LocalConsole, desktop: Desktop, mode: str):
        self.console = console
        self.desktop = desktop
        self.mode = mode
        self.size = desktop.screen_size()
        self.root = tk.Tk()
        self.root.title("Win LAN MCP · Запрос снимка")
        self.root.attributes("-topmost", True)
        self.root.resizable(False, False)
        self.result = CaptureExit.DENIED
        self.data = b""
        self.region = None
        self.window = None
        self.indicator = None
        self.root.protocol("WM_DELETE_WINDOW", self.cancel)
        self.root.bind("<Escape>", lambda _: self.cancel())
        self.deadline = monotonic() + APPROVAL_SECONDS
        self.approval_timer = self.root.after(APPROVAL_SECONDS * 1000, self.cancel)
        self.root.after(150, self.watch_desktop)

        frame = ttk.Frame(self.root, padding=18)
        frame.grid(sticky="nsew")
        ttk.Label(frame, text=f"Запрос снимка · {MODE_LABELS[mode]}", font=("Segoe UI", 13, "bold")).grid(sticky="w")
        ttk.Label(
            frame, text="Снимок будет отправлен агенту на Mac.",
            justify="left",
        ).grid(sticky="w", pady=(8, 12))
        self.detail = ttk.Label(frame, text=f"Запрос истекает через {APPROVAL_SECONDS} секунд.", justify="left")
        self.detail.grid(sticky="w")
        self.approve = ttk.Button(frame, text="Сделать и отправить", command=self.show_indicator)
        self.approve.grid(sticky="ew", pady=(12, 4))
        ttk.Button(frame, text="Отмена", command=self.cancel).grid(sticky="ew")

        if mode == "window":
            self.add_window_selector(frame)
        if mode == "region":
            self.approve.state(["disabled"])
            ttk.Button(frame, text="Выбрать область", command=self.select_region).grid(sticky="ew", pady=(5, 0))

    def cancel(self):
        self.result = CaptureExit.DENIED
        self.data = b""
        self.root.destroy()

    def watch_desktop(self):
        if not self.console.desktop_available():
            self.cancel()
        else:
            self.root.after(150, self.watch_desktop)

    def add_window_selector(self, frame):
        windows = self.desktop.windows()
        self.approve.state(["disabled"])
        self.detail.configure(text="Выберите окно из списка.")
        # The list opens with no window selected. A local user chooses the HWND.
        names = [f"{number}. {' '.join(window.title.split())[:75]}" for number, window in enumerate(windows, 1)]
        choices = ttk.Combobox(frame, values=names, state="readonly", width=58)
        choices.grid(sticky="ew", pady=6)

        def selected(_):
            index = choices.current()
            if 0 <= index < len(windows):
                self.window = windows[index]
                self.approve.state(["!disabled"])

        if windows:
            choices.bind("<<ComboboxSelected>>", selected)
        else:
            choices.state(["disabled"])
            self.detail.configure(text="Нет открытых окон с заголовком.")

    def select_region(self):
        self.root.withdraw()
        overlay = tk.Toplevel(self.root)
        overlay.overrideredirect(True)
        overlay.attributes("-topmost", True)
        overlay.attributes("-alpha", 0.42)
        width, height = self.size
        overlay.geometry(f"{width}x{height}+0+0")
        overlay.bind("<Escape>", lambda _: self.cancel())
        canvas = tk.Canvas(overlay, bg="#132b3a", cursor="crosshair", highlightthickness=0)
        canvas.pack(fill="both", expand=True)
        canvas.create_text(
            width // 2, 35, fill="white", font=("Segoe UI", 16, "bold"),
            text="Выделите прямоугольник мышью · Esc — отмена",
        )
        rectangle = canvas.create_rectangle(0, 0, 0, 0, outline="white", width=3)
        origin = None

        def begin(event):
            nonlocal origin
            origin = (event.x, event.y)
            canvas.coords(rectangle, *origin, *origin)

        def move(event):
            if origin is not None:
                canvas.coords(rectangle, *origin, event.x, event.y)

        def finish(event):
            if origin is None:
                return
            bounds = region_bounds(origin, (event.x, event.y), self.size)
            if bounds is not None:
                self.region = bounds
                overlay.destroy()
                self.root.deiconify()
                left, top, right, bottom = bounds
                self.detail.configure(text=f"Выбрана область {right - left} × {bottom - top} пикселей.")
                self.approve.state(["!disabled"])

        canvas.bind("<ButtonPress-1>", begin)
        canvas.bind("<B1-Motion>", move)
        canvas.bind("<ButtonRelease-1>", finish)
        overlay.focus_force()

    def show_indicator(self):
        if self.indicator is not None:
            return
        if monotonic() >= self.deadline or not self.console.desktop_available():
            self.cancel()
            return
        self.root.after_cancel(self.approval_timer)
        self.root.withdraw()
        self.indicator = tk.Toplevel(self.root)
        self.indicator.overrideredirect(True)
        self.indicator.attributes("-topmost", True)
        self.indicator.geometry("+12+12")
        label = tk.Label(
            self.indicator, text="●  MCP · СНИМОК", bg="#991b1b", fg="white",
            font=("Segoe UI", 12, "bold"), padx=14, pady=8,
        )
        label.pack()
        self.root.after(400, self.take_picture)

    def take_picture(self):
        if not self.console.desktop_available() or not self.indicator.winfo_viewable():
            self.cancel()
            return
        x = self.indicator.winfo_rootx() + self.indicator.winfo_width() // 2
        y = self.indicator.winfo_rooty() + self.indicator.winfo_height() // 2
        if not self.desktop.indicator_visible(x, y):
            self.cancel()
            return
        try:
            if self.mode == "window":
                window = self.window
                if window is None or self.desktop.window(window.handle) != window:
                    raise ValueError("Selected window changed")
                image = ImageGrab.grab(window=window.handle)
            else:
                if self.desktop.screen_size() != self.size:
                    raise ValueError("Screen geometry changed")
                if self.mode == "region" and self.region is None:
                    raise ValueError("No region selected")
                image = ImageGrab.grab(bbox=self.region, include_layered_windows=True)
            with image:
                self.data = jpeg(image)
            if not self.console.desktop_available():
                self.cancel()
                return
            self.result = CaptureExit.SUCCESS
        except (OSError, ValueError):
            self.result = CaptureExit.FAILED
        self.root.after(900, self.root.destroy)

    def run(self) -> CaptureExit:
        self.root.mainloop()
        if self.result == CaptureExit.SUCCESS and self.console.desktop_available():
            sys.stdout.buffer.write(self.data)
            return CaptureExit.SUCCESS
        return CaptureExit.FAILED if self.result == CaptureExit.FAILED else CaptureExit.DENIED


def main(args: list[str]) -> CaptureExit:
    if len(args) != 1 or args[0] not in CAPTURE_MODES or sys.platform != "win32":
        return CaptureExit.FAILED
    console = LocalConsole()
    if not console.desktop_available() or console.is_elevated():
        return CaptureExit.DENIED
    try:
        return CaptureDialog(console, Desktop(console), args[0]).run()
    except (OSError, tk.TclError):
        return CaptureExit.FAILED


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
