import difflib
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from threading import Event

from .windows import LocalConsole

MAX_BYTES = 64 * 1024
REVIEW_SECONDS = 35
FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000  # Windows SDK, not exported by win32con
DEVICE_NAME = re.compile(r"(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³])", re.I)


def project_path(root: Path, relative: str) -> Path:
    parts = relative.replace("\\", "/").split("/")
    for part in parts:
        if (not part or not part.isprintable() or part.endswith((".", " "))
                or any(c in '<>:"|?*' for c in part)
                or DEVICE_NAME.fullmatch(part.split(".", 1)[0].rstrip(" "))):
            raise ValueError("Expected a relative Windows file path inside the project.")
    return root.joinpath(*parts)


def inspect_entry(path: Path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("Links and reparse points are outside the project file tool's scope.")
    return info


def prepare_parent(root: Path, target: Path, locks: ExitStack, *, create: bool) -> bool:
    # Pin each existing ancestor on Windows so it cannot become a junction or be
    # renamed between validation and the file operation.
    for directory in reversed(target.parents):
        info = inspect_entry(directory)
        if info is None:
            if not create:
                return False
            if directory == root or not directory.is_relative_to(root):
                raise ValueError("Project directory is no longer available.")
            directory.mkdir(exist_ok=True)
        if os.name == "nt":
            import win32con
            import win32file

            handle = win32file.CreateFile(
                str(directory), 0, win32con.FILE_SHARE_READ,
                None, win32con.OPEN_EXISTING,
                win32con.FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, None,
            )
            locks.callback(handle.Close)
            attrs = win32file.GetFileInformationByHandle(handle)[0]
            if attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT or not attrs & stat.FILE_ATTRIBUTE_DIRECTORY:
                raise ValueError("Expected an ordinary project directory.")
        elif not directory.is_dir():
            raise ValueError("Expected an ordinary project directory.")
    return True


def current_bytes(target: Path) -> bytes | None:
    info = inspect_entry(target)
    if info is None:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > MAX_BYTES:
        raise ValueError("Expected a regular UTF-8 project file of at most 64 KiB.")
    if os.name == "nt":
        import win32con
        import win32file

        handle = win32file.CreateFile(
            str(target), win32con.GENERIC_READ, win32con.FILE_SHARE_READ, None,
            win32con.OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, None,
        )
        try:
            attrs, _, _, _, _, high, size, links, *_ = win32file.GetFileInformationByHandle(handle)
            if attrs & (stat.FILE_ATTRIBUTE_REPARSE_POINT | stat.FILE_ATTRIBUTE_DIRECTORY) or links != 1:
                raise ValueError("Expected an ordinary project file.")
            if high or size > MAX_BYTES:
                raise ValueError("File exceeds the 64 KiB limit.")
            data = win32file.ReadFile(handle, size)[1] if size else b""
        finally:
            handle.Close()
    else:
        with target.open("rb") as stream:
            data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES or b"\0" in data:
        raise ValueError("Expected a UTF-8 text file of at most 64 KiB.")
    data.decode("utf-8")
    return data


def review_change(path: Path, before: bytes | None, after: bytes, console: LocalConsole, stopping: Event) -> bool:
    def lines(data: bytes):
        # Keep line endings and invisible characters distinguishable in the review.
        return [repr(line) for line in data.decode().splitlines(keepends=True)]

    diff = difflib.unified_diff(lines(before or b""), lines(after), "До", "После", lineterm="")
    with tempfile.TemporaryFile() as preview:
        preview.write(json.dumps([str(path), before is None, "\n".join(diff)]).encode())
        preview.seek(0)
        with subprocess.Popen(
            [sys.executable, "-I", "-m", "win_lan_mcp.file_review"], stdin=preview,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True,
        ) as process:
            deadline = time.monotonic() + REVIEW_SECONDS
            try:
                while not stopping.is_set() and console.available() and time.monotonic() < deadline:
                    if process.poll() is not None:
                        return process.returncode == 0
                    stopping.wait(0.1)
                return False
            finally:
                if process.poll() is None:
                    process.kill()


def write_project_file(root: Path, relative: str, content: str, expected: str | None,
                       console: LocalConsole, stopping: Event) -> dict:
    target = project_path(root, relative)
    data = content.encode("utf-8")
    if len(data) > MAX_BYTES or b"\0" in data:
        raise ValueError("Expected UTF-8 text of at most 64 KiB.")
    if stopping.is_set() or not console.available():
        return {"status": "denied"}
    with ExitStack() as locks:
        before = current_bytes(target) if prepare_parent(root, target, locks, create=False) else None
    digest = hashlib.sha256(before).hexdigest() if before is not None else None
    if digest != expected:
        return {"status": "conflict", "current_sha256": digest}
    if not review_change(target, before, data, console, stopping):
        return {"status": "denied"}
    if stopping.is_set() or not console.available():
        return {"status": "denied"}
    with ExitStack() as locks:
        prepare_parent(root, target, locks, create=True)
        with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as staged:
            temp = Path(staged.name)
            locks.callback(temp.unlink, missing_ok=True)
            staged.write(data)
        if current_bytes(target) != before:
            return {"status": "conflict"}
        if before is None:
            # Publish the completed file only if no concurrent creator got there first.
            try:
                if os.name == "nt":
                    temp.rename(target)
                else:
                    os.link(temp, target)
            except FileExistsError:
                return {"status": "conflict"}
        elif os.name == "nt":
            # Use the native API so the destination retains its security descriptor.
            import ctypes
            from ctypes import wintypes

            replace = ctypes.WinDLL("kernel32", use_last_error=True).ReplaceFileW
            replace.argtypes = [wintypes.LPCWSTR] * 3 + [wintypes.DWORD, wintypes.LPVOID, wintypes.LPVOID]
            replace.restype = wintypes.BOOL
            if not replace(str(target), str(temp), None, 0, None, None):
                raise ctypes.WinError(ctypes.get_last_error())
        else:
            os.replace(temp, target)
    return {"status": "created" if before is None else "updated", "path": relative,
            "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
