import base64
import os
import subprocess
import sys
import time
from enum import IntEnum
from io import BytesIO
from threading import Event
from typing import TYPE_CHECKING

from mcp import types

from .windows import LocalConsole

if TYPE_CHECKING:
    from PIL.Image import Image

CAPTURE_MODES = ("screen", "window", "region")
APPROVAL_SECONDS = 30
CAPTURE_TIMEOUT = 38
MAX_IMAGE_BYTES = 1_500_000
MAX_OUTPUT_SIZE = (1920, 1080)


class CaptureExit(IntEnum):
    SUCCESS = 0
    DENIED = 2
    FAILED = 3


def region_bounds(
    first: tuple[int, int], second: tuple[int, int], size: tuple[int, int],
) -> tuple[int, int, int, int] | None:
    width, height = size
    left, right = sorted(max(0, min(width, x)) for x in (first[0], second[0]))
    top, bottom = sorted(max(0, min(height, y)) for y in (first[1], second[1]))
    if right - left < 8 or bottom - top < 8:
        return None
    return left, top, right, bottom


def jpeg(image: "Image") -> bytes:
    from PIL.Image import Resampling

    image.thumbnail(MAX_OUTPUT_SIZE, Resampling.LANCZOS)
    output = BytesIO()
    image.convert("RGB").save(output, "JPEG", quality=78)
    data = output.getvalue()
    if len(data) > MAX_IMAGE_BYTES:
        raise ValueError("Screenshot exceeds maximum response size")
    return data


def unavailable(status: str) -> types.CallToolResult:
    return types.CallToolResult(
        isError=True,
        content=[types.TextContent(type="text", text=status)],
    )


def capture_screen(mode: str, console: LocalConsole, stopping: Event) -> types.CallToolResult:
    if mode not in CAPTURE_MODES:
        return unavailable("invalid_mode")
    if console is None or stopping.is_set() or not console.available():
        return unavailable("local_consent_unavailable")

    try:
        # Run the local GUI with a fixed entry point and a validated mode. If an
        # application stalls while drawing its window, the parent can close the GUI.
        process = subprocess.Popen(
            [sys.executable, "-I", "-m", "win_lan_mcp.capture_dialog", mode],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
    except OSError:
        return unavailable("capture_unavailable")

    with process:
        deadline = time.monotonic() + CAPTURE_TIMEOUT
        try:
            while not stopping.is_set() and console.available():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return unavailable("capture_timeout")
                try:
                    data, _ = process.communicate(timeout=min(remaining, 0.2))
                    break
                except subprocess.TimeoutExpired:
                    continue
            else:
                return unavailable("local_consent_unavailable")

            if stopping.is_set() or not console.available():
                return unavailable("local_consent_unavailable")
            if process.returncode == CaptureExit.DENIED:
                return unavailable("capture_denied")
            if (
                process.returncode != CaptureExit.SUCCESS
                or len(data) > MAX_IMAGE_BYTES
                or not data.startswith(b"\xff\xd8")
                or not data.endswith(b"\xff\xd9")
            ):
                return unavailable("capture_failed")
            return types.CallToolResult(content=[
                types.ImageContent(type="image", mimeType="image/jpeg", data=base64.b64encode(data).decode("ascii"))
            ])
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()
