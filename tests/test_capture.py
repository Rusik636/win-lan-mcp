import base64
import subprocess
from io import BytesIO
from threading import Event
from types import SimpleNamespace

import pytest
from PIL import Image

from win_lan_mcp import capture
from win_lan_mcp.capture import CaptureExit, capture_screen, jpeg, region_bounds
from win_lan_mcp.operations import LocalActions


class Process:
    def __init__(self, data=b"", result=CaptureExit.DENIED, before_result=lambda: None):
        self.data = data
        self.code = result
        self.before_result = before_result
        self.returncode = None
        self.killed = False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def communicate(self, timeout=None):
        self.before_result()
        self.returncode = self.code
        return self.data, None

    def poll(self):
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -1


@pytest.mark.parametrize("mode", ["screen", "window", "region"])
def test_capture_returns_only_a_single_approved_image(mode, monkeypatch):
    process = Process(jpeg(Image.new("RGB", (64, 48), "blue")), CaptureExit.SUCCESS)
    commands = []

    def spawn(command, **_):
        commands.append(command)
        return process

    console = SimpleNamespace(available=lambda: True)
    monkeypatch.setattr(capture.subprocess, "Popen", spawn)
    result = capture_screen(mode, console, Event())
    assert commands == [[capture.sys.executable, "-I", "-m", "win_lan_mcp.capture_dialog", mode]]
    assert not result.isError
    assert len(result.content) == 1
    assert result.content[0].mimeType == "image/jpeg"
    assert base64.b64decode(result.content[0].data) == process.data


def test_desktop_unavailable_timeout_and_busy_fail_closed(monkeypatch):
    def unexpected_spawn(*args, **kwargs):
        pytest.fail("No capture process should have started")

    monkeypatch.setattr(capture.subprocess, "Popen", unexpected_spawn)
    blocked = SimpleNamespace(available=lambda: False)
    active = SimpleNamespace(available=lambda: True)
    stopping = Event()
    assert capture_screen("desktop", active, stopping).isError
    assert capture_screen("screen", blocked, stopping).isError

    actions = LocalActions(active, (), stopping)
    with actions.lock:
        assert actions.screenshot("window").content[0].text == "busy"
    stopping.set()
    assert actions.screenshot("region").content[0].text == "local_consent_unavailable"


@pytest.mark.parametrize(
    ("code", "data", "cancelled", "status"),
    [
        (CaptureExit.DENIED, b"", False, "capture_denied"),
        (CaptureExit.SUCCESS, b"wrong-format", False, "capture_failed"),
        (CaptureExit.SUCCESS, b"\xff\xd8example\xff\xd9", True, "local_consent_unavailable"),
    ],
)
def test_cancelled_and_failed_screenshots_never_return_image(code, data, cancelled, status, monkeypatch):
    stopping = Event()
    process = Process(data, code, before_result=stopping.set if cancelled else lambda: None)
    monkeypatch.setattr(capture.subprocess, "Popen", lambda *a, **k: process)
    result = capture_screen("screen", SimpleNamespace(available=lambda: True), stopping)
    assert result.isError
    assert result.content[0].text == status
    assert len(result.content) == 1


def test_stalled_dialog_is_stopped(monkeypatch):
    class Stalled(Process):
        def communicate(self, timeout=None):
            if timeout is not None:
                raise subprocess.TimeoutExpired("capture_dialog", timeout)
            return b"", None

    process = Stalled()
    now = iter([0.0, 37.9, 38.1])
    monkeypatch.setattr(capture.subprocess, "Popen", lambda *a, **k: process)
    monkeypatch.setattr(capture, "time", SimpleNamespace(monotonic=lambda: next(now)))
    result = capture_screen("window", SimpleNamespace(available=lambda: True), Event())
    assert result.isError
    assert result.content[0].text == "capture_timeout"
    assert process.killed


def test_region_is_clipped_and_small_selection_is_rejected():
    assert region_bounds((640, 490), (-20, 100), (600, 400)) == (0, 100, 600, 400)
    assert region_bounds((6, 6), (0, 0), (600, 400)) is None
    assert region_bounds((-10, -10), (-50, -50), (600, 400)) is None


def test_image_is_resized_to_bound_and_encoded():
    result = jpeg(Image.new("RGBA", (2600, 1300), "blue"))
    with Image.open(BytesIO(result)) as image:
        assert image.size == (1920, 960)
        assert image.format == "JPEG"
        assert len(result) <= capture.MAX_IMAGE_BYTES
