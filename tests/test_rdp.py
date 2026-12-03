import os
from ctypes import wintypes
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from win_lan_mcp.cli import build_parser
from win_lan_mcp.operations import LocalActions
from win_lan_mcp.windows import LocalConsole


def test_rdp_flag_requires_explicit_serve_option():
    parser = build_parser()
    assert not parser.parse_args(["serve"]).allow_rdp
    assert parser.parse_args(["serve", "--allow-rdp"]).allow_rdp
    with pytest.raises(SystemExit):
        parser.parse_args(["rotate-token", "--allow-rdp"])


@pytest.mark.skipif(os.name != "nt", reason="Uses Windows Terminal Services bindings")
@pytest.mark.parametrize(("enabled", "protocol", "state", "desktop", "expected"), [
    (True, 2, 0, "Default", True),
    (False, 2, 0, "Default", False),
    (True, 2, 4, "Default", False),
    (True, 2, 0, "Winlogon", False),
    (True, 0, 0, "Default", False),
    (True, 2, None, "Default", False),
])
def test_command_desktop_in_own_rdp_session(monkeypatch, enabled, protocol, state, desktop, expected):
    import pywintypes
    import win32ts
    import ctypes

    console = LocalConsole(allow_rdp=enabled)

    def process_session(pid, target):
        assert pid == os.getpid()
        ctypes.cast(target, ctypes.POINTER(wintypes.DWORD))[0] = 17
        return True

    def query(server, session_id, field):
        assert session_id == 17 and server == win32ts.WTS_CURRENT_SERVER_HANDLE
        if field == win32ts.WTSClientProtocolType:
            return protocol
        assert field == win32ts.WTSConnectState
        if state is None:
            raise pywintypes.error(5, "WTSQuerySessionInformation", "Access denied")
        return state

    def desktop_info(handle, field, name, size, needed):
        name.value = desktop
        return True

    monkeypatch.setattr(win32ts, "WTSQuerySessionInformation", query)
    console.kernel = SimpleNamespace(ProcessIdToSessionId=process_session, WTSGetActiveConsoleSessionId=lambda: 1)
    console.user = SimpleNamespace(OpenInputDesktop=lambda *args: 1, GetUserObjectInformationW=desktop_info,
                                   CloseDesktop=lambda handle: True)
    assert console.desktop_available() is expected


def test_rdp_disconnect_after_approval_denies_command(tmp_path, monkeypatch):
    executable = tmp_path / "cmd.exe"
    executable.touch()
    physical = Mock()
    command_console = Mock()
    command_console.available.side_effect = [True, False]
    command_console.application_path.return_value = executable
    command_console.confirm.return_value = True
    actions = LocalActions(physical, (), Event(), command_console=command_console)
    runner = Mock()
    monkeypatch.setattr("win_lan_mcp.operations.run_command", runner)
    assert actions.command("cmd", "ver") == {"status": "denied"}
    command_console.confirm.assert_called_once()
    runner.assert_not_called()
    assert not physical.mock_calls
