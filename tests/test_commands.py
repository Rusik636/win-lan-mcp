import os
from io import BytesIO
from threading import Event

import pytest

from win_lan_mcp import commands
from win_lan_mcp.windows import LocalConsole


@pytest.mark.parametrize("extra", [0, 1, 20000])
def test_bounded_output(extra):
    stream = BytesIO(b"a" * (commands.OUTPUT_BYTES + extra))
    text, truncated = commands.read_output(stream, "utf-8")
    assert text == "a" * commands.OUTPUT_BYTES
    assert truncated == bool(extra)
    assert stream.tell() == commands.OUTPUT_BYTES + extra


@pytest.mark.skipif(os.name != "nt", reason="Requires native Windows shells")
@pytest.mark.parametrize(("shell", "command", "out"), [
    ("cmd", "echo Windows & echo detail 1>&2 & exit /b 7", "Windows"),
    ("powershell", '''Write-Output "пример с пробелами"; [Console]::Error.WriteLine('detail'); exit 7''', "пример с пробелами"),
])
def test_windows_shell(shell, command, out):
    executable = LocalConsole().application_path(commands.SHELLS[shell])
    result = commands.run_command(shell, executable, command, Event())
    assert result["status"] == "completed"
    assert result["exit_code"] == 7
    assert out in result["stdout"]
    assert "detail" in result["stderr"]


@pytest.mark.skipif(os.name != "nt", reason="Requires Windows job objects")
def test_windows_timeout(monkeypatch):
    monkeypatch.setattr(commands, "RUN_SECONDS", 1)
    executable = LocalConsole().application_path(commands.SHELLS["powershell"])
    result = commands.run_command("powershell", executable, "Start-Sleep -Seconds 30", Event())
    assert result["status"] == "timed_out"
    assert result["exit_code"] is None
