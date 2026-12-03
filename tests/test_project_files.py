import hashlib
import os
from threading import Event
from unittest.mock import Mock

import pytest
from anyio import run
from mcp.shared.memory import create_connected_server_and_client_session

from win_lan_mcp import project_files
from win_lan_mcp.client import tool_definitions
from win_lan_mcp.operations import LocalActions, make_tool_server


def test_project_tool_creates_and_updates_utf8_file(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    physical = Mock()
    physical.available.return_value = False
    rdp = Mock()
    rdp.available.return_value = True
    actions = LocalActions(physical, (), Event(), command_console=rdp, project_dir=root)
    review = Mock(return_value=True)
    monkeypatch.setattr(project_files, "review_change", review)
    server = make_tool_server(actions, root)
    path = "docs/пример.md"
    content = "# Пример\r\n" * 1500
    data = content.encode()
    digest = hashlib.sha256(data).hexdigest()

    async def exercise():
        async with create_connected_server_and_client_session(server) as client:
            assert "write_project_file" in {tool.name for tool in await tool_definitions(client)}
            args = {"path": path, "content": content}
            created = await client.call_tool("write_project_file", args)
            assert created.structuredContent == {"status": "created", "path": path, "bytes": len(data), "sha256": digest}
            assert root.joinpath(path).read_bytes() == data
            review.assert_called_once_with(root / path, None, data, rdp, actions.stopping)
            args["content"] = "готово"
            conflict = await client.call_tool("write_project_file", args)
            assert conflict.structuredContent == {"status": "conflict", "current_sha256": digest}
            args["expected_sha256"] = digest
            updated = await client.call_tool("write_project_file", args)
            assert updated.structuredContent["status"] == "updated"
            assert root.joinpath(path).read_text(encoding="utf-8") == "готово"
            assert review.call_count == 2

    run(exercise)


@pytest.mark.parametrize("name", ["../out", "a/../out", "C:out", "/out", r"\\server\out", "NUL.txt",
                                  "file:stream", "dir./x", "dir /x", "a\x00b", "a\u202eb"])
def test_project_rejects_escaping_and_ambiguous_names(tmp_path, name):
    with pytest.raises(ValueError):
        project_files.project_path(tmp_path, name)


def test_changes_during_review_and_cancellation(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    actions = LocalActions(Mock(), (), Event(), project_dir=root)
    review = Mock(return_value=False)
    monkeypatch.setattr(project_files, "review_change", review)
    assert actions.write_file("new/file.txt", "", None) == {"status": "denied"}
    assert not (root / "new").exists()
    with actions.lock:
        assert actions.write_file("a.txt", "", None) == {"status": "busy"}
    assert review.call_count == 1

    def change_file(path, *args):
        path.write_bytes(b"editor")
        return True

    review.side_effect = change_file
    assert actions.write_file("test.txt", "agent", None)["status"] == "conflict"
    assert (root / "test.txt").read_bytes() == b"editor"
    (root / "test.txt").write_bytes(b"before")
    digest = hashlib.sha256(b"before").hexdigest()
    assert actions.write_file("test.txt", "agent", digest)["status"] == "conflict"
    assert (root / "test.txt").read_bytes() == b"editor"
    with pytest.raises(ValueError):
        actions.write_file("test.txt", "я" * project_files.MAX_BYTES, digest)


def test_project_rejects_linked_files(tmp_path, monkeypatch):
    root = tmp_path.resolve() / "project"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"original")
    os.link(outside, root / "linked")
    actions = LocalActions(Mock(), (), Event(), project_dir=root)
    monkeypatch.setattr(project_files, "review_change", lambda *args: pytest.fail("unexpected review"))
    with pytest.raises(ValueError):
        actions.write_file("linked", "other", None)
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(tmp_path.resolve()), str(root / "junction"))
    else:
        (root / "junction").symlink_to(tmp_path.resolve(), target_is_directory=True)
    with pytest.raises(ValueError):
        actions.write_file("junction/outside.txt", "other", None)
    assert outside.read_bytes() == b"original"
