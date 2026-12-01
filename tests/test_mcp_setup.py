"""
s33k mcp setup, against config files in a temp folder: the entry it builds
(WSL and not), that only the "s33k" entry changes, that a broken config is
never overwritten, and that data folders go in but API keys never do.
"""

import json
import sys

import pytest

from s33k import cli, mcp_setup


@pytest.fixture
def config(tmp_path, monkeypatch):
    """One Claude config with another server already in it."""
    path = tmp_path / "claude_desktop_config.json"
    path.write_text(json.dumps({"mcpServers": {"monomi": {"command": "wsl.exe", "args": ["x"]}},
                                "theme": "dark"}))
    monkeypatch.setattr(mcp_setup, "config_paths", lambda: ([str(path)], str(path)))
    for var in mcp_setup.HOME_VARS + ("OTX_API_KEY", "ANTHROPIC_API_KEY", "NVD_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    return path


@pytest.fixture
def wsl(monkeypatch):
    monkeypatch.setattr(mcp_setup, "in_wsl", lambda: True)
    monkeypatch.setenv("WSL_DISTRO_NAME", "Ubuntu")


def test_wsl_entry_starts_s33k_mcp_through_wsl(config, wsl):
    entry = mcp_setup.server_entry()
    assert entry == {"command": "wsl.exe", "args": ["-d", "Ubuntu", "-e", sys.executable, "-m", "s33k", "mcp"]}


def test_wsl_entry_carries_the_data_folders_but_never_keys(config, wsl, monkeypatch, tmp_path):
    monkeypatch.setenv("MONOMI_HOME", str(tmp_path / "0x41-recon"))
    monkeypatch.setenv("AKASHI_HOME", str(tmp_path / "akashi"))
    monkeypatch.setenv("OTX_API_KEY", "secret-otx")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-secret")
    args = mcp_setup.server_entry()["args"]
    assert args[:4] == ["-d", "Ubuntu", "-e", "env"]
    assert f"MONOMI_HOME={tmp_path / '0x41-recon'}" in args and f"AKASHI_HOME={tmp_path / 'akashi'}" in args
    assert args[-4:] == [sys.executable, "-m", "s33k", "mcp"]
    assert "secret" not in json.dumps(args)


def test_outside_wsl_the_folders_go_in_the_env_key(config, monkeypatch, tmp_path):
    monkeypatch.setattr(mcp_setup, "in_wsl", lambda: False)
    monkeypatch.setenv("KAIDOKU_HOME", str(tmp_path / "kaidoku"))
    monkeypatch.setenv("NVD_API_KEY", "secret-nvd")
    entry = mcp_setup.server_entry()
    assert entry == {"command": sys.executable, "args": ["-m", "s33k", "mcp"],
                     "env": {"KAIDOKU_HOME": str(tmp_path / "kaidoku")}}


def test_setup_adds_s33k_and_keeps_everything_else(config, wsl, capsys):
    assert mcp_setup.setup(yes=True) == 0
    saved = json.loads(config.read_text())
    assert saved["mcpServers"]["s33k"]["command"] == "wsl.exe"
    assert saved["mcpServers"]["monomi"] == {"command": "wsl.exe", "args": ["x"]}  # untouched
    assert saved["theme"] == "dark"
    out = capsys.readouterr().out
    assert "s33k: new" in out and "backup of the old file" in out and "quit the Claude app" in out
    backups = list(config.parent.glob("claude_desktop_config.json.bak-*"))
    assert len(backups) == 1 and "s33k" not in json.loads(backups[0].read_text())["mcpServers"]


def test_setup_twice_changes_nothing(config, wsl, capsys):
    mcp_setup.setup(yes=True)
    capsys.readouterr()
    assert mcp_setup.setup(yes=True) == 0
    assert "already set up" in capsys.readouterr().out


def test_setup_asks_first_and_no_means_no(config, wsl, monkeypatch):
    before = config.read_text()
    monkeypatch.setattr(mcp_setup, "ask", lambda q: False)
    assert mcp_setup.setup() == 0
    assert config.read_text() == before


def test_a_broken_config_is_never_overwritten(tmp_path, monkeypatch, capsys):
    good, bad = tmp_path / "a.json", tmp_path / "b.json"
    good.write_text('{"mcpServers": {}}')
    bad.write_text('{"mcpServers": {')  # broken JSON
    monkeypatch.setattr(mcp_setup, "config_paths", lambda: ([str(good), str(bad)], str(good)))
    assert mcp_setup.main(yes=True) == 1
    assert good.read_text() == '{"mcpServers": {}}'  # not even the good one: all are read first
    assert bad.read_text() == '{"mcpServers": {'
    assert "isn't valid JSON" in capsys.readouterr().err


def test_print_only_writes_nothing(config, wsl, capsys):
    before = config.read_text()
    assert cli.main(["mcp", "setup", "--print"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["mcpServers"]["s33k"]["command"] == "wsl.exe"
    assert config.read_text() == before


def test_cli_mcp_setup_yes(config, wsl):
    assert cli.main(["mcp", "setup", "--yes"]) == 0
    assert "s33k" in json.loads(config.read_text())["mcpServers"]


# --- v0.13.0: the "0x41" entry from before the rename -------------------------


def old_entry():
    return {"command": "wsl.exe", "args": ["-d", "Ubuntu", "-e", sys.executable, "-m", "x41", "mcp"]}


def test_setup_removes_the_old_0x41_entry_and_says_so(config, wsl, capsys):
    cfg = json.loads(config.read_text())
    cfg["mcpServers"]["0x41"] = old_entry()
    config.write_text(json.dumps(cfg))
    assert mcp_setup.setup(yes=True) == 0
    saved = json.loads(config.read_text())["mcpServers"]
    assert "0x41" not in saved and "s33k" in saved and "monomi" in saved
    assert "0x41: the entry from before the rename" in capsys.readouterr().out


def test_an_entry_someone_else_named_0x41_is_left_alone(config, wsl):
    cfg = json.loads(config.read_text())
    cfg["mcpServers"]["0x41"] = {"command": "node", "args": ["other-server.js"]}
    config.write_text(json.dumps(cfg))
    mcp_setup.setup(yes=True)
    assert json.loads(config.read_text())["mcpServers"]["0x41"] == {"command": "node", "args": ["other-server.js"]}


def test_only_the_old_entry_left_to_remove_still_writes(config, wsl, capsys):
    mcp_setup.setup(yes=True)                       # s33k now set up
    cfg = json.loads(config.read_text())
    cfg["mcpServers"]["0x41"] = old_entry()
    config.write_text(json.dumps(cfg))
    capsys.readouterr()
    assert mcp_setup.setup(yes=True) == 0
    assert "0x41" not in json.loads(config.read_text())["mcpServers"]
    assert "already set up" not in capsys.readouterr().out
