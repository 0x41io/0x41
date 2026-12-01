"""
The key file (s33k/keys.py): only OTX / NVD keys load, only from a file
nobody else can read, never printed; `s33k mcp keys` writes it from the
terminal's keys without showing them. Every test uses a temp file and a
stand-in environment (a dict), so no real key or env var is touched.
"""

import os
import stat

import pytest

from s33k import cli, keys, mcp_server

OTX, NVD = "otx-secret-1234", "nvd-secret-5678"


@pytest.fixture
def keyfile(tmp_path):
    def make(text, mode=0o600):
        path = tmp_path / "keys.env"
        path.write_text(text)
        os.chmod(path, mode)
        return str(path)
    return make


def test_load_puts_the_allowed_keys_in_the_environment(keyfile):
    env = {}
    notes = keys.load(keyfile(f"# mine\nOTX_API_KEY={OTX}\nexport NVD_API_KEY=\"{NVD}\"\n"), env)
    assert env == {"OTX_API_KEY": OTX, "NVD_API_KEY": NVD}
    assert "OTX_API_KEY, NVD_API_KEY" in notes[0]
    assert OTX not in "".join(notes) and NVD not in "".join(notes)  # names only, never values


def test_only_otx_and_nvd_load(keyfile):
    env = {}
    notes = keys.load(keyfile(f"ANTHROPIC_API_KEY=sk-ant-secret\nOTX_API_KEY={OTX}\n"), env)
    assert env == {"OTX_API_KEY": OTX}
    assert any("ANTHROPIC_API_KEY ignored" in n for n in notes)
    assert "sk-ant-secret" not in "".join(notes)


@pytest.mark.skipif(os.name != "posix", reason="Unix permissions")
@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o660])
def test_a_file_others_can_read_is_refused(keyfile, mode):
    env = {}
    path = keyfile(f"OTX_API_KEY={OTX}\n", mode)
    notes = keys.load(path, env)
    assert env == {}
    assert "refused" in notes[0] and f"chmod 600 {path}" in notes[0]


def test_a_link_is_refused(tmp_path, keyfile):
    real = keyfile(f"OTX_API_KEY={OTX}\n")
    link = tmp_path / "link.env"
    link.symlink_to(real)
    env = {}
    assert "is a link" in keys.load(str(link), env)[0] and env == {}


def test_a_key_already_set_wins(keyfile):
    env = {"OTX_API_KEY": "from-the-shell"}
    notes = keys.load(keyfile(f"OTX_API_KEY={OTX}\nNVD_API_KEY={NVD}\n"), env)
    assert env == {"OTX_API_KEY": "from-the-shell", "NVD_API_KEY": NVD}
    assert any("kept: OTX_API_KEY" in n for n in notes)


def test_no_file_is_fine_and_says_so(tmp_path):
    env = {}
    notes = keys.load(str(tmp_path / "missing.env"), env)
    assert env == {} and "no key file" in notes[0] and "s33k mcp keys" in notes[0]


def test_bad_lines_are_noted_by_line_number_not_content(keyfile):
    env = {}
    notes = keys.load(keyfile("just-a-secret-string\nOTX_API_KEY=\n"), env)
    assert env == {}
    assert "line 1 isn't NAME=value" in notes[1] and "OTX_API_KEY is empty" in notes[2]
    assert "just-a-secret-string" not in "".join(notes)


# --- s33k mcp keys ------------------------------------------------------------

def test_write_from_env_writes_a_private_file_without_showing_values(tmp_path):
    path = tmp_path / "cfg" / "oslo33" / "keys.env"
    shown = []
    code = keys.write_from_env(str(path), {"OTX_API_KEY": OTX, "NVD_API_KEY": NVD, "ANTHROPIC_API_KEY": "sk"},
                               ask=lambda q: "y", out=shown.append)
    assert code == 0
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(path.parent).st_mode) == 0o700
    text = path.read_text()
    assert f"OTX_API_KEY={OTX}" in text and f"NVD_API_KEY={NVD}" in text and "ANTHROPIC" not in text
    assert OTX not in "".join(shown) and NVD not in "".join(shown)
    env = {}
    keys.load(str(path), env)  # and the server can read what it wrote
    assert env == {"OTX_API_KEY": OTX, "NVD_API_KEY": NVD}


def test_write_from_env_asks_first(tmp_path):
    path = tmp_path / "keys.env"
    assert keys.write_from_env(str(path), {"OTX_API_KEY": OTX}, ask=lambda q: "n", out=lambda s: None) == 0
    assert not path.exists()


def test_write_from_env_with_nothing_set(tmp_path):
    shown = []
    assert keys.write_from_env(str(tmp_path / "k.env"), {}, ask=lambda q: "y", out=shown.append) == 1
    assert "nothing to write" in shown[0]


def test_write_from_env_keeps_the_other_key_and_fixes_permissions(keyfile):
    path = keyfile(f"NVD_API_KEY={NVD}\n", 0o644)
    keys.write_from_env(path, {"OTX_API_KEY": OTX}, ask=lambda q: "y", out=lambda s: None)
    env = {}
    keys.load(path, env)
    assert env == {"OTX_API_KEY": OTX, "NVD_API_KEY": NVD}
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


# --- the server ------------------------------------------------------------------

def test_the_server_loads_keys_at_start_and_prints_only_names(keyfile, monkeypatch, capsys):
    path = keyfile(f"OTX_API_KEY={OTX}\n")
    monkeypatch.setattr(keys, "keys_path", lambda: path)
    monkeypatch.delenv("OTX_API_KEY", raising=False)
    monkeypatch.setattr(mcp_server.mcp, "run", lambda: None)
    try:
        assert cli.main(["mcp"]) == 0
        assert os.environ.get("OTX_API_KEY") == OTX  # vets started from here inherit it
    finally:
        os.environ.pop("OTX_API_KEY", None)
    got = capsys.readouterr()
    assert got.out == ""  # stdout is the MCP channel
    assert "keys loaded" in got.err and "OTX_API_KEY" in got.err and OTX not in got.err


def test_cli_mcp_keys_runs_the_writer(monkeypatch):
    monkeypatch.setattr(keys, "write_from_env", lambda: 7)
    assert cli.main(["mcp", "keys"]) == 7


def test_load_for_vet_loads_names_only_and_a_terminal_key_wins(keyfile):
    path = keyfile(f"OTX_API_KEY={OTX}\nNVD_API_KEY={NVD}\n")
    env = {"OTX_API_KEY": "from-terminal"}
    lines = keys.load_for_vet(path, env)
    assert env == {"OTX_API_KEY": "from-terminal", "NVD_API_KEY": NVD}
    assert lines == [f"keys from {path}: NVD_API_KEY"]
    assert NVD not in "".join(lines)


def test_load_for_vet_is_quiet_with_no_file_or_nothing_new(tmp_path, keyfile):
    assert keys.load_for_vet(str(tmp_path / "none.env"), {}) == []
    path = keyfile(f"NVD_API_KEY={NVD}\n")
    assert keys.load_for_vet(path, {"NVD_API_KEY": "set"}) == []   # an MCP vet: the server already loaded it


def test_load_for_vet_refuses_a_file_others_can_read(keyfile):
    env = {}
    lines = keys.load_for_vet(keyfile(f"NVD_API_KEY={NVD}\n", mode=0o644), env)
    assert env == {} and "refused" in lines[0]


def test_vet_in_a_terminal_gets_the_saved_nvd_key(keyfile, monkeypatch, capsys):
    path = keyfile(f"NVD_API_KEY={NVD}\n")
    monkeypatch.setattr(keys, "keys_path", lambda: path)
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    seen = {}

    def fake_vet(domain, **kw):
        seen["key"] = os.environ.get("NVD_API_KEY")
        return 0
    monkeypatch.setattr(cli.vet_mod, "vet", fake_vet)
    monkeypatch.setattr(cli, "check_versions", lambda: True)
    try:
        assert cli.main(["vet", "example.test", "--no-cves"]) == 0
    finally:
        os.environ.pop("NVD_API_KEY", None)
    assert seen["key"] == NVD
    out = capsys.readouterr().out
    assert "NVD_API_KEY" in out and NVD not in out


# --- v0.13.0: the suite was renamed; the old key folder is named, never read --


@pytest.fixture
def old_file(tmp_path):
    old = tmp_path / "0x41" / "keys.env"
    old.parent.mkdir()
    old.write_text(f"OTX_API_KEY={OTX}\n")
    os.chmod(old, 0o600)
    return str(old), str(tmp_path / "oslo33" / "keys.env")


def test_old_file_left_behind_is_named_and_not_loaded(old_file):
    old, new = old_file
    env = {}
    notes = keys.load(new, env, old=old)
    assert env == {} and old in notes[0] and keys.MOVE_CMD in notes[0]
    assert OTX not in "".join(notes)


def test_a_terminal_vet_also_names_the_old_file(old_file):
    old, new = old_file
    env = {}
    notes = keys.load_for_vet(new, env, old=old)
    assert env == {} and keys.MOVE_CMD in notes[0]


def test_new_file_wins_over_an_old_one(old_file, keyfile):
    old, _ = old_file
    env = {}
    keys.load(keyfile(f"NVD_API_KEY={NVD}\n"), env, old=old)
    assert env == {"NVD_API_KEY": NVD}
