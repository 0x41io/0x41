import os

from s33k import home


def test_s33k_home_wins(monkeypatch, tmp_path):
    monkeypatch.setenv("S33K_HOME", str(tmp_path))
    assert home.data_dir("runs") == os.path.join(str(tmp_path), "runs")


def test_running_from_the_repo_uses_it(monkeypatch):
    monkeypatch.delenv("S33K_HOME", raising=False)
    assert home.data_home() == home.REPO_DIR


def test_installed_uses_dot_s33k(monkeypatch):
    monkeypatch.delenv("S33K_HOME", raising=False)
    monkeypatch.setattr(home, "running_from_repo", lambda folder=None: False)
    assert home.data_home() == os.path.join(os.path.expanduser("~"), ".s33k")


# --- v0.13.0: the suite was renamed; the old variable is named, never read ----


def test_old_variable_alone_gets_a_note_and_is_ignored(monkeypatch, tmp_path):
    monkeypatch.delenv("S33K_HOME", raising=False)
    monkeypatch.setenv("X41_HOME", str(tmp_path / "old"))
    note = home.old_env_note()
    assert "X41_HOME" in note and "S33K_HOME" in note and "s33k mcp setup" in note
    assert home.data_home() != str(tmp_path / "old")       # never used


def test_no_note_when_the_new_variable_is_set_or_neither_is(monkeypatch, tmp_path):
    monkeypatch.delenv("X41_HOME", raising=False)
    monkeypatch.delenv("S33K_HOME", raising=False)
    assert home.old_env_note() is None
    monkeypatch.setenv("X41_HOME", str(tmp_path))
    monkeypatch.setenv("S33K_HOME", str(tmp_path))
    assert home.old_env_note() is None
