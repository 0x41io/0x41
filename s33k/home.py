"""
Where s33k keeps its runs (runs/<domain>/<time>/). The same rule as the
other OSLO-33 tools:

    1. the S33K_HOME environment variable, if it's set
    2. else the repo folder, when s33k runs from a copy of the repo
    3. else ~/.s33k (a plain install)

Until v0.13.0 the variable was X41_HOME and the plain-install folder ~/.0x41.
Neither is read any more: old_env_note() says so, so a vet never quietly
lands in another folder than the one you meant.
"""

import os
import re

PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.dirname(PACKAGE_DIR)
ENV_VAR = "S33K_HOME"
OLD_ENV_VAR = "X41_HOME"
_NAME_LINE = re.compile(r'^\s*name\s*=\s*"s33k"\s*$', re.MULTILINE)


def running_from_repo(folder: str = REPO_DIR) -> bool:
    try:
        with open(os.path.join(folder, "pyproject.toml"), encoding="utf-8") as f:
            return bool(_NAME_LINE.search(f.read()))
    except OSError:
        return False


def data_home() -> str:
    chosen = os.environ.get(ENV_VAR, "").strip()
    if chosen:
        return os.path.abspath(os.path.expanduser(chosen))
    if running_from_repo():
        return REPO_DIR
    return os.path.join(os.path.expanduser("~"), ".s33k")


def old_env_note(environ=None) -> str | None:
    """A note when the pre-rename variable is still set and the new one isn't."""
    environ = os.environ if environ is None else environ
    if environ.get(OLD_ENV_VAR, "").strip() and not environ.get(ENV_VAR, "").strip():
        return (f"{OLD_ENV_VAR} is set but s33k reads {ENV_VAR} now (the suite was renamed to OSLO-33), "
                f"so it's ignored and runs go to {data_home()}. Rename it in ~/.bashrc, then run "
                "`s33k mcp setup` again")
    return None


def data_dir(*parts: str) -> str:
    return os.path.join(data_home(), *parts)
