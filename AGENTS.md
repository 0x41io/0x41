# Rules for AI agents working on s33k

- Work on a branch whose name differs from any tag (e.g. `v0.1.1-fix`, never `v0.1.1`).
- Nothing is merged or tagged until Claude has reviewed it.
- Never add a way to run active proofs without a scope file and a typed `yes` at a real terminal. No `--yes` flag.
  Over MCP that yes is `s33k approve` (s33k/approvals.py, issue #2): no MCP tool may take a scope file, a research
  file, a yes or an approval, and `prove_run` takes only the approval id. Approvals are single use, short-lived,
  and bound to the exact requests and file hashes shown.
- App checks over MCP (s33k/app_approvals.py, v0.7) follow the same rule, plus: an MCP tool may take only a case
  NAME (a file in `cases/`, which the person writes), never a case file, target, URL, path or credentials;
  `app_run` takes only the approval id; the approval pins the case, scope and creds files (sha256).
- Bug bounty programs (s33k/programs.py, v0.10): `vet_start` may take a program NAME (a file in `programs/`,
  which the person writes, in MONOMI's scope format), never a scope file or a path. A program only scopes a
  PASSIVE vet (out-of-scope hosts set aside, its exact hosts checked): a vet started over MCP always runs
  with `--no-active`, so a program never makes an active request possible from MCP.
- Approval records, the typed yes and the single-use claim come from MONOMI's `monomi.approvalcore`, never a
  copy here. A change to that core is made in MONOMI (its contract test names what s33k uses) and pinned here.
- Tool versions are pinned to exact tags in `pyproject.toml`. Bump them together, and only to tags whose tests pass together.
- Release checklist: VERSION (`s33k/__init__.py`), README, behavior tests, `pycodestyle --max-line-length=120`, `git diff --check`, one lab run on 41xlab.

## Licensing (from v0.10.5)

- s33k (named 0x41 before v0.13.0) is AGPL-3.0-only from v0.10.5 on; earlier versions stay MIT. New files fall under it: add no MIT headers or other license notices.
- Borrow ideas from other tools (BBOT, ARTEX, ...), never their code: no copying, pasting or translating code from another project, whatever its license, so OSLO-33 keeps full ownership and can sell or relicense later.
- A new dependency needs its license checked first: MIT, BSD, ISC, Apache-2.0, LGPL, MPL-2.0 and PSF are fine; GPL-2.0-only is not compatible. Name it in the patch description.
- No outside code contributions without a CLA: ask Roi.
