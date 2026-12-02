# [s33k]

**One command for the OSLO-33 suite: [MONOMI](https://github.com/OSLO-33/monomi) finds · [AKASHI](https://github.com/OSLO-33/akashi) proves · [KAIDOKU](https://github.com/OSLO-33/kaidoku) explains.**

```bash
s33k vet example.com --scope scope.txt
```

```
[1/4] MONOMI   scanning example.com (passive)
               … MONOMI's own live output …
[2/4] AKASHI   passive proofs (DNS / registry, automatic)
               P1   email_spoofing   ✓ confirmed
[3/4] AKASHI   active proofs (need your yes)
               L2   around_cdn: check whether www.example.com can be reached directly at the origin …
                    would send: GET https://www.example.com/  (through the CDN)
                    would send: GET the origin 203.0.113.10 with Host: www.example.com
               Run these 1 active proof(s)? Type yes to run, anything else to skip: yes
               L2   around_cdn       ✓ confirmed
[4/4] KAIDOKU  explaining
               2 finding(s) explained

Report: runs/example.com/2026-11-16_183000/report.md
        2 confirmed · 0 unclear
```

## What `s33k vet` does

1. **MONOMI scans** the domain with its passive checks only: certificate logs, DNS, email records, and Shodan's existing port/CVE data. Nothing is sent to the target.
2. **AKASHI proves the passive leads** (takeovers, email spoofing, and since v0.10.6 broken DNS delegations) with fresh DNS and registry lookups. These run automatically and send nothing to the target's web servers. A broken delegation's proof also asks one of the parent zone's nameservers one DNS question (which nameservers the zone is delegated to), and its evidence names the server asked.
3. **AKASHI proves the active leads** (going around the CDN) only if you gave a scope file, only for hosts it allows, and only after it has shown every request it would send and you type `yes`. No terminal, no `yes`, or `--no-active`: nothing active is sent.
4. **KAIDOKU explains** every finding (with `--ai`, an AI briefing that cites the proof and never changes a verdict), and the CVEs MONOMI saw on the target's own servers.

The report (`report.md`) has a summary table, each finding with its proof, fix and owner, the CVEs, and a **Not proven** list: active proofs that didn't run and leads AKASHI doesn't prove yet, each with the reason. Nothing is dropped silently.

Since v0.8, an active proof that didn't run also says what it's about, in AKASHI's words ("would check whether www.example.com can be reached directly at the origin 203.0.113.7, around the CDN"), so you never have to open `scan.json` to find out which hosts "L4" means. And a finding carries MONOMI's notes from its validation gate, such as "email spoofing is often out of scope for bug bounty programs: check the program's rules", or a caution that it runs through a staging or beta host. A note is a label, never a filter: the finding and its verdict stay exactly as AKASHI decided them.

Since v0.8.1 (MONOMI v1.22.1), hosts on Microsoft 365 or Google's shared front end are never treated as a possible origin server, so a company's `autodiscover` record no longer turns into "go around the CDN" leads.

Since v0.9.0 (MONOMI v1.23.0), the report's **Not proven** list also names what MONOMI's cap left out. MONOMI passes on its top 10 attack paths and top 10 leads, so anything past that is never proven: the report gives the count and the hosts those leads are about, and the MCP summary has it as `left_out_by_monomi`. MONOMI v1.23.0 also ranks its leads before the cut, so the 10 passed on are the ones worth the most, and leaves vendor-hosted sites (careers pages, help desks, Azure Static Web Apps...) out of "go around the CDN".

Since v0.9.1 (MONOMI v1.23.1, KAIDOKU v0.10.2), the report's CVE list leaves out CVEs on someone else's server, such as Google's shared front end, not only on CDN edges: they belong to that service, not the target.

Since v0.10.0 (MONOMI v1.24.0, AKASHI v0.4.0):

- **Bug bounty programs.** Put a program's scope list in `programs/NAME.txt` (0x41's data folder, MONOMI's scope format: `example.com`, `*.example.com`, `!excluded.example.com`) and run `0x41 vet example.com --program NAME`, or pass `--scope FILE` as before. The scope now reaches MONOMI's scan too: hosts it doesn't allow are set aside with the rule named, instead of becoming leads, and its exact in-scope hosts under the domain are checked as extra hosts, so hosts certificate logs never show (behind a wildcard certificate) aren't missed. From Claude, `vet_start` takes the program's name (`list_programs` shows them), never a file or a path, and those vets stay passive.
- **One "go around the CDN" lead per CDN.** MONOMI lists every origin candidate in one lead, ranked, and AKASHI tries them in one approval: confirmed if any origin serves the site, ruled out only if none does.

Since v0.10.1 (AKASHI v0.5.0), the app-logic checks AKASHI runs for a vet work against ordinary session-cookie web apps (set `login.session = "cookie"` in a case), not only JSON-token APIs, and there is a second check type, `privileged_function` — can a low-privilege account reach an admin-only endpoint? Both are driven by the case files in `cases/` and run the same way: named only, after your typed yes in a terminal.

Since v0.10.2 (MONOMI v1.25.0, AKASHI v0.5.1), a safety fix in both tools: a URL that reads as one host but connects to another (`https://evil.test\@app.example.com`) is refused. MONOMI's scope check now reads the host requests really connects to, and AKASHI refuses such a `base` in a case file and checks every app-check request once more before sending, so a test account's password can only go to the in-scope host.

Since v0.10.3 (MONOMI v1.27.0, AKASHI v0.6.0), files MONOMI's `--content` finds (a Git folder, an `.env`, a backup zip) become one attack path per host (rule `exposed_file`), and AKASHI proves it: it asks for each file again, after made-up paths that show the host's "not found", and judges it with MONOMI's own content check. It's an active proof, so like going around the CDN it runs only inside scope after a typed yes, and over MCP only after `0x41 approve`. Vets stay passive and run no content discovery: the path comes from a CLI scan with `--content`.

Since v0.10.4 (KAIDOKU v0.10.3), the report calls those findings "Files served by mistake", and an unclear one says to run AKASHI again with the program's research header.

Since v0.10.5, `vet_status` (over MCP) groups the CVEs per server first (`cves_by_host`: how many CVEs each server's version banner matched, how many are PATCH NOW or in CISA KEV, and its hostnames), with a note that they are banner matches to confirm, not proof: Linux distributions often patch without changing the version string. Twenty CVEs on one IP are usually one old version string, not twenty problems. KAIDOKU's verdicts don't change.

v0.10.5 pins MONOMI v1.28.0, AKASHI v0.6.1 and KAIDOKU v0.10.4: no more takeover leads for names nobody on the internet can create (`*.internal.aws` and other brand or private TLDs), around-the-CDN origins ranked likeliest first (so AKASHI's five tries go to the best candidates), and a takeover ruled out at a registered vendor domain says it can't be claimed *by registering the domain*. The whole suite is AGPL-3.0-only from these versions on.

v0.10.6 pins MONOMI v1.28.1, AKASHI v0.7.0 and KAIDOKU v0.10.5: broken DNS delegations (`dangling_ns`) are proven in every vet. AKASHI re-checks the zone, learns its exact nameservers from the parent zone (one DNS question), and checks whether their domains are registered; KAIDOKU calls them "Broken DNS delegation" with their own next step. Route 53 delegations are graded right (IPv6 nameservers, every Route 53 range), and a registry rate limit is never read as "no registration found".
v0.11.0 pins MONOMI v1.29.2 and AKASHI v0.7.1. **BBOT hostnames in a vet:** `0x41 vet example.com --bbot ~/.bbot/scans/NAME/output.json` gives MONOMI the in-scope hostnames from a BBOT scan you ran yourself (`bbot -t example.com -p subdomain-enum -om json -n NAME`) as one more source. 0x41 never runs BBOT; MONOMI reads only its DNS names under the target domain, and BBOT's other events are counted in the report, not imported. From Claude, `vet_start` takes the BBOT scan's name (`bbot="NAME"`), never a path, and that vet stays passive. Shodan InternetDB now checks every one of the target's own servers first; CDN edge IPs come after them, since their open ports belong to the CDN. The CVE line says the real NVD pace: about 50 lookups every 30 seconds with `NVD_API_KEY`, about 5 without.
v0.11.1: `0x41 vet` in a terminal loads the keys saved by `0x41 mcp keys` (`~/.config/0x41/keys.env`, OTX and NVD only, same rules: readable only by you, names shown, never values), so a key saved once works for every vet. A key set in your terminal still wins.
v0.11.2 pins MONOMI v1.29.3 and AKASHI v0.7.2. An inconclusive proof says why in a few words, from AKASHI's reason code (`L6 dangling_ns ? inconclusive: Route 53, all registered: impractical to take`), so a fine result and one that couldn't be checked no longer look the same. AKASHI now paces its registry lookups, so a vet with several Route 53 delegations doesn't get rate-limited, and MONOMI says a set-aside reason once instead of once per CDN.
v0.11.3 pins MONOMI v1.29.4 and AKASHI v0.7.3: servers behind AWS API Gateway and ServiceNow are no longer read as the target's own, so their banner CVEs don't become attack paths.
v0.12.0 pins MONOMI v1.30.0 and AKASHI v0.7.4. **A vet says how complete it was** (issue #4): a vet with no findings could read "0 confirmed · 0 unclear" while crt.sh, Cert Spotter or AlienVault OTX had failed. Now the run, the report's new Coverage section and `vet_status` show each source's answer (answered / total, and each failure or cut-short source with MONOMI's reason) and a coverage word decided by code: **partial** when the hosts came from discovery (no scope file, or a wildcard scope) and a source didn't answer in full, since hosts may be missing; **complete** otherwise, including an exact-host scope, whose hosts MONOMI checks directly whatever the sources found, with the failures still named. A partial vet says so in the summary line. The report and `vet_status` also list what MONOMI's gate set aside (rule, title, hosts and the reason) and how many hosts were out of scope. From MONOMI v1.30.0, a server named only through another domain's CNAME is "likely a vendor's platform" everywhere, so its CVEs never reach a vet's report as the target's.

v0.12.2 pins AKASHI v0.9.0 (MONOMI stays v1.32.2), bringing three AKASHI releases into the suite: practice labs on this machine may be http:// (.localhost names that resolve only to loopback, v0.7.6); nested login tokens, owner data served with no login confirmed as missing authentication when it names the owner's email, and any 4xx refusal without the owner's data ruled out (v0.8.0); and an access case may name `listed_in` lists the app shows any account, so an object the app itself lists for the actor is ruled out as shared by design instead of called a bug (v0.9.0). `app_request` and `app_run` take the case file as before, so a case that names `listed_in` gets the check.

v0.12.1 pins MONOMI v1.32.2 and AKASHI v0.7.5. Vets find more of the target's own hosts: parent names, forward-confirmed reverse DNS (including the domain's SPF addresses), and three more sources (subdomain.center, HackerTarget, AnubisDB), so coverage counts 7 sources. subdomain.center without a key sends a random sample on big domains every time; MONOMI marks it `sampled`, and coverage lists it under its own line ("gave a sample by design: not counted as a gap") instead of calling every big vet partial. A real cut (a source failed, was behind or stopped short) still makes a whole-domain vet partial.

v0.13.0: **0x41 is now s33k**, part of the OSLO33 suite (code name 0x33). The command is `s33k` (`s33k vet`, `s33k approve`, `s33k mcp`, `s33k diff`; no `0x41` alias), the Python package `s33k`, the repo github.com/OSLO-33/s33k (old links redirect). The key file moved to `~/.config/oslo33/keys.env`, the data variable is `S33K_HOME` and a plain install keeps its runs in `~/.s33k`. The old file and variable are never read: if only they exist, the vet and the MCP server say so with the fix. The MCP server is named `s33k`, and `s33k mcp setup` removes the old "0x41" entry it made (only one that starts `-m x41`). Pins MONOMI v1.33.0, AKASHI v0.10.0 and KAIDOKU v0.11.0 (the same rename in each). Findings, proofs, reports and every MCP tool work the same. Upgrading from 0x41: see Install.

v0.13.1: the tool names are written MONOMI, AKASHI and KAIDOKU in the run, the report and the MCP replies (the step lines read `[1/4] MONOMI`, `[2/4] AKASHI`...). Pins MONOMI v1.33.1, AKASHI v0.10.1 and KAIDOKU v0.11.1 (the same change in each). Commands, MCP tools and every field are unchanged.

v0.13.2 pins MONOMI v1.33.2, AKASHI v0.10.2 and KAIDOKU v0.11.2: the names v0.13.1's release missed in each tool. Display text only.

v0.13.3 pins MONOMI v1.33.3, AKASHI v0.10.3 and KAIDOKU v0.11.3: the company is written OSLO-33 (was OSLO33) everywhere it's shown. The key folder `~/.config/oslo33/` keeps its name. Display text only.

v0.14.0 pins MONOMI v1.34.0, AKASHI v0.10.4 and KAIDOKU v0.12.0. **`--ai` on any model:** the briefings in `s33k vet --ai` come from KAIDOKU, which (like MONOMI) now reads `O33_AI_URL`, `O33_AI_MODEL` and `O33_AI_KEY`: set them in `~/.bashrc` to use a local model (Ollama, LM Studio...) or another hosted one instead of Claude. Plain http only to this machine, the key never shown; see KAIDOKU's README. Vets started from Claude over MCP never use AI, as before.

## Install

Requires Python 3.14 (MONOMI needs it).

```bash
git clone https://github.com/OSLO-33/s33k.git
cd s33k
python3 -m venv venv
source venv/bin/activate
pip install -e .
```

`pip install -e .` installs the `s33k` command and the three tools at release tags that are tested together (see `pyproject.toml`). Exact tags, not loose version ranges: the tools aren't on PyPI, and a bare package name could pull a stranger's package.

After a pin bump, `pip install -e .` can leave an older tool installed. `s33k vet`, `s33k approve` and `s33k mcp` check this first: if a tool is older than its pin they don't start, and they print the one command that fixes it (for the MCP server, in the Claude app's log for it). A newer tool only gets a one-line note.

### Upgrading from 0x41 (before v0.13.0)

The package changed its name, so pip won't replace the old one by itself. In your clone (the folder name doesn't matter):

```bash
git remote set-url origin https://github.com/OSLO-33/s33k.git
git pull
source venv/bin/activate
pip uninstall -y 0x41        # the old package and its `0x41` command
pip install -e .             # s33k and the pinned tools
mv ~/.config/0x41 ~/.config/oslo33   # if you haven't moved it for MONOMI v1.33.0 yet
s33k mcp setup               # swaps the old "0x41" entry for "s33k" in the Claude app
```

If you set `X41_HOME`, rename it to `S33K_HOME` in `~/.bashrc` (s33k says so if you forget).

## Use

```bash
s33k vet example.com                          # scan, passive proofs, explain
s33k vet example.com --scope scope.txt        # plus active proofs, after your yes
s33k vet example.com --scope scope.txt --ai   # plus AI briefings (Claude, or O33_AI_URL: see below)
s33k vet example.com --no-active              # never run active proofs
s33k vet example.com --no-cves                # skip the CVE lookups
s33k vet example.com --hosts lab-hosts.txt    # also check hostnames you already know
s33k vet example.com --bbot ~/.bbot/scans/NAME/output.json   # plus a BBOT scan's hostnames (v0.11.0)
```

The scope file uses MONOMI's format (in/out lines, as on a bug bounty program's page). Without an NVD API key, CVE lookups are spaced out (about 5 every 30 seconds); with `NVD_API_KEY` it's about 50, roughly 10x faster (`s33k mcp keys` saves it once for every vet, terminal or Claude, since v0.11.1).

**Where runs go:** `runs/<domain>/<time>/` in the clone (`scan.json`, `verdicts.jsonl`, `run.json`, `report.md`). A plain install uses `~/.s33k`; `S33K_HOME` overrides both. Every verdict also goes into AKASHI's proof history, so `akashi recheck` works after you fix something.

## What changed? `s33k diff`

```bash
s33k diff example.com                          # its last two finished runs
s33k diff runs/example.com/A runs/example.com/B  # two runs you pick
s33k diff example.com --json                   # as data
s33k diff example.com --exit-code              # exit 1 if anything important changed
```

Read-only: it compares two saved vets and contacts nothing. **Important:** new hosts (or known names that start resolving), new open ports or CVEs on the target's own servers (not CDN edge), new leads and attack paths, a lead AKASHI now confirms, a confirmed lead now fixed (or open again), weaker email posture. **Info:** new hosts outside the scope file (don't touch), hosts that stopped existing in DNS, stronger email posture, wildcard changes, leads MONOMI stopped flagging.

It stays honest: leads are matched by what they're about, never their P1/L2 number; a host only counts as new if a source that found it was complete in the older run too; a source that failed is listed under "Couldn't tell", never as a change; and only AKASHI can call something fixed.

s33k is open source. A hosted, paid continuous-monitoring service will reuse this same change engine; that service isn't part of this repo.

## Use it from Claude (MCP)

`s33k mcp` is an MCP server, so an AI agent like Claude can run the whole chain: MONOMI finds, AKASHI proves, KAIDOKU explains. (MONOMI's own MCP server stays the place for its separate checks.)

```bash
s33k mcp setup        # adds "s33k" to the Claude desktop app's config (shows the change, asks first)
```

Then fully quit and reopen the Claude app. The tools:

| Tool | What it does |
|---|---|
| `vet_start(domain, hosts_file?, program?, bbot?)` | starts a passive vet in the background and returns a job id at once (a vet takes 1-3 minutes) |
| `vet_status(job_id, detail?)` | running, failed (with the end of its log), or done: the tally, each finding with AKASHI's verdict, proof, fix, owner and MONOMI's `notes`, what wasn't proven and why (with AKASHI's `summary` naming its hosts), active proofs waiting, the CVEs MONOMI saw (per server first, with the version-banner note). `detail="full"` adds the whole report |
| `list_vets(domain?)` | earlier vets, newest first, including ones run from the terminal |
| `explain_cves(ids)` | KAIDOKU's CVE lookup: NVD, EPSS, CISA KEV and a verdict, up to 5 per call |
| `prove_request(job_id, lead_ids?)` | asks you to approve a vet's waiting active proofs; sends nothing, returns an approval id |
| `prove_run(rid)` | **ACTIVE**: runs what you approved, once |
| `list_cases()` | the app-check cases you've set up in `cases/` (names, hosts, resources; nothing secret) |
| `app_request(case, kind?)` | asks you to approve one app check (`verify`, or `recheck` after a fix); sends nothing, returns an approval id |
| `app_run(rid)` | **ACTIVE**: runs the app check you approved, once, logged in as your own test accounts |

### Active proofs from Claude: you approve them in your terminal

Active proofs (they send requests to the target's own servers) never run on Claude's say-so. The flow:

1. Claude calls `prove_request` and gives you an approval id. Nothing is sent.
2. **You** run, in your own terminal:
   ```bash
   s33k approve k7m2-x9pq --scope scope.txt
   ```
   It shows every lead and every exact request it would send (and anything blocked or out of scope), then waits for you to type `yes`. It refuses if stdin isn't a real terminal.
3. Claude calls `prove_run` with the id. It runs only what you were shown.

An approval covers one vet, the leads listed, the exact requests shown, and the scope file (and research header file) **as they were when you approved** (sha256). It's good for **one run, within 15 minutes**, even with more than one `s33k mcp` server running (the first to claim it wins, the rest refuse); an unanswered request expires after an hour. If anything differs (the scope file was edited, AKASHI's plan changed, it was already used, it expired), `prove_run` refuses and nothing is sent. Every event, refusals included, is kept in `runs/<domain>/<time>/approvals/<id>.json` (times in UTC), and every request AKASHI sends is in its `scans/active.log` with `"via": "mcp"` and the approval id.

**The limit:** this stops an agent that only has MCP tools. An agent that can also run shell commands on your machine could fake a terminal, the same limit as MONOMI's own approvals: anything that can run commands as you can approve as you. Don't leave an agent with both unattended.

The approvals use MONOMI's approvals core (`monomi.approvalcore`), the same code that gates MONOMI's own active checks, so every OSLO-33 approval gate shares one tested copy.

### App checks from Claude (since v0.7)

AKASHI's app-logic checks (since AKASHI v0.3: can one of your own test accounts read another's resource?) run the same way. You write the case files yourself, into s33k's `cases/` folder (`cases/notes-idor.toml`, the format AKASHI's `app` commands use). Claude can only **name** a case: it can't supply a file, a target or credentials.

1. Claude calls `app_request` with a case name (and `kind="recheck"` after a fix). Nothing is sent.
2. **You** run, in your own terminal:
   ```bash
   s33k approve k7m2-x9pq --scope scope.txt --creds ~/.config/oslo33/akashi-creds.json
   ```
   It shows every request the check would send and waits for your typed `yes`. The creds file is refused unless only you can read it (`chmod 600`), and passwords are never shown or returned.
3. Claude calls `app_run` with the id: AKASHI's verdict with KAIDOKU's explanation, and for a recheck, fixed / still open / unclear.

The approval pins the case file, the scope file and the creds file (sha256) and the exact requests; if any of them changes before the run, `app_run` refuses and nothing is sent. Approvals live in `app-approvals/<id>.json` and each run's result in `app-runs/<id>/` (all gitignored, with `cases/`).

Why not a confirmation popup in the Claude app (MCP "elicitation")? It was tested on 2026-11-16 and the app doesn't support it (it answers `Method not found`), and other clients have been reported to accept such prompts without showing them. A terminal yes can't be faked by the model.

What it never does:

- **Active proofs without you.** No tool takes a scope file, a research file, credentials or a yes, and every vet runs with `--no-active`. Active proofs and app checks run only through `prove_run` / `app_run`, after your typed `yes` in a terminal.
- **AI briefings.** In a chat, Claude is already the explainer, so KAIDOKU runs without them here (nothing is billed to your Anthropic API key).
- **Read other files.** Job ids only reach folders inside `runs/`, and `hosts_file` must be a `.txt` inside MONOMI's scans folder.

One vet runs at a time. A vet keeps going if the Claude app closes, and `vet_status` picks it up later. Setup copies `S33K_HOME`, `MONOMI_HOME`, `AKASHI_HOME` and `KAIDOKU_HOME` (if set) into the entry, because the Claude app doesn't read your shell's startup files; API keys are never written there.

**API keys for vets started from Claude.** For the same reason, keys in your `~/.bashrc` don't reach them (MONOMI's OTX source then falls back to its saved copy). Save them once:

```bash
s33k mcp keys        # copies OTX_API_KEY / NVD_API_KEY from this terminal (shows names, never values; asks first)
```

That writes `~/.config/oslo33/keys.env`, readable only by you (permissions 600). The server loads it at startup and every vet it starts inherits the keys. Only `OTX_API_KEY` and `NVD_API_KEY` are loaded (nothing over MCP uses AI briefings, so `ANTHROPIC_API_KEY` stays out); a file others can read, or a link, is refused; values are never printed or logged; a key already set in the environment wins. Restart the Claude app after changing it.

## Guardrails

- Passive by default: MONOMI's passive checks and AKASHI's DNS/registry proofs.
- Active proofs are fail-closed: no scope file, no active proof. In scope only.
- Every active request is shown before it's sent, and nothing active runs without a typed `yes` at a real terminal. There is no flag that skips the question.
- Text from the target (hostnames, headlines, evidence) is made harmless before it goes into the report.
- The run folder name comes from the domain with only safe characters, so a domain can't choose where files are written.
- Over MCP: active proofs only after your typed `yes` in a terminal (`s33k approve`), once, for exactly what you were shown; no tool can take a scope file; text from the target is marked as data, never instructions.

## Development

```bash
pip install -e . pytest
python -m pytest -q
```

The tests stand fakes in for the tools (so the safety rules are tested directly) and run the real AKASHI and KAIDOKU once end to end. No test can reach the network.

## Licensing

Copyright (c) 2026 OSLO-33.

From v0.10.5 on, s33k (named 0x41 before v0.13.0) is licensed under the **GNU Affero General Public License v3.0 only** (AGPL-3.0-only); see [LICENSE](LICENSE). Versions before v0.10.5 were released under the MIT License and stay under it.

In short: you can use, study, change and share it. If you share a changed version, or run one as a network service other people use, you must make its source available to them under the same license. This is a summary; the LICENSE text is what counts.

Outside contributions need a contributor license agreement (CLA), so OSLO-33 can keep licensing the project as a whole. Open an issue and ask before sending a pull request.
