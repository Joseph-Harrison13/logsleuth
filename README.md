# logsleuth

[![CI](https://github.com/Joseph-Harrison13/logsleuth/actions/workflows/ci.yml/badge.svg)](https://github.com/Joseph-Harrison13/logsleuth/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Detect attacks in web server logs using declarative rules.** Point it at a log file and it
reports brute force, credential stuffing, directory scanning, path traversal, secret-file
probing and privilege-escalation attempts — grouped by source, windowed over time, with the
raw log lines as evidence and a MITRE ATT&CK reference where one applies.

```console
$ logsleuth access.log
```

A single dependency (PyYAML), pure standard library otherwise, 34 tests.

---

## The part worth reading

I didn't write these rules from a blog post. I attacked one of my own applications — a
multi-tenant file-storage service — and wrote the detections that catch it. The example log in
this repository is a **real recording** of that traffic, captured from the application's own
logs, and the test suite replays it to prove every rule still fires.

```console
$ logsleuth tests/fixtures/nexus_attack.pino.log
6 finding(s)   3 high  2 medium  1 low
77 events scanned, 0 lines skipped.

 HIGH  Probing for exposed secrets and admin panels  [recon-sensitive-files]
    source_ip ::1 — 3 events (threshold 3) in under a second
    MITRE ATT&CK: T1595
    Requests for files that should never be web-reachable — .env, .git, backups,
    database dumps — or for admin panels belonging to software this application
    does not run.
    evidence:
      {"time":...,"req":{"method":"GET","url":"/.env",...
      {"time":...,"req":{"method":"GET","url":"/.git/config",...
      {"time":...,"req":{"method":"GET","url":"/.aws/credentials",...

 HIGH  Path traversal attempt  [recon-traversal-attempt]
    source_ip ::1 — 2 events (threshold 2) in under a second
    MITRE ATT&CK: T1083
    ...
```

You can reproduce the recording yourself against any local app you own:

```console
$ python tools/simulate_attack.py http://localhost:3001
```

---

## Install

```console
$ pip install -e .          # from a clone
$ logsleuth --help
```

Requires Python 3.10+. The only runtime dependency is PyYAML.

## Use

```console
$ logsleuth access.log                      # scan a file (format auto-detected)
$ tail -f access.log | logsleuth            # or a live stream
$ logsleuth access.log --json               # machine-readable, for a pipeline
$ logsleuth access.log --min-severity high  # only the findings that matter now
$ logsleuth access.log --fail-on high       # exit 1 if anything high+ — for cron/CI
$ logsleuth --list-rules                    # what's loaded
```

Two log formats are recognised automatically: **pino** JSON (what a Node service using
pino-http emits) and the **Combined Log Format** that nginx and Apache write by default.

## How it works

Every rule asks one question — *did this identity do this thing too many times, too quickly?* —
so a single sliding-window engine serves all of them. A rule declares a `match` filter, a field
to `group_by` (usually the source IP), a `threshold`, and a time `window`:

```yaml
- id: auth-brute-force
  name: Brute force against login
  severity: medium
  mitre: T1110.001
  window: 5m
  group_by: source_ip
  threshold: 10
  match:
    path: {regex: '^/api/auth/(login|verify)'}
    method: POST
    status: [400, 401, 403, 429]
```

Two ideas do most of the work:

**`distinct` counts breadth, not volume.** Credential stuffing is *wide* — one source against
many accounts — where brute force is *deep*. A rule that counts distinct paths catches a
slow, rate-limited stuffing run that a raw request count would miss.

**`then` fires only when an attack succeeds.** Twenty failed logins tell you somebody *tried*.
Twenty failed logins *followed by a success* tell you somebody *got in* — a different alert, at
a different severity. The highest-severity rule in the set is exactly this pattern, and it's the
one you actually want paging someone.

```yaml
- id: auth-brute-force-success
  name: Successful login after sustained failures
  severity: critical
  window: 10m
  then_window: 5m
  threshold: 5
  match: { path: {regex: '^/api/auth/login'}, status: [401] }
  then:  { path: {regex: '^/api/auth/login'}, status: 200 }
```

## Rules are validated at load time

A detection rule that silently matches nothing is worse than no rule — it reads like coverage
while catching none of the thing it names. So a rule that references an unknown field, uses an
unknown key, or has a malformed window is a **hard error at load**, not a rule that quietly
never fires:

```console
$ logsleuth access.log -r my-rules.yaml
logsleuth: rule error: my-rules.yaml: match references unknown field 'stattus'.
Known fields: bytes_sent, host, level, method, path, ...
```

The 13 bundled rules live in [`rules/`](rules/), grouped into
[auth](rules/auth.yaml), [recon](rules/recon.yaml) and
[authenticated abuse](rules/abuse.yaml). Point `-r` at your own file or directory to add more.

## What the logs can and can't tell you

Honesty about coverage matters more in a detection tool than in most software, so: request
bodies aren't in these logs. Credential stuffing against a **single** login endpoint (same URL,
different email in the body) is therefore indistinguishable from brute force from the logs
alone — `logsleuth` will call it brute force, because that's all the evidence supports. The
credential-stuffing rule catches the case where the *target* varies by URL (account enumeration
across `/api/users/...`). Detecting body-varying stuffing would need the application to log a
username field, which is a change to the application, not to this tool.

## Development

```console
$ pip install -e ".[dev]"
$ pytest -q          # 34 tests
$ ruff check .
```

The headline test loads the real attack capture and asserts the expected rules fire on it, so a
change that breaks a detection breaks the build.

## Licence

MIT — see [LICENSE](LICENSE).
