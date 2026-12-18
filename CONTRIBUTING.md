# Contributing to PulseWatch

Contributions are welcome! PulseWatch is an uptime & latency monitor
in **pure Python, standard library only** — please keep it that way.

## Prerequisites

- **Python 3.11 or newer.**
- The test suite needs **pytest** (the only dev dependency). Install
  the project plus dev tools with either:

  ```bash
  pip install -e .
  pip install -r requirements-dev.txt
  # or: pip install -e ".[dev]"
  ```

  Nothing else is required — PulseWatch has **zero runtime
  dependencies**, and no installation is needed at all to hack on it:
  everything also runs as `python -m pulsewatch ...` from the repo
  root.

## Running the tests

```bash
python -m pytest
```

The suite runs **fully offline** (checks are exercised against local
fixtures and loopback, never the public internet) and all tests must
pass before a PR is reviewed. If you touch the CLI, also run the demo
to see the end-to-end flow:

```bash
python examples/demo.py
```

## Ground rules

1. **Zero runtime dependencies.** Standard library only
   (`urllib`, `socket`, `ssl`, `sqlite3`…). A PR that adds a runtime
   dependency will be asked to remove it.
2. **Respect the outbound connection policy.** PulseWatch treats
   monitored servers as semi-untrusted: the SSRF protections
   (private-address blocking, `allow_private` opt-in per target) are
   security features, not friction. Do not weaken them; see the
   *Outbound connection policy* section of the README.
3. **Incidents must not flap.** Alerting behaviour changes need tests
   covering the failure-threshold and cooldown logic — an alert that
   spams on every check is a regression.
4. **Data safety.** Backup/restore and pruning touch the user's only
   copy of their monitoring history. Changes there need tests proving
   a corrupt input never destroys live data.

## Workflow (D4)

This repository follows the maintainer's **D4 workflow** — nothing is
pushed straight to `main`:

1. **Branch** — fork the repository and create a branch named after
   the change (e.g. `feat/tcp-check-timeout`, `fix/sla-p95-rounding`).
2. **Change** — small, focused commits in the existing module layout.
3. **Test** — add tests for new behaviour and run the full suite
   (`python -m pytest`) plus the demo if the CLI changed. Paste the
   test output in the PR.
4. **Pull request** — open the PR against `main`, fill in the PR
   template (change, motivation, tests run, evidence), and wait for
   the maintainer's review. PRs are merged only after explicit
   approval.

## Code style

- Python 3.11+, type hints on public functions, dataclasses for data.
- Small modules with a single responsibility, matching the existing
  layout (`pulsewatch/` package).
- English in code and documentation; a Portuguese README
  (`README-pt.md`) is maintained alongside.

## Reporting a security issue in PulseWatch itself

Do not open a public issue with exploit details. Follow
[SECURITY.md](SECURITY.md) and report privately through GitHub
Security Advisories.
