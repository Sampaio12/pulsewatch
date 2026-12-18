## What changed

<!-- One or two sentences. Link the issue if there is one. -->

## Type of change

- [ ] Bug fix
- [ ] New feature
- [ ] Alerting / incident behaviour
- [ ] Backup, restore or data handling
- [ ] Documentation
- [ ] Refactor / tests

## Tests run

```bash
python -m pytest
```

<!-- Paste the result. The suite runs fully offline. If you touched
     the CLI, also paste the relevant `python examples/demo.py`
     output. -->

## Checklist

- [ ] I created a branch from `main` (D4 workflow — no direct pushes to `main`)
- [ ] Full test suite passes, fully offline
- [ ] New behaviour has tests
- [ ] **Zero runtime dependencies** — standard library only
- [ ] Outbound connection policy (SSRF protections) not weakened; `allow_private` remains an explicit per-target opt-in
- [ ] Alerting changes are covered by failure-threshold / cooldown tests (no alert flapping)
- [ ] Backup/restore or pruning changes prove corrupt input cannot destroy live data
- [ ] Type hints on public functions; small single-responsibility modules
