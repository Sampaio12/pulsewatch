---
name: Bug report
about: A wrong check result, incident, report or crash in PulseWatch
title: "[Bug] "
labels: bug
---

> ⚠️ **Security problem** (e.g. an SSRF-policy bypass)? Do NOT use
> this template — report privately via GitHub Security Advisories
> (see SECURITY.md).

**Area**
- [ ] Checks (HTTP / TCP / TLS)
- [ ] Incident lifecycle / alerts
- [ ] SLA reports / dashboard / export
- [ ] Backup / restore / prune
- [ ] CLI / configuration
- [ ] Other

**What happened**
A clear description, with the exact command you ran
(e.g. `pulsewatch check`) and the output you got.

**What you expected**
What should have happened instead (e.g. incident opens only after
the configured failure threshold).

**Configuration**
The relevant target from your JSON config — **replace real URLs,
hosts and webhook tokens with placeholders**:

```json
{ }
```

**Environment**
- PulseWatch version:
- Python version:
- OS:
- Running as one-shot `check` (cron/CI) or continuous `watch`?
