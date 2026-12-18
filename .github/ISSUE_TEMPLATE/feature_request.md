---
name: Feature request
about: A new check type, report, alert channel or improvement
title: "[Feature] "
labels: enhancement
---

**The monitoring problem**
What do you need to watch, report or be alerted about that
PulseWatch cannot do today? Describe the setup (homelab, small team,
client status report…).

**Proposed change**
What should PulseWatch do? Include example CLI usage or config if
you have one in mind.

**How it fits the constraints**
PulseWatch is standard-library only, fully self-hosted, and treats
monitored servers as semi-untrusted (see the outbound connection
policy in the README). Explain how the proposal works within those
constraints — in particular, if it makes outbound connections, how
the SSRF policy applies.

**Alternatives considered**
Other tools or workarounds, and why they are not enough.
