# Security Policy

## Responsible use

PulseWatch is a defensive availability-monitoring tool. Only monitor
systems you own or have explicit authorisation to monitor, and keep
check intervals reasonable so monitoring never becomes load on a
third-party service.

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x (latest release: v1.0.3) | ✅ Yes |
| < 1.0 | ❌ No |

The in-development line (currently `1.1.0.dev0`) receives fixes as
they land on `main`, but released security fixes are published on the
1.0.x line first. Please reproduce any problem on the latest release
before reporting.

## Reporting a vulnerability

If you find a security issue in PulseWatch itself — for example a way
to bypass the outbound connection policy (SSRF protections) or to
make a check or webhook reach a private address without the explicit
`allow_private` opt-in — **do not open a public issue with the
details**. Report privately through this repository's **GitHub
Security Advisories** (*Security → Advisories → Report a
vulnerability*).

Please include: the PulseWatch version, the relevant target/webhook
configuration (with real URLs and tokens replaced by placeholders),
and the behaviour you observed versus what the policy should have
enforced.

This is a small, volunteer-maintained project: the goal is to
**acknowledge a private report within 7 days** and to release a fix
before public disclosure. That timeline is an aspiration, not a
guaranteed SLA.

## Notes

- PulseWatch stores no credentials. Custom headers configured per
  target live in your local JSON config — protect that file like any
  other config.
- Webhook URLs may embed secrets (tokens in the path); keep your
  config file out of public repositories.
- Monitoring targets are treated as semi-untrusted: a target can
  redirect and a public hostname can resolve to a private address.
  The SSRF protections described in the README are part of the
  security model — reports that demonstrate a bypass are exactly
  what the private advisory route above is for.
