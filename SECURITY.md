# Security policy

## Responsible use

PulseWatch is a defensive availability-monitoring tool. Only monitor systems you own or have explicit authorisation to monitor, and keep check intervals reasonable so monitoring never becomes load on a third-party service.

## Reporting a vulnerability

If you find a security issue in PulseWatch itself, please open a GitHub issue with the label `security` (without exploit details for third-party systems) or contact the maintainer through the GitHub profile.

## Notes

- PulseWatch stores no credentials. Custom headers configured per target live in your local JSON config — protect that file like any other config.
- Webhook URLs may embed secrets (tokens in the path); keep your config file out of public repositories.
