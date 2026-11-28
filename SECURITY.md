# Security

This project is a development prototype and not ready for production. Use synthetic data only. Do not expose the development port beyond loopback. Use SSH forwarding for remote development.

Never commit credentials, private keys, live configurations, databases, logs or AD join data. Do not paste sensitive debug logs into public issues. Report vulnerabilities privately to the repository maintainer; no dedicated security contact has been configured yet.

Known limitations: HTTP Basic is intended for use through a tunnel, shared secrets are unencrypted at rest, no live configuration activation or production security review exists. See AGENTS.md for design constraints.
