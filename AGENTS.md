# AGENTS.md — FreeradiusUI

## Scope and design
- Product name: FreeradiusUI; public repository: Virtruvian/FreeradiusGUI.
- Small, maintainable management UI for FreeRADIUS 3.2.x on Linux containers, supporting arm64 and amd64.
- Debian 13 slim, Docker Compose, Python/FastAPI, SQLite, lightweight HTML/CSS/JavaScript (HTMX where useful), Jinja2 for structured configuration.
- Modern dark interface with accessible contrast. Wi-Fi and wired 802.1X; local RADIUS accounts; optional AD (standalone operation must work without it).
- Local admin login and future opt-in AD admin login, distinct from RADIUS identities.
- Planned: RADIUS clients, VLAN catalog, certificates/chains, EAP-TLS and PEAP-MSCHAPv2, NPS-like ordered allow/deny policies, advanced configuration editor, audit and logs.
- Exclude clustering, multi-tenancy and full NAC from initial scope.

## Development rules
- Read this file before changing the project. Keep changes small, documented and tested; report untested assumptions.
- Git is the source of truth for source code, not live settings. Use synthetic examples only.
- Keep existing unrelated services untouched. Do not use global Docker prune, host networking, privileged containers or host Docker socket from the UI.
- Target a low-resource development host; measure memory, CPU and disk use. Build/test both architectures before claiming support.
- No default production credentials. Never commit secrets, real certificates/private keys, AD join data, database files, configuration exports or logs. Review staged files before push.
- Bind development HTTP to loopback; use an SSH tunnel. Require HTTPS and strong authentication before network exposure. Protect write endpoints from CSRF; sanitize user input and logs.
- Separate UI and RADIUS runtime, with minimal permissions and a restricted activation interface. No arbitrary shell execution or unrestricted FreeRADIUS directives from the UI. Advanced editor uses reviewed/allowlisted custom blocks with explicit ownership.
- Never edit active configuration directly. Render candidates, validate with the matching FreeRADIUS runtime, display redacted diffs, version and back up, explicitly activate, check health and authentication where possible, and roll back on failure. Syntax checks alone do not prove authentication.
- Default deny on unmatched authorization policies. First matching rule wins after successful authentication. Do not silently downgrade authentication; require Message-Authenticator where supported and document interoperability.
- For EAP-TLS, verify chain, identity binding and authorization. For PEAP/MSCHAPv2, use supported Samba/Winbind integration when AD enabled; persist machine-account state securely. Do not store AD join passwords.
- Add unit and integration tests for new behavior. Do not claim production readiness without security review and functional authentication tests. Maintain README, ROADMAP and SECURITY as the project evolves.
