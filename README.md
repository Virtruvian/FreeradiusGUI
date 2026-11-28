# FreeradiusUI — v0.2.0-dev.1

A lightweight FreeRADIUS management UI. **Development prototype only.** Local PAP account drafts are now supported. No persistent active RADIUS daemon, EAP, AD, certificates or policy engine yet.

## Start

Clone this repository on a Linux host with Docker and Compose. From the repository directory:

```sh
(umask 077; test -e .env || printf 'UI_ADMIN_PASSWORD=%s\n' "$(openssl rand -hex 32)" > .env; chmod 600 .env)
sudo docker compose up -d --build ui
sudo docker compose ps
```

Open http://127.0.0.1:8080 via a local browser or SSH tunnel from a workstation:

```sh
ssh -N -L 8080:127.0.0.1:8080 user@docker-host
```

Login as admin with the password in .env. Keep this file private. The development UI binds to loopback only; do not expose HTTP Basic authentication on a LAN or the internet. Docker administrators can see the environment password, and RADIUS shared secrets are stored unencrypted in the database. Do not use production secrets. Stop with sudo docker compose down (without -v).

## Acceptance test
Create a VLAN and a RADIUS client using a documentation address such as 192.0.2.10. Check the masked configuration preview. Then validate with the offline tool:

```sh
sudo docker compose --profile tools build validator
sudo -v
set -o pipefail
sudo timeout 15s docker compose exec -T --interactive=false ui python3 /app/export_config.py </dev/null | sudo docker run --rm -i --network none --security-opt no-new-privileges --entrypoint /usr/bin/timeout freeradiusui-validator 30s /usr/local/bin/validate
echo "Exitcodes: ${PIPESTATUS[*]}"
```

Run from Bash. Expected: `FreeRADIUS candidate syntax: OK` and both pipeline exit codes `0 0`. The explicit non-interactive export and direct Docker validator avoid a confirmed pipeline hang on the ARM64 development host. Timeouts prevent indefinite waits. Do not log or save the unmasked export.

This checks generated clients.conf against the Debian package baseline, not a functional authentication. No RADIUS ports are exposed. VLANs are catalog records only.

## Development
Python API tests: install fastapi, httpx and pytest in a virtual environment and run python -m pytest -q. Read AGENTS.md first. See ROADMAP.md and SECURITY.md.

The UI Docker build, browser rendering, local admin login and offline configuration validation have been reported successful on ARM64. AMD64, live RADIUS authentication and the complete regression suite on the deployed image still need verification. Do not use in production.

## Local PAP acceptance test

The isolated synthetic PAP baseline accepted correct credentials and rejected incorrect credentials on ARM64. This next test uses the real local-user draft export, still without any network publication or persistent daemon. Create an enabled user named `testuser` with the **synthetic test-only** password `TemporaryLabPassword2026` in the UI. Do not use any real credentials.

```bash
sudo -v
set -o pipefail
sudo timeout 15s docker compose exec -T --interactive=false ui python3 /app/export_users.py </dev/null | sudo docker run --rm -i --network none --security-opt no-new-privileges --entrypoint /usr/bin/timeout freeradiusui-validator 35s /bin/sh /usr/local/bin/test-local-pap
echo "Exitcodes: ${PIPESTATUS[*]}"
```

Rebuild both UI and validator images after updating the repository. Expected: known password accepted, wrong password and unknown user rejected, both exit codes 0. No hashes or passwords should appear in output. The test only checks PAP; salted SHA-512 crypt hashes do not support MSCHAPv2 and are not a production password storage decision. No live config changes.

## Troubleshooting image permissions

The UI runs as UID 10001, not root. The Dockerfile normalizes source directory/file permissions and checks imports, static asset readability and synthetic password hashing during the build as that user. Scope `umask 077` to secret creation in a subshell, not the entire interactive shell. If updating from an earlier failing build, pull the fixed revision and rebuild only `ui`; keep the data volume and `.env` intact. Check `docker compose ps -a`, UI logs and HTTP 401 on loopback.
