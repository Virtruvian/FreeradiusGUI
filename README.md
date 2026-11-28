# FreeradiusUI — v0.1.0

A lightweight FreeRADIUS management UI. **Development prototype only.** No active RADIUS daemon, EAP, AD, certificates or policy engine yet.

## Start

Clone this repository on a Linux host with Docker and Compose. From the repository directory:

```sh
umask 077
test -e .env || printf 'UI_ADMIN_PASSWORD=%s\n' "$(openssl rand -hex 32)" > .env
chmod 600 .env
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
set -o pipefail
sudo docker compose exec -T ui python3 /app/export_config.py | sudo docker compose --profile tools run --rm -T validator
```

This checks generated clients.conf against the Debian package baseline, not a functional authentication. No RADIUS ports are exposed. VLANs are catalog records only.

## Development
Python API tests: install fastapi, httpx and pytest in a virtual environment and run python -m pytest -q. Read AGENTS.md first. See ROADMAP.md and SECURITY.md.

Docker build, browser rendering and FreeRADIUS validation still need target-host verification. Do not use in production.
