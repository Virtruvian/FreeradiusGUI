# FreeradiusUI — v0.4.0-dev.4

A lightweight FreeRADIUS management UI. **Development prototype only.** Local PAP account drafts are now supported. An optional isolated RADIUS daemon is available for runtime smoke testing. No UI draft activation, managed EAP, AD, certificates or policy engine yet.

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

The UI Docker build, browser rendering, local admin login, offline configuration validation and isolated PAP tests (including the database export) have been reported successful on ARM64. The persistent isolated runtime and rejection probe were also reported healthy on ARM64. AMD64, the new dashboard health display and the complete regression suite on the deployed image still need verification. Do not use in production.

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

## Isolated persistent runtime (milestone 2, step 2)

The optional `radius` service runs the same built image as the validator. It uses no external network, no published ports, and no UI database or configuration volume. It starts with an empty users file and a randomly generated, loopback-only health client. Each start validates the baseline before starting FreeRADIUS. The healthcheck expects a real Access-Reject from the isolated server. This verifies responsiveness and rejection of an unknown account, not successful EAP or production authentication.

```sh
sudo docker compose --profile tools build validator
sudo docker compose --profile runtime up -d --no-deps radius
sudo docker compose --profile runtime ps -a
sudo docker compose --profile runtime logs --tail=30 radius
sudo docker compose --profile runtime exec -T --interactive=false radius /usr/local/bin/radius-health </dev/null
```

The runtime should be running and become healthy after its first successful probe. Stop only the runtime with `sudo docker compose --profile runtime stop radius`. If rebuilding the validator for a version upgrade, recreate the runtime explicitly only after checking compatibility. The UI remains in draft mode. No activation or rollback API is provided in this step.

## Live dashboard health (milestone 2, step 3)

Update both images sequentially and recreate the two project services:

```sh
sudo docker compose build ui
sudo docker compose --profile tools build validator
sudo docker compose --profile runtime up -d --no-deps ui radius
sudo docker compose --profile runtime ps -a
sudo docker compose --profile runtime exec -T --interactive=false radius /usr/local/bin/radius-health </dev/null
```

Open the dashboard. The RADIUS-service card should display Online (test) after a successful probe. The runtime writes only status and Unix timestamp atomically to a separate named volume, mounted read-only by the UI. The UI polls every 15 seconds; the runtime probes every 30 seconds. Missing or malformed data is not reported healthy. A heartbeat older than 90 seconds is reported as stale, so a stopped service may appear online briefly. To test, stop only radius, observe the stale state, start radius again and verify recovery. The UI's draft DB and secrets are not shared with the runtime. No ports are exposed by the runtime.

## Configuration candidates (milestone 2, step 4)

On Configuratie, select Kandidaat genereren. The UI stores an immutable snapshot of the generated clients.conf and authorize files, the underlying enabled account/client records and a redacted diff against the previous saved candidate. Repeated generation without changes returns the same version. Secret-only rotations are flagged without displaying the values. The last 50 candidates are listed; all stored versions remain in the database. VLAN catalog entries do not yet affect RADIUS files. Candidates are explicitly unvalidated and inactive; the runtime is not modified. No activation or rollback API is available yet. Snapshots contain sensitive credential material and are stored in the existing private SQLite volume; production encryption and retention are pending.

Update only the UI image; the isolated radius service remains running. Verify generation, repeated generation, a draft change, another candidate, and read-only review of the earlier candidate. Never use real credentials in this prototype.

## Validate a saved candidate (milestone 2, step 5)

Build the UI and validator images, then start the isolated validation service (no ports, no Docker socket, no runtime mount):

```sh
sudo docker compose build ui
sudo docker compose --profile tools build validator
sudo docker compose --profile tools up -d --no-deps ui validation
sudo docker compose --profile tools ps -a
```

Open Configuratie, select a saved version with Bekijken, and click Configuratie valideren. The worker accepts only the generated clients/PAP grammar over a dedicated Unix socket owned by UI UID 10001, checks the exact saved files with freeradius -XC in its own container, and returns a fixed status and package version. Errors suppress raw output to avoid credential leakage. The result is stored separately from the immutable candidate. No runtime is restarted or changed. A previous successful syntax result is historical and does not guarantee validity on another package version or with future runtime-only settings; activation must revalidate against its own runtime. No activation/rollback or functional EAP tests yet. The validator image and runtime image may differ until the runtime is explicitly recreated; engine version is displayed. The validation service holds the most recently tested files in its private container filesystem; use only synthetic data. Stop it with sudo docker compose --profile tools stop validation.

## Isolated candidate activation (milestone 2, step 6)

Build both images, then recreate UI, validation and radius services (radius briefly stops). The runtime remains network_mode none, with no published ports. The root-owned runtime state volume is not mounted in the UI. A separate restricted Unix socket accepts status and generated candidate activation requests only.

Open Configuratie, select a syntax-valid candidate, click Vergelijk met actief, inspect the redacted difference, then explicitly activate. The runtime verifies the allowed syntax, protects its loopback health client, stops the daemon, installs and checks the candidate against the actual installed runtime, starts it, and requires a successful rejection health probe. The previous committed state is kept until the candidate starts successfully; on failure the runtime attempts to restore it. A container restart loads the last committed candidate. Select an earlier valid version and activate it to roll back manually. No UI rollback to the empty baseline yet. No functional positive authentication is checked automatically at activation, so test a known synthetic PAP user separately. No production use.

After updating, run:
```sh
sudo docker compose build ui
sudo docker compose --profile tools build validator
sudo docker compose --profile tools --profile runtime up -d --no-deps ui validation radius
sudo docker compose --profile tools --profile runtime ps -a
sudo docker compose --profile runtime logs --tail=30 radius
```

Test v1, v2, then v1 again; check active version after restarting radius. All activation requests require previously recorded valid syntax and the expected currently active version. A timeout does not imply failure; refresh active status before retry. Use only synthetic secrets. Rollback failure and crash recovery still require target-host integration testing.

## Public certificate inventory (milestone 3, step 1)

Open Certificaten and import a public PEM chain or single DER certificate (max 256 KiB and 16 certificates). PEM chains should be leaf-to-root. The UI displays subject, issuer, validity dates, CA indication, SHA-256 fingerprint, serial and adjacent signature checks. These are inspection checks only, not a PKIX trust decision or revocation check. Rename or delete a bundle; to replace certificate bytes import a new bundle. No private keys, PKCS#12, trust assignment, EAP configuration or runtime activation in this step. Existing RADIUS versions are unchanged. Rebuild only the UI image. Test with synthetic certificates; Python test dependencies also require cryptography >= 42.

## Server identities (milestone 3, step 2)

Import PFX/P12 or a certificate (PEM chain or DER) and one PEM private key from Certificaten > Serveridentiteiten. Each file is limited to 256 KiB. RSA 2048–8192 and NIST P-256/P-384/P-521 are supported. CA private keys, mismatched keys, unrelated or ambiguous chains, and incompatible explicit EKUs are rejected. Partial chains are allowed; this is not trust validation. Private key material is encrypted with Fernet in SQLite; the encryption key is generated in the separate identity-keys Docker volume, mode 0600. Both volumes must be backed up securely; a lost encryption key cannot be recreated for existing identities. This protects a database-only copy, not a compromised UI or Docker host. Import passwords are not stored. No key download, CSR, certificate trust assignment or EAP activation yet. Rebuild only UI; keep existing volumes.

## Certificate requests (milestone 3, step 3)

Under Certificaten > Certificaataanvragen (CSR), create an RSA or EC server request with a DNS common name and optional extra DNS SANs. Download the public CSR and have a CA sign it; upload a leaf certificate or leaf-first PEM chain to the pending request. Completion requires all requested DNS SANs, explicit serverAuth EKU, matching key and acceptable server certificate/chain. Additional DNS names may be present. The pending request is removed only after the new server identity has been stored in the same transaction. The encrypted pending key uses the existing identity-keys volume. No private-key download, CA signing, trust assignment, PKIX path validation or EAP activation. Rebuild only UI. Use synthetic data.

## EAP-TLS draft profiles (milestone 4, step 1)

Under EAP-profielen create, edit or delete a draft profile. Select a current server identity with explicit serverAuth EKU and one to eight individually imported, currently valid self-signed root CA certificates. The backend checks the stored private key matches the server certificate. CA fingerprints cannot repeat. Referenced certificates cannot be deleted until profiles are changed or removed. TLS minimum 1.2 and required client certificates are fixed design settings, not yet applied to FreeRADIUS. No implicit trust, no complete PKIX or revocation checking, no client identity binding or authorization yet. Profiles are deliberately excluded from generated runtime candidates until the EAP runtime pipeline exists. Existing PAP runtime is untouched. Rebuild only UI; use synthetic data.

## EAP-TLS isolated syntax check (milestone 4, step 2)

Click EAP valideren on a saved profile. The UI sends only the selected typed certificate/key material through the existing validation Unix socket. The worker validates and normalizes it, builds a fixed TLS-only configuration in a temporary copy of the packaged config in a dedicated tmpfs and runs freeradius -XC. TLS 1.2 only for this initial compatibility test; resumption disabled, explicit client roots and a deny-all certificate authorization virtual server. No daemon is started. The result is a transient syntax check, not an EAP handshake or trust decision, and does not change saved candidates or active runtime. No raw diagnostics, keys or configuration are returned. The temporary directory is cleaned on normal completion; restart the validator to clear the tmpfs after abnormal termination. Use synthetic data only. Rebuild UI and validator, recreate only ui and validation. The radius service stays on its existing image until an explicit upgrade.

## Isolated functional EAP-TLS lab (milestone 4, step 3)

The target-host syntax check was reported successful. For the functional lab use ONLY the synthetic test CA and server profile. The test CA's private key stays on the host. The fixture script creates two CA-signed client identities and one untrusted self-signed leaf, all short lived. This is a separate disposable network-none container, not the validation service or active RADIUS runtime. It reuses the saved profile's server identity and client trust roots and the syntax lab's configuration builder, replacing deny-all only in the lab with a fixed identity/CN allowlist. The supplicant independently checks the server's test CA and exact DNS name. No production authorization model is implied. Debug output is confined to the dedicated tmpfs and not returned; a timeout or nonzero exit alone never passes a negative test.

On the test host, from the repository:

```bash
sudo docker compose --profile tools build validator
LAB=$(bash scripts/create-eap-lab-clients.sh "$HOME/radius-cert-test") && test -d "$LAB"
sudo -v
set -o pipefail
sudo timeout 15s docker compose exec -T --interactive=false ui python3 -c '
import json
from main import db
from eap_profiles import validation_material
with db() as c:
    row=c.execute("SELECT id FROM eap_profiles WHERE name=?",("WiFi EAP-TLS",)).fetchone()
    if row is None: raise SystemExit("Test profile missing")
    print(json.dumps(validation_material(c,row["id"])))
' </dev/null | sudo docker run --rm -i --network none --security-opt no-new-privileges --tmpfs /run/freeradiusui-eap-check:rw,noexec,nosuid,nodev,size=32m,mode=0755 --mount "type=bind,source=$LAB,target=/lab-fixtures,readonly" --entrypoint /usr/bin/timeout freeradiusui-validator:latest 120s python3 /usr/local/bin/eap-lab.py blabla.intra
echo "Exitcodes: ${PIPESTATUS[*]}"
```

Adjust the profile and server DNS name only to the actual synthetic test profile. Never print or tee the material pipeline. Expected: five PASS results and exit codes 0 0. Remove the generated fixture directory securely after testing (it contains test client private keys). No service recreation is required. Existing validator/runtime containers remain on their prior images. This does not cover revoked certificates, intermediate CA path restrictions, production policy, real switches/APs, or EAP activation. Test scripts still require target-host verification.

On a failed functional EAP probe, the lab emits fixed diagnostic indicators for TLS verification, certificate attributes, identity/CN policy evaluation and supplicant errors. These are pattern-based indicators, not definitive evidence of absence. Raw logs remain suppressed. No authentication behavior is changed by these diagnostics.

The functional EAP lab's certificate authorization virtual server explicitly sets control:Auth-Type to Accept only for the fixed matching identity/CN, and Reject otherwise. FreeRADIUS 3.2.7 requires the virtual server to return an actual Access-Accept, not merely an `ok` module return code. This correction affects only the disposable lab; syntax-only validation remains deny-all. See upstream `raddb/sites-available/check-eap-tls` and `rlm_eap_tls.c` at release_3_2_7. Functional confirmation pending.

## Ordered network policy drafts

The five isolated EAP-TLS functional tests were reported passing on ARM64. Networkbeleid now supports ordered per-profile EAP-TLS rules, exact username/CN matching, allow/deny, enable/disable, and optional VLAN selection for allow rules. Lowest priority number wins; unmatched means deny. The simulator tests rule matching only, not certificates or authentication. Rules, VLANs and EAP profiles are not yet part of active configuration snapshots. No new trust or runtime changes. Referenced VLAN IDs and profiles cannot be deleted while rules exist. Rebuild only UI. Production policy must additionally address certificate identity issuance, revocation and runtime validation.

## Functional network policy / VLAN lab

The GUI policy simulator was reported working on ARM64. The disposable lab now accepts typed rules from the actual saved profile, validates all fields and renders an ordered if/elsif/default-deny EAP certificate authorization server. Allow rules may set Tunnel-Type (13), Tunnel-Medium-Type (6) and Tunnel-Private-Group-Id. No names or arbitrary directives are interpolated. The final outer RADIUS reply debug block is checked for the expected three attributes and tag, in addition to the prior eapol_test result. This checks FreeRADIUS output, not a physical switch's VLAN enforcement.

Use only the synthetic profile and previously generated fixture directory. Ensure the saved rules allow freeradiusui-lab-client with VLAN 100 and deny the other fixture identities (or leave them unmatched). Run from the project directory:
```bash
sudo docker compose --profile tools build validator
# Reuse LAB if it exists and is still valid, or generate a new set:
LAB=$(bash scripts/create-eap-lab-clients.sh "$HOME/radius-cert-test") && test -d "$LAB"
bash scripts/test-eap-network-policy.sh "$LAB" "WiFi EAP-TLS" blabla.intra 100
```
Then add an enabled priority-10 deny rule for the same identity in the GUI and repeat with the final argument `deny`; all five requests must be rejected without VLAN attributes. Disable or remove that deny rule and repeat with 100. The expected decision is specified independently, never derived from the simulator. The renderer includes a build-time self-test for rule ordering, disabled rules, input rejection and final-reply parsing. Target-host functional tests are pending. No UI or runtime rebuild/recreation needed; no production activation. Remove synthetic fixture directories when done.

On ARM64 the first configured policy handshake returned Access-Accept but the final VLAN check failed. The reply parser now handles internal pair operators retained by FreeRADIUS 3.2.7 vp_prints (=, :=, +=), restricts inspection to the final packet attribute block, and emits only sanitized VLAN-specific diagnostics on failure. No authorization or VLAN rendering has changed. See upstream src/main/pair.c and src/lib/print.c. Retest required; this remains a debug-output check, not independent wire capture.

## Versioned EAP-TLS candidates (step 1)

The functional GUI policy tests, including VLAN 100, higher-priority deny and restoration after disabling deny, were reported passing on ARM64. Configuratie now offers an explicit PAP-only or PAP + one EAP-TLS profile choice. Schema 1 PAP candidates remain compatible with existing validation/activation. Schema 2 candidates freeze clients, enabled local users, selected certificate chain, private key, explicit trust roots and ordered policy rules (including disabled rules and VLAN IDs). The complete schema 2 snapshot is Fernet-encrypted in SQLite using the existing identity key volume; only counts, redacted PAP previews, public certificate fingerprints, policy metadata and redacted diff remain visible. Deduplication compares decrypted snapshots with the previous candidate; it does not compare randomized ciphertext. Old snapshots are independent of later profile/certificate edits or deletions. Missing vault keys fail closed; never replace the identity-keys volume. Existing schema 1 PAP records are not migrated to encryption. Schema 2 validation, runtime activation and rollback are deliberately blocked until the matching combined validator/runtime is implemented. Current runtime remains untouched. Rebuild only UI. Use synthetic data.

## Combined EAP candidate syntax validation (step 2)

Schema 2 candidates can now be validated from Configuratie. The UI decrypts only the saved immutable snapshot and sends a bounded typed request over the existing local socket. The isolated validator rechecks PAP/client grammar, certificate material and rule grammar, renders them together in its dedicated tmpfs and runs freeradius -XC. The reply must acknowledge the combined protocol so an old validator cannot accidentally mark a candidate valid. Browser validation has a 40-second request deadline; the worker's FreeRADIUS subprocess deadline remains 20 seconds. Rebuild UI and validator, recreate only ui and validation. Existing PAP activation remains available. EAP activation remains blocked, even with valid syntax. Functional validation of the combined runtime and actual activation/rollback remain pending.

## Isolated runtime EAP activation (step 3)

Combined candidate validation was reported working on ARM64. The runtime now accepts the same bounded combined typed request as the validator, checks certificate material, reserved health identities and client grammar, renders into a dedicated runtime tmpfs, validates with its own FreeRADIUS, and starts the daemon using that directory. The old PAP path is preserved. It commits state only after the existing negative health probe passes; on failure it restores the prior record. Combined active state is encrypted with a separate root-only runtime key volume (radius-runtime-key); retain this volume together with radius-state. UI candidates still use identity-keys separately. Old PAP runtime state remains plaintext root-only. The runtime reports EAP capability; UI requires it before EAP activation and verifies the active digest. Rebuild UI and validator, recreate validation and radius explicitly. This causes a brief interruption of the isolated RADIUS service only. Revalidate the chosen EAP version, compare to active, then explicitly activate. Test a previously validated PAP version as rollback and reactivate EAP; check restart persistence. The health probe is an unknown PAP rejection only, not a positive EAP handshake. Functional active-runtime authentication, forced-failure recovery and production hardening remain pending. No ports are exposed.

## Active runtime EAP wire test

GUI activation was reported successful on ARM64. To verify actual authentication against the running isolated daemon, run from the project directory (synthetic profile only):

```bash
bash scripts/test-active-eap.sh "$LAB" blabla.intra 100
```
The host-admin-only test streams exactly seven synthetic fixture files into runtime tmpfs, uses the existing loopback health client, and forwards EAP traffic over a temporary loopback UDP relay. It verifies response authenticators and final RADIUS VLAN attributes from received packets, plus eapol_test success/failure; the active version/digest must match before and after. No daemon restart, new ports, key export, UI changes or image rebuild. For a saved deny-policy candidate, activate it explicitly and use the argument deny; then restore the validated allow candidate and test 100. Restart persistence can be tested separately using docker compose --profile runtime restart radius, waiting until healthy and repeating the test. No raw logs or secrets emitted. Target-host wire tests pending. Physical NAS VLAN enforcement, forced-failure recovery and production trust/revocation remain pending.

## PEAP-MSCHAPv2 functional baseline (v0.5.0 development, step 1)

The ARM64 active EAP-TLS wire test, restart persistence and manual rollback from v3 to PAP v2 and reactivation of v3 were reported successful. Forced-failure recovery, positive PAP verification during rollback and production trust/revocation remain open. The next step is a separate PEAP-only lab using the already selected synthetic server certificate, explicit supplicant CA and DNS verification, TLS 1.2, a fixed inner EAP-MSCHAPv2 server and a random temporary synthetic password. No AD, no stored local-account changes and no production password material. Existing SHA512-crypt PAP hashes cannot be used directly for MSCHAPv2. From the project directory:

```bash
sudo docker compose --profile tools build validator
bash scripts/test-peap-lab.sh "$LAB" "WiFi EAP-TLS" blabla.intra
```
Expect correct credentials accepted, wrong password and unknown identity rejected, and a final positive control. All four must receive actual final outer replies. The test only mounts the public supplicant root; the server identity is piped directly into a network-none disposable container and generated files/logs stay in tmpfs. No running containers recreated or AD packages installed. Target-host verification pending. Next: opt-in Samba/Winbind domain member, discovery and connectivity checks, join with transient credentials, persisted protected machine account and AD-group authorization. PEAP is legacy and requires strict server certificate validation; prefer EAP-TLS where available.

First ARM64 PEAP syntax check passed, but the positive synthetic credential probe received Access-Reject before a recognized MSCHAP success/failure indicator. Added fixed-label inner identity, account lookup, EAP selection, authentication stage and module-return timeline diagnostics. No policy or authentication behavior changed; no raw debug output is exported.

PEAP diagnostics confirmed the expected inner identity, synthetic account match and MSCHAPv2 selection, but not password verification. OpenSSL 3 legacy MD4/DES availability is a plausible cause, not yet proven. The disposable lab now supplies its own OpenSSL configuration with default and legacy providers to the test supplicant and lab daemon only; fixed primitive preflight and additional redacted error indicators are included. No TLS version or certificate verification changes and no global OpenSSL configuration edits. Retest required.

PEAP legacy primitive preflight passed on ARM64 but did not change the authentication failure. Upstream FreeRADIUS 3.2.7 rlm_eap_mschapv2 looks up Auth-Type MSCHAP before MS-CHAP, and the packaged inner-tunnel registers both via an explicit Auth-Type MS-CHAP block plus a bare mschap entry. Our custom inner-tunnel omitted the latter. Added the matching registration (no PAP or Accept bypass), a missing-subsection diagnostic, and stronger assertions that positive and wrong-password probes actually reach MSCHAPv2 password verification. Lab-only OpenSSL settings remain unchanged for this controlled retest. Target-host confirmation pending.

ARM64 synthetic PEAP positive/negative tests passed after adding the missing MSCHAP registration, with lab-only legacy providers enabled. To isolate whether the additional provider settings are necessary, the same functional lab now defaults to the packaged system OpenSSL policy without overrides. Run `bash scripts/test-peap-lab.sh "$LAB" "WiFi EAP-TLS" blabla.intra` after rebuilding the validator. Optional fourth argument `legacy` reproduces the previous passing setup. The only test variable changed is the provider configuration; actual password checks and TLS verification remain required. System-mode results pending. No runtime or AD changes.

## Optional Active Directory draft (v0.5.0-dev.1)

The ARM64 PEAP synthetic functional lab passed using the packaged system OpenSSL policy, with no added legacy provider configuration. The Active Directory page now saves one optional domain draft: DNS domain, derived Kerberos realm, explicit NetBIOS domain and machine name, optional DNS server addresses and preferred DC FQDN in the same DNS domain. The UI validates and normalizes input; authenticated CSRF-protected save/delete only affects this draft. It never requests credentials, changes DNS, contacts a DC, joins a domain or changes candidate/runtime state. Dashboard status distinguishes not configured and draft, not connected. Rebuild only UI. Use synthetic values (ad.example.test, EXAMPLE, RADIUS-LAB, 192.0.2.10, dc01.ad.example.test). Connectivity checks, Samba/Winbind and AD join are later steps. No production AD access yet. Target-host GUI/API test pending.
