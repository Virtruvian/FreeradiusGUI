# Roadmap

1. Development foundation: dark UI, local admin, SQLite, clients, VLAN catalog, masked config preview, offline validator. Test ARM64 first and AMD64 before declaring support.
2. Isolated RADIUS runtime, local users, functional test authentication, candidate validation, versioned activation and rollback.
3. Certificates and chains, EAP-TLS and PEAP profiles, explicit certificate identity authorization.
4. Optional AD with Samba/Winbind, LDAP group selection and persistent machine identity. Separate AD admin login.
5. Ordered allow/deny network policy, dynamic VLANs and policy testing.
6. Restricted advanced editor, logs, audit, HTTPS, protected secrets, backup and recovery.
7. Production hardening and integration/security tests.

Keep each milestone small. No clustering, full NAC or multi-tenancy in the initial scope.

ARM64 synthetic PAP baseline and database-backed isolated export tests reported successful. Milestone 2 step 2 adds an optional persistent isolated runtime with a fail-closed startup and a live rejection health probe (reported healthy on ARM64). Step 3 adds read-only dashboard health telemetry and stale detection; target-host verification pending. Versioned activation and rollback remain pending.

Dashboard live health reported visible on ARM64. Step 4 adds immutable candidate snapshots and redacted comparison against the previous candidate. Candidate validation and activation/rollback are still pending.

Candidate generation and deduplication reported successful on ARM64. Step 5 adds isolated per-version syntax validation from the UI; target-host tests pending. Activation and rollback remain pending.

Per-version GUI syntax validation reported successful on ARM64. Step 6 adds isolated version activation, runtime revalidation, automatic recovery on failed activation, persisted active state and manual reactivation of older valid versions. Target-host verification and failure-path tests pending.

User reported activation and rollback working on ARM64. Forced activation failure, crash recovery and positive runtime authentication remain separate tests. Milestone 3 step 1 adds a public X.509 inventory and adjacent signature inspection; no EAP trust assignment or private-key support yet.

Public certificate import reported successful on ARM64. Step 2 adds encrypted server identity import (PKCS#12 and PEM), matching and chain ordering. CSR and EAP integration remain pending.

PKCS#12 import with a two-certificate chain reported successful on ARM64. Step 3 adds CSR creation, download and completion with a signed certificate. EAP trust assignment remains pending.

CSR lifecycle reported successful on ARM64. Milestone 4 step 1 adds EAP-TLS draft profiles and explicit root-CA selection with protected references. Runtime rendering, client identity binding, authorization, EAP handshake tests and PEAP remain pending.

EAP-TLS draft profile creation reported successful on ARM64. Step 2 adds isolated fixed EAP-TLS configuration rendering and syntax validation. Positive and negative EAP handshake tests, identity binding, authorization and activation remain pending.

Isolated EAP-TLS syntax check reported successful on ARM64. Step 3 adds a disposable functional test harness using the chosen synthetic profile, explicit supplicant server name verification, a fixed lab-only identity/CN allowlist and positive/negative controls. Target-host results pending; production policy and EAP activation remain pending.

All five isolated EAP-TLS handshake/authorization controls reported passing on ARM64. Added ordered EAP-TLS network policy drafts and simulator; runtime rendering, functional policy/VLAN tests and versioned EAP activation remain pending.

GUI network policy and simulation reported successful. Added typed policy rendering and functional lab checks for final RADIUS VLAN reply attributes and first-match denial. ARM64 validation pending. EAP activation, actual NAS VLAN enforcement, certificate revocation and production trust remain pending.

First GUI-policy EAP handshake succeeded but VLAN reply verification failed; extended the lab parser and safe VLAN diagnostics. Actual VLAN verification remains pending.

ARM64 policy/VLAN lab reported all positive and negative checks passing, including higher-priority deny and recovery. Added encrypted immutable EAP-TLS candidate snapshots (one explicitly selected profile). Combined validation, activation and rollback pending; existing PAP flow unchanged.

Added combined immutable EAP candidate syntax validation, protocol acknowledgement and browser timeout. Target-host verification pending. Schema 2 runtime activation and rollback remain blocked.

Combined EAP syntax validation reported successful on ARM64. Added isolated runtime activation and rollback support for schema 2 candidates, separate encrypted runtime state and tmpfs config. Target-host activation, rollback and restart tests pending; live positive/negative runtime authentication and forced-failure recovery remain pending.

GUI EAP activation reported successful. Added host-admin active-runtime EAP wire test with response authenticator and VLAN decoding. Active positive/negative tests, restart persistence and rollback verification pending.

Active EAP-TLS wire checks, restart persistence, and manual rollback/reactivation reported successful on ARM64. Started v0.5.0 with isolated PEAP-MSCHAPv2 synthetic functional baseline; target-host tests pending. AD domain join and group policy not implemented yet.

PEAP inner account and method selection verified; authentication not yet successful. Added lab-only legacy crypto compatibility and preflight; target-host confirmation pending.

PEAP OpenSSL compatibility did not resolve the failure. Added missing MSCHAP authentication registration matching upstream inner-tunnel and stronger password verification assertions. Target-host retest pending.

ARM64 PEAP functional baseline passed after MSCHAP registration fix with lab-only legacy providers. Default system-crypto retest pending before AD configuration work.

Default-system OpenSSL PEAP functional test reported passing on ARM64. Added optional AD domain draft GUI, normalization and authenticated API; no connection or domain join. Target-host tests pending; DNS/Kerberos discovery next.
