# Security

This project is a development prototype and not ready for production. Use synthetic data only. Do not expose the development port beyond loopback. Use SSH forwarding for remote development.

Never commit credentials, private keys, live configurations, databases, logs or AD join data. Do not paste sensitive debug logs into public issues. Report vulnerabilities privately to the repository maintainer; no dedicated security contact has been configured yet.

Known limitations: HTTP Basic is intended for use through a tunnel, shared secrets are unencrypted at rest, no live configuration activation or production security review exists. See AGENTS.md for design constraints.

Local PAP draft passwords are stored as salted SHA-512 crypt hashes (OpenSSL default rounds), never returned through API state or preview. This is a prototype compatibility choice, not a production password KDF recommendation. Hash exports remain sensitive. MSCHAPv2 requires different credential material; do not silently downgrade or store cleartext to make it work.

The optional runtime is isolated with network_mode none and no published ports. It does not mount draft data, uses a fresh loopback-only health shared secret at startup, and has no enabled local users. Its health probe must reject the synthetic unknown user. This does not constitute a production configuration or a guarantee of other authentication policies.

Dashboard telemetry uses a distinct named volume, read-only on the UI. The runtime publishes a fixed status enum and timestamp only; no secrets, request details, or Docker socket. Heartbeat health is not proof of production authentication or configuration activation.

Candidate snapshots contain the exact generated files and credential records in the existing private SQLite volume. They are sensitive, retained indefinitely in this prototype, and must not be exported to Git or public logs. HTTP responses expose only redacted previews, diffs and metadata. No runtime access is granted by snapshot creation. Production encryption, retention and deletion policies are pending.

The isolated validation worker has no network and no runtime/database mounts. A dedicated Unix socket accepts only bounded generated client/PAP syntax; it does not accept arbitrary configuration directives. The worker retains the last candidate in its private container filesystem. Results contain no raw diagnostics or secrets. Validation is historical and never authorizes activation by itself.

Activation uses a dedicated Unix socket and Linux peer UID checks, strict generated grammar, protected loopback probe and no published ports. Active configuration state is stored in a separate root-only volume and contains sensitive credentials. The UI cannot mount it. A runtime restart restores the last committed record. Activation health checks only rejection of an unknown account; successful client authentication and rollback failure scenarios require testing. Do not expose this development runtime to a network.

Public certificate import accepts bounded certificate-only PEM/DER. Bundles are stored in the private UI database; they do not configure trust or runtime settings. Adjacent signature checks are not complete path validation, revocation checking or authorization. Private keys and PKCS#12 are not supported. Use synthetic data only.

Server identity private keys are Fernet-encrypted at rest in SQLite with a separate UID-owned 0600 encryption key in identity-keys. Back up both volumes securely. This is not HSM protection or protection against a compromised UI/host. No private-key API read/export. Import passwords are transient. Deleting a record is not forensic secure erasure; backups and SQLite pages may retain encrypted data. No CA private keys or automatic trust. Synthetic data only until security review.

Pending CSR keys use the same encrypted identity vault. A missing vault key is never regenerated while pending requests or server identities exist. CSR download contains only the public request. Completion checks requested DNS names and serverAuth as well as key matching; this is not full certificate path validation. Deletion is not secure erasure.

EAP profiles are drafts only. Selected trust roots must be individual valid self-signed CA certificates; server identities must have explicit serverAuth and a matching decryptable key at save time. No trust store or runtime changes are performed. This selection check is not full PKIX or revocation checking; client identity binding and default-deny authorization are prerequisites for runtime integration.

EAP syntax validation decrypts the selected test server key only for transfer over the restricted Unix socket to the isolated validator. Its generated key/config files are confined to a dedicated tmpfs, cleaned on normal completion; tmpfs is not a guarantee against host swap or privileged host access. No arbitrary directives, no live daemon, no positive authorization, no raw debug output. A syntax-valid result must never authorize runtime activation.

The functional EAP test is CLI-only in a network-none disposable container. Only the test CA signs client fixtures on the host; its private key is never mounted into the lab. The server key is transferred directly over a local pipe, not printed to terminal or written to a host file. Debug output and server materials reside in dedicated tmpfs; no raw output is returned. Test-only CN allowlist is not a production policy and never enters the live runtime.

Network policy drafts and simulation do not grant actual network access. Exact username/CN comparison is case-sensitive and depends on controlled certificate issuance; production policy must consider stronger certificate identity binding and revocation. No runtime policy or VLAN attributes are changed in this step.

The disposable policy lab reads only typed fields from the chosen synthetic draft profile, revalidates them before generating unlang, and enforces default deny. It uses no runtime mount and accepts no raw policy directives. The lab checks final RADIUS reply attributes without exposing raw logs or key material. No production authorization or runtime activation is enabled.

Schema 2 candidates encrypt the entire exact snapshot, including private keys and PAP secrets, under the existing identity vault key. Public/redacted previews and policy metadata remain in SQLite. Retained schema 2 candidates prevent automatic vault key regeneration even after removing source identities/requests. Historical schema 1 PAP snapshots retain their earlier plaintext-at-rest limitations. No schema 2 validation or activation is allowed yet; the envelope intentionally lacks the legacy top-level files field to prevent partial PAP-only application by older UI code. Keep both database and key volumes backed up, and use only synthetic data. No secure erasure or retention mechanism yet.

Combined EAP validation opens the encrypted saved snapshot, validates typed material and exact PAP/client grammar independently in the isolated worker, and writes temporary files only under the existing tmpfs. No live daemon is started; no raw diagnostics or keys returned. The UI requires a matching protocol acknowledgement. Schema 2 activation is still blocked.

Combined EAP activation is restricted to the existing isolated runtime with typed validated input and explicit expected-version guard. Active EAP records use a root-only separate Fernet key volume; both radius-state and radius-runtime-key are required for restore. The UI cannot mount either. Generated EAP key/config files are confined to runtime tmpfs. The legacy PAP state is still plaintext root-only. Expired or invalid saved certificates can prevent boot or rollback (fail closed). Health is only an unknown-account rejection; no production readiness or real NAS testing claimed.

Active wire test requires host-admin Docker access and the isolated runtime, streams only synthetic fixture files into tmpfs and uses the existing loopback health-client secret within the container. A temporary loopback UDP relay verifies RADIUS response authenticators and VLAN attributes; no packet dumps, secrets or fixture data printed. No active config changes, no new exposed ports. Do not run with production credentials.

PEAP development lab uses only a randomly generated synthetic account/password in tmpfs, no persistent local password changes, separate inner virtual server with no PAP fallback, explicit supplicant trust and server DNS verification. No AD access, raw logs, new ports or live runtime changes. PEAP/MSCHAPv2 is legacy; strict server certificate validation is necessary and EAP-TLS is preferable. Existing PAP hashes are not convertible into MSCHAPv2 credentials.

For synthetic PEAP compatibility testing only, lab subprocesses use a tmpfs-local OPENSSL_CONF enabling default and legacy providers. MD4/DES are legacy primitives needed by MSCHAPv2. This does not enable them globally or alter the active EAP-TLS runtime, TLS certificate validation, protocol minimum or explicit cipher security level. Production AD/PEAP crypto choices require separate review.

The synthetic PEAP lab now defaults to the packaged OpenSSL policy without added provider overrides. Explicit `legacy` mode is available for comparison only; its provider configuration remains limited to disposable test processes. Neither mode changes the existing runtime or host OpenSSL policy.

The AD draft accepts only bounded typed domain settings, rejects unknown fields (including credentials), and performs no network access or command execution. Save/delete is authenticated and CSRF-protected. Draft settings are not included in active or candidate configurations. No AD authentication, trust or join is implied by a saved draft. Existing PAP and EAP-TLS remain independent.
