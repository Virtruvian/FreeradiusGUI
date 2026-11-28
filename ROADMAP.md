# Roadmap

1. Development foundation: dark UI, local admin, SQLite, clients, VLAN catalog, masked config preview, offline validator. Test ARM64 first and AMD64 before declaring support.
2. Isolated RADIUS runtime, local users, functional test authentication, candidate validation, versioned activation and rollback.
3. Certificates and chains, EAP-TLS and PEAP profiles, explicit certificate identity authorization.
4. Optional AD with Samba/Winbind, LDAP group selection and persistent machine identity. Separate AD admin login.
5. Ordered allow/deny network policy, dynamic VLANs and policy testing.
6. Restricted advanced editor, logs, audit, HTTPS, protected secrets, backup and recovery.
7. Production hardening and integration/security tests.

Keep each milestone small. No clustering, full NAC or multi-tenancy in the initial scope.

ARM64 synthetic PAP baseline passed; milestone 2 begins with local user drafts and isolated functional export tests. Persistent runtime, activation, rollback and status remain pending.
