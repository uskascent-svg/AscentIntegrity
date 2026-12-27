# AscentIntegrity security architecture and threat model

## Security objective

Preserve and demonstrate the integrity, custody history, and accountability of digital evidence. The system makes bounded claims: a matching digest demonstrates byte equality against a trusted recorded digest; it does not establish factual truth, authorship, lawful acquisition, or legal admissibility.

## Trust boundaries

1. **Evidence submitter:** supplies bytes and case reference. The platform records the authenticated submitter and computes SHA-256 at intake.
2. **Application/API:** authenticates users, enforces current-custodian ownership, stores metadata, and appends custody events.
3. **Database:** stores evidence metadata, users, transfer state, and the custody journal. Database administrators are privileged and remain in the threat model.
4. **Evidence storage:** private object bytes. Local filesystem storage is a development implementation, not immutable production storage.
5. **Blockchain RPC and contract:** optional external digest anchor. RPC availability and chain finality are separate from local integrity.
6. **Independent auditor:** can retrieve a versioned JSON checkpoint and independently verify its Ed25519 signature and event chain using a separately pinned public key.

## Current controls

- SHA-256 at intake and verification by re-reading stored bytes.
- Bearer-token authentication and role-aware API access.
- Current-custodian ownership boundary; administrator cross-user access.
- Two-party custody transfer: current holder requests, designated active recipient accepts or declines, and custody changes only after acceptance.
- Per-evidence ordered journal with canonical JSON payloads, previous-event hash, and SHA-256 event hash.
- Chain verification detects modified payloads, broken links, reordered events, and missing sequence numbers.
- Scheduled retention uploads signed snapshots to S3 Object Lock COMPLIANCE mode and records exact object version IDs and retention deadlines.
- A separate scheduled verifier re-downloads each exact version, checks its SHA-256 receipt, pinned Ed25519 signature, every event hash, chain head, and Object Lock retention metadata.
- Retention and verification failures are persisted to the audit log and cause the CLI jobs to exit non-zero for scheduler alerting.
- Production configuration rejects the built-in development signing secret, enabled development registration, wildcard CORS, and non-HTTPS browser origins.
- Certificate issuance requires local byte verification and a confirmed configured blockchain anchor.

## Threats and remaining gaps

| Threat | Current status | Required production control |
|---|---|---|
| Evidence bytes altered in storage | Detected by re-hash | Versioned object storage with retention/object lock and independent backups |
| Unauthorized user reads another custodian's evidence | Basic uploader/current-holder boundary | Case/tenant membership, least-privilege roles, authorization matrix and penetration tests |
| Transfer falsely claimed by sender | Recipient acceptance required | Strong identity proof, MFA/SSO, signed acceptance and optional multi-party approval |
| Event changed or deleted in part | Hash chain plus signed checkpoint copies and scheduled S3 Object Lock verification | Configure a separately administered bucket, IAM/workload identity, scheduler, alerting and restore drills |
| Privileged database operator rewrites entire chain | Previously retained external signed checkpoints remain independently verifiable | Ensure checkpoint jobs run continuously and copy objects/public-key fingerprints to a separate security boundary |
| Malicious or malformed uploaded file | Size limit only | Content sniffing, malware scanning, quarantine, isolated parsers and safe download headers |
| Credential theft or brute force | Short-lived bearer token; no MFA/rate limiting | OIDC, MFA, refresh-token rotation, rate limits, lockout and anomaly monitoring |
| Storage loss or ransomware | Not production-hardened | Encrypted object storage, immutable backups, restore drills and disaster recovery objectives |
| Blockchain outage or reorg | Errors are surfaced as incomplete/unavailable | Confirmation policy, retry queue, finality policy and monitored RPC failover |
| Secrets exposed | Basic environment settings | Managed secret store, key rotation, no secrets in repository or build logs |
| Audit export tampering | Ed25519 checkpoint API, offline verifier, S3 Object Lock retention worker and scheduled integrity verifier | Configure production KMS/HSM signing, independent key distribution, cloud scheduler/alerts, and verify from a separate account |

## Production acceptance gates

A release must not be called production-ready until:
- All API authorization tests pass for every role and state transition.
- Database migrations are tested against supported PostgreSQL versions.
- Storage is private, encrypted, versioned, retention-protected, and restore-tested.
- Authentication uses managed identity, MFA, key rotation, and abuse controls.
- Audit checkpoints are signed, retained outside the primary database in Object Lock COMPLIANCE mode, and independently verified on a schedule.
- Upload scanning and parser isolation are enabled.
- Threat modeling, dependency scanning, SAST, DAST, penetration testing, and incident-response exercises are complete.
- Monitoring, alerting, backups, recovery objectives, privacy retention, and operational runbooks are approved.
