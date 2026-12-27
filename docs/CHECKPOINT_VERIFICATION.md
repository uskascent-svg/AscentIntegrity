# Signed custody checkpoint verification

## Trust model

A checkpoint is a signed snapshot of one evidence item's custody journal. It is a JSON envelope containing:

- A versioned manifest with the evidence ID, recorded evidence digest, current custodian, export time, ordered events, event count, and chain head.
- An Ed25519 signature over canonical UTF-8 JSON for the complete manifest.
- The Ed25519 public key and a short key ID.

The embedded public key is **not** a trust anchor. An auditor must obtain the expected public key from a separate trusted channel (for example, an organization-controlled key registry or signed deployment record) and pass that pinned key to the offline verifier.

## Export

1. Configure `CUSTODY_SIGNING_PRIVATE_KEY` with a base64-encoded 32-byte Ed25519 seed in the deployment's secret manager.
2. Authenticate as the current custodian or an administrator.
3. Call `GET /api/v1/evidence/{evidence_id}/custody/export`.
4. Store the returned JSON outside the application database, preferably in independently administered immutable/WORM storage.

The export request appends a `CUSTODY_EXPORT_CREATED` event before building the manifest. The API refuses to sign a snapshot if the stored event chain does not verify.

## Offline verification

From the backend directory:

```bash
python -m scripts.verify_custody_checkpoint checkpoint.json --trusted-public-key BASE64_PUBLIC_KEY
```

A successful result verifies all of the following:

1. The Ed25519 signature matches the supplied pinned public key.
2. The envelope key ID matches that public key.
3. Event count and sequence numbers are contiguous.
4. Every event's previous hash matches the prior event hash.
5. Every event hash recomputes from its canonical payload.
6. The final event hash matches the manifest chain head.

A failed check returns a non-zero exit code.

## Operational requirements before production

- Generate and store signing keys in a KMS/HSM or equivalent managed secret system; do not generate or persist production keys in source control.
- Publish the public key and key ID through a separately authenticated channel.
- Define key rotation and revocation procedures. Retain historical public keys so older checkpoints remain verifiable.
- Copy exported checkpoints to a separately administered WORM/object-lock destination and monitor delivery failures.
- Run periodic independent verification and alert on missing checkpoints, signature failures, or unexpected chain-head changes.
- Test restore, key compromise, and incident-response procedures.

A valid signature proves that the checkpoint manifest was signed by the holder of the corresponding private key and has not changed since signing. It does not prove the evidence's factual truth, lawful acquisition, authorship, or admissibility. If the signing key or primary database is compromised before a checkpoint is exported and independently retained, this mechanism alone cannot establish a trustworthy earlier state.
